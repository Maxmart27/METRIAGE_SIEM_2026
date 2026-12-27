"""Entrega de eventos al gateway: buffer acotado, tope de tasa por equipo y `POST /events/batch`.

Si el gateway no responde, los eventos esperan en un buffer en memoria de `SNMP_BUFFER_MAX`;
lleno, descarta lo más viejo y lo cuenta. No hay copia en disco: si el colector se reinicia con
el gateway caído, el buffer se pierde, incluidos los INFORM ya confirmados.

Según la respuesta:

- 202: entregado;
- 400, 413 o 422: un evento malo rechaza el lote entero, así que se reenvía de a uno y se
  descarta sólo el rechazado;
- cualquier otra, o sin conexión: el lote vuelve al frente y se reintenta con espera
  exponencial, o la que pida `Retry-After`. Un 401 o 403 es un error de configuración y se
  registra como tal.
"""

from __future__ import annotations

import asyncio
import contextlib
import time
from collections import deque
from collections.abc import Callable
from typing import TYPE_CHECKING

from services.common.ingest_auth import ingest_headers
from services.common.logging import get_logger
from services.common.schemas import EventoEntrante

if TYPE_CHECKING:  # pragma: no cover
    import httpx

log = get_logger("snmp-collector.emisor")

#: Cada cuántos descartes se repite el aviso; el primero siempre avisa.
AVISO_CADA = 1_000
#: Espera máxima entre reintentos (segundos).
ESPERA_MAX = 60.0
#: Espera cuando el buffer está vacío (segundos).
ESPERA_OCIOSA = 0.5
_RECHAZO_DE_CONTENIDO = frozenset({400, 413, 422})


# --- Buffer ---
class BufferAcotado:
    """Cola en memoria con tope: llena, descarta lo más viejo y lo cuenta."""

    def __init__(self, maximo: int) -> None:
        self.maximo = maximo
        self.descartados = 0
        self._cola: deque[EventoEntrante] = deque()

    def __len__(self) -> int:
        return len(self._cola)

    def agregar(self, evento: EventoEntrante) -> None:
        self._cola.append(evento)
        self._recortar()

    def tomar(self, n: int) -> list[EventoEntrante]:
        return [self._cola.popleft() for _ in range(min(n, len(self._cola)))]

    def devolver(self, lote: list[EventoEntrante]) -> None:
        """Devuelve al frente, en su orden, un lote que no se pudo entregar."""
        self._cola.extendleft(reversed(lote))
        self._recortar()

    def _recortar(self) -> None:
        while len(self._cola) > self.maximo:
            self._cola.popleft()
            self.descartados += 1
            if self.descartados == 1 or self.descartados % AVISO_CADA == 0:
                log.warning(
                    "buffer lleno (%d eventos): se descarta lo más viejo; %d descartados "
                    "desde el arranque. ¿El gateway está caído?",
                    self.maximo, self.descartados,
                )


# --- Tope por equipo ---
class CubetaDeFichas:
    """`tasa` fichas por segundo, hasta `rafaga` acumuladas."""

    def __init__(self, tasa: float, rafaga: int, reloj: Callable[[], float] = time.monotonic):
        self.tasa, self.rafaga, self._reloj = tasa, rafaga, reloj
        self._fichas = float(rafaga)
        self._ultimo = reloj()

    def permitir(self) -> bool:
        ahora = self._reloj()
        self._fichas = min(self.rafaga, self._fichas + (ahora - self._ultimo) * self.tasa)
        self._ultimo = ahora
        if self._fichas >= 1.0:
            self._fichas -= 1.0
            return True
        return False


class Limitador:
    """Una cubeta por equipo: un enlace que flapea no desplaza a los demás del buffer."""

    def __init__(self, tasa: float, rafaga: int, reloj: Callable[[], float] = time.monotonic):
        self.tasa, self.rafaga, self._reloj = tasa, rafaga, reloj
        self._cubetas: dict[str, CubetaDeFichas] = {}
        self.descartados: dict[str, int] = {}

    def permitir(self, equipo: str) -> bool:
        cubeta = self._cubetas.get(equipo)
        if cubeta is None:
            cubeta = self._cubetas[equipo] = CubetaDeFichas(self.tasa, self.rafaga, self._reloj)
        if cubeta.permitir():
            return True
        n = self.descartados[equipo] = self.descartados.get(equipo, 0) + 1
        if n == 1 or n % AVISO_CADA == 0:
            log.warning(
                "%s pasa de %.0f traps/s (ráfaga %d): %d descartados desde el arranque",
                equipo, self.tasa, self.rafaga, n,
            )
        return False


# --- Envío ---
def _segundos(retry_after: str | None) -> float | None:
    try:
        return max(0.0, float(retry_after)) if retry_after else None
    except ValueError:
        return None


class Emisor:
    """Saca lotes del buffer y los entrega al gateway."""

    def __init__(
        self,
        buffer: BufferAcotado,
        cliente: httpx.AsyncClient,
        *,
        url: str,
        clave: str,
        lote_max: int,
    ) -> None:
        self.buffer = buffer
        self._cliente = cliente
        self._url = url.rstrip("/")
        self._cabeceras = ingest_headers(clave)
        self.lote_max = lote_max
        self.enviados = 0
        self.rechazados = 0
        self._espera = 0.0

    def _reintentar(self, lote: list[EventoEntrante], retry_after: str | None = None) -> float:
        self.buffer.devolver(lote)
        pedida = _segundos(retry_after)
        self._espera = min(ESPERA_MAX, pedida if pedida is not None else max(1.0, self._espera * 2))
        return self._espera

    async def _post(self, ruta: str, cuerpo: object) -> httpx.Response:
        return await self._cliente.post(self._url + ruta, json=cuerpo, headers=self._cabeceras)

    async def enviar_una_vez(self) -> float | None:
        """Entrega un lote. Devuelve los segundos a esperar, o `None` si el buffer está vacío."""
        import httpx

        lote = self.buffer.tomar(self.lote_max)
        if not lote:
            return None
        cuerpo = {"events": [ev.model_dump(mode="json") for ev in lote]}
        try:
            resp = await self._post("/events/batch", cuerpo)
        except httpx.HTTPError as exc:
            espera = self._reintentar(lote)
            log.warning("gateway inalcanzable (%s): reintento en %.0f s", type(exc).__name__, espera)
            return espera
        except Exception:
            self.buffer.devolver(lote)  # la falla no prevista sube; el lote no se pierde
            raise
        if resp.status_code == 202:
            self.enviados += len(lote)
            self._espera = 0.0
            return 0.0
        if resp.status_code in _RECHAZO_DE_CONTENIDO:
            return await self._de_a_uno(lote)
        espera = self._reintentar(lote, resp.headers.get("Retry-After"))
        nivel = log.error if resp.status_code in (401, 403) else log.warning
        nivel("el gateway respondió %d a %d evento(s): reintento en %.0f s",
              resp.status_code, len(lote), espera)
        return espera

    async def _de_a_uno(self, lote: list[EventoEntrante]) -> float:
        """Reenvía el lote de a uno por `/events` para aislar al evento rechazado."""
        import httpx

        for i, ev in enumerate(lote):
            try:
                resp = await self._post("/events", ev.model_dump(mode="json"))
            except httpx.HTTPError:
                return self._reintentar(lote[i:])
            if resp.status_code == 202:
                self.enviados += 1
            elif resp.status_code in _RECHAZO_DE_CONTENIDO:
                self.rechazados += 1
                log.error(
                    "el gateway rechazó un evento (%d): %s · %s",
                    resp.status_code, resp.text[:300], ev.raw_message[:200],
                )
            else:
                return self._reintentar(lote[i:], resp.headers.get("Retry-After"))
        self._espera = 0.0
        return 0.0

    async def correr(self, detener: asyncio.Event) -> None:
        """Entrega lotes hasta que se pida detener."""
        while not detener.is_set():
            espera = await self.enviar_una_vez()
            if espera is None:
                espera = ESPERA_OCIOSA
            if espera > 0:
                await esperar(detener, espera)

    async def vaciar(self, plazo_s: float) -> None:
        """Al apagarse, intenta entregar lo que quedó, con plazo."""
        limite = time.monotonic() + plazo_s
        while len(self.buffer) and time.monotonic() < limite:
            espera = await self.enviar_una_vez()
            if espera:
                break
        if len(self.buffer):
            log.warning("se apaga con %d evento(s) sin entregar", len(self.buffer))


async def esperar(detener: asyncio.Event, segundos: float) -> None:
    """Espera `segundos` o hasta que se pida detener."""
    with contextlib.suppress(TimeoutError):
        await asyncio.wait_for(detener.wait(), timeout=segundos)
