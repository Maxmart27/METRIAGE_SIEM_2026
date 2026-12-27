"""Worker de normalización: consume la cola de ingesta y persiste cada lote (ADR-32).

Lee Redis Streams con un consumer group y confirma (ACK) sólo después de persistir: entrega
«al menos una vez», con escritura idempotente. Según qué falla:

* Una base caída o lenta: reintenta el mismo lote con espera exponencial, sin leer nada
  nuevo. La cola acumula y, si se llena, el gateway responde 503.
* Un mensaje que una base rechaza: reprocesa el lote de a uno, confirma los sanos y cuenta
  un intento a los que fallan. A los `INGEST_MAX_INTENTOS` van a la cuarentena:
  `siem.ingest_descartes` (durable) y `ingest:descartes` (Redis).
* Falla sistémica (fallan todos y hace rato que nada se persiste: falta una migración o un
  permiso): no cuenta intentos, deja el lote pendiente y espera.

Si Redis no acepta el ACK de un lote ya persistido, sólo se repite el ACK.

Límite: un contador de Neo4j puede sumar de más si un mensaje se vuelve a reclamar después de su
commit: el proceso murió antes del ACK, o Redis lo rechazó mientras se aislaba el lote.

    python -m services.workers.consumer            # bucle
    python -m services.workers.consumer --once     # procesa un lote y sale
"""

from __future__ import annotations

import argparse
import os
import signal
import socket
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from services.common.config import settings
from services.common.fallas import es_transitoria, espera_de_reintento
from services.common.latido import Latido
from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    from services.common.schemas import Event
    from services.common.streams import Descarte, Lote, Procedencia
    from services.workers.pipeline import Etapas, Sinks

    Mensaje = tuple[str, Event, Procedencia]

log = get_logger("workers")

_STOP = False

#: Cada cuánto se recortan del stream las entradas ya confirmadas (segundos).
RECORTE_CADA_S = 30.0

#: Cada cuánto se reclama lo que otro worker dejó sin confirmar, haya o no tráfico (segundos).
RECLAMO_CADA_S = 30.0

#: Cuánto tiempo sin confirmar hace que un mensaje se dé por abandonado (ms).
RECLAMO_INACTIVO_MS = 60_000

#: Mensajes por lectura (y por reclamo).
TAMANO_DE_LOTE = 128

#: Si algo se persistió en este lapso (segundos), el sistema funciona: un lote que falla
#: entero es culpa de sus mensajes.
EXITO_RECIENTE_S = 300.0

#: En `--once`, intentos del mismo lote antes de dejarlo pendiente y salir.
INTENTOS_EN_ONCE = 3


class FallaSistemica(Exception):
    """Fallaron todos los mensajes de un lote de a uno y hace rato que nada se persiste."""


class FallaDelAck(Exception):
    """El lote se persistió y Redis no aceptó la confirmación: nunca es culpa de un mensaje."""


@dataclass
class _Estado:
    """Lo que el bucle recuerda entre vueltas."""

    proximo_recorte: float = 0.0
    proximo_reclamo: float = 0.0
    #: Dónde sigue el próximo `XAUTOCLAIM`.
    cursor: str = "0-0"
    #: Cuándo se persistió algo por última vez (`time.monotonic`).
    ultimo_exito: float | None = None
    #: Lotes seguidos con falla sistémica: alarga la espera.
    sistemicas: int = 0


def _handle_signal(signum, _frame) -> None:  # pragma: no cover - señales
    global _STOP
    log.info("señal %s recibida; drenando y saliendo…", signum)
    _STOP = True


def _build_sinks():
    """Construye los clientes de persistencia, con import perezoso."""
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.workers.pipeline import Sinks

    return Sinks(clickhouse=get_clickhouse_client(), neo4j=get_neo4j_driver())


def _recortar(redis) -> None:
    """Saca del stream lo ya confirmado; nunca lo pendiente."""
    from services.common.streams import recortar_procesados

    try:
        recortadas = recortar_procesados(redis)
        if recortadas:
            log.debug("stream recortado: %d entrada(s) ya confirmada(s)", recortadas)
    except Exception as exc:  # noqa: BLE001 — el recorte es mantenimiento, no procesamiento
        log.warning("no se pudo recortar el stream: %s", exc)


def _dormir(segundos: float, latido: Latido) -> None:
    """Espera `segundos` en tramos de hasta 1 s, marcando el latido; corta con la señal de salida."""
    restante = segundos
    while restante > 0 and not _STOP:
        tramo = min(1.0, restante)
        time.sleep(tramo)
        restante -= tramo
        latido.marcar()


def _sinks_responden(sinks: Sinks) -> bool:
    """¿Responden ClickHouse y Neo4j?"""
    try:
        sinks.clickhouse.command("SELECT 1")
        sinks.neo4j.verify_connectivity()
    except Exception:  # noqa: BLE001 — cualquier falla de la sonda es una base que no está
        return False
    return True


def _falla_de_base(exc: BaseException, sinks: Sinks) -> bool:
    """La falla es de una base: por el tipo de excepción o porque alguna no responde."""
    return (
        isinstance(exc, FallaDelAck) or es_transitoria(exc) or not _sinks_responden(sinks)
    )


def _exito_reciente(estado: _Estado) -> bool:
    return (
        estado.ultimo_exito is not None
        and time.monotonic() - estado.ultimo_exito <= EXITO_RECIENTE_S
    )


# --- Lectura ---
def _reclamar(redis, consumidor: str, estado: _Estado) -> Lote:
    from services.common.streams import claim_stale

    lote = claim_stale(
        redis,
        consumidor,
        min_idle_ms=RECLAMO_INACTIVO_MS,
        count=TAMANO_DE_LOTE,
        start_id=estado.cursor,
    )
    estado.cursor = lote.cursor
    return lote


def _siguiente_lote(redis, consumidor: str, estado: _Estado) -> Lote:
    """Lo pendiente vencido cada `RECLAMO_CADA_S`; si no, lo nuevo.

    Sin nada nuevo también reclama, sin esperar el plazo.
    """
    from services.common.streams import read_group

    if time.monotonic() >= estado.proximo_reclamo:
        estado.proximo_reclamo = time.monotonic() + RECLAMO_CADA_S
        lote = _reclamar(redis, consumidor, estado)
        if lote:
            return lote
    lote = read_group(redis, consumidor, count=TAMANO_DE_LOTE, block_ms=5000)
    if lote:
        return lote
    return _reclamar(redis, consumidor, estado)


# --- Persistencia ---
def _persistir(mensajes: list[Mensaje], sinks: Sinks, etapas: Etapas) -> None:
    from services.workers.pipeline import process_batch

    process_batch(
        [ev for _, ev, _ in mensajes], sinks, [p for _, _, p in mensajes], etapas=etapas
    )


def _confirmar(redis, ids: list[str]) -> None:
    from services.common.streams import ack

    try:
        ack(redis, ids)
    except Exception as exc:
        raise FallaDelAck(f"Redis no aceptó el ACK: {exc}") from exc


def _etapas_de_uno(etapas: Etapas, i: int) -> Etapas:
    """Las etapas del mensaje `i`, sacadas de las de su lote."""
    from services.workers.pipeline import Etapas

    if etapas.hashes is None:
        return Etapas()
    h = etapas.hashes[i]
    return Etapas(
        hashes=[h],
        plantillas={h: (etapas.plantillas or {}).get(h, "")},
        clickhouse=etapas.clickhouse,
        diccionario=etapas.diccionario,
        grafo=etapas.grafo,
    )


def _procesar_con_reintentos(
    redis,
    sinks: Sinks,
    mensajes: list[Mensaje],
    consumidor: str,
    latido: Latido,
    estado: _Estado,
    *,
    once: bool = False,
) -> None:
    """Persiste el lote y lo confirma; si una base no responde, reintenta el mismo lote.

    El lote no cambia entre intentos, así que sus `Etapas` valen: si sólo falló el ACK, sólo se
    repite el ACK. Una falla que no es de una base pasa a `_aislar`. La señal de salida corta
    los reintentos, no el primer intento.
    """
    from services.workers.pipeline import Etapas

    ids = [mid for mid, _, _ in mensajes]
    etapas = Etapas()
    intento = 0
    while True:
        latido.marcar()
        try:
            _persistir(mensajes, sinks, etapas)
            _confirmar(redis, ids)
        except Exception as exc:  # noqa: BLE001 — se clasifica acá
            if not _falla_de_base(exc, sinks):
                _tras_falla_del_dato(redis, sinks, mensajes, etapas, consumidor, latido, estado)
                return
            intento += 1
            if _STOP or (once and intento >= INTENTOS_EN_ONCE):
                log.warning("lote de %d mensaje(s) sin confirmar: queda en la PEL", len(ids))
                return
            espera = espera_de_reintento(intento)
            log.warning(
                "una base no responde (%s): el lote de %d mensaje(s) se reintenta "
                "(intento %d) en %.1f s",
                exc,
                len(ids),
                intento,
                espera,
            )
            _dormir(espera, latido)
            continue
        estado.ultimo_exito = time.monotonic()
        estado.sistemicas = 0
        return


def _tras_falla_del_dato(
    redis,
    sinks: Sinks,
    mensajes: list[Mensaje],
    etapas: Etapas,
    consumidor: str,
    latido: Latido,
    estado: _Estado,
) -> None:
    """Aísla el lote; si la falla resulta sistémica, espera antes del lote siguiente.

    El lote queda pendiente y el worker sigue con los demás: ver si pasan es lo que distingue
    un lote de mensajes malos de un sistema roto.
    """
    try:
        _aislar(redis, sinks, mensajes, etapas, consumidor, latido, estado)
    except FallaSistemica as falla:
        estado.sistemicas += 1
        espera = espera_de_reintento(estado.sistemicas)
        log.error(
            "falla sistémica: fallaron de a uno los %d mensaje(s) del lote y nada se "
            "persiste hace más de %.0f s (%s). No se le cuenta a ningún mensaje: el lote "
            "queda pendiente y el próximo va en %.1f s",
            len(mensajes),
            EXITO_RECIENTE_S,
            falla,
            espera,
        )
        _dormir(espera, latido)
    except Exception as exc:  # noqa: BLE001 — lo no confirmado vuelve con el reclamo
        log.error(
            "el aislamiento del lote se cortó (%s): lo no confirmado queda pendiente y "
            "se reclama después",
            exc,
        )


def _aislar(
    redis,
    sinks: Sinks,
    mensajes: list[Mensaje],
    etapas: Etapas,
    consumidor: str,
    latido: Latido,
    estado: _Estado,
) -> None:
    """Reprocesa el lote de a uno, confirma los sanos y cuenta un intento a los que fallan.

    Si una base deja de responder a mitad, corta y lo que falta queda para el próximo reclamo:
    reintentar el lote entero repetiría en Neo4j lo ya confirmado.

    Raises:
        FallaSistemica: no se confirmó ninguno y hace rato que nada se persiste.
    """
    from services.common.streams import Descarte, campos_originales, contar_intento

    fallidos: list[tuple[str, Event, Procedencia, Exception]] = []
    sanos = 0
    for i, (mid, ev, proc) in enumerate(mensajes):
        latido.marcar()
        try:
            _persistir([(mid, ev, proc)], sinks, _etapas_de_uno(etapas, i))
            _confirmar(redis, [mid])
        except Exception as exc:  # noqa: BLE001 — se clasifica acá
            if _falla_de_base(exc, sinks):
                log.warning(
                    "una base dejó de responder durante el aislamiento (%s): lo que falta "
                    "queda pendiente",
                    exc,
                )
                return
            fallidos.append((mid, ev, proc, exc))
            continue
        sanos += 1
        estado.ultimo_exito = time.monotonic()
    if not fallidos:
        return
    if sanos == 0 and not _exito_reciente(estado):
        exc = fallidos[0][3]
        raise FallaSistemica(f"{type(exc).__name__}: {exc}")

    descartes: list[Descarte] = []
    for mid, ev, proc, exc in fallidos:
        intentos = contar_intento(redis, mid)
        motivo = f"{type(exc).__name__}: {exc}"[:500]
        if intentos >= settings.ingest_max_intentos:
            descartes.append(
                Descarte(
                    mid,
                    motivo,
                    campos_originales(proc, ev),
                    etapa="persistencia",
                    intentos=intentos,
                    agente=proc.agente,
                )
            )
        else:
            log.warning(
                "mensaje %s rechazado de a uno (intento %d de %d): %s",
                mid,
                intentos,
                settings.ingest_max_intentos,
                motivo,
            )
    if descartes:
        _a_cuarentena(redis, sinks, descartes, consumidor)


def _a_cuarentena(redis, sinks: Sinks, descartes: list[Descarte], consumidor: str) -> None:
    """Archiva en ClickHouse y recién después pasa a `ingest:descartes`, con el ACK.

    Si ClickHouse no responde, los mensajes quedan pendientes: la cola de Redis tiene tope y no
    alcanza como única copia. Si el archivo falla por otra causa, van igual a Redis y el error
    queda en el log.
    """
    from services.common.streams import enviar_a_descartes
    from services.workers.sinks import archivar_descartes

    try:
        archivar_descartes(sinks.clickhouse, descartes, consumidor)
    except Exception as exc:  # noqa: BLE001 — se decide abajo
        if es_transitoria(exc):
            raise
        log.error(
            "no se pudieron archivar %d descarte(s) en siem.ingest_descartes: %s",
            len(descartes),
            exc,
        )
    enviar_a_descartes(redis, descartes, worker=consumidor)
    for d in descartes:
        log.warning(
            "mensaje %s a cuarentena (%s, %d intento(s)): %s",
            d.stream_id,
            d.etapa,
            d.intentos,
            d.motivo,
        )


# --- Bucle ---
def consume(once: bool = False, latido: Latido | None = None) -> None:
    """Bucle principal: lee lotes del consumer group y los procesa."""
    from services.common.clients import get_redis, wait_until_ready
    from services.common.streams import ensure_group

    latido = latido if latido is not None else Latido()
    consumer_name = f"{socket.gethostname()}-{os.getpid()}"
    redis = get_redis()
    # Tras un reinicio del host el worker puede volver antes que sus bases: se las espera.
    # `ensure_group` es la primera consulta a Redis.
    wait_until_ready(lambda: ensure_group(redis), name="Redis")
    sinks = wait_until_ready(_build_sinks, name="ClickHouse/Neo4j")
    log.info("worker %s escuchando stream %s", consumer_name, settings.ingest_stream)
    estado = _Estado()
    fallas_del_bucle = 0

    while not _STOP:
        latido.marcar()
        try:
            if time.monotonic() >= estado.proximo_recorte:
                _recortar(redis)
                estado.proximo_recorte = time.monotonic() + RECORTE_CADA_S

            lote = _siguiente_lote(redis, consumer_name, estado)
            if not lote:
                if once:
                    log.info("sin mensajes; saliendo (--once)")
                    return
                continue

            if lote.descartes:
                # Ilegibles o con la huella rota: ningún reintento los arregla.
                _a_cuarentena(redis, sinks, lote.descartes, consumer_name)
            if lote.validos:
                _procesar_con_reintentos(
                    redis, sinks, lote.validos, consumer_name, latido, estado, once=once
                )
            fallas_del_bucle = 0
            if once:
                return
        except Exception as exc:  # noqa: BLE001 — no morir por una vuelta; reintentar
            fallas_del_bucle += 1
            espera = espera_de_reintento(fallas_del_bucle)
            log.error("error en el bucle del worker: %s; reintento en %.1f s", exc, espera)
            _dormir(espera, latido)


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM Cognitivo — worker de normalización")
    parser.add_argument("--once", action="store_true", help="procesa un lote y sale (debug)")
    args = parser.parse_args()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    # El vigilante sólo corre en el bucle; `--once` es para depurar.
    latido = Latido(settings.latido_archivo)
    if not args.once:
        latido.vigilar(settings.worker_watchdog_sec)
    consume(once=args.once, latido=latido)


if __name__ == "__main__":
    main()
