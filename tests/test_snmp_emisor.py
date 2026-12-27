"""Emisor del colector SNMPv3: buffer acotado, tope por equipo y respuestas del gateway.

Ante 503, 429, 401, 403 o sin conexión reintenta sin perder el lote; ante 400 o 422 aísla el
evento rechazado. El gateway es un `httpx.MockTransport`.
"""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest
from services.common.ingest_auth import INGEST_HEADER
from services.common.latido import Latido
from services.common.schemas import EventoEntrante
from services.snmp_collector import colector
from services.snmp_collector.emisor import (
    ESPERA_MAX,
    BufferAcotado,
    CubetaDeFichas,
    Emisor,
    Limitador,
)

CLAVE = "snmp-collector.secreto-de-prueba"


def _ev(i: int) -> EventoEntrante:
    return EventoEntrante(src_ip="10.20.0.2", dst_ip="host::sw", raw_message=f"snmp n={i}",
                          proto="SNMP", event_type="snmp_trap")


def _numeros(eventos) -> list[int]:
    return [int(e.raw_message.split("=")[1]) for e in eventos]


# Buffer y tope
def test_lleno_descarta_lo_mas_viejo_y_lo_cuenta() -> None:
    buffer = BufferAcotado(3)
    for i in range(5):
        buffer.agregar(_ev(i))
    assert len(buffer) == 3 and buffer.descartados == 2
    assert _numeros(buffer.tomar(10)) == [2, 3, 4]


def test_lo_no_entregado_vuelve_al_frente_en_orden() -> None:
    buffer = BufferAcotado(4)
    for i in range(4):
        buffer.agregar(_ev(i))
    lote = buffer.tomar(2)
    buffer.agregar(_ev(4))
    buffer.devolver(lote)
    assert buffer.descartados == 1, "no entra todo: se va lo más viejo, que es el lote devuelto"
    assert _numeros(buffer.tomar(10)) == [1, 2, 3, 4]


class _Reloj:
    def __init__(self) -> None:
        self.t = 100.0

    def __call__(self) -> float:
        return self.t


def test_la_cubeta_admite_la_rafaga_y_despues_la_tasa() -> None:
    reloj = _Reloj()
    cubeta = CubetaDeFichas(tasa=2.0, rafaga=3, reloj=reloj)
    assert [cubeta.permitir() for _ in range(4)] == [True, True, True, False]
    reloj.t += 1.0
    assert [cubeta.permitir() for _ in range(3)] == [True, True, False]


def test_cada_equipo_tiene_su_cupo() -> None:
    reloj = _Reloj()
    limitador = Limitador(tasa=1.0, rafaga=2, reloj=reloj)
    assert [limitador.permitir("sw-ruidoso") for _ in range(5)] == [True, True, False, False, False]
    assert limitador.permitir("fw-perimetro"), "el ruidoso no le consume el cupo"
    assert limitador.descartados == {"sw-ruidoso": 3}


# Respuestas del gateway
class _Gateway:
    """Responde según `respuestas` (en orden; repite la última) y guarda cada request."""

    def __init__(self, *respuestas) -> None:
        self.respuestas = list(respuestas)
        self.requests: list[httpx.Request] = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        r = self.respuestas.pop(0) if len(self.respuestas) > 1 else self.respuestas[0]
        if isinstance(r, Exception):
            raise r
        if callable(r):
            return r(request)
        return r


def _emisor(gateway: _Gateway, eventos: int, lote_max: int = 500) -> Emisor:
    buffer = BufferAcotado(1_000)
    for i in range(eventos):
        buffer.agregar(_ev(i))
    cliente = httpx.AsyncClient(transport=httpx.MockTransport(gateway))
    return Emisor(buffer, cliente, url="http://gw/", clave=CLAVE, lote_max=lote_max)


def test_202_entrega_por_lotes_con_la_clave_de_agente() -> None:
    gw = _Gateway(httpx.Response(202))
    emisor = _emisor(gw, eventos=5, lote_max=2)

    async def _todo():
        return [await emisor.enviar_una_vez() for _ in range(4)]

    assert asyncio.run(_todo()) == [0.0, 0.0, 0.0, None]
    assert emisor.enviados == 5 and len(emisor.buffer) == 0
    assert [len(json.loads(r.content)["events"]) for r in gw.requests] == [2, 2, 1]
    for r in gw.requests:
        assert r.url == "http://gw/events/batch"
        assert r.headers[INGEST_HEADER] == CLAVE
    evento = json.loads(gw.requests[0].content)["events"][0]
    assert (evento["label"], evento["dataset"], evento["attack"]) == (0, "", "")


def test_503_respeta_retry_after_y_no_pierde_el_lote() -> None:
    gw = _Gateway(httpx.Response(503, headers={"Retry-After": "7"}))
    emisor = _emisor(gw, eventos=3)
    assert asyncio.run(emisor.enviar_una_vez()) == 7.0
    assert _numeros(emisor.buffer.tomar(10)) == [0, 1, 2]


def test_sin_conexion_reintenta_con_espera_creciente() -> None:
    gw = _Gateway(httpx.ConnectError("caído"))
    emisor = _emisor(gw, eventos=2)

    async def _intentos():
        return [await emisor.enviar_una_vez() for _ in range(9)]

    esperas = asyncio.run(_intentos())
    assert esperas[:4] == [1.0, 2.0, 4.0, 8.0] and esperas[-1] == ESPERA_MAX
    assert len(emisor.buffer) == 2 and emisor.enviados == 0


@pytest.mark.parametrize("codigo", [401, 403, 429, 500])
def test_un_error_que_no_es_del_contenido_se_reintenta(codigo) -> None:
    gw = _Gateway(httpx.Response(codigo))
    emisor = _emisor(gw, eventos=2)
    assert asyncio.run(emisor.enviar_una_vez()) >= 1.0
    assert len(emisor.buffer) == 2


def test_un_evento_rechazado_no_se_lleva_al_lote_entero() -> None:
    def _de_a_uno(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/events/batch":
            return httpx.Response(422, json={"detail": "lote inválido"})
        malo = json.loads(request.content)["raw_message"] == "snmp n=1"
        return httpx.Response(422 if malo else 202, json={"detail": "x"})

    gw = _Gateway(_de_a_uno)
    emisor = _emisor(gw, eventos=3)
    assert asyncio.run(emisor.enviar_una_vez()) == 0.0
    assert (emisor.enviados, emisor.rechazados, len(emisor.buffer)) == (2, 1, 0)
    assert [r.url.path for r in gw.requests] == ["/events/batch", "/events", "/events", "/events"]


def test_si_el_gateway_cae_a_mitad_del_reenvio_lo_que_falta_vuelve() -> None:
    gw = _Gateway(httpx.Response(422), httpx.Response(202), httpx.Response(503))
    emisor = _emisor(gw, eventos=3)
    assert asyncio.run(emisor.enviar_una_vez()) >= 1.0
    assert emisor.enviados == 1 and _numeros(emisor.buffer.tomar(10)) == [1, 2]


def test_una_falla_no_prevista_sube_sin_perder_el_lote() -> None:
    emisor = _emisor(_Gateway(httpx.InvalidURL("puerto inválido")), eventos=3)
    with pytest.raises(httpx.InvalidURL):
        asyncio.run(emisor.enviar_una_vez())
    assert _numeros(emisor.buffer.tomar(10)) == [0, 1, 2]


# Supervisión de las tareas del colector
def _supervisar(*, falla: bool) -> tuple[bool, bool]:
    """(sin fallas, la otra tarea terminó) con una tarea que espera y otra que falla o avisa."""

    async def _escena():
        detener = asyncio.Event()
        terminadas: list[str] = []

        async def _sana():
            await detener.wait()
            terminadas.append("sana")

        async def _otra():
            if falla:
                raise RuntimeError("falla no prevista")
            detener.set()

        tareas = [asyncio.create_task(_sana()), asyncio.create_task(_otra())]
        ok = await asyncio.wait_for(colector._supervisar(tareas, detener), timeout=2)
        return ok, terminadas == ["sana"]

    return asyncio.run(_escena())


def test_si_una_tarea_falla_el_colector_se_detiene_y_lo_informa(caplog) -> None:
    assert _supervisar(falla=True) == (False, True)
    assert "falla no prevista" in caplog.text


def test_con_la_senal_de_salida_el_colector_termina_sin_fallas() -> None:
    assert _supervisar(falla=False) == (True, True)


def test_el_colector_late_hasta_que_se_detiene(tmp_path) -> None:
    archivo = tmp_path / "latido"

    async def _escena():
        detener = asyncio.Event()
        tarea = asyncio.create_task(colector._latir(detener, Latido(archivo)))
        await asyncio.sleep(0)
        detener.set()
        await asyncio.wait_for(tarea, timeout=2)

    asyncio.run(_escena())
    assert archivo.exists()


def test_correr_vacia_el_buffer_y_se_detiene() -> None:
    gw = _Gateway(httpx.Response(202))
    emisor = _emisor(gw, eventos=7, lote_max=3)

    async def _correr():
        detener = asyncio.Event()
        tarea = asyncio.create_task(emisor.correr(detener))
        while len(emisor.buffer):
            await asyncio.sleep(0.01)
        detener.set()
        await asyncio.wait_for(tarea, timeout=2)

    asyncio.run(_correr())
    assert emisor.enviados == 7
