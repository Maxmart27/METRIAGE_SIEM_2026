"""Procedencia y contrapresión en la ingesta (ADR-26, ADR-32).

Protege quién envía (clave compartida o por agente), qué puede declarar, los topes del evento,
el sobre con su huella, la cuarentena y que la cola frene con 503 en vez de recortar lo que no
se procesó. La prueba `integration` usa el Redis real sobre un stream temporal.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime

import pytest
import redis as redis_lib
from fastapi import HTTPException
from pydantic import ValidationError
from services.common import ingest_auth, merkle, streams
from services.common.ingest_auth import (
    Emisor,
    assert_ingest_key_configured,
    claves_de_agentes,
    huella_de_secreto,
    identificar_emisor,
    nueva_clave_de_agente,
)
from services.common.schemas import MAX_LINEA_CRUDA, Event, EventoEntrante
from services.common.streams import (
    CAMPO_HUELLA,
    CAMPO_SOBRE,
    FIELD,
    Procedencia,
    armar_sobre,
    decodificar_entradas,
    punto_de_recorte,
)
from services.ingest_gateway import app as gateway
from services.workers import sinks

COMPARTIDA = "clave-compartida-de-prueba-0123456789abcdef"
RECIBIDO = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)


# Quién envía
def _agentes() -> dict[str, str]:
    return {"ws-corp-017": huella_de_secreto("secreto-del-017")}


def test_la_clave_compartida_es_la_del_cargador() -> None:
    emisor = identificar_emisor(COMPARTIDA, compartida=COMPARTIDA, agentes={})
    assert emisor == Emisor("compartida", "cargador")
    assert emisor.puede_declarar_procedencia


def test_una_clave_de_agente_identifica_al_agente() -> None:
    emisor = identificar_emisor(
        "ws-corp-017.secreto-del-017", compartida=COMPARTIDA, agentes=_agentes()
    )
    assert emisor == Emisor("ws-corp-017", "agente")
    assert not emisor.puede_declarar_procedencia


@pytest.mark.parametrize(
    "presentada",
    [None, "", "ws-corp-017.otro-secreto", "otro-agente.secreto-del-017", "sin-punto",
     ".secreto", "ws-corp-017.", COMPARTIDA + "x"],
)
def test_una_clave_que_no_cierra_no_identifica_a_nadie(presentada) -> None:
    assert identificar_emisor(presentada, compartida=COMPARTIDA, agentes=_agentes()) is None


def test_la_configuracion_guarda_huellas_y_rechaza_lo_mal_formado() -> None:
    clave, entrada = nueva_clave_de_agente("srv-db01")
    agentes = claves_de_agentes(entrada)
    assert set(agentes) == {"srv-db01"}
    assert clave.split(".", 1)[1] not in entrada, "la configuración no lleva el secreto"
    assert identificar_emisor(clave, compartida="", agentes=agentes) == Emisor("srv-db01", "agente")

    for mala in ("srv-db01", "srv-db01:no-es-hex", "con espacio:" + "a" * 64,
                 "compartida:" + "a" * 64):
        with pytest.raises(ValueError):
            claves_de_agentes(mala)


def test_alcanza_con_claves_de_agente_para_arrancar() -> None:
    _, entrada = nueva_clave_de_agente("ws-corp-017")
    assert_ingest_key_configured("", agentes=entrada)  # no lanza
    with pytest.raises(RuntimeError, match="INGEST_API_KEY"):
        assert_ingest_key_configured("", agentes="")


# Topes del evento que admite el gateway
def test_el_evento_entrante_tiene_topes() -> None:
    EventoEntrante(src_ip="10.0.0.1", dst_ip="10.0.0.2", raw_message="x" * MAX_LINEA_CRUDA)
    for invalido in (
        {"raw_message": "x" * (MAX_LINEA_CRUDA + 1)},
        {"host": "h" * 5000},
        {"dst_port": 70_000},
        {"src_port": -1},
        {"label": 2},
        {"in_bytes": -5},
    ):
        with pytest.raises(ValidationError):
            EventoEntrante(src_ip="10.0.0.1", dst_ip="10.0.0.2", **invalido)


def test_el_evento_interno_no_cambia() -> None:
    """Los cargadores construyen `Event` dentro del proceso: los topes son del borde."""
    assert Event(raw_message="x" * (MAX_LINEA_CRUDA + 1)).raw_message


def test_el_lote_tiene_tope_de_eventos() -> None:
    ev = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}
    with pytest.raises(ValidationError):
        gateway.BatchIn(events=[ev] * (gateway.settings.ingest_max_batch + 1))


# Gateway: procedencia ajena, contrapresión y sobre
AGENTE = Emisor("ws-corp-017", "agente")
CARGADOR = Emisor("compartida", "cargador")


@pytest.mark.parametrize("campo,valor", [("dataset", "lanl-auth"), ("label", 1),
                                         ("attack", "DDoS")])
def test_un_agente_no_declara_procedencia_ni_etiquetas(campo, valor) -> None:
    ev = EventoEntrante(src_ip="10.0.0.1", dst_ip="10.0.0.2", **{campo: valor})
    with pytest.raises(HTTPException) as exc:
        gateway.rechazar_procedencia_ajena(AGENTE, [ev])
    assert exc.value.status_code == 403
    gateway.rechazar_procedencia_ajena(CARGADOR, [ev])  # el cargador sí


class _PipelineAsync:
    """`MULTI`/`EXEC`: encola los XADD y, como Redis, aplica todos o ninguno."""

    def __init__(self, redis) -> None:
        self.redis, self.cola = redis, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def xadd(self, stream, campos, **kw):
        self.cola.append((stream, campos, kw))
        return self

    async def execute(self):
        antes = list(self.redis.entradas)
        try:
            return [await self.redis.xadd(s, c, **kw) for s, c, kw in self.cola]
        except Exception:
            self.redis.entradas[:] = antes
            raise


class _RedisAsync:
    """Doble del cliente async: XADD en memoria y un grupo con atraso configurable."""

    def __init__(self, pendientes: int = 0, lag: int | None = 0) -> None:
        self.entradas: list[dict] = []
        self.pendientes, self.lag = pendientes, lag
        self.transacciones = 0

    def pipeline(self, transaction=True):
        assert transaction, "el lote se encola en MULTI/EXEC"
        self.transacciones += 1
        return _PipelineAsync(self)

    async def xadd(self, stream, campos, **kw):
        assert "maxlen" not in kw, "el stream no se recorta al encolar"
        self.entradas.append(campos)
        return f"{len(self.entradas)}-0".encode()

    async def xinfo_groups(self, stream):
        return [{"name": b"workers", "pending": self.pendientes, "lag": self.lag}]

    async def xlen(self, stream):
        return 10**9


@pytest.fixture
def gateway_aislado(monkeypatch):
    monkeypatch.setattr(gateway, "_atraso_medido", {"valor": 0.0, "hasta": 0.0})
    monkeypatch.setattr(gateway.settings, "ingest_stream_maxlen", 1_000)
    redis = _RedisAsync()
    monkeypatch.setattr(gateway.app.state, "redis", redis, raising=False)
    return redis


def test_la_cola_llena_frena_con_503(gateway_aislado) -> None:
    gateway_aislado.pendientes, gateway_aislado.lag = 600, 400
    with pytest.raises(HTTPException) as exc:
        asyncio.run(gateway.frenar_si_la_cola_no_da_abasto(gateway_aislado, 1))
    assert exc.value.status_code == 503 and exc.value.headers["Retry-After"]


def test_sin_lag_conocido_cuenta_todo_el_stream(gateway_aislado) -> None:
    gateway_aislado.lag = None  # Redis no lo sabe calcular: xlen manda
    with pytest.raises(HTTPException):
        asyncio.run(gateway.frenar_si_la_cola_no_da_abasto(gateway_aislado, 1))


def test_si_no_se_puede_medir_la_cola_responde_503(gateway_aislado) -> None:
    """Sin stream no hay atraso; cualquier otro error no puede apagar la contrapresión."""
    def _falla(error):
        async def _xinfo(stream):
            raise error
        return _xinfo

    gateway_aislado.xinfo_groups = _falla(redis_lib.ResponseError("no such key"))
    assert asyncio.run(streams.atraso(gateway_aislado)) == 0
    for error in (redis_lib.ConnectionError("caído"), redis_lib.ResponseError("NOPERM xinfo")):
        gateway_aislado.xinfo_groups = _falla(error)
        with pytest.raises(HTTPException) as exc:
            asyncio.run(gateway.frenar_si_la_cola_no_da_abasto(gateway_aislado, 1))
        assert (exc.value.status_code, exc.value.detail) == (503, "cola no disponible")


def test_el_arranque_no_registra_la_contrasena_de_redis(monkeypatch) -> None:
    class _Redis:
        async def ping(self):
            return True

        async def aclose(self):
            pass

    registrado: list[str] = []
    monkeypatch.setattr(gateway, "assert_ingest_key_configured", lambda: None)
    monkeypatch.setattr(gateway, "get_async_redis", _Redis)
    monkeypatch.setattr(gateway.settings, "redis_password", "clave-de-redis")
    monkeypatch.setattr(gateway.log, "info", lambda texto, *args: registrado.append(texto % args))

    async def _arrancar() -> None:
        async with gateway.lifespan(gateway.app):
            pass

    asyncio.run(_arrancar())
    assert registrado and not any("clave-de-redis" in t for t in registrado)


@pytest.mark.parametrize("campo", ["in_bytes", "out_bytes"])
def test_los_bytes_tienen_que_entrar_en_uint64(campo: str) -> None:
    assert getattr(EventoEntrante(**{campo: 2**64 - 1}), campo) == 2**64 - 1
    with pytest.raises(ValidationError):
        EventoEntrante(**{campo: 2**64})


def test_el_lote_viaja_en_sobres_con_su_huella(gateway_aislado) -> None:
    lote = gateway.BatchIn(events=[{"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"},
                                   {"src_ip": "10.0.0.3", "dst_ip": "10.0.0.2"}])
    out = asyncio.run(gateway.ingest_batch(lote, emisor=AGENTE))
    assert out.count == 2 and len(gateway_aislado.entradas) == 2
    for campos in gateway_aislado.entradas:
        sobre, huella = campos[CAMPO_SOBRE], campos[CAMPO_HUELLA].decode()
        assert hashlib.sha256(sobre).hexdigest() == huella
        datos = json.loads(sobre)
        assert (datos["agente"], datos["rol"], datos["v"]) == ("ws-corp-017", "agente", 1)
        assert datos["evento"]["dst_ip"] == "10.0.0.2"
    recibidos = {json.loads(c[CAMPO_SOBRE])["recibido"] for c in gateway_aislado.entradas}
    assert len(recibidos) == 1, "los eventos de un mismo request comparten la recepción"


def test_un_evento_suelto_tambien_viaja_en_su_sobre(gateway_aislado) -> None:
    ev = EventoEntrante(src_ip="10.0.0.1", dst_ip="10.0.0.9")
    out = asyncio.run(gateway.ingest_event(ev, emisor=AGENTE))
    assert (out.status, out.count) == ("accepted", 1)
    [campos] = gateway_aislado.entradas
    assert hashlib.sha256(campos[CAMPO_SOBRE]).hexdigest() == campos[CAMPO_HUELLA].decode()


def test_si_redis_no_acepta_el_evento_responde_503_y_no_202(gateway_aislado) -> None:
    async def _caido(*_a, **_k):
        raise ConnectionError("redis caído")

    gateway_aislado.xadd = _caido
    ev = EventoEntrante(src_ip="10.0.0.1", dst_ip="10.0.0.9")
    with pytest.raises(HTTPException) as exc:
        asyncio.run(gateway.ingest_event(ev, emisor=AGENTE))
    assert (exc.value.status_code, exc.value.detail) == (503, "cola no disponible")


@pytest.mark.parametrize(("ping", "esperado"), [(True, ("ok", "up")), (None, ("degraded", "down"))])
def test_health_informa_el_estado_de_redis(gateway_aislado, ping, esperado) -> None:
    async def _ping():
        if ping is None:
            raise ConnectionError("redis caído")
        return ping

    gateway_aislado.ping = _ping
    out = asyncio.run(gateway.health())
    assert (out["status"], out["redis"]) == esperado


class _RedisDelArranque:
    def __init__(self, responde: bool) -> None:
        self.responde, self.cerrado = responde, False

    async def ping(self):
        if not self.responde:
            raise ConnectionError("redis todavía no levantó")
        return True

    async def aclose(self):
        self.cerrado = True


@pytest.mark.parametrize("responde", [True, False], ids=["redis_arriba", "redis_abajo"])
def test_el_arranque_valida_las_claves_antes_que_nada_y_cierra_redis(
    monkeypatch, responde
) -> None:
    """Sin Redis arranca igual (`/health` lo reporta); sin clave no arranca."""
    orden: list[str] = []
    redis = _RedisDelArranque(responde)
    monkeypatch.setattr(gateway, "assert_ingest_key_configured", lambda: orden.append("claves"))
    monkeypatch.setattr(gateway, "claves_de_agentes", lambda: _agentes())
    monkeypatch.setattr(gateway.settings, "ingest_api_key", COMPARTIDA)
    monkeypatch.setattr(gateway, "get_async_redis", lambda: orden.append("redis") or redis)

    async def _ciclo():
        async with gateway.lifespan(gateway.app):
            assert gateway.app.state.redis is redis
            assert not redis.cerrado

    asyncio.run(_ciclo())
    assert orden == ["claves", "redis"] and redis.cerrado


def test_sin_clave_el_gateway_no_arranca(monkeypatch) -> None:
    def _sin_clave():
        raise RuntimeError("INGEST_API_KEY vacía")

    monkeypatch.setattr(gateway, "assert_ingest_key_configured", _sin_clave)
    monkeypatch.setattr(gateway, "get_async_redis", lambda: pytest.fail("no debía conectar"))

    async def _ciclo():
        async with gateway.lifespan(gateway.app):
            pass

    with pytest.raises(RuntimeError, match="INGEST_API_KEY"):
        asyncio.run(_ciclo())


def test_el_sobre_es_determinista() -> None:
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    a = armar_sobre(ev, agente="x", rol="agente", recibido=RECIBIDO)
    b = armar_sobre(ev, agente="x", rol="agente", recibido=RECIBIDO)
    assert a == b


# Worker: decodificación, descartes y recorte
def _entrada(ev: Event, *, huella: str | None = None) -> dict:
    sobre, h = armar_sobre(ev, agente="ws-corp-017", rol="agente", recibido=RECIBIDO)
    return {CAMPO_SOBRE: sobre, CAMPO_HUELLA: (huella or h).encode()}


def test_el_worker_lee_el_sobre_con_su_procedencia() -> None:
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", pillar="identity")
    lote = decodificar_entradas([(b"5-0", _entrada(ev))])
    assert not lote.descartes
    mid, leido, procedencia = lote.validos[0]
    assert (mid, leido.pillar, leido.dst_ip) == ("5-0", "identity", "10.0.0.2")
    assert procedencia.agente == "ws-corp-017" and procedencia.recibido == RECIBIDO
    assert hashlib.sha256(procedencia.sobre).hexdigest() == procedencia.huella


def test_una_huella_que_no_cierra_va_a_descartes() -> None:
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    lote = decodificar_entradas([(b"6-0", _entrada(ev, huella="0" * 64))])
    assert not lote.validos
    assert "huella" in lote.descartes[0].motivo


@pytest.mark.parametrize("campos", [
    {CAMPO_SOBRE: b"{no es json", CAMPO_HUELLA: hashlib.sha256(b"{no es json").hexdigest().encode()},
    {FIELD: b"{tampoco}"},
    {b"otro": b"x"},
])
def test_lo_ilegible_no_se_pierde_en_silencio(campos) -> None:
    lote = decodificar_entradas([(b"7-0", campos)])
    assert not lote.validos and lote.descartes[0].stream_id == "7-0"


def test_el_formato_anterior_se_sigue_leyendo() -> None:
    ev = Event(src_ip="1.1.1.1", dst_ip="2.2.2.2")
    lote = decodificar_entradas([(b"8-0", {FIELD: ev.model_dump_json().encode()})])
    _, leido, procedencia = lote.validos[0]
    assert leido.src_ip == "1.1.1.1"
    assert procedencia == Procedencia(stream_id="8-0")
    assert lote.validos[0][0] == "8-0"


def test_el_recorte_nunca_toca_lo_pendiente() -> None:
    assert punto_de_recorte(None, None) is None
    assert punto_de_recorte("0-0", None) is None
    assert punto_de_recorte("200-3", None) == "200-3"
    assert punto_de_recorte("200-3", "150-9") == "150-9"
    # comparación numérica, no de texto: "99-0" es anterior a "100-0"
    assert punto_de_recorte("100-0", "99-0") == "99-0"


class _TransaccionSync:
    """`MULTI`/`EXEC`: la cuarentena y su ACK van juntos."""

    def __init__(self, redis) -> None:
        self.redis, self.cola = redis, []

    def __getattr__(self, nombre):
        def encolar(*a, **k):
            self.cola.append((nombre, a, k))
            return self

        return encolar

    def execute(self):
        return [getattr(self.redis, nombre)(*a, **k) for nombre, a, k in self.cola]


class _RedisSync:
    def __init__(self) -> None:
        self.dlq: list[tuple] = []
        self.acks: list[str] = []

    def pipeline(self, transaction=True):
        assert transaction
        return _TransaccionSync(self)

    def xadd(self, stream, campos, **kw):
        self.dlq.append((stream, campos, kw))

    def xack(self, stream, grupo, *ids):
        self.acks.extend(ids)

    def hdel(self, clave, *campos):
        return 0


def test_los_descartes_quedan_en_cuarentena_y_confirmados() -> None:
    redis = _RedisSync()
    lote = decodificar_entradas([(b"9-0", {FIELD: b"{roto"})])
    streams.enviar_a_descartes(redis, lote.descartes)
    stream, campos, kw = redis.dlq[0]
    assert stream == streams.settings.ingest_dlq_stream
    assert campos[b"id_original"] == b"9-0" and campos[FIELD] == b"{roto"
    assert kw["maxlen"] == streams.MAXLEN_DESCARTES
    assert redis.acks == ["9-0"], "sin el ACK, XAUTOCLAIM lo reclamaría para siempre"


# ClickHouse: columnas de procedencia y event_id determinista
class _Consulta:
    result_rows: list = []


class _Clickhouse:
    """Guarda cada INSERT por tabla; `columnas`/`filas` son los de `siem.events`."""

    def __init__(self) -> None:
        self.columnas: list[str] = []
        self.filas: list[list] = []
        self.tablas: dict[str, tuple[list[str], list[list]]] = {}

    def insert(self, table, rows, column_names=None):
        self.tablas[table] = (column_names, rows)
        if table == "siem.events":
            self.columnas, self.filas = column_names, rows

    def query(self, sql, parameters=None):
        # `write_events` pregunta qué eventos ya están: acá, ninguno
        return _Consulta()


def test_con_procedencia_se_escriben_las_columnas_nuevas() -> None:
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    sobre, huella = armar_sobre(ev, agente="ws-corp-017", rol="agente", recibido=RECIBIDO)
    p = Procedencia("12-0", "ws-corp-017", "agente", RECIBIDO, huella, sobre)
    ch = _Clickhouse()
    sinks.write_events(ch, [ev], ["h" * 40], [p])
    fila = dict(zip(ch.columnas, ch.filas[0], strict=True))
    assert fila["agent_id"] == "ws-corp-017" and fila["stream_id"] == "12-0"
    assert fila["content_sha256"] == huella and fila["envelope"] == sobre.decode()
    assert fila["received_at"] == RECIBIDO
    assert fila["event_id"] == uuid.uuid5(sinks._NS_EVENTOS, "12-0")
    # el evento sabe de qué lote es, y el lote tiene su raíz de Merkle
    columnas, filas = ch.tablas["siem.evidence_batches"]
    lote = dict(zip(columnas, filas[0], strict=True))
    assert fila["batch_id"] == lote["batch_id"] and lote["events"] == 1
    assert lote["merkle_root"] == merkle.raiz([bytes.fromhex(huella)]).hex()


def test_un_reproceso_produce_el_mismo_event_id() -> None:
    p = Procedencia(stream_id="12-0")
    assert sinks.event_id_de(p) == sinks.event_id_de(Procedencia(stream_id="12-0"))
    assert sinks.event_id_de(None) != sinks.event_id_de(None), "sin cola, aleatorio"


def test_sin_procedencia_las_columnas_son_las_de_siempre() -> None:
    ch = _Clickhouse()
    sinks.write_events(ch, [Event(src_ip="a", dst_ip="b")], ["h" * 40])
    assert ch.columnas == sinks._EVENTS_COLUMNS
    assert "siem.evidence_batches" not in ch.tablas, "una carga directa no es un lote de la cola"


# Contra el Redis real
@pytest.mark.integration
def test_la_cola_contra_redis_real(monkeypatch) -> None:
    import redis as redis_sync
    import redis.asyncio as redis_async

    stream = f"test:b1b:{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(streams.settings, "ingest_stream", stream)
    monkeypatch.setattr(streams.settings, "ingest_group", "workers-test")
    sync = redis_sync.Redis.from_url(streams.settings.redis_url, socket_timeout=10)
    try:
        sync.ping()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"Redis no alcanzable: {exc}")

    async def _publicar() -> None:
        cliente = redis_async.Redis.from_url(streams.settings.redis_url)
        try:
            for i in range(3):
                await streams.publicar_lote(
                    cliente, [Event(src_ip=f"10.0.0.{i}", dst_ip="10.0.0.99")],
                    agente="ws-corp-017", rol="agente", recibido=RECIBIDO,
                )
            assert await streams.atraso(cliente) == 3  # el grupo ya existe: lag real
        finally:
            await cliente.aclose()

    try:
        streams.ensure_group(sync)
        asyncio.run(_publicar())
        lote = streams.read_group(sync, "consumidor-test", count=10, block_ms=1000)
        assert len(lote.validos) == 3 and not lote.descartes
        assert {p.agente for _, _, p in lote.validos} == {"ws-corp-017"}

        # el recorte no puede tocar el que sigue pendiente
        ids = [mid for mid, _, _ in lote.validos]
        streams.ack(sync, ids[:2])
        streams.recortar_procesados(sync)
        quedan = [m[0].decode() for m in sync.xrange(stream)]
        assert ids[2] in quedan
    finally:
        sync.delete(stream)
        sync.close()


def test_la_huella_de_secreto_no_depende_del_proceso() -> None:
    """La configuración guarda la huella: tiene que ser la misma en cualquier host."""
    assert ingest_auth.huella_de_secreto("abc") == hashlib.sha256(b"abc").hexdigest()
