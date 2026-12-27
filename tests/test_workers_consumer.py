"""Bucle del worker de normalización (`services.workers.consumer`), sinks y Drain3.

El ACK va siempre después de persistir, lo pendiente de otro worker se reclama y lo ilegible va
a la cuarentena. Corre las funciones reales de `services.common.streams` sobre un doble de
Redis; sólo se reemplaza `process_batch`. La inyección de fallas está en
`test_redundancy_resilience.py`.
"""

from __future__ import annotations

import hashlib
import signal
import sys
from datetime import UTC, datetime

import pytest
import redis
from services.common import clients, streams
from services.common.config import settings
from services.common.schemas import Event
from services.common.streams import CAMPO_HUELLA, CAMPO_SOBRE, armar_sobre
from services.workers import consumer, pipeline, sinks, templating

RECIBIDO = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)


def _entrada(mid: str, **campos) -> tuple[bytes, dict]:
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", **campos)
    sobre, huella = armar_sobre(ev, agente="ws-corp-017", rol="agente", recibido=RECIBIDO)
    return mid.encode(), {CAMPO_SOBRE: sobre, CAMPO_HUELLA: huella.encode()}


def _ilegible(mid: str) -> tuple[bytes, dict]:
    """La huella cierra, pero el sobre no es JSON."""
    crudo = b"{no es json"
    return mid.encode(), {CAMPO_SOBRE: crudo, CAMPO_HUELLA: hashlib.sha256(crudo).hexdigest().encode()}


class _Transaccion:
    """`MULTI`/`EXEC` del doble: encola las llamadas y las aplica juntas en `execute`."""

    def __init__(self, redis_: FakeRedis) -> None:
        self._redis, self._cola = redis_, []

    def __getattr__(self, nombre):
        def encolar(*a, **k):
            self._cola.append((nombre, a, k))
            return self

        return encolar

    def execute(self):
        return [getattr(self._redis, nombre)(*a, **k) for nombre, a, k in self._cola]


class FakeRedis:
    """Lo que el worker le pide a Redis, con el estado mínimo para afirmar sobre él."""

    def __init__(
        self,
        lecturas: list[list] | None = None,
        pendientes: list[list] | None = None,
        *,
        grupo_existe: bool = False,
        ultimo_entregado: str = "0-0",
        pendiente_mas_viejo: str | None = None,
    ) -> None:
        self.lecturas = list(lecturas or [])
        self.pendientes = list(pendientes or [])
        self.grupo_existe = grupo_existe
        self.ultimo_entregado = ultimo_entregado
        self.pendiente_mas_viejo = pendiente_mas_viejo
        self.acks: list[str] = []
        self.descartes: list[tuple[str, dict]] = []
        self.recortes: list[str] = []
        self.lecturas_hechas = 0
        self.intentos: dict[str, int] = {}

    def pipeline(self, transaction=True):
        assert transaction, "el ACK y la cuarentena van en MULTI/EXEC"
        return _Transaccion(self)

    # grupo
    def xgroup_create(self, name, groupname, id, mkstream):  # noqa: A002 - firma de redis-py
        assert (name, groupname, id, mkstream) == (
            settings.ingest_stream, settings.ingest_group, "0", True
        )
        if self.grupo_existe:
            raise redis.ResponseError("BUSYGROUP Consumer Group name already exists")
        self.grupo_existe = True

    # lectura
    def xreadgroup(self, groupname, consumername, streams, count, block):
        self.lecturas_hechas += 1
        assert streams == {settings.ingest_stream: ">"}
        if not self.lecturas:
            return []
        return [(settings.ingest_stream.encode(), self.lecturas.pop(0))]

    def xautoclaim(self, name, groupname, consumername, min_idle_time, start_id, count):
        assert (min_idle_time, start_id) == (60_000, "0-0")
        return b"0-0", (self.pendientes.pop(0) if self.pendientes else []), []

    # escritura
    def xack(self, stream, group, *ids):
        assert (stream, group) == (settings.ingest_stream, settings.ingest_group)
        self.acks.extend(ids)

    def xadd(self, stream, campos, maxlen=None, approximate=False):
        assert stream == settings.ingest_dlq_stream and approximate
        self.descartes.append((stream, campos))
        return b"99-0"

    # intentos
    def hincrby(self, clave, campo, n):
        assert clave == settings.ingest_intentos_key
        self.intentos[campo] = self.intentos.get(campo, 0) + n
        return self.intentos[campo]

    def hdel(self, clave, *campos):
        assert clave == settings.ingest_intentos_key
        for campo in campos:
            self.intentos.pop(campo, None)
        return len(campos)

    # recorte
    def xinfo_groups(self, stream):
        return [{
            "name": settings.ingest_group.encode(),
            "last-delivered-id": self.ultimo_entregado.encode(),
        }]

    def xpending(self, stream, group):
        viejo = self.pendiente_mas_viejo
        return {"pending": 0 if viejo is None else 1, "min": viejo.encode() if viejo else None}

    def xtrim(self, stream, minid, approximate):
        self.recortes.append(minid)
        return 3


class _ClickHouseDeLosSinks:
    """Lo que el worker le pide a ClickHouse fuera del pipeline: la sonda y el archivo."""

    def __init__(self) -> None:
        self.inserts: list[tuple[str, list, list]] = []
        self.responde = True

    def command(self, sql):
        if not self.responde:
            raise ConnectionError("clickhouse caído")
        return 1

    def insert(self, tabla, filas, column_names):
        self.inserts.append((tabla, filas, column_names))


class _Neo4jDeLosSinks:
    def __init__(self) -> None:
        self.responde = True

    def verify_connectivity(self):
        if not self.responde:
            raise ConnectionError("neo4j caído")


class _SinksFalsos:
    def __init__(self) -> None:
        self.clickhouse, self.neo4j = _ClickHouseDeLosSinks(), _Neo4jDeLosSinks()


@pytest.fixture
def worker(monkeypatch):
    """Conecta el worker a un `FakeRedis` y registra lo que llega a `process_batch`."""
    procesados: list[tuple[list[Event], list]] = []
    esperas: list[float] = []
    sinks_falsos = _SinksFalsos()
    estado: dict = {"redis": FakeRedis(), "falla": None, "intentos_de_persistir": 0}

    def _process_batch(events, sinks_, procedencias=None, etapas=None):
        assert sinks_ is sinks_falsos
        estado["intentos_de_persistir"] += 1
        if estado["falla"] is not None:
            raise estado["falla"]
        procesados.append((events, procedencias))
        return {"events": len(events)}

    monkeypatch.setattr(clients, "get_redis", lambda: estado["redis"])
    monkeypatch.setattr(clients, "wait_until_ready", lambda probe, name: probe())
    monkeypatch.setattr(consumer, "_build_sinks", lambda: sinks_falsos)
    monkeypatch.setattr(pipeline, "process_batch", _process_batch)
    monkeypatch.setattr(consumer.time, "sleep", esperas.append)
    monkeypatch.setattr(consumer, "_STOP", False)
    estado.update(procesados=procesados, esperas=esperas, sinks=sinks_falsos)
    return estado


# At-least-once
def test_un_lote_se_persiste_y_recien_despues_se_confirma(worker) -> None:
    worker["redis"] = FakeRedis([[_entrada("1-0"), _entrada("1-1", pillar="identity")]])

    consumer.consume(once=True)

    [(eventos, procedencias)] = worker["procesados"]
    assert [e.pillar for e in eventos] == ["network", "identity"]
    assert [p.stream_id for p in procedencias] == ["1-0", "1-1"]
    assert {p.agente for p in procedencias} == {"ws-corp-017"}
    assert worker["redis"].acks == ["1-0", "1-1"]
    assert worker["redis"].grupo_existe, "el grupo se crea al arrancar"


def test_si_una_base_no_responde_el_lote_no_se_confirma_y_se_reintenta_el_mismo(
    worker, monkeypatch
) -> None:
    worker["redis"] = FakeRedis([[_entrada("2-0")]])
    worker["falla"] = ConnectionError("clickhouse caído")
    monkeypatch.setattr(consumer, "espera_de_reintento", lambda intento: float(intento))

    consumer.consume(once=True)

    assert worker["redis"].acks == [], "sin ACK: queda en la PEL para reintentarse"
    assert worker["intentos_de_persistir"] == consumer.INTENTOS_EN_ONCE, "el mismo lote"
    assert worker["esperas"] == [1.0, 1.0, 1.0], "backoff de 1 s y de 2 s, de a un segundo"
    assert worker["redis"].lecturas_hechas == 1, "mientras reintenta no lee nada nuevo"
    assert worker["redis"].intentos == {}, "una base caída no le cuenta intentos al mensaje"


def test_sin_novedades_reclama_lo_que_dejo_un_worker_caido(worker) -> None:
    worker["redis"] = FakeRedis(pendientes=[[_entrada("3-0")]])

    consumer.consume(once=True)

    assert [p.stream_id for _, ps in worker["procesados"] for p in ps] == ["3-0"]
    assert worker["redis"].acks == ["3-0"]


def test_sin_nada_que_leer_ni_reclamar_el_once_sale_sin_procesar(worker) -> None:
    consumer.consume(once=True)
    assert worker["procesados"] == [] and worker["redis"].acks == []


def test_un_mensaje_ilegible_va_a_descartes_con_su_motivo_y_se_confirma(worker) -> None:
    worker["redis"] = FakeRedis([[_ilegible("4-0"), _entrada("4-1")]])

    consumer.consume(once=True)

    [(_, campos)] = worker["redis"].descartes
    assert campos[b"id_original"] == b"4-0"
    assert campos[b"motivo"] == b"sobre ilegible: JSONDecodeError"
    assert campos[b"etapa"] == b"decodificacion"
    assert worker["redis"].acks == ["4-0", "4-1"], "el descarte también sale de la PEL"
    assert len(worker["procesados"]) == 1
    # la copia durable queda antes del ACK: la cola de Redis tiene tope
    [(tabla, filas, columnas)] = worker["sinks"].clickhouse.inserts
    fila = dict(zip(columnas, filas[0], strict=True))
    assert tabla == "siem.ingest_descartes"
    assert (fila["stream_id"], fila["etapa"], fila["envelope"]) == (
        "4-0", "decodificacion", b"{no es json"
    )


def test_un_lote_solo_de_descartes_no_llama_al_pipeline(worker) -> None:
    worker["redis"] = FakeRedis([[_ilegible("5-0")]])
    consumer.consume(once=True)
    assert worker["procesados"] == [] and worker["redis"].acks == ["5-0"]


# El bucle y el recorte
def test_el_bucle_corre_hasta_la_senal_y_recorta_una_vez_por_periodo(
    worker, monkeypatch
) -> None:
    r = FakeRedis(
        [[], [_entrada("6-0")], []],
        grupo_existe=True,  # BUSYGROUP: un reinicio no rompe nada
        ultimo_entregado="6-0",
        pendiente_mas_viejo="5-9",
    )
    leer = r.xreadgroup

    def _leer_y_parar(*a, **k):
        if r.lecturas_hechas == 2:
            monkeypatch.setattr(consumer, "_STOP", True)
        return leer(*a, **k)

    r.xreadgroup = _leer_y_parar
    worker["redis"] = r
    monkeypatch.setattr(consumer.time, "monotonic", lambda: 100.0)

    consumer.consume(once=False)

    assert r.lecturas_hechas == 3
    assert r.acks == ["6-0"]
    # una sola vez en los 30 s, y nunca más allá de lo pendiente sin confirmar
    assert r.recortes == ["5-9"]


def test_si_el_recorte_falla_el_worker_sigue_procesando(worker) -> None:
    r = FakeRedis([[_entrada("7-0")]])

    def _sin_info(stream):
        raise redis.ConnectionError("redis lento")

    r.xinfo_groups = _sin_info
    worker["redis"] = r

    consumer.consume(once=True)

    assert r.acks == ["7-0"]


def test_otro_error_al_crear_el_grupo_no_se_traga() -> None:
    r = FakeRedis()

    def _sin_permiso(**_k):
        raise redis.ResponseError("NOPERM this user has no permissions")

    r.xgroup_create = _sin_permiso
    with pytest.raises(redis.ResponseError, match="NOPERM"):
        streams.ensure_group(r)


@pytest.mark.parametrize(
    ("ultimo", "viejo", "esperado"),
    [("0-0", None, []), ("9-0", None, ["9-0"]), ("9-0", "8-5", ["8-5"])],
    ids=["nada_entregado", "todo_confirmado", "hay_pendientes"],
)
def test_el_recorte_nunca_pasa_lo_pendiente(ultimo, viejo, esperado) -> None:
    r = FakeRedis(ultimo_entregado=ultimo, pendiente_mas_viejo=viejo)
    assert streams.recortar_procesados(r) == (3 if esperado else 0)
    assert r.recortes == esperado


def test_sin_el_grupo_no_se_recorta_nada() -> None:
    r = FakeRedis()
    r.xinfo_groups = lambda stream: [{"name": b"otro-grupo"}]
    assert streams.recortar_procesados(r) == 0 and r.recortes == []


# Arranque
def test_los_sinks_se_arman_con_clickhouse_y_neo4j(monkeypatch) -> None:
    monkeypatch.setattr(clients, "get_clickhouse_client", lambda: "ch")
    monkeypatch.setattr(clients, "get_neo4j_driver", lambda: "neo")
    s = consumer._build_sinks()
    assert (s.clickhouse, s.neo4j, s.graph_activity) == ("ch", "neo", True)


def test_main_instala_las_senales_y_respeta_once(monkeypatch) -> None:
    senales: list[int] = []
    llamadas: list[bool] = []
    monkeypatch.setattr(consumer.signal, "signal", lambda s, _h: senales.append(s))
    monkeypatch.setattr(
        consumer, "consume", lambda once=False, latido=None: llamadas.append(once)
    )
    monkeypatch.setattr(sys, "argv", ["consumer", "--once"])

    consumer.main()

    assert llamadas == [True]
    assert senales == [signal.SIGINT, signal.SIGTERM]


# Sinks: los bordes de write_events y el diccionario de plantillas
class _FakeClickHouse:
    def __init__(self) -> None:
        self.inserts: list[tuple[str, list, list]] = []

    def insert(self, tabla, filas, column_names):
        self.inserts.append((tabla, filas, column_names))


def test_un_lote_vacio_no_escribe() -> None:
    ch = _FakeClickHouse()
    assert sinks.write_events(ch, [], []) == 0 and ch.inserts == []


def test_cada_evento_necesita_su_procedencia() -> None:
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    with pytest.raises(ValueError, match="procedencia"):
        sinks.write_events(_FakeClickHouse(), [ev, ev], ["a" * 40] * 2, [streams.Procedencia("1-0")])


def test_el_diccionario_de_plantillas_se_inserta_deduplicado() -> None:
    ch = _FakeClickHouse()
    assert sinks.upsert_templates(ch, {}) == 0 and ch.inserts == []
    assert sinks.upsert_templates(ch, {"h1": "login <*>", "h2": "logout <*>"}) == 2
    [(tabla, filas, columnas)] = ch.inserts
    assert tabla == "siem.log_keys" and columnas == ["log_key_hash", "template"]
    assert filas == [["h1", "login <*>"], ["h2", "logout <*>"]]


# Drain3
@pytest.fixture
def drain_en_memoria(monkeypatch, tmp_path):
    monkeypatch.setattr(templating, "_miner", None)
    monkeypatch.setattr(settings, "drain3_state_path", str(tmp_path / "no-existe" / "drain3.bin"))


def test_la_log_key_enmascara_ips_y_numeros(drain_en_memoria) -> None:
    t1, h1 = templating.extract_template("conexion 10.0.0.1 puerto 443 aceptada")
    t2, h2 = templating.extract_template("conexion 192.168.7.20 puerto 8080 aceptada")
    assert t1 == t2 == "conexion <IP> puerto <NUM> aceptada"
    assert h1 == h2 == templating.log_key_hash(t1)
    assert len(h1) == 40


def test_el_miner_es_uno_por_proceso_y_sin_directorio_vive_en_memoria(drain_en_memoria) -> None:
    assert templating._make_persistence() is None
    assert templating.get_template_miner() is templating.get_template_miner()


def test_con_directorio_el_estado_de_drain3_va_a_disco(monkeypatch, tmp_path) -> None:
    from drain3.file_persistence import FilePersistence

    monkeypatch.setattr(settings, "drain3_state_path", str(tmp_path / "drain3.bin"))
    assert isinstance(templating._make_persistence(), FilePersistence)
