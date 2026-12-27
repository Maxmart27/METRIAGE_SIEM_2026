"""Tolerancia a fallos de la ingesta, del XAI y de las APIs (ADR-32).

Inyecta fallas en dobles en memoria, con el código de producción en el medio. Los dobles
reproducen la semántica que importa: las consultas de idempotencia de ClickHouse, la
transacción de Neo4j que entra entera o nada y la lista de pendientes (PEL) de Redis con
dueño, edad y `XAUTOCLAIM`. La atomicidad de `persist_alerts` se prueba en `test_dedup.py`.
"""

from __future__ import annotations

import asyncio
import re
import socket
import threading
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
import redis
from clickhouse_connect.driver.exceptions import DatabaseError, OperationalError
from fastapi import HTTPException
from neo4j.exceptions import ServiceUnavailable
from services.common import clients, custodia, streams
from services.common.config import settings
from services.common.fallas import es_transitoria, espera_de_reintento
from services.common.latido import SALIDA_SIN_LATIDO, Latido
from services.common.schemas import Event, EventoEntrante
from services.common.streams import (
    CAMPO_HUELLA,
    CAMPO_SOBRE,
    Procedencia,
    armar_sobre,
    decodificar_entradas,
    orden_de_cola,
)
from services.ingest_gateway import app as gateway
from services.ingest_gateway.auth import Emisor
from services.workers import consumer, sinks
from services.xai_nlg import run as xai_run
from services.xai_nlg.explain import Explanation
from services.xai_nlg.nlg import render_explicacion_no_disponible

RAIZ = Path(__file__).resolve().parents[1]
RECIBIDO = datetime(2026, 10, 27, 12, 0, tzinfo=UTC)


# Dobles
class Reloj:
    """Tiempo simulado para el worker: `sleep` lo adelanta sin esperar."""

    def __init__(self) -> None:
        self.ahora = 1_000.0
        self.dormido = 0.0
        self.al_dormir = None  # callback(reloj) tras cada `sleep`

    def monotonic(self) -> float:
        return self.ahora

    def sleep(self, segundos: float) -> None:
        self.ahora += segundos
        self.dormido += segundos
        if self.al_dormir is not None:
            self.al_dormir(self)

    def ms(self) -> int:
        return int(self.ahora * 1000)


class _Transaccion:
    """`MULTI`/`EXEC`: encola y aplica todo junto; con Redis caído no aplica nada."""

    def __init__(self, r: RedisEnMemoria) -> None:
        self._r, self._cola = r, []

    def __getattr__(self, nombre):
        def encolar(*a, **k):
            self._cola.append((nombre, a, k))
            return self

        return encolar

    def execute(self):
        self._r.verificar()
        return [getattr(self._r, nombre)(*a, **k) for nombre, a, k in self._cola]


class RedisEnMemoria:
    """Un stream con su grupo: entregas, PEL con dueño y edad, `XAUTOCLAIM`, `XACK`."""

    def __init__(self, reloj: Reloj) -> None:
        self.reloj = reloj
        self.entradas: list[tuple[str, dict]] = []
        self.siguiente = 0  # índice del próximo mensaje sin entregar
        self.pel: dict[str, dict] = {}
        self.acks: list[str] = []
        self.dlq: list[dict] = []
        self.intentos: dict[str, int] = {}
        self.caido = False
        self.lecturas = 0
        self.lecturas_vacias = 0
        self.al_leer = None  # callback(redis) tras cada XREADGROUP
        self.al_confirmar = None  # callback(ids) en cada XACK

    def verificar(self) -> None:
        if self.caido:
            raise redis.exceptions.ConnectionError("redis caído")

    # carga del escenario
    def encolar(self, mid: str, campos: dict) -> None:
        self.entradas.append((mid, campos))

    def entregar_a(self, consumidor: str, n: int, hace_ms: int = 0) -> None:
        """Simula que otro consumidor leyó `n` mensajes y nunca los confirmó."""
        for mid, _ in self.entradas[self.siguiente : self.siguiente + n]:
            self.pel[mid] = {"dueño": consumidor, "desde": self.reloj.ms() - hace_ms}
        self.siguiente += n

    # lo que usa el worker
    def xgroup_create(self, **_k) -> None:
        self.verificar()

    def xreadgroup(self, groupname, consumername, streams, count, block):
        self.verificar()
        self.lecturas += 1
        nuevas = self.entradas[self.siguiente : self.siguiente + count]
        self.siguiente += len(nuevas)
        for mid, _ in nuevas:
            self.pel[mid] = {"dueño": consumername, "desde": self.reloj.ms()}
        if not nuevas:
            self.lecturas_vacias += 1
        if self.al_leer is not None:
            self.al_leer(self)
        return [(b"ingest:events", [(m.encode(), c) for m, c in nuevas])] if nuevas else []

    def xautoclaim(self, name, groupname, consumername, min_idle_time, start_id, count):
        self.verificar()
        ahora = self.reloj.ms()
        vencidas = [
            mid
            for mid in sorted(self.pel, key=orden_de_cola)
            if ahora - self.pel[mid]["desde"] >= min_idle_time
        ][:count]
        for mid in vencidas:
            self.pel[mid] = {"dueño": consumername, "desde": ahora}
        campos = dict(self.entradas)
        return b"0-0", [(m.encode(), campos[m]) for m in vencidas], []

    def xack(self, stream, group, *ids):
        if self.al_confirmar is not None:
            self.al_confirmar(ids)
        for mid in ids:
            if self.pel.pop(mid, None) is not None:
                self.acks.append(mid)
        return len(ids)

    def xadd(self, stream, campos, maxlen=None, approximate=False):
        assert stream == settings.ingest_dlq_stream
        self.dlq.append(campos)
        return b"99-0"

    def hincrby(self, clave, campo, n):
        self.verificar()
        self.intentos[campo] = self.intentos.get(campo, 0) + n
        return self.intentos[campo]

    def hdel(self, clave, *campos):
        for campo in campos:
            self.intentos.pop(campo, None)
        return len(campos)

    def pipeline(self, transaction=True):
        assert transaction
        return _Transaccion(self)

    def xinfo_groups(self, stream):
        return []  # sin grupo visible: el recorte no hace nada


class ClickHouseEnMemoria:
    """Las tablas que toca el worker y las tres consultas de idempotencia."""

    def __init__(self) -> None:
        self.tablas: dict[str, list[dict]] = {
            t: []
            for t in ("siem.events", "siem.evidence_batches", "siem.log_keys",
                      "siem.ingest_descartes")
        }
        self.inserts: list[str] = []
        self.caido = False
        self.falla_proximo_insert_en: str | None = None
        self.rechaza = None  # fila de siem.events -> bool: el INSERT entero falla

    def _verificar(self) -> None:
        if self.caido:
            raise OperationalError("clickhouse caído")

    def command(self, sql):
        self._verificar()
        return 1

    def insert(self, tabla, filas, column_names):
        self._verificar()
        if self.falla_proximo_insert_en == tabla:
            self.falla_proximo_insert_en = None
            raise OperationalError("se cortó la conexión en medio del INSERT")
        nuevas = [dict(zip(column_names, f, strict=True)) for f in filas]
        if tabla == "siem.events" and self.rechaza and any(self.rechaza(f) for f in nuevas):
            raise DatabaseError("Code: 53. DB::Exception: Type mismatch")
        self.tablas[tabla].extend(nuevas)
        self.inserts.append(tabla)

    def query(self, sql, parameters=None):
        self._verificar()
        p = parameters or {}

        def en_rango(fila) -> bool:
            desde = datetime.strptime(p["desde"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
            hasta = datetime.strptime(p["hasta"], "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
            return desde <= fila["event_time"] <= hasta

        eventos = self.tablas["siem.events"]
        if "event_id IN" in sql:
            ids, hosts = set(p["ids"]), set(p["hosts"])
            filas = [
                (str(e["event_id"]), e["batch_id"])
                for e in eventos
                if str(e["event_id"]) in ids and e["host"] in hosts and en_rango(e)
            ]
        elif "FROM siem.evidence_batches" in sql:
            lotes = set(p["lotes"])
            filas = sorted(
                {(r["batch_id"],) for r in self.tablas["siem.evidence_batches"]
                 if r["batch_id"] in lotes}
            )
        elif "GROUP BY stream_id" in sql:
            filas = sorted(
                {(e["stream_id"], e["content_sha256"]) for e in eventos
                 if e["batch_id"] == p["lote"] and en_rango(e)}
            )
        else:  # pragma: no cover - una consulta nueva tiene que entrar al doble
            raise AssertionError(f"consulta inesperada: {sql}")
        return SimpleNamespace(result_rows=filas)

    # helpers de test
    def eventos(self) -> list[dict]:
        return self.tablas["siem.events"]

    def verificar_custodia(self) -> custodia.Hallazgos:
        """Lo mismo que `custodia.verificar_lotes`, sobre estas tablas."""
        raices = {
            r["batch_id"]: (r["merkle_root"], r["events"])
            for r in self.tablas["siem.evidence_batches"]
        }
        filas = [(e["batch_id"], e["stream_id"], e["content_sha256"], True) for e in self.eventos()]
        return custodia.comparar_lotes(raices, filas)


class _TxEnMemoria:
    def __init__(self, db: Neo4jEnMemoria) -> None:
        self.db, self.pendiente, self.corridas = db, [], 0

    def run(self, cypher, edges):
        self.corridas += 1
        if self.db.cortar_en_la_consulta == self.corridas:
            self.db.cortar_en_la_consulta = None
            raise ServiceUnavailable("se cortó la conexión a mitad de la transacción")
        rel = cypher.split("MERGE (s)-[r:")[1].split(" ")[0]
        for e in edges:
            self.pendiente.append(((rel, e["src"], e["dst"], e["proto"]), e))
        return SimpleNamespace(consume=lambda: None)


class _SesionEnMemoria:
    def __init__(self, db: Neo4jEnMemoria) -> None:
        self.db = db

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute_write(self, funcion):
        if self.db.caido:
            raise ServiceUnavailable("neo4j caído")
        tx = _TxEnMemoria(self.db)
        funcion(tx)
        # commit: los contadores se suman acá, todos o ninguno
        for clave, e in tx.pendiente:
            arista = self.db.aristas.setdefault(clave, {"count": 0, "bytes": 0})
            arista["count"] += e["count"]
            arista["bytes"] += e["bytes"]
        self.db.commits += 1


class Neo4jEnMemoria:
    """Aristas de actividad con contadores; cada transacción entra entera o nada."""

    def __init__(self) -> None:
        self.aristas: dict[tuple[str, str, str, str], dict] = {}
        self.caido = False
        self.cortar_en_la_consulta: int | None = None
        self.commits = 0

    def verify_connectivity(self) -> None:
        if self.caido:
            raise ServiceUnavailable("neo4j caído")

    def session(self) -> _SesionEnMemoria:
        return _SesionEnMemoria(self)

    def conteo(self, rel: str, src: str, dst: str, proto: str = "") -> int:
        return self.aristas[(rel, src, dst, proto)]["count"]


def _mensaje(mid: str, **campos) -> tuple[str, dict]:
    base = {"event_time": RECIBIDO}
    if "src_entity" not in campos:  # un flujo de red entre dos IPs, salvo que diga otra cosa
        base |= {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"}
    ev = Event(**{**base, **campos})
    sobre, huella = armar_sobre(ev, agente="ws-corp-017", rol="agente", recibido=RECIBIDO)
    return mid, {CAMPO_SOBRE: sobre, CAMPO_HUELLA: huella.encode()}


def _escenario_basico() -> list[tuple[str, dict]]:
    """Dos flujos del mismo par y un logon: dos clases de arista, una con count 2."""
    return [
        _mensaje("100-0", proto="TCP", raw_message="flujo a"),
        _mensaje("100-1", proto="TCP", raw_message="flujo b"),
        _mensaje(
            "100-2", pillar="identity", raw_message="logon",
            src_entity={"type": "usuario", "id": "jperez"},
            dst_entity={"type": "host", "id": "dc1"},
        ),
    ]


@pytest.fixture
def mundo(monkeypatch, tmp_path):
    """Worker conectado a Redis, ClickHouse y Neo4j en memoria, con reloj simulado."""
    reloj = Reloj()
    r = RedisEnMemoria(reloj)
    ch, neo = ClickHouseEnMemoria(), Neo4jEnMemoria()
    monkeypatch.setattr(consumer, "time", SimpleNamespace(monotonic=reloj.monotonic,
                                                          sleep=reloj.sleep))
    monkeypatch.setattr(consumer, "_STOP", False)
    monkeypatch.setattr(clients, "get_redis", lambda: r)
    monkeypatch.setattr(clients, "wait_until_ready", lambda probe, name: probe())
    from services.workers.pipeline import Sinks

    monkeypatch.setattr(consumer, "_build_sinks", lambda: Sinks(clickhouse=ch, neo4j=neo))
    # Drain3 en memoria, sin estado de otros tests
    from services.workers import templating

    monkeypatch.setattr(templating, "_miner", None)
    monkeypatch.setattr(settings, "drain3_state_path", str(tmp_path / "no-existe" / "d.bin"))
    return SimpleNamespace(reloj=reloj, redis=r, ch=ch, neo=neo, sinks=Sinks(ch, neo))


def _leer(m) -> streams.Lote:
    return streams.read_group(m.redis, "worker-a", count=consumer.TAMANO_DE_LOTE)


def _procesar(m, lote, estado=None) -> consumer._Estado:
    estado = estado or consumer._Estado()
    consumer._procesar_con_reintentos(
        m.redis, m.sinks, lote.validos, "worker-a", Latido(), estado
    )
    return estado


# Qué falla es transitoria y cuánto esperar
@pytest.mark.parametrize(
    ("exc", "transitoria"),
    [
        (ConnectionRefusedError("rechazada"), True),
        (TimeoutError("sin respuesta"), True),
        (socket.gaierror("clickhouse no resuelve"), True),
        (redis.exceptions.ConnectionError("redis caído"), True),
        (ServiceUnavailable("neo4j caído"), True),
        (OperationalError("clickhouse caído"), True),
        (DatabaseError("Code: 53. Type mismatch"), False),
        (ValueError("NaN en la atribución"), False),
        (KeyError("campo"), False),
    ],
    ids=lambda v: type(v).__name__ if isinstance(v, BaseException) else str(v),
)
def test_una_base_caida_es_transitoria_y_un_dato_rechazado_no(exc, transitoria) -> None:
    assert es_transitoria(exc) is transitoria


def test_el_backoff_dobla_hasta_el_tope_con_jitter_acotado() -> None:
    sin_jitter = [espera_de_reintento(i, azar=lambda: 0.5) for i in range(1, 9)]
    assert sin_jitter == [1, 2, 4, 8, 16, 32, 60, 60]
    assert espera_de_reintento(3, azar=lambda: 0.0) == pytest.approx(4 * 0.8)
    assert espera_de_reintento(3, azar=lambda: 1.0) == pytest.approx(4 * 1.2)
    assert espera_de_reintento(10_000, azar=lambda: 0.5) == 60, "sin desbordar"


# La escritura no duplica
def _lote_de(m, mensajes) -> tuple[list[Event], list[str], list[Procedencia]]:
    lote = decodificar_entradas([(mid.encode(), campos) for mid, campos in mensajes])
    return [e for _, e, _ in lote.validos], ["h" * 40] * len(lote.validos), \
        [p for _, _, p in lote.validos]


def test_reescribir_el_mismo_lote_no_duplica_filas_ni_raices(mundo) -> None:
    eventos, hashes, ps = _lote_de(mundo, _escenario_basico())

    assert sinks.write_events(mundo.ch, eventos, hashes, ps) == 3
    assert sinks.write_events(mundo.ch, eventos, hashes, ps) == 0, "ya estaban: nada nuevo"

    assert len(mundo.ch.eventos()) == 3
    assert len(mundo.ch.tablas["siem.evidence_batches"]) == 1
    assert mundo.ch.verificar_custodia().ok


def test_otra_composicion_escribe_solo_lo_que_falta_y_la_custodia_cierra(mundo) -> None:
    """XAUTOCLAIM puede reagrupar: un lote 1-4 y otro 3-6 dejan 6 eventos, no 8.

    El loader cuenta filas, así que un duplicado sería un pico de volumen ficticio.
    """
    mensajes = [_mensaje(f"200-{i}", raw_message=f"m{i}") for i in range(1, 7)]
    sinks.write_events(mundo.ch, *_lote_de(mundo, mensajes[0:4]))
    sinks.write_events(mundo.ch, *_lote_de(mundo, mensajes[2:6]))

    assert sorted(e["stream_id"] for e in mundo.ch.eventos()) == [f"200-{i}" for i in range(1, 7)]
    lotes = mundo.ch.tablas["siem.evidence_batches"]
    assert [r["events"] for r in lotes] == [4, 2], "el segundo lote es sólo lo nuevo"
    h = mundo.ch.verificar_custodia()
    assert h.ok and h.revisados == 2, h.problemas


def test_si_el_proceso_murio_entre_los_dos_insert_la_raiz_se_repone(mundo) -> None:
    """Sin su raíz, el verificador reportaría esos eventos como evidencia rota."""
    eventos, hashes, ps = _lote_de(mundo, _escenario_basico())
    mundo.ch.falla_proximo_insert_en = "siem.evidence_batches"
    with pytest.raises(OperationalError):
        sinks.write_events(mundo.ch, eventos, hashes, ps)
    assert not mundo.ch.verificar_custodia().ok, "sin raíz, la custodia no cierra"

    # otro proceso, sin las etapas del primero, reprocesa el mismo lote
    assert sinks.write_events(mundo.ch, eventos, hashes, ps) == 0
    assert len(mundo.ch.eventos()) == 3
    assert mundo.ch.verificar_custodia().ok


def test_con_hojas_de_menos_en_memoria_la_raiz_sale_de_clickhouse(mundo) -> None:
    """Quien reprocesa puede tener sólo parte del lote: junta las demás hojas."""
    mensajes = [_mensaje(f"300-{i}", raw_message=f"m{i}") for i in range(1, 5)]
    mundo.ch.falla_proximo_insert_en = "siem.evidence_batches"
    with pytest.raises(OperationalError):
        sinks.write_events(mundo.ch, *_lote_de(mundo, mensajes))

    sinks.write_events(mundo.ch, *_lote_de(mundo, mensajes[2:]))  # sólo 3 y 4

    [raiz] = mundo.ch.tablas["siem.evidence_batches"]
    assert raiz["events"] == 4, "la raíz es la del lote original, completo"
    assert mundo.ch.verificar_custodia().ok


# Neo4j cae después de ClickHouse
def test_neo4j_cae_despues_de_clickhouse_y_el_lote_se_confirma_recien_al_volver(mundo) -> None:
    for mid, campos in _escenario_basico():
        mundo.redis.encolar(mid, campos)
    mundo.neo.caido = True
    confirmados_con_neo4j_caido: list[str] = []
    mundo.redis.al_confirmar = lambda ids: (
        confirmados_con_neo4j_caido.extend(ids) if mundo.neo.caido else None
    )

    def _vuelve(reloj) -> None:
        if reloj.dormido >= 3:
            mundo.neo.caido = False

    mundo.reloj.al_dormir = _vuelve

    _procesar(mundo, _leer(mundo))

    assert confirmados_con_neo4j_caido == [], "ningún XACK mientras Neo4j no escribió"
    assert mundo.redis.acks == ["100-0", "100-1", "100-2"] and mundo.redis.pel == {}
    # el reintento saltea la etapa ya confirmada
    assert mundo.ch.inserts.count("siem.events") == 1 and len(mundo.ch.eventos()) == 3
    assert len(mundo.ch.tablas["siem.evidence_batches"]) == 1
    # en Neo4j, cada contador una vez
    assert mundo.neo.conteo("CONECTO", "10.0.0.1", "10.0.0.2", "TCP") == 2
    assert mundo.neo.conteo("AUTENTICO_EN", "usuario::jperez", "host::dc1") == 1
    assert mundo.redis.intentos == {}, "una base caída no cuenta como intento del mensaje"


def test_un_corte_a_mitad_de_la_transaccion_de_neo4j_no_suma_dos_veces(mundo) -> None:
    """Todas las clases de arista del lote van en una sola transacción."""
    for mid, campos in _escenario_basico():
        mundo.redis.encolar(mid, campos)
    mundo.neo.cortar_en_la_consulta = 2  # la segunda clase de arista del lote

    _procesar(mundo, _leer(mundo))

    assert mundo.neo.commits == 1
    assert mundo.neo.conteo("CONECTO", "10.0.0.1", "10.0.0.2", "TCP") == 2
    assert mundo.neo.conteo("AUTENTICO_EN", "usuario::jperez", "host::dc1") == 1
    assert mundo.redis.acks == ["100-0", "100-1", "100-2"]


def test_si_el_worker_muere_tras_clickhouse_otro_lo_reclama_sin_duplicar_filas(mundo) -> None:
    for mid, campos in _escenario_basico():
        mundo.redis.encolar(mid, campos)
    # el worker A lee, escribe ClickHouse y muere antes de Neo4j (no confirma)
    from services.workers.pipeline import Etapas

    lote = _leer(mundo)
    mundo.neo.caido = True
    with pytest.raises(ServiceUnavailable):
        consumer._persistir(lote.validos, mundo.sinks, Etapas())
    assert len(mundo.ch.eventos()) == 3 and mundo.redis.acks == []

    # pasa el plazo de inactividad; el worker B arranca y reclama
    mundo.neo.caido = False
    mundo.reloj.ahora += consumer.RECLAMO_INACTIVO_MS / 1000 + 1
    consumer.consume(once=True)

    assert sorted(mundo.redis.acks) == ["100-0", "100-1", "100-2"]
    assert len(mundo.ch.eventos()) == 3, "B preguntó antes de escribir: cero filas nuevas"
    assert len(mundo.ch.tablas["siem.evidence_batches"]) == 1
    assert mundo.neo.conteo("CONECTO", "10.0.0.1", "10.0.0.2", "TCP") == 2
    assert mundo.ch.verificar_custodia().ok


def test_si_solo_falla_el_xack_solo_se_repite_el_xack(mundo) -> None:
    for mid, campos in _escenario_basico():
        mundo.redis.encolar(mid, campos)
    lote = _leer(mundo)
    original = mundo.redis.xack
    cortes = {"quedan": 1}

    def _xack_que_falla_una_vez(stream, group, *ids):
        if cortes["quedan"]:
            cortes["quedan"] -= 1
            raise redis.exceptions.ConnectionError("redis se reinició")
        return original(stream, group, *ids)

    mundo.redis.xack = _xack_que_falla_una_vez

    _procesar(mundo, lote)

    assert mundo.redis.acks == ["100-0", "100-1", "100-2"]
    assert mundo.ch.inserts.count("siem.events") == 1
    assert mundo.neo.commits == 1, "Neo4j no se volvió a escribir por un XACK fallido"


def test_si_redis_rechaza_el_ack_no_se_repite_la_persistencia_ni_se_culpa_al_mensaje(
    mundo,
) -> None:
    """Un `MISCONF` (disco lleno) no es un error de conexión, pero tampoco es del dato."""
    for mid, campos in _escenario_basico():
        mundo.redis.encolar(mid, campos)
    lote = _leer(mundo)
    original = mundo.redis.xack
    cortes = {"quedan": 2}

    def _xack_rechazado(stream, group, *ids):
        if cortes["quedan"]:
            cortes["quedan"] -= 1
            raise redis.exceptions.ResponseError("MISCONF Redis is configured to save RDB")
        return original(stream, group, *ids)

    mundo.redis.xack = _xack_rechazado

    _procesar(mundo, lote)

    assert mundo.redis.acks == ["100-0", "100-1", "100-2"]
    assert mundo.ch.inserts.count("siem.events") == 1 and mundo.neo.commits == 1
    assert mundo.redis.intentos == {}


def test_al_aislar_se_conserva_lo_que_el_lote_ya_escribio_en_el_grafo() -> None:
    from services.workers.pipeline import Etapas

    lote = Etapas(["h"], {"h": "t"}, clickhouse=True, diccionario=True, grafo=True)
    assert consumer._etapas_de_uno(lote, 0) == lote


# Reclamo con tráfico, mensajes venenosos, falla sistémica y cuarentena
def test_con_trafico_continuo_lo_huerfano_se_reclama_igual(mundo, monkeypatch) -> None:
    """Con telemetría continua el stream nunca queda ocioso: el reclamo no puede esperarlo."""
    huerfanos = [_mensaje(f"400-{i}", raw_message=f"huérfano {i}") for i in range(2)]
    for mid, campos in huerfanos:
        mundo.redis.encolar(mid, campos)
    mundo.redis.entregar_a("worker-caido", 2)  # recién entregados: todavía no vencen
    for i in range(40):
        mundo.redis.encolar(*_mensaje(f"500-{i}", raw_message=f"tráfico {i}"))

    def _pasa_el_tiempo(r) -> None:
        mundo.reloj.ahora += 10  # cada lectura equivale a 10 s de tráfico
        if r.lecturas >= 12:
            monkeypatch.setattr(consumer, "_STOP", True)

    mundo.redis.al_leer = _pasa_el_tiempo
    monkeypatch.setattr(consumer, "TAMANO_DE_LOTE", 3)

    consumer.consume(once=False)

    assert {"400-0", "400-1"} <= set(mundo.redis.acks), "se reclamaron con tráfico"
    assert mundo.redis.lecturas_vacias == 0, "el stream nunca estuvo ocioso"
    assert mundo.redis.pel == {}


def _venenoso_en_clickhouse(m, marca: str = "VENENO") -> None:
    m.ch.rechaza = lambda fila: fila["raw_message"] == marca


def test_un_venenoso_va_a_cuarentena_al_quinto_intento_y_no_frena_a_su_lote(mundo) -> None:
    mensajes = [_mensaje(f"600-{i}", raw_message=f"sano {i}") for i in range(127)]
    mensajes.insert(64, _mensaje("601-0", raw_message="VENENO"))
    for mid, campos in mensajes:
        mundo.redis.encolar(mid, campos)
    _venenoso_en_clickhouse(mundo)

    estado = _procesar(mundo, _leer(mundo))  # falla el lote entero: se aísla de a uno

    assert len(mundo.redis.acks) == 127, "los 127 sanos se confirman en la primera pasada"
    assert set(mundo.redis.pel) == {"601-0"} and mundo.redis.intentos == {"601-0": 1}

    for intento in range(2, settings.ingest_max_intentos + 1):
        mundo.reloj.ahora += consumer.RECLAMO_INACTIVO_MS / 1000 + 1
        lote = consumer._reclamar(mundo.redis, "worker-a", consumer._Estado())
        assert [mid for mid, _, _ in lote.validos] == ["601-0"]
        _procesar(mundo, lote, estado)
        if intento < settings.ingest_max_intentos:
            assert mundo.redis.intentos == {"601-0": intento}

    assert mundo.redis.pel == {} and mundo.redis.intentos == {}, "salió de la PEL y del contador"
    tope = settings.ingest_max_intentos
    [entrada] = mundo.redis.dlq
    assert entrada[b"id_original"] == b"601-0"
    assert (entrada[b"etapa"], entrada[b"intentos"]) == (b"persistencia", str(tope).encode())
    assert entrada[b"motivo"].startswith(b"DatabaseError: Code: 53")
    # la copia durable conserva el sobre intacto
    [copia] = mundo.ch.tablas["siem.ingest_descartes"]
    sobre = dict(mensajes)["601-0"][CAMPO_SOBRE]
    assert (copia["stream_id"], copia["intentos"], copia["envelope"]) == ("601-0", tope, sobre)
    assert copia["content_sha256"] == dict(mensajes)["601-0"][CAMPO_HUELLA].decode()
    assert len(mundo.ch.eventos()) == 127, "el venenoso nunca entró al disco forense"


def test_si_fallan_todos_y_nada_se_persiste_es_sistemica_y_no_se_cuenta(mundo) -> None:
    """Una migración que falta: el problema no es de ningún mensaje."""
    for i in range(3):
        mundo.redis.encolar(*_mensaje(f"700-{i}", raw_message=f"m{i}"))
    mundo.ch.rechaza = lambda fila: True

    _procesar(mundo, _leer(mundo))

    assert mundo.redis.intentos == {} and mundo.redis.dlq == [], "no se culpa a los mensajes"
    assert len(mundo.redis.pel) == 3 and mundo.redis.acks == []
    assert mundo.reloj.dormido > 0, "espera antes del lote siguiente"

    # se arregla la base: el reclamo siguiente los persiste
    mundo.ch.rechaza = None
    mundo.reloj.ahora += consumer.RECLAMO_INACTIVO_MS / 1000 + 1
    _procesar(mundo, consumer._reclamar(mundo.redis, "worker-a", consumer._Estado()))
    assert len(mundo.redis.acks) == 3 and len(mundo.ch.eventos()) == 3


def test_un_lote_de_puros_venenosos_no_queda_pendiente_para_siempre(mundo) -> None:
    """Con el sistema sano, que fallen todos es culpa de los mensajes: se cuentan.

    Pendientes para siempre, impedirían recortar el stream y Redis crecería hasta su techo.
    """
    mundo.redis.encolar(*_mensaje("800-0", raw_message="sano"))
    mundo.redis.encolar(*_mensaje("800-1", raw_message="VENENO"))
    mundo.redis.encolar(*_mensaje("800-2", raw_message="VENENO"))
    _venenoso_en_clickhouse(mundo)
    estado = consumer._Estado()
    lote = streams.read_group(mundo.redis, "worker-a", count=1)
    _procesar(mundo, lote, estado)  # el sano deja un éxito reciente
    _procesar(mundo, streams.read_group(mundo.redis, "worker-a", count=2), estado)

    assert mundo.redis.intentos == {"800-1": 1, "800-2": 1}
    for _ in range(settings.ingest_max_intentos - 1):
        mundo.reloj.ahora += consumer.RECLAMO_INACTIVO_MS / 1000 + 1
        estado.ultimo_exito = mundo.reloj.ahora  # el resto del tráfico sigue pasando
        _procesar(mundo, consumer._reclamar(mundo.redis, "worker-a", consumer._Estado()), estado)

    assert mundo.redis.pel == {}
    assert sorted(e[b"id_original"] for e in mundo.redis.dlq) == [b"800-1", b"800-2"]


def test_si_clickhouse_no_responde_el_descarte_no_sale_de_la_pel(mundo) -> None:
    """Sin copia durable no se confirma: la cuarentena de Redis tiene tope."""
    crudo = b"{no es json"
    import hashlib

    mundo.redis.encolar("900-0", {CAMPO_SOBRE: crudo, CAMPO_HUELLA: hashlib.sha256(crudo)
                                  .hexdigest().encode()})
    mundo.ch.caido = True

    consumer.consume(once=True)

    assert mundo.redis.acks == [] and mundo.redis.dlq == [] and "900-0" in mundo.redis.pel

    mundo.ch.caido = False
    mundo.reloj.ahora += consumer.RECLAMO_INACTIVO_MS / 1000 + 1
    consumer.consume(once=True)

    assert mundo.redis.acks == ["900-0"]
    [copia] = mundo.ch.tablas["siem.ingest_descartes"]
    assert (copia["etapa"], copia["envelope"]) == ("decodificacion", crudo)


class _PipelineQueAnota:
    def __init__(self, registro: list, transaction: bool) -> None:
        self.registro, self.cola = registro, []
        registro.append(("pipeline", transaction))

    def __getattr__(self, nombre):
        def encolar(*a, **k):
            self.cola.append(nombre)
            return self

        return encolar

    def execute(self):
        self.registro.append(("execute", tuple(self.cola)))
        return []


def test_la_cuarentena_y_el_ack_son_una_sola_transaccion() -> None:
    registro: list = []
    r = SimpleNamespace(pipeline=lambda transaction=True: _PipelineQueAnota(registro, transaction))
    descartes = [streams.Descarte("1-0", "x"), streams.Descarte("1-1", "y")]

    streams.enviar_a_descartes(r, descartes, worker="w")
    streams.ack(r, ["2-0"])

    assert registro == [
        ("pipeline", True), ("execute", ("xadd", "xadd", "xack", "hdel")),
        ("pipeline", True), ("execute", ("xack", "hdel")),
    ]


# Una alerta que no se puede explicar no frena a las demás
class _Cerrable:
    def close(self) -> None:
        pass


class _ConnFalsa:
    async def close(self) -> None:
        pass


@pytest.fixture
def xai(monkeypatch):
    """`process_pending` con las bases simuladas; `pendientes` es lo que devuelve la consulta."""
    import services.inference.loader as loader_mod
    import services.inference.scoring as scoring_mod

    t0 = datetime(2026, 10, 27, 12, tzinfo=UTC)
    estado = SimpleNamespace(pendientes=[], persistidas=[], fallas_de={})

    def _alerta(aid: int, nodo: str) -> dict:
        return {"id": aid, "window_start": t0, "window_end": t0 + timedelta(minutes=5),
                "score": 0.9, "severity": "high", "target_nodes": [nodo],
                "severity_reason": None, "suppressed_reason": None, "huella": f"h{aid}"}

    async def _connect():
        return _ConnFalsa()

    async def _pending(conn, limit):
        hechas = {p[0] for p in estado.persistidas}
        return [a for a in estado.pendientes if a["id"] not in hechas]

    async def _persist(conn, alert_id, expl, text, **kw):
        estado.persistidas.append((alert_id, expl, text, kw))

    async def _ficha(conn, node_id):
        return {}

    def _explain(window, node_id, model):
        if node_id in estado.fallas_de:
            raise estado.fallas_de[node_id]
        return Explanation(node_id, "cold-start-heuristic", 0.5, {})

    monkeypatch.setattr(clients, "connect_postgres", _connect)
    monkeypatch.setattr(clients, "get_neo4j_driver", lambda: _Cerrable())
    monkeypatch.setattr(clients, "get_clickhouse_client", lambda: _Cerrable())
    monkeypatch.setattr(loader_mod, "load_window_ch", lambda *a: object())
    monkeypatch.setattr(scoring_mod, "load_model", lambda: None)
    monkeypatch.setattr(xai_run, "_fetch_pending", _pending)
    monkeypatch.setattr(xai_run, "_persist_explanation", _persist)
    monkeypatch.setattr(xai_run, "_asset_context", lambda neo4j, node_id: {})
    monkeypatch.setattr(xai_run, "_ficha_del_activo", _ficha)
    monkeypatch.setattr(xai_run, "explain_alert", _explain)
    monkeypatch.setattr(xai_run, "render_explanation", lambda **kw: "texto")
    monkeypatch.setattr(xai_run, "_FALLAS", {})
    estado.alerta = _alerta
    return estado


def test_una_alerta_que_siempre_falla_no_frena_a_las_demas(xai) -> None:
    # la que falla es la más nueva: la consulta la devuelve primera
    xai.pendientes = [xai.alerta(2, "nodo-roto"), xai.alerta(1, "nodo-sano")]
    xai.fallas_de["nodo-roto"] = ValueError("NaN en la atribución")

    assert asyncio.run(xai_run.process_pending()) == 1, "la sana se explica en la 1.ª pasada"
    assert [p[0] for p in xai.persistidas] == [1]
    assert xai_run._FALLAS == {2: 1}

    for _ in range(settings.xai_max_intentos - 1):
        asyncio.run(xai_run.process_pending())

    [_, (aid, expl, texto, kw)] = xai.persistidas
    assert aid == 2 and expl.method == "unavailable"
    assert expl.attribution_params["motivo"] == "ValueError: NaN en la atribución"
    assert expl.attribution_params["fallas"] == settings.xai_max_intentos
    assert "No hay explicación disponible" in texto and kw["huella"] == "h2"
    assert xai_run._FALLAS == {}, "una vez guardada, se olvida"


def test_si_una_base_no_responde_la_pasada_se_corta_sin_contar(xai) -> None:
    xai.pendientes = [xai.alerta(1, "nodo")]
    xai.fallas_de["nodo"] = ServiceUnavailable("neo4j caído")

    with pytest.raises(ServiceUnavailable):
        asyncio.run(xai_run.process_pending())
    assert xai_run._FALLAS == {} and xai.persistidas == []


def test_el_texto_no_disponible_dice_que_falta_y_no_inventa() -> None:
    texto = render_explicacion_no_disponible("10.0.0.5", "high", 0.93, 3)
    assert "No hay explicación disponible" in texto and "3 veces" in texto
    assert "severidad alta" in texto and "0.93" in texto
    assert texto == render_explicacion_no_disponible("10.0.0.5", "high", 0.93, 3), "determinista"


# Latido, vigilante y lo que el compose les pide
def test_el_latido_toca_el_archivo_y_si_no_puede_sigue(tmp_path) -> None:
    archivo = tmp_path / "latido"
    Latido(archivo).marcar()
    assert archivo.exists()
    Latido(tmp_path / "no-existe" / "latido").marcar()  # avisa y sigue: no es fatal


class _RelojManual:
    def __init__(self) -> None:
        self.t = 0.0

    def __call__(self) -> float:
        return self.t


def _esperar(condicion, plazo_s: float = 2.0) -> bool:
    fin = time.monotonic() + plazo_s
    while time.monotonic() < fin:
        if condicion():
            return True
        time.sleep(0.01)
    return False


def test_sin_latido_el_vigilante_termina_el_proceso() -> None:
    reloj, salidas = _RelojManual(), []
    latido = Latido(reloj=reloj)
    alto = latido.vigilar(10, cada_s=0.01, salir=salidas.append)
    try:
        reloj.t = 11.0  # el bucle quedó trabado más que el umbral
        assert _esperar(lambda: salidas == [SALIDA_SIN_LATIDO])
    finally:
        alto.set()


def test_con_latido_el_vigilante_no_hace_nada_y_se_detiene() -> None:
    reloj, salidas = _RelojManual(), []
    latido = Latido(reloj=reloj)
    alto = latido.vigilar(10, cada_s=0.01, salir=salidas.append)
    for t in range(1, 30):
        reloj.t = float(t)
        latido.marcar()
        time.sleep(0.005)
    alto.set()
    assert salidas == []


def test_con_umbral_cero_no_hay_vigilante() -> None:
    reloj, salidas = _RelojManual(), []
    alto = Latido(reloj=reloj).vigilar(0, cada_s=0.005, salir=salidas.append)
    reloj.t = 1_000.0
    time.sleep(0.05)
    alto.set()
    assert salidas == []


def test_el_worker_late_mientras_espera_un_reintento(monkeypatch) -> None:
    marcas: list[float] = []
    latido = SimpleNamespace(marcar=lambda: marcas.append(1))
    monkeypatch.setattr(consumer, "time", SimpleNamespace(sleep=lambda s: None,
                                                          monotonic=lambda: 0.0))
    monkeypatch.setattr(consumer, "_STOP", False)
    consumer._dormir(3.5, latido)
    assert len(marcas) == 4, "un latido por segundo de espera: el vigilante no lo mata"


def _bloques_del_compose() -> dict[str, str]:
    texto = (RAIZ / "docker-compose.yml").read_text(encoding="utf-8")
    cuerpo = texto.split("\nservices:\n", 1)[1].split("\nvolumes:\n", 1)[0]
    bloques: dict[str, str] = {}
    actual = None
    for linea in cuerpo.splitlines():
        if m := re.match(r"^  ([A-Za-z0-9_-]+):\s*$", linea):
            actual = m.group(1)
            bloques[actual] = ""
        elif actual:
            bloques[actual] += linea + "\n"
    return bloques


def test_los_servicios_de_aplicacion_tienen_healthcheck() -> None:
    bloques = _bloques_del_compose()
    for servicio, puerto in (("ingest-gateway", 8000), ("soc-api", 8001)):
        assert f"http://127.0.0.1:{puerto}/health" in bloques[servicio], servicio
    for servicio in ("workers", "inference", "xai-nlg"):
        assert f"stat -c %Y {settings.latido_archivo}" in bloques[servicio], (
            f"{servicio}: el healthcheck tiene que mirar el archivo que toca el bucle"
        )
    assert f"stat -c %Y {settings.latido_archivo}" in bloques["snmp-collector"]
    for bucle in ("poda", "sla", "observacion"):
        assert bucle in bloques["graph-maintenance"].split("healthcheck:")[1]
    assert "stop_grace_period: 30s" in bloques["workers"]
    for servicio, dependencia in (("snmp-collector", "ingest-gateway"), ("frontend", "soc-api")):
        assert f"{dependencia}:\n        condition: service_healthy" in bloques[servicio]


def test_redis_tiene_techo_de_memoria_y_fsync_explicito() -> None:
    redis_ = _bloques_del_compose()["redis"]
    assert "REDIS_MAXMEMORY: ${REDIS_MAXMEMORY:-1gb}" in redis_
    assert "REDIS_APPENDFSYNC: ${REDIS_APPENDFSYNC:-everysec}" in redis_
    assert '--maxmemory "$$REDIS_MAXMEMORY" --maxmemory-policy noeviction' in redis_
    assert '--appendonly yes --appendfsync "$$REDIS_APPENDFSYNC"' in redis_
    assert "noeviction" in redis_ and "allkeys" not in redis_, "nunca desalojar eventos"
    ejemplo = (RAIZ / ".env.example").read_text(encoding="utf-8")
    for clave in ("REDIS_MAXMEMORY", "REDIS_APPENDFSYNC", "INGEST_MAX_INTENTOS",
                  "WORKER_WATCHDOG_SEC", "XAI_MAX_INTENTOS"):
        assert re.search(rf"^{clave}=", ejemplo, re.MULTILINE), clave


# La API del SOC
def test_health_no_congela_el_event_loop_si_neo4j_no_responde(monkeypatch) -> None:
    from services.soc_api import app as soc

    suelta = threading.Event()

    class _Conn:
        async def fetchval(self, sql, timeout=None):
            return 1

    class _Acquire:
        async def __aenter__(self):
            return _Conn()

        async def __aexit__(self, *exc):
            return False

    monkeypatch.setattr(soc, "SONDA_S", 0.2)
    monkeypatch.setattr(soc.app.state, "pg", SimpleNamespace(acquire=lambda timeout=None:
                                                             _Acquire()), raising=False)
    monkeypatch.setattr(soc.app.state, "neo4j",
                        SimpleNamespace(verify_connectivity=lambda: suelta.wait(5)),
                        raising=False)

    async def _medir():
        latidos = 0

        async def _otro_request():
            nonlocal latidos
            while True:
                latidos += 1
                await asyncio.sleep(0.01)

        tarea = asyncio.create_task(_otro_request())
        inicio = time.monotonic()
        out = await soc.health()
        demora = time.monotonic() - inicio
        tarea.cancel()
        suelta.set()
        return out, demora, latidos

    out, demora, latidos = asyncio.run(_medir())
    assert (out["neo4j"], out["status"], out["postgres"]) == ("down", "degraded", "up")
    assert demora < 1.0, "respondió en el plazo de la sonda, no en el del driver"
    assert latidos >= 5, "mientras tanto, el event loop siguió atendiendo"


def test_si_clickhouse_no_estaba_al_arrancar_la_api_lo_reabre_sola(monkeypatch) -> None:
    from services.soc_api import deps

    reloj = _RelojManual()
    intentos: list[float] = []

    def _abrir():
        intentos.append(reloj.t)
        if len(intentos) == 1:
            raise OperationalError("clickhouse todavía no arrancó")
        return "cliente"

    monkeypatch.setattr(deps, "time", SimpleNamespace(monotonic=reloj))
    monkeypatch.setattr(clients, "get_clickhouse_client", _abrir)
    request = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(clickhouse=None)))

    assert deps.get_clickhouse(request) is None
    reloj.t = 10.0
    assert deps.get_clickhouse(request) is None and len(intentos) == 1, "sin martillar"
    reloj.t = deps.REINTENTO_CLICKHOUSE_S + 1
    assert deps.get_clickhouse(request) == "cliente"
    assert deps.get_clickhouse(request) == "cliente" and len(intentos) == 2


# El gateway encola el request en una sola transacción
class _PipelineAsync:
    def __init__(self, r) -> None:
        self.r, self.cola = r, []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def xadd(self, stream, campos, **kw):
        self.cola.append(campos)
        return self

    async def execute(self):
        self.r.ejecuciones += 1
        if self.r.falla_en_exec:
            raise redis.exceptions.ConnectionError("redis se cortó en el EXEC")
        self.r.entradas.extend(self.cola)  # MULTI/EXEC: todo junto
        return [f"{i}-0".encode() for i in range(len(self.cola))]


class _RedisDelGateway:
    def __init__(self) -> None:
        self.entradas: list[dict] = []
        self.transacciones = self.ejecuciones = 0
        self.falla_en_exec = False

    def pipeline(self, transaction=True):
        assert transaction, "MULTI/EXEC: todos o ninguno"
        self.transacciones += 1
        return _PipelineAsync(self)

    async def xadd(self, *a, **k):  # pragma: no cover - el lote no pasa por acá
        raise AssertionError("un XADD suelto: el lote se partiría si Redis falla a mitad")

    async def xinfo_groups(self, stream):
        return [{"name": b"workers", "pending": 0, "lag": 0}]


@pytest.fixture
def gateway_redis(monkeypatch):
    r = _RedisDelGateway()
    monkeypatch.setattr(gateway, "_atraso_medido", {"valor": 0.0, "hasta": 0.0})
    monkeypatch.setattr(gateway.app.state, "redis", r, raising=False)
    return r


def _pedido(n: int) -> gateway.BatchIn:
    return gateway.BatchIn(events=[EventoEntrante(src_ip=f"10.0.0.{i}", dst_ip="10.0.0.254")
                                   for i in range(n)])


def test_el_lote_del_gateway_entra_entero_en_una_transaccion(gateway_redis) -> None:
    out = asyncio.run(gateway.ingest_batch(_pedido(50), emisor=Emisor("ws-1", "agente")))
    assert out.count == 50 and len(gateway_redis.entradas) == 50
    assert (gateway_redis.transacciones, gateway_redis.ejecuciones) == (1, 1), "un viaje"


def test_si_redis_falla_a_mitad_del_lote_no_entra_nada_y_responde_503(gateway_redis) -> None:
    gateway_redis.falla_en_exec = True
    with pytest.raises(HTTPException) as exc:
        asyncio.run(gateway.ingest_batch(_pedido(50), emisor=Emisor("ws-1", "agente")))
    assert (exc.value.status_code, exc.value.detail) == (503, "cola no disponible")
    assert gateway_redis.entradas == [], "el reintento del agente no va a duplicar media tanda"


def test_el_cliente_async_de_redis_tiene_plazos() -> None:
    cliente = clients.get_async_redis()
    kw = cliente.connection_pool.connection_kwargs
    assert (kw["socket_timeout"], kw["socket_connect_timeout"]) == (10, 5)


# fsync y privilegio mínimo
def test_las_tablas_de_evidencia_hacen_fsync_antes_del_ack() -> None:
    fsync = (RAIZ / "db/clickhouse/11_fsync_insercion.sql").read_text(encoding="utf-8")
    for tabla in ("siem.events", "siem.evidence_batches"):
        assert re.search(
            rf"ALTER TABLE {re.escape(tabla)}\s+MODIFY SETTING fsync_after_insert = 1, "
            r"fsync_part_directory = 1;", fsync
        ), tabla
    descartes = (RAIZ / "db/clickhouse/12_descartes.sql").read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS siem.ingest_descartes" in descartes
    assert "SETTINGS fsync_after_insert = 1, fsync_part_directory = 1" in descartes


def test_la_cuenta_de_ingesta_lee_solo_la_identidad_de_un_evento() -> None:
    """La idempotencia necesita SELECT, pero sólo sobre las columnas que usa."""
    aplicador = (RAIZ / "db/clickhouse/aplicador/apply_migrations.sh").read_text(encoding="utf-8")
    bloque = aplicador.split('cuenta siem_ingesta "${CLICKHOUSE_INGEST_PASSWORD:-}"', 1)[1]
    bloque = bloque.split("\ncuenta ", 1)[0]
    m = re.search(r'"SELECT\(([^)]*)\) ON siem\.events"', bloque)
    assert m, "falta el SELECT por columnas sobre siem.events"
    permitidas = {c.strip() for c in m.group(1).split(",")}
    assert permitidas == {"event_id", "host", "event_time", "stream_id", "batch_id",
                          "content_sha256"}
    assert '"SELECT(batch_id) ON siem.evidence_batches"' in bloque
    assert '"INSERT, SHOW COLUMNS ON siem.ingest_descartes"' in bloque
    # las consultas de idempotencia no piden nada fuera de lo concedido
    for sql in (sinks._YA_ESCRITOS_SQL, sinks._HOJAS_SQL):
        for prohibida in ("raw_message", "envelope", "`user`", "src_ip", "dst_ip"):
            assert prohibida not in sql, (prohibida, sql)


# Contra las bases reales
@pytest.mark.integration
def test_reescribir_un_lote_en_clickhouse_real_no_duplica() -> None:
    """La consulta de idempotencia, los permisos por columna y el fsync, con SQL real."""
    import uuid

    try:
        ch = clients.get_clickhouse_client()
        ch.query("SELECT 1")
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"ClickHouse no alcanzable: {exc}")
    if not ch.query("EXISTS TABLE siem.ingest_descartes").result_rows[0][0]:
        pytest.skip("falta la migración 12 de ClickHouse (docker compose up -d clickhouse-init)")

    marca = uuid.uuid4().hex[:8]
    base = int(datetime.now(UTC).timestamp() * 1000)
    ahora = datetime.now(UTC)
    ps, eventos = [], []
    for i in range(4):
        ev = Event(src_ip=f"10.77.{i}.1", dst_ip="10.77.0.254", event_time=ahora,
                   raw_message=f"r1-{marca}-{i}", host=f"r1-{marca}")
        sobre, huella = armar_sobre(ev, agente="ws-r1", rol="agente", recibido=ahora)
        ps.append(Procedencia(f"{base}-{i}", "ws-r1", "agente", ahora, huella, sobre))
        eventos.append(ev)
    lote = sinks.resumen_de_lote(ps)
    try:
        assert sinks.write_events(ch, eventos, ["h" * 40] * 4, ps) == 4
        assert sinks.write_events(ch, eventos, ["h" * 40] * 4, ps) == 0
        assert sinks.write_events(ch, eventos[2:], ["h" * 40] * 2, ps[2:]) == 0
        n = ch.query(
            "SELECT count() FROM siem.events WHERE batch_id = {b:String}",
            parameters={"b": lote["batch_id"]},
        ).result_rows[0][0]
        assert n == 4
        assert custodia.verificar_lotes(ch, batch_ids=[lote["batch_id"]]).ok
    finally:
        for tabla in ("siem.events", "siem.evidence_batches"):
            ch.command(
                f"ALTER TABLE {tabla} DELETE WHERE batch_id = %(b)s",
                parameters={"b": lote["batch_id"]},
                settings={"mutations_sync": 2},
            )
