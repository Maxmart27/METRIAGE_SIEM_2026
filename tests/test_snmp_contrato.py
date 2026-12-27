"""Contrato del colector SNMPv3 con el pipeline: del OID a ClickHouse y Neo4j (ADR-30).

Usa el gateway y el worker de producción, con dobles sólo en Redis, ClickHouse y Neo4j. El
gateway debe aceptar la clave de agente y atribuirle la evidencia, y el grafo debe recibir una
arista por equipo con su contador, nunca una por trap.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import UTC, datetime

import httpx
import pytest
from services.common.config import settings
from services.common.ingest_auth import huella_de_secreto
from services.common.streams import CAMPO_HUELLA, CAMPO_SOBRE, decodificar_entradas
from services.ingest_gateway import app as gateway
from services.snmp_collector import inventario
from services.snmp_collector.catalogo import CISCO_AUTH_ADDR, SNMP_TRAP_OID, SYS_UPTIME
from services.snmp_collector.emisor import BufferAcotado, Emisor
from services.snmp_collector.traductor import (
    Muestra,
    Notificacion,
    diferencias,
    notificacion_a_evento,
)
from services.workers import templating
from services.workers.pipeline import Sinks, process_batch

SECRETO = "secreto-del-colector-0123456789"
CLAVE = f"snmp-collector.{SECRETO}"
CUANDO = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)
INV = inventario.leer('[[equipo]]\nnombre = "SW-Core-01"\ndireccion = "10.20.0.2"\n')
EQUIPO = INV.equipos[0]


# Dobles de los bordes
class _PipelineAsync:
    """`MULTI`/`EXEC` del gateway: encola los XADD y los aplica juntos."""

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
        return [await self.redis.xadd(s, c, **kw) for s, c, kw in self.cola]


class _RedisAsync:
    def __init__(self) -> None:
        self.entradas: list[dict] = []

    def pipeline(self, transaction=True):
        assert transaction
        return _PipelineAsync(self)

    async def xadd(self, stream, campos, **kw):
        self.entradas.append(campos)
        return f"{len(self.entradas)}-0".encode()

    async def xinfo_groups(self, stream):
        return [{"name": b"workers", "pending": 0, "lag": 0}]


class _Consulta:
    result_rows: list = []


class _Clickhouse:
    def __init__(self) -> None:
        self.tablas: dict[str, tuple[list[str], list[list]]] = {}

    def insert(self, table, rows, column_names=None):
        self.tablas[table] = (column_names, rows)

    def query(self, sql, parameters=None):
        # `write_events` pregunta qué eventos ya están: acá, ninguno
        return _Consulta()


class _Filas(list):
    def consume(self):
        return None


class _Sesion:
    def __init__(self, capturas: list) -> None:
        self.capturas = capturas

    def run(self, query, **params):
        self.capturas.append((query, params))
        return _Filas()

    def execute_write(self, funcion):
        return funcion(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _Neo4j:
    def __init__(self) -> None:
        self.capturas: list[tuple[str, dict]] = []

    def session(self):
        return _Sesion(self.capturas)


@pytest.fixture
def gateway_con_el_colector(monkeypatch, tmp_path):
    """El gateway con la clave de agente del colector dada de alta y Redis en memoria."""
    monkeypatch.setattr(settings, "ingest_api_key", "compartida-del-cargador")
    monkeypatch.setattr(settings, "ingest_agent_keys", f"snmp-collector:{huella_de_secreto(SECRETO)}")
    monkeypatch.setattr(gateway, "_atraso_medido", {"valor": 0.0, "hasta": 0.0})
    redis = _RedisAsync()
    monkeypatch.setattr(gateway.app.state, "redis", redis, raising=False)
    # Drain3 en memoria
    monkeypatch.setattr(templating, "_miner", None)
    monkeypatch.setattr(settings, "drain3_state_path", str(tmp_path / "no-existe" / "d.bin"))
    return redis


def _noti(trap_oid: str, *extra) -> Notificacion:
    return Notificacion("10.20.0.2", True, "siem-v3", "80004fb805",
                        ((SYS_UPTIME, "1"), (SNMP_TRAP_OID, trap_oid), *extra), CUANDO)


def _eventos_snmp():
    estado = [notificacion_a_evento(_noti("1.3.6.1.6.3.1.1.5.3"), EQUIPO, INV),  # linkDown
              notificacion_a_evento(_noti("1.3.6.1.6.3.1.1.5.4"), EQUIPO, INV)]  # linkUp
    falla = notificacion_a_evento(
        _noti("1.3.6.1.6.3.1.1.5.5", (CISCO_AUTH_ADDR, "10.20.1.77")), EQUIPO, INV)
    cambio = notificacion_a_evento(
        _noti("1.3.6.1.4.1.2636.4.5.0.1", ("1.3.6.1.4.1.2636.3.18.1.7.1.5.3", "CORP\\JDoe")),
        EQUIPO, INV)
    usm = diferencias(Muestra(usm={"usmStatsWrongDigests": 1}),
                      Muestra(usm={"usmStatsWrongDigests": 9}),
                      EQUIPO, cuando=CUANDO, intervalo_s=300, usuario_usm="siem-v3")
    return [*estado, falla, cambio, *usm]


def _entregar(eventos, clave: str = CLAVE) -> tuple[Emisor, float | None]:
    async def _una_vez():
        buffer = BufferAcotado(100)
        for ev in eventos:
            buffer.agregar(ev)
        transporte = httpx.ASGITransport(app=gateway.app)
        async with httpx.AsyncClient(transport=transporte, base_url="http://gw") as cliente:
            emisor = Emisor(buffer, cliente, url="http://gw", clave=clave, lote_max=500)
            return emisor, await emisor.enviar_una_vez()

    return asyncio.run(_una_vez())


# Gateway
def test_el_gateway_admite_lo_del_colector_con_su_clave_de_agente(gateway_con_el_colector) -> None:
    eventos = _eventos_snmp()
    emisor, espera = _entregar(eventos)
    assert espera == 0.0 and emisor.enviados == len(eventos) == 5
    assert len(gateway_con_el_colector.entradas) == 5
    for campos in gateway_con_el_colector.entradas:
        sobre, huella = campos[CAMPO_SOBRE], campos[CAMPO_HUELLA].decode()
        assert hashlib.sha256(sobre).hexdigest() == huella
        datos = json.loads(sobre)
        assert (datos["agente"], datos["rol"]) == ("snmp-collector", "agente")
        assert datos["evento"]["proto"] == "SNMP"


def test_con_otra_clave_el_gateway_no_admite_nada_y_el_colector_conserva_todo(
    gateway_con_el_colector,
) -> None:
    eventos = _eventos_snmp()
    emisor, espera = _entregar(eventos, clave="snmp-collector.otro-secreto")
    assert espera and espera >= 1.0, "401: se reintenta, no se descarta"
    assert len(emisor.buffer) == len(eventos) and gateway_con_el_colector.entradas == []


# Worker
def test_del_sobre_a_clickhouse_y_neo4j(gateway_con_el_colector) -> None:
    _entregar(_eventos_snmp())
    lote = decodificar_entradas(
        [(f"{i + 1}-0".encode(), c) for i, c in enumerate(gateway_con_el_colector.entradas)]
    )
    assert not lote.descartes, "la huella de cada sobre cierra"
    ch, neo = _Clickhouse(), _Neo4j()
    resumen = process_batch([e for _, e, _ in lote.validos], Sinks(ch, neo),
                            [p for _, _, p in lote.validos])
    assert resumen["events"] == 5

    columnas, filas = ch.tablas["siem.events"]
    filas = [dict(zip(columnas, f, strict=True)) for f in filas]
    assert {f["agent_id"] for f in filas} == {"snmp-collector"}
    assert {f["event_type"] for f in filas} == {"snmp_trap", "snmp_poll"}
    assert all(f["content_sha256"] and f["envelope"] for f in filas), "procedencia sellada"
    por_accion = {f["action"]: f for f in filas}
    assert (por_accion["link_down"]["pillar"], por_accion["link_down"]["src_ip"],
            por_accion["link_down"]["dst_ip"]) == ("network", "10.20.0.2", "host::sw-core-01")
    assert (por_accion["config_change"]["src_ip"], por_accion["config_change"]["pillar"]) == (
        "usuario::jdoe", "identity"), "la misma clave que el directorio"
    assert por_accion["snmp_auth_failure"]["outcome"] == "failure"
    assert "siem.evidence_batches" in ch.tablas, "el lote tiene su raíz de Merkle"

    aristas: dict[tuple[str, str, str], dict] = {}
    for consulta, params in neo.capturas:
        assert "MERGE (s)-[r:" in consulta and "ON MATCH  SET r.count = r.count + e.count" in consulta
        assert "CREATE (" not in consulta
        rel = consulta.split("[r:", 1)[1].split(" ", 1)[0]
        for e in params["edges"]:
            aristas[(rel, e["src"], e["dst"])] = e
    assert aristas[("CONECTO", "10.20.0.2", "host::sw-core-01")]["count"] == 2, (
        "linkDown y linkUp del mismo equipo: una arista con count 2, no dos aristas"
    )
    assert aristas[("CONECTO", "10.20.0.2", "host::sw-core-01")]["proto"] == "SNMP"
    assert ("AUTENTICO_EN", "10.20.1.77", "host::sw-core-01") in aristas
    assert ("AUTENTICO_EN", "usuario::jdoe", "host::sw-core-01") in aristas
    assert aristas[("AUTENTICO_EN", "10.20.0.2", "host::sw-core-01")]["count"] == 1, (
        "el salto de usmStats: identidad desde la IP de gestión"
    )
