"""Router de grafo (`services.soc_api.routers.graph`) con dobles de las tres bases.

Protege el subgrafo del incidente (evidencia visible aunque el grafo la haya podado), la ficha
y la edición de activos y conexiones, el alcance de terceros (ADR-27: lo ajeno responde 404) y
el enmascaramiento (ADR-25: salen seudónimos y los que llegan se resuelven al id real).
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.common.auditoria import SQL_REGISTRO
from services.common.config import settings
from services.soc_api import privacy
from services.soc_api.privacy import ALIAS_RE, OCULTO, Masker
from services.soc_api.rbac import CurrentUser
from services.soc_api.routers import graph

AHORA = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
CLAVE = b"k" * 32
JPEREZ = "usuario:demo:jperez"


def run(coro):
    return asyncio.run(coro)


@pytest.fixture(autouse=True)
def _lecturas_limpias(monkeypatch):
    # `auditar_lectura` deduplica durante 10 min: sin limpiar, el orden de los tests importaría
    monkeypatch.setattr(privacy, "_LECTURAS", {})
    monkeypatch.setattr(settings, "soc_khop_default", 2)
    monkeypatch.setattr(settings, "soc_graph_max_nodes", 500)


def _usuario(**kw) -> CurrentUser:
    base = {"id": 4, "username": "mtorres", "segment": None,
            "permissions": {"graph:read", "alerts:read", "alerts:write"}}
    return CurrentUser(**{**base, **kw})


ANALISTA = _usuario()
RESTRINGIDO = _usuario(id=9, username="mssp.ana", restringido=True, party_id=3, dpa_ref="DPA-7")


def _enmascarado() -> Masker:
    return Masker(
        niveles={"usuario": "seudonimo", "host_usuario": "seudonimo", "notas": "oculto",
                 "personal_soc": "oculto"},
        clave=CLAVE,
    )


# Dobles
class FechaNeo4j:
    """Como `neo4j.time.DateTime`: pydantic no lo serializa, `_jsonable` sí."""

    def __init__(self, iso: str) -> None:
        self.iso = iso

    def iso_format(self) -> str:
        return self.iso


_ELEMENT_IDS = iter(range(1, 10**6))


class Nodo(dict):
    """Como `neo4j.graph.Node`: `dict(n)` son las propiedades; el `element_id` es opaco."""

    def __init__(self, id_: str, *labels: str, **props) -> None:
        super().__init__(id=id_, **props)
        self.element_id = f"4:c0ffee:{next(_ELEMENT_IDS)}"
        self.labels = list(labels or ("Activo",))


class Rel(dict):
    def __init__(self, a: Nodo, tipo: str, b: Nodo, **props) -> None:
        super().__init__(**props)
        self.start_node, self.end_node, self.type = a, b, tipo
        self.element_id = f"5:c0ffee:{next(_ELEMENT_IDS)}"


class _Resultado:
    def __init__(self, filas: list) -> None:
        self.filas = filas

    def single(self):
        return self.filas[0] if self.filas else None

    def __iter__(self):
        return iter(self.filas)


class FakeNeo4j:
    """Responde por la forma de cada consulta del router."""

    def __init__(self, *, subgrafo=None, ficha=None, aristas=(), busqueda=()) -> None:
        self.subgrafo = subgrafo  # (nodos, relaciones) o None
        self.ficha = ficha
        self.aristas = list(aristas)
        self.busqueda = list(busqueda)
        self.llamadas: list[tuple[str, dict]] = []

    def session(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, cypher: str, **params):
        self.llamadas.append((cypher, params))
        if "apoc.path.subgraphAll" in cypher:
            if self.subgrafo is None:
                return _Resultado([])
            nodos, rels = self.subgrafo
            return _Resultado([{"nodes": nodos, "relationships": rels}])
        if cypher == graph._NODE_CONTEXT_CYPHER:
            return _Resultado([self.ficha] if self.ficha else [])
        if cypher == graph._EDGE_CYPHER:
            return _Resultado(self.aristas)
        if cypher in (graph._BUSQUEDA_LIBRE, graph._BUSQUEDA_POR_ID, graph._BUSQUEDA_POR_ROL):
            return _Resultado([{"n": n} for n in self.busqueda])
        if "retained" in cypher:  # proyección de la retención
            return _Resultado([])
        raise AssertionError(f"cypher inesperado: {cypher[:80]}")

    def cypher_de(self, fragmento: str) -> tuple[str, dict]:
        return next((c, p) for c, p in self.llamadas if fragmento in c)


class FakeClickHouse:
    def __init__(self, filas=None, *, falla: bool = False) -> None:
        self.filas = filas
        self.falla = falla
        self.consultas: list[tuple[str, dict]] = []

    def query(self, sql: str, params: dict):
        self.consultas.append((sql, params))
        if self.falla:
            raise ConnectionError("clickhouse caído")

        class _R:
            result_rows = self.filas or []

        return _R()


class FakePg:
    """PostgreSQL del router: alertas, fichas, alias de privacidad, alcance y auditoría."""

    def __init__(
        self,
        *,
        alerta: dict | None = None,
        incidentes: list[dict] | None = None,
        ficha: dict | None = None,
        plazos: dict | None = None,
        alertas_de_arista: list[dict] | None = None,
        ficha_arista: dict | None = None,
        usuarios: tuple[int, ...] = (4, 7),
        razon_guardada: str | None = None,
        en_alcance: frozenset[str] = frozenset(),
        ventana: tuple[datetime, datetime] | None = None,
        clases: dict[str, dict] | None = None,
    ) -> None:
        self.alerta = alerta
        # ficha de cada host/IP para su clase: asset_id → fila
        self.clases = clases or {}
        self.consultas_de_clase: list[list[str]] = []
        self.incidentes = incidentes or []
        self.ficha = ficha
        self.plazos = plazos
        self.alertas_de_arista = alertas_de_arista or []
        self.ficha_arista = ficha_arista
        self.usuarios = usuarios
        self.razon_guardada = razon_guardada
        self.en_alcance = en_alcance
        self.ventana = ventana
        self.alias: dict[str, str] = {}
        self.auditoria: list[dict] = []
        self.escrituras: list[tuple[str, tuple]] = []

    def acciones(self) -> list[str]:
        return [a["action"] for a in self.auditoria]

    async def fetchrow(self, sql: str, *args):
        if "SELECT target_nodes, target_edges FROM alerts" in sql:
            return self.alerta
        if "FROM asset_metadata m" in sql:
            return self.ficha
        if "FROM soc_settings WHERE id = 1" in sql:
            return self.plazos
        if "FROM edge_metadata WHERE src=$1 AND dst=$2" in sql:
            return self.ficha_arista
        if "min(a.window_start)" in sql:
            if args[0] not in self.en_alcance or self.ventana is None:
                return {"ini": None, "fin": None}
            return {"ini": self.ventana[0], "fin": self.ventana[1]}
        raise AssertionError(f"fetchrow inesperado: {sql[:80]}")

    async def fetch(self, sql: str, *args):
        if "LEFT JOIN users asg" in sql:
            return self.incidentes
        if "a.target_edges @> $1::jsonb" in sql:
            return self.alertas_de_arista
        if sql == graph._CLASES_SQL:
            self.consultas_de_clase.append(list(args[0]))
            return [self.clases[i] for i in args[0] if i in self.clases]
        raise AssertionError(f"fetch inesperado: {sql[:80]}")

    async def fetchval(self, sql: str, *args):
        if "SELECT 1 FROM alerts a WHERE a.id = $1 AND" in sql:  # alerta en alcance
            return 1 if self.alerta and set(self.alerta["target_nodes"]) & self.en_alcance else None
        if sql.startswith("SELECT 1 \nFROM alerts a"):  # nodo en alcance
            return 1 if args[0] in self.en_alcance else None
        if "FROM privacy_aliases WHERE alias = $1" in sql:
            return self.alias.get(args[0])
        if sql == "SELECT 1 FROM users WHERE id = $1":
            return 1 if args[0] in self.usuarios else None
        if "SELECT retention_reason FROM asset_metadata" in sql:
            return self.razon_guardada
        raise AssertionError(f"fetchval inesperado: {sql[:80]}")

    async def execute(self, sql: str, *args):
        if sql == SQL_REGISTRO:
            self.auditoria.append({"actor": args[0], "action": args[1], "target": args[2],
                                   "payload": json.loads(args[3])})
        elif "INSERT INTO privacy_aliases" in sql:
            self.alias.update(zip(args[0], args[1], strict=True))
        elif "INSERT INTO asset_metadata" in sql or "INSERT INTO edge_metadata" in sql:
            self.escrituras.append((sql, args))
        else:
            raise AssertionError(f"execute inesperado: {sql[:80]}")
        return "OK"


# Un grafo chico: dos objetivos, un vecino validado y uno sospechoso
A, B = Nodo("10.0.0.1", "Activo", "Host"), Nodo("10.0.0.2")
VECINO_OK = Nodo("10.0.0.3", name="srv-backup")
VECINO_RARO = Nodo("10.0.0.4")
LEJANO = Nodo("10.0.0.5")


def _subgrafo():
    nodos = [A, B, VECINO_OK, VECINO_RARO, LEJANO]
    rels = [
        # el backbone trae su procedencia en `source`: no puede pisar el extremo
        Rel(A, "VALIDADO", VECINO_OK, source="seed:nf-benign", since=FechaNeo4j("2026-01-01")),
        Rel(B, "CONECTO", VECINO_RARO, count=3, last_seen=FechaNeo4j("2026-10-16T11:59:00Z")),
        Rel(VECINO_OK, "MANTIENE_AUTORIZADO", LEJANO),
        Rel(VECINO_RARO, "CONFIRMADO_MALICIOSO", LEJANO),
    ]
    return nodos, rels


def _por_id(out: dict) -> dict[str, dict]:
    return {n["data"]["id"]: n["data"] for n in out["elements"]["nodes"]}


def _arista(out: dict, origen: str, destino: str) -> dict:
    return next(
        e["data"] for e in out["elements"]["edges"]
        if {e["data"]["source"], e["data"]["target"]} == {origen, destino}
    )


def _estado(out: dict, origen: str, destino: str, tipo: str) -> str | None:
    """Estado de UNA relación: un par puede traer el backbone y la actividad a la vez."""
    return next(
        e["data"].get("estado") for e in out["elements"]["edges"]
        if {e["data"]["source"], e["data"]["target"]} == {origen, destino}
        and e["data"]["type"] == tipo
    )


# Grafo de un usuario con actividad autorizada, evidencia y actividad nueva
U = Nodo("usuario:demo:u.corp016", "Activo", "Usuario")
DC = Nodo("host:demo:SRV-DC-01")
DB = Nodo("host:demo:SRV-DB-01")
ERP = Nodo("host:demo:SRV-ERP-01")
PUESTO = Nodo("host:demo:WS-CORP-016")


def _subgrafo_corp016():
    nodos = [U, DC, DB, ERP, PUESTO]
    rels = [
        # su Kerberos al DC: autorizado, y además con actividad en el grafo
        Rel(U, "VALIDADO", DC),
        Rel(U, "AUTENTICO_EN", DC, count=6),
        # la evidencia de la alerta
        Rel(U, "AUTENTICO_EN", DB, count=5),
        # nueva, pero de otra ventana: no es evidencia de esta alerta
        Rel(U, "AUTENTICO_EN", ERP, count=2),
        # actividad que no toca al sujeto
        Rel(PUESTO, "CONECTO", DC, count=6),
    ]
    return nodos, rels


# El subgrafo del incidente
def _alerta(nodos, aristas, *, como_texto: bool = False) -> dict:
    if como_texto:  # `jsonb` también puede llegar como texto
        return {"target_nodes": json.dumps(nodos), "target_edges": json.dumps(aristas)}
    return {"target_nodes": nodos, "target_edges": aristas}


def test_el_incidente_se_siembra_con_todos_los_objetivos_y_colorea_el_riesgo() -> None:
    evidencia = [
        {"src": "10.0.0.1", "dst": "10.0.0.9", "rel": "AUTENTICO_EN", "proto": "tcp", "bytes": 9},
        {"src": "10.0.0.2", "dst": "10.0.0.4"},  # el grafo ya la trae
        {"src": "10.0.0.2", "dst": None},  # incompleta: se ignora
    ]
    pg = FakePg(alerta=_alerta(["10.0.0.1", "10.0.0.2"], evidencia, como_texto=True))
    neo = FakeNeo4j(subgrafo=_subgrafo())

    out = run(graph.subgraph_for_incident(7, k=None, conn=pg, neo4j=neo, _u=ANALISTA))

    _, params = neo.cypher_de("collect(a) AS starts")
    assert params == {"ids": ["10.0.0.1", "10.0.0.2"], "k": 2}
    nodos = _por_id(out)
    assert {n: nodos[n]["risk"] for n in nodos} == {
        "10.0.0.1": "incident", "10.0.0.2": "incident",
        "10.0.0.4": "high",  # motivo: evidencia de la alerta que el grafo ya trae
        "10.0.0.5": "high",  # confirmado malicioso
        "10.0.0.9": "high",  # motivo: evidencia que el grafo ya podó
        "10.0.0.3": "low",  # sólo backbone: validada y graduada
    }
    assert nodos["10.0.0.1"]["labels"] == ["Activo", "Host"]

    validada = _arista(out, "10.0.0.1", "10.0.0.3")
    assert (validada["source"], validada["origin"]) == ("10.0.0.1", "seed:nf-benign")
    assert validada["validated"] and validada["estado"] == "backbone"
    assert validada["since"] == "2026-01-01"
    assert _arista(out, "10.0.0.3", "10.0.0.5")["estado"] == "graduada"
    assert _arista(out, "10.0.0.4", "10.0.0.5")["estado"] == "confirmada"
    assert _arista(out, "10.0.0.2", "10.0.0.4")["estado"] == "motivo"

    evid = _arista(out, "10.0.0.1", "10.0.0.9")
    assert evid["evidence"] and evid["type"] == "AUTENTICO_EN" and evid["bytes"] == 9
    assert evid["estado"] == "motivo"
    assert len([e for e in out["elements"]["edges"] if e["data"].get("evidence")]) == 1
    assert out["truncated"] is False
    assert out["meta"] == {"nodes_total": 6, "edges_total": 5, "k": 2}


def test_lo_rojo_es_la_evidencia_y_la_actividad_autorizada_no_sube_el_riesgo() -> None:
    """Sólo la evidencia es «motivo»: la actividad entre pares del backbone sale autorizada y
    no sube el riesgo del vecino."""
    evidencia = [{"src": U["id"], "dst": DB["id"], "rel": "AUTENTICO_EN"}]
    pg = FakePg(alerta=_alerta([U["id"]], evidencia))
    neo = FakeNeo4j(subgrafo=_subgrafo_corp016())

    out = run(graph.subgraph_for_incident(7, k=None, conn=pg, neo4j=neo, _u=ANALISTA))

    assert _estado(out, U["id"], DB["id"], "AUTENTICO_EN") == "motivo"
    assert _estado(out, U["id"], ERP["id"], "AUTENTICO_EN") == "nueva"
    assert _estado(out, U["id"], DC["id"], "AUTENTICO_EN") == "autorizada"
    assert _estado(out, U["id"], DC["id"], "VALIDADO") == "backbone"
    assert _estado(out, PUESTO["id"], DC["id"], "CONECTO") is None
    assert {n: d["risk"] for n, d in _por_id(out).items()} == {
        U["id"]: "incident",
        DB["id"]: "high",  # el único extremo de la evidencia
        ERP["id"]: "medium",  # nueva, pero no es el motivo de esta alerta
        DC["id"]: "medium",  # actividad autorizada
        PUESTO["id"]: "medium",
    }


def test_un_par_toma_el_estado_de_la_evidencia_aunque_despues_entre_al_backbone() -> None:
    """Un par sembrado en el backbone después de la alerta sigue siendo su motivo. La evidencia
    viene invertida a propósito: el par se compara sin dirección."""
    nodos = [U, DB]
    rels = [Rel(U, "VALIDADO", DB), Rel(U, "AUTENTICO_EN", DB, count=5)]
    pg = FakePg(alerta=_alerta([U["id"]], [{"src": DB["id"], "dst": U["id"]}]))
    out = run(graph.subgraph_for_incident(
        7, k=1, conn=pg, neo4j=FakeNeo4j(subgrafo=(nodos, rels)), _u=ANALISTA
    ))
    assert _estado(out, U["id"], DB["id"], "AUTENTICO_EN") == "motivo"
    assert _estado(out, U["id"], DB["id"], "VALIDADO") == "backbone"


def test_una_alerta_inexistente_es_404() -> None:
    with pytest.raises(HTTPException) as exc:
        run(graph.subgraph_for_incident(99, k=1, conn=FakePg(), neo4j=FakeNeo4j(), _u=ANALISTA))
    assert exc.value.status_code == 404


def test_una_alerta_fuera_de_alcance_es_el_mismo_404() -> None:
    pg = FakePg(alerta=_alerta(["10.0.0.1"], []), en_alcance=frozenset({"10.9.9.9"}))
    with pytest.raises(HTTPException) as exc:
        run(graph.subgraph_for_incident(7, k=1, conn=pg, neo4j=FakeNeo4j(), _u=RESTRINGIDO))
    assert (exc.value.status_code, exc.value.detail) == (404, "alerta no encontrada")


def test_sin_objetivos_ni_evidencia_el_grafo_es_vacio() -> None:
    pg = FakePg(alerta=_alerta(None, None))
    out = run(graph.subgraph_for_incident(7, k=1, conn=pg, neo4j=FakeNeo4j(), _u=ANALISTA))
    assert out == {"elements": {"nodes": [], "edges": []}}


def test_si_el_grafo_ya_podo_los_activos_la_evidencia_se_dibuja_igual() -> None:
    pg = FakePg(alerta=_alerta(["10.0.0.1"], [{"src": "10.0.0.1", "dst": "10.0.0.8"}]))
    out = run(graph.subgraph_for_incident(
        7, k=3, conn=pg, neo4j=FakeNeo4j(subgrafo=None), _u=ANALISTA
    ))
    assert set(_por_id(out)) == {"10.0.0.1", "10.0.0.8"}
    assert _arista(out, "10.0.0.1", "10.0.0.8")["type"] == graph.DEFAULT_REL


def test_sin_objetivos_solo_dibuja_la_evidencia_sin_ir_a_neo4j() -> None:
    pg = FakePg(alerta=_alerta([], [{"src": "10.0.0.1", "dst": "10.0.0.8"}]))
    neo = FakeNeo4j(subgrafo=_subgrafo())
    out = run(graph.subgraph_for_incident(7, k=1, conn=pg, neo4j=neo, _u=ANALISTA))
    assert neo.llamadas == [] and len(out["elements"]["edges"]) == 1


def test_con_alcance_el_incidente_es_de_un_solo_salto() -> None:
    pg = FakePg(alerta=_alerta(["10.0.0.1"], []), en_alcance=frozenset({"10.0.0.1"}))
    neo = FakeNeo4j(subgrafo=([A], []))
    run(graph.subgraph_for_incident(7, k=4, conn=pg, neo4j=neo, _u=RESTRINGIDO))
    assert neo.cypher_de("collect(a)")[1]["k"] == 1


def test_un_subgrafo_grande_se_recorta_sin_perder_lo_que_motiva_la_pantalla(monkeypatch) -> None:
    """Se conservan objetivos, extremos de la evidencia y activos retenidos; después deciden el
    riesgo y el grado. Ninguna arista puede quedar con un extremo recortado."""
    monkeypatch.setattr(settings, "soc_graph_max_nodes", 4)
    hub = Nodo("10.0.0.1")
    conservado = Nodo("10.0.1.99", retained=True)
    hojas = [Nodo(f"10.0.1.{i}") for i in range(10)]
    rels = [Rel(hub, "VALIDADO", h) for h in hojas] + [Rel(hub, "VALIDADO", conservado)]
    pg = FakePg(alerta=_alerta(["10.0.0.1"], [{"src": "10.0.0.1", "dst": "10.0.2.1"}]))
    neo = FakeNeo4j(subgrafo=([hub, conservado, *hojas], rels))

    out = run(graph.subgraph_for_incident(7, k=2, conn=pg, neo4j=neo, _u=ANALISTA))

    vivos = set(_por_id(out))
    assert len(vivos) == 4 and out["truncated"] is True
    assert {"10.0.0.1", "10.0.2.1", "10.0.1.99"} <= vivos
    for e in out["elements"]["edges"]:
        assert {e["data"]["source"], e["data"]["target"]} <= vivos
    assert out["meta"]["nodes_total"] == 13
    # determinista: la misma entrada recorta lo mismo
    otra = run(graph.subgraph_for_incident(7, k=2, conn=pg, neo4j=neo, _u=ANALISTA))
    assert set(_por_id(otra)) == vivos


def test_enmascarado_el_incidente_sale_con_seudonimos_y_los_registra() -> None:
    usuario = Nodo(JPEREZ)
    pg = FakePg(alerta=_alerta([JPEREZ], [{"src": JPEREZ, "dst": "10.0.0.1"}]))
    neo = FakeNeo4j(subgrafo=([usuario, A], [Rel(usuario, "AUTENTICO_EN", A)]))

    out = run(graph.subgraph_for_incident(
        7, k=1, conn=pg, neo4j=neo, _u=ANALISTA, masker=_enmascarado()
    ))

    ids = set(_por_id(out))
    assert JPEREZ not in json.dumps(out)
    [alias] = [i for i in ids if i != "10.0.0.1"]
    assert ALIAS_RE.match(alias) and pg.alias == {alias: JPEREZ}


# La ficha del activo
def _ficha_neo4j(nodo: Nodo, backbone=2, activity=1, confirmed=0) -> dict:
    return {"a": nodo, "backbone": backbone, "activity": activity, "confirmed": confirmed}


def _incidente(**kw) -> dict:
    base = {
        "id": 31, "title": "Movimiento lateral desde 10.0.0.1", "severity": "high",
        "status": "resolved", "created_at": AHORA, "suppressed": False,
        "auto_close_rule": None, "assignee": "mtorres", "assignee_name": "M. Torres",
        "verdict": "false_positive", "resolution_notes": "backup nocturno",
        "resolved_at": AHORA, "resolution_auto": False, "resolution_reviewed": True,
        "resolved_by": "jefe", "resolved_by_name": None,
        "target_nodes": '["10.0.0.1"]', "target_edges": "[]",
    }
    return {**base, **kw}


def _ficha_pg(**kw) -> dict:
    base = {
        "display_name": "Servidor de backup", "role": None, "criticality": "alta",
        "owner": "infra", "notes": "no apagar", "assigned_to": 7, "updated_by": "jefe",
        "updated_at": AHORA, "retained": True, "retention_reason": "inventario",
        "retained_by": "jefe", "retained_at": AHORA, "infraestructura": False,
        "assigned_username": "rvega", "assigned_name": None,
    }
    return {**base, **kw}


def test_la_ficha_cruza_neo4j_clickhouse_y_postgres() -> None:
    nodo = Nodo("10.0.0.3", name="srv-03", role="db", first_seen=FechaNeo4j("2026-09-01"))
    neo = FakeNeo4j(ficha=_ficha_neo4j(nodo, confirmed=1))
    ch = FakeClickHouse([(5, AHORA, AHORA)])
    pg = FakePg(
        incidentes=[_incidente(), _incidente(id=32, verdict=None, resolved_at=None)],
        ficha=_ficha_pg(),
        plazos={"node_inactivity_days": 30, "malicious_inactivity_days": 3},
    )

    out = run(graph.node_context("10.0.0.3", conn=pg, neo4j=neo, clickhouse=ch, _u=ANALISTA))

    assert (out["in_graph"], out["labels"]) == (True, ["Activo"])
    assert out["degree"] == {"backbone": 2, "activity": 1, "confirmed": 1}
    assert out["last_seen"] == "2026-09-01", "sin last_seen cae a first_seen"
    assert (out["events_24h"], out["first_event"]) == (5, AHORA.isoformat())
    assert ch.consultas[0][1] == {"id": "10.0.0.3"}
    # la ficha editable pisa al inventario, salvo donde no tiene dato
    assert (out["name"], out["role"], out["criticality"]) == ("Servidor de backup", "db", "alta")
    assert out["inactivity_days"] == 3, "confirmado malicioso: ventana corta"
    assert out["retained"] and out["retention_reason"] == "inventario"
    assert out["assigned_to_name"] == "rvega"
    primero, segundo = out["incidents"]
    assert primero["resolution"]["verdict"] == "false_positive"
    assert primero["resolution"]["by"] == "jefe" and primero["assignee"] == "M. Torres"
    assert segundo["resolution"] is None
    assert pg.acciones() == ["asset.viewed"]


def test_un_activo_podado_del_grafo_igual_tiene_ficha() -> None:
    """La poda borra el nodo, pero la alerta sigue en PostgreSQL. La ficha tampoco depende de
    que ClickHouse responda."""
    out = run(graph.node_context(
        "10.0.0.8", conn=FakePg(), neo4j=FakeNeo4j(), clickhouse=FakeClickHouse(falla=True),
        _u=ANALISTA,
    ))
    assert (out["in_graph"], out["id"], out["labels"]) == (False, "10.0.0.8", [])
    assert out["degree"] == {"backbone": 0, "activity": 0, "confirmed": 0}
    assert out["events_24h"] is None and out["inactivity_days"] is None
    assert (out["retained"], out["owner"], out["infraestructura"]) == (False, None, False)


def test_sin_eventos_en_24h_no_hay_primero_ni_ultimo() -> None:
    ch = FakeClickHouse([(0, None, None)])
    out = run(graph.node_context(
        "10.0.0.8", conn=FakePg(plazos={"node_inactivity_days": 30,
                                         "malicious_inactivity_days": 3}),
        neo4j=FakeNeo4j(), clickhouse=ch, _u=ANALISTA,
    ))
    assert (out["events_24h"], out["first_event"]) == (0, None)
    assert out["inactivity_days"] == 30


def test_con_alcance_la_ficha_de_un_activo_ajeno_es_404() -> None:
    pg = FakePg(en_alcance=frozenset({"10.0.0.1"}))
    with pytest.raises(HTTPException) as exc:
        run(graph.node_context("10.0.0.8", conn=pg, neo4j=FakeNeo4j(),
                               clickhouse=FakeClickHouse(), _u=RESTRINGIDO))
    assert exc.value.status_code == 404


def test_con_alcance_no_se_cuenta_la_telemetria_y_la_lectura_lleva_el_contrato() -> None:
    pg = FakePg(en_alcance=frozenset({"10.0.0.1"}))
    ch = FakeClickHouse([(5, AHORA, AHORA)])
    out = run(graph.node_context("10.0.0.1", conn=pg, neo4j=FakeNeo4j(), clickhouse=ch,
                                 _u=RESTRINGIDO))
    assert ch.consultas == [] and out["events_24h"] is None
    [lectura] = pg.auditoria
    assert lectura["payload"] == {"party_id": 3, "dpa_ref": "DPA-7"}


def test_enmascarada_la_ficha_resuelve_el_seudonimo_y_oculta_lo_personal() -> None:
    m = _enmascarado()
    alias = m.entidad(JPEREZ)
    pg = FakePg(
        incidentes=[_incidente(title=f"Login raro de {JPEREZ}")],
        ficha=_ficha_pg(display_name="notebook-jperez", owner="Juan Pérez"),
    )
    pg.alias[alias] = JPEREZ
    neo = FakeNeo4j(ficha=_ficha_neo4j(Nodo(JPEREZ)))

    out = run(graph.node_context(alias, conn=pg, neo4j=neo, clickhouse=None, _u=ANALISTA,
                                 masker=_enmascarado()))

    assert neo.cypher_de("MATCH (a:")[1] == {"id": JPEREZ}, "consulta por el id real"
    assert out["id"] == alias
    assert (out["owner"], out["notes"]) == (OCULTO, OCULTO)
    assert out["name"] != "notebook-jperez"
    assert JPEREZ not in out["incidents"][0]["title"]
    assert out["incidents"][0]["resolution"]["by"] == "j."
    assert out["retained_by"] == "j."


_ALERTA_AJENA = {
    "target_nodes": '["host::WS-CONTA-014"]',
    "target_edges": f'[{{"src": "{JPEREZ}", "dst": "host::WS-CONTA-014"}},'
                    ' {"src": "usuario:demo:agomez", "dst": "host::WS-CONTA-014"}]',
}


def test_enmascarada_la_ficha_no_filtra_al_par_que_cita_el_titulo() -> None:
    """El título de un incidente nombra también al otro extremo, que no es el de la ficha."""
    nodo = "host::WS-CONTA-014"
    pg = FakePg(incidentes=[_incidente(
        title="Autenticación inusual — WS-CONTA-014 ← jperez",
        resolution_notes="hablé con jperez", **_ALERTA_AJENA)])
    visor = Masker(niveles={"usuario": "seudonimo", "host_usuario": "seudonimo"}, clave=CLAVE)
    out = run(graph.node_context(nodo, conn=pg, neo4j=FakeNeo4j(), clickhouse=None,
                                 _u=ANALISTA, masker=visor))
    [inc] = out["incidents"]
    assert "jperez" not in json.dumps(out) and "WS-CONTA-014" not in json.dumps(out)
    assert inc["title"].endswith(visor.entidad(JPEREZ))


def test_enmascarada_la_conexion_no_filtra_a_otros_que_citan_sus_alertas() -> None:
    pg = FakePg(alertas_de_arista=[{
        "id": 5, "title": "Autenticación inusual — WS-CONTA-014 ← agomez (+1)",
        "severity": "high", "status": "open", "created_at": AHORA, **_ALERTA_AJENA}])
    out = run(graph.edge_context(src=JPEREZ, dst="host::WS-CONTA-014", conn=pg,
                                 neo4j=FakeNeo4j(), clickhouse=None, _u=ANALISTA,
                                 masker=_enmascarado()))
    assert "agomez" not in json.dumps(out) and "WS-CONTA-014" not in json.dumps(out)


def test_las_consultas_por_id_usan_la_etiqueta_con_indice() -> None:
    """Sin `:Activo`, Neo4j no usa `activo_id_unique` y recorre todos los nodos."""
    neo = FakeNeo4j(subgrafo=_subgrafo())
    run(graph.subgraph_for_incident(7, k=1, conn=FakePg(alerta=_alerta(["10.0.0.1"], [])),
                                    neo4j=neo, _u=ANALISTA))
    assert neo.cypher_de("MATCH (a:Activo) WHERE a.id IN $ids")
    assert graph._EDGE_CYPHER.count(":Activo {id:") == 2
    assert "(n:Activo {id: $id})" in graph._BUSQUEDA_POR_ID


# El K-hop de un activo
def test_el_k_hop_de_un_activo_colorea_desde_ese_activo() -> None:
    neo = FakeNeo4j(subgrafo=_subgrafo())
    out = run(graph.subgraph_for_node("10.0.0.2", k=None, conn=FakePg(), neo4j=neo, _u=ANALISTA))
    assert neo.cypher_de("MATCH (a:Activo {id: $id})")[1] == {"id": "10.0.0.2", "k": 2}
    assert _por_id(out)["10.0.0.2"]["risk"] == "incident"
    assert _por_id(out)["10.0.0.4"]["risk"] == "high"
    assert _arista(out, "10.0.0.2", "10.0.0.4")["estado"] == "motivo"
    assert out["meta"]["k"] == 2 and out["truncated"] is False


def test_sin_alerta_lo_rojo_es_la_novedad_y_lo_autorizado_no() -> None:
    """Sin alerta no hay evidencia: el motivo es todo par fuera del backbone."""
    neo = FakeNeo4j(subgrafo=_subgrafo_corp016())
    out = run(graph.subgraph_for_node(U["id"], k=1, conn=FakePg(), neo4j=neo, _u=ANALISTA))
    assert _estado(out, U["id"], DB["id"], "AUTENTICO_EN") == "motivo"
    assert _estado(out, U["id"], ERP["id"], "AUTENTICO_EN") == "motivo"
    assert _estado(out, U["id"], DC["id"], "AUTENTICO_EN") == "autorizada"
    riesgo = {n: d["risk"] for n, d in _por_id(out).items()}
    assert (riesgo[DB["id"]], riesgo[ERP["id"]], riesgo[DC["id"]]) == ("high", "high", "medium")


def test_un_activo_que_no_esta_en_el_grafo_es_404_con_lo_que_se_pidio() -> None:
    with pytest.raises(HTTPException) as exc:
        run(graph.subgraph_for_node("10.0.0.77", k=1, conn=FakePg(), neo4j=FakeNeo4j(),
                                    _u=ANALISTA))
    assert exc.value.detail == "nodo no encontrado: 10.0.0.77"


def test_con_alcance_el_k_hop_es_de_un_salto_y_solo_desde_sus_activos() -> None:
    pg = FakePg(en_alcance=frozenset({"10.0.0.2"}))
    neo = FakeNeo4j(subgrafo=_subgrafo())
    run(graph.subgraph_for_node("10.0.0.2", k=3, conn=pg, neo4j=neo, _u=RESTRINGIDO))
    assert neo.llamadas[-1][1]["k"] == 1
    with pytest.raises(HTTPException) as exc:
        run(graph.subgraph_for_node("10.0.0.1", k=1, conn=pg, neo4j=neo, _u=RESTRINGIDO))
    assert exc.value.status_code == 404


def test_enmascarado_el_404_no_delata_el_id_resuelto() -> None:
    m = _enmascarado()
    alias = m.entidad(JPEREZ)
    pg = FakePg()
    pg.alias[alias] = JPEREZ
    with pytest.raises(HTTPException) as exc:
        run(graph.subgraph_for_node(alias, k=1, conn=pg, neo4j=FakeNeo4j(), _u=ANALISTA,
                                    masker=_enmascarado()))
    assert exc.value.detail == f"nodo no encontrado: {alias}"


def test_enmascarado_el_k_hop_sale_con_seudonimos() -> None:
    usuario = Nodo(JPEREZ, name="Juan Pérez")
    neo = FakeNeo4j(subgrafo=([usuario, A], [Rel(usuario, "AUTENTICO_EN", A)]))
    pg = FakePg()
    out = run(graph.subgraph_for_node(JPEREZ, k=1, conn=pg, neo4j=neo, _u=ANALISTA,
                                      masker=_enmascarado()))
    assert "jperez" not in json.dumps(out).lower()
    # el id y el nombre legible (dato de host) quedan registrados para resolverse
    assert set(pg.alias.values()) == {JPEREZ, "host::Juan Pérez"}


# Editar la ficha del activo
def _editar(patch: dict, pg: FakePg | None = None, neo: FakeNeo4j | None = None,
            user: CurrentUser = ANALISTA, masker=None, nodo: str = "10.0.0.3"):
    pg = pg or FakePg()
    neo = neo or FakeNeo4j()
    kw = {"masker": masker} if masker is not None else {}
    out = run(graph.update_node(nodo, graph.AssetPatch(**patch), conn=pg, neo4j=neo,
                                user=user, **kw))
    return out, pg, neo


def test_editar_la_ficha_va_a_postgres_limpia_y_queda_auditado() -> None:
    out, pg, neo = _editar({"display_name": "  srv-03 ", "owner": "  ", "assigned_to": 7})
    assert out["updated"] == {"display_name": "srv-03", "owner": None, "assigned_to": 7}
    [(sql, args)] = pg.escrituras
    assert "ON CONFLICT (asset_id) DO UPDATE" in sql and "$5" in sql
    assert args == ("10.0.0.3", "srv-03", None, 7, "mtorres")
    assert neo.llamadas == [], "editar la ficha no toca el grafo"
    assert pg.acciones() == ["asset.update"]


@pytest.mark.parametrize(
    ("patch", "codigo", "texto"),
    [
        ({}, 400, "nada para actualizar"),
        ({"infraestructura": True}, 403, "privacy:admin"),
        ({"assigned_to": 999}, 400, "no existe"),
        ({"retained": True}, 422, "falta la razón"),
    ],
    ids=["vacio", "infraestructura_sin_permiso", "asignado_inexistente", "conservar_sin_razon"],
)
def test_las_ediciones_invalidas_no_escriben(patch, codigo, texto) -> None:
    pg = FakePg()
    with pytest.raises(HTTPException) as exc:
        _editar(patch, pg=pg)
    assert exc.value.status_code == codigo and texto in exc.value.detail
    assert pg.escrituras == [] and pg.auditoria == []


def test_con_privacy_admin_se_marca_infraestructura() -> None:
    admin = _usuario(permissions={"alerts:write", "privacy:admin"})
    out, _, _ = _editar({"infraestructura": True}, user=admin)
    assert out["updated"] == {"infraestructura": True}


def test_conservar_usa_la_razon_guardada_y_proyecta_la_propiedad() -> None:
    pg = FakePg(razon_guardada="servidor de la empresa")
    out, pg, neo = _editar({"retained": True}, pg=pg)
    assert out["updated"]["retention_reason"] == "servidor de la empresa"
    assert out["updated"]["retained_by"] == "mtorres"
    [(cypher, params)] = neo.llamadas
    assert "retained" in cypher and params == {"ids": ["10.0.0.3"]}
    assert "CREATE" not in cypher.upper().replace("ON CREATE", "")
    assert pg.acciones() == ["asset.retain"]


def test_dejar_de_conservar_limpia_la_razon_y_la_propiedad() -> None:
    out, pg, neo = _editar({"retained": False, "retention_reason": "vieja"})
    assert out["updated"]["retention_reason"] is None and out["updated"]["retained_by"] is None
    [(cypher, params)] = neo.llamadas
    assert "REMOVE n.retained" in cypher and params == {"id": "10.0.0.3"}


def test_con_alcance_no_se_edita_un_activo_ajeno() -> None:
    with pytest.raises(HTTPException) as exc:
        _editar({"notes": "x"}, user=RESTRINGIDO)
    assert exc.value.status_code == 404


def test_enmascarado_lo_que_vuelve_enmascarado_no_se_escribe() -> None:
    m = _enmascarado()
    alias = m.entidad(JPEREZ)
    pg = FakePg()
    pg.alias[alias] = JPEREZ
    with pytest.raises(HTTPException) as exc:
        _editar({"display_name": alias, "notes": OCULTO}, pg=pg, masker=_enmascarado(),
                nodo=alias)
    assert exc.value.detail == "nada para actualizar"

    out, pg, _ = _editar({"display_name": alias, "criticality": "alta"}, pg=pg,
                         masker=_enmascarado(), nodo=alias)
    assert out == {"status": "ok", "asset_id": alias, "updated": {"criticality": "alta"}}
    assert pg.escrituras[-1][1][0] == JPEREZ, "se escribe sobre el id real"


# La ficha de una conexión
def _aristas_neo4j():
    return [
        {"tipo": "VALIDADO", "props": {"source": "seed:lanl", "since": FechaNeo4j("2026-01-01")}},
        {"tipo": "CONECTO", "props": {"count": 4, "bytes": 100, "proto": None}},
    ]


def test_la_ficha_de_una_conexion_cruza_las_tres_bases() -> None:
    neo = FakeNeo4j(aristas=_aristas_neo4j())
    ch = FakeClickHouse([(3, 1500, AHORA, AHORA, [443, 80], "tcp")])
    pg = FakePg(
        alertas_de_arista=[{"id": 5, "title": "t", "severity": "high", "status": "open",
                            "created_at": AHORA}],
        ficha_arista={"label": "backup", "notes": "n", "updated_by": "jefe", "updated_at": AHORA},
    )

    out = run(graph.edge_context(src="10.0.0.2", dst="10.0.0.1", conn=pg, neo4j=neo,
                                 clickhouse=ch, _u=ANALISTA))

    assert out["types"] == ["VALIDADO", "CONECTO"]
    assert out["validated"] and not out["graduated"] and not out["confirmed_malicious"]
    assert "source" not in out and out["count"] == 4
    assert (out["flows"], out["bytes"], out["ports"], out["proto"]) == (3, 1500, [443, 80], "tcp")
    # el par se normaliza: A-B y B-A son la misma conexión
    assert ch.consultas[0][1] == {"a": "10.0.0.1", "b": "10.0.0.2"}
    assert [i["id"] for i in out["incidents"]] == [5]
    assert out["label"] == "backup" and out["updated_at"] == AHORA.isoformat()
    assert pg.auditoria[-1]["target"] == "10.0.0.1-10.0.0.2"


def test_una_conexion_que_no_esta_en_el_grafo_ni_en_clickhouse() -> None:
    ch = FakeClickHouse([(0, None, None, None, [], "")])
    out = run(graph.edge_context(src="10.0.0.1", dst="10.0.0.9", conn=FakePg(),
                                 neo4j=FakeNeo4j(), clickhouse=ch, _u=ANALISTA))
    assert (out["in_graph"], out["flows"], out["bytes"], out["label"]) == (False, 0, None, None)


def test_si_clickhouse_falla_la_ficha_de_la_conexion_sale_igual() -> None:
    out = run(graph.edge_context(src="10.0.0.1", dst="10.0.0.9", conn=FakePg(),
                                 neo4j=FakeNeo4j(), clickhouse=FakeClickHouse(falla=True),
                                 _u=ANALISTA))
    assert out["flows"] is None


def test_con_alcance_una_conexion_ajena_es_404() -> None:
    pg = FakePg(en_alcance=frozenset({"10.0.0.50"}))
    with pytest.raises(HTTPException) as exc:
        run(graph.edge_context(src="10.0.0.1", dst="10.0.0.9", conn=pg, neo4j=FakeNeo4j(),
                               clickhouse=FakeClickHouse(), _u=RESTRINGIDO))
    assert exc.value.status_code == 404


def test_con_alcance_el_trafico_se_cuenta_solo_en_la_ventana_de_sus_alertas() -> None:
    desde, hasta = datetime(2026, 10, 16, 10, tzinfo=UTC), datetime(2026, 10, 16, 11, tzinfo=UTC)
    pg = FakePg(en_alcance=frozenset({"10.0.0.1"}), ventana=(desde, hasta))
    ch = FakeClickHouse([(1, 10, desde, desde, [22], "tcp")])
    run(graph.edge_context(src="10.0.0.1", dst="10.0.0.9", conn=pg, neo4j=FakeNeo4j(),
                           clickhouse=ch, _u=RESTRINGIDO))
    sql, params = ch.consultas[0]
    assert "BETWEEN %(desde)s AND %(hasta)s" in sql
    assert params["desde"] < desde and params["hasta"] > hasta, "con el margen a cada lado"


def test_enmascarada_la_ficha_de_la_conexion_no_muestra_la_identidad() -> None:
    m = _enmascarado()
    alias = m.entidad(JPEREZ)
    pg = FakePg(
        alertas_de_arista=[{"id": 5, "title": f"login de {JPEREZ}", "severity": "high",
                            "status": "open", "created_at": AHORA,
                            "target_nodes": "[]", "target_edges": "[]"}],
        ficha_arista={"label": "x", "notes": "y", "updated_by": "jefe", "updated_at": None},
    )
    pg.alias[alias] = JPEREZ
    out = run(graph.edge_context(src=alias, dst="10.0.0.1", conn=pg, neo4j=FakeNeo4j(),
                                 clickhouse=None, _u=ANALISTA, masker=_enmascarado()))
    assert out["src"] == alias and out["dst"] == "10.0.0.1"
    assert (out["notes"], out["updated_by"]) == (OCULTO, "j.")
    assert JPEREZ not in out["incidents"][0]["title"]


# Anotar una conexión
def test_anotar_una_conexion_guarda_el_par_normalizado() -> None:
    pg = FakePg()
    out = run(graph.update_edge(graph.EdgePatch(label=" backup ", notes=""), src="10.0.0.2",
                                dst="10.0.0.1", conn=pg, user=ANALISTA))
    assert out == {"status": "ok", "src": "10.0.0.1", "dst": "10.0.0.2",
                   "updated": {"label": "backup", "notes": None}}
    [(sql, args)] = pg.escrituras
    assert "INSERT INTO edge_metadata" in sql
    assert args == ("10.0.0.1", "10.0.0.2", "backup", None, "mtorres")
    assert pg.acciones() == ["edge.update"]


def test_anotar_sin_campos_es_400_y_fuera_de_alcance_404() -> None:
    with pytest.raises(HTTPException) as exc:
        run(graph.update_edge(graph.EdgePatch(), src="a", dst="b", conn=FakePg(), user=ANALISTA))
    assert exc.value.status_code == 400
    with pytest.raises(HTTPException) as exc:
        run(graph.update_edge(graph.EdgePatch(label="x"), src="10.0.0.1", dst="10.0.0.2",
                              conn=FakePg(), user=RESTRINGIDO))
    assert exc.value.status_code == 404


def test_enmascarado_anotar_devuelve_lo_que_se_pidio() -> None:
    m = _enmascarado()
    alias = m.entidad(JPEREZ)
    pg = FakePg()
    pg.alias[alias] = JPEREZ
    out = run(graph.update_edge(graph.EdgePatch(label="vpn"), src=alias, dst="10.0.0.1",
                                conn=pg, user=ANALISTA, masker=_enmascarado()))
    assert (out["src"], out["dst"]) == (alias, "10.0.0.1")
    assert JPEREZ in pg.escrituras[0][1][:2]


# Búsqueda de activos
def test_la_busqueda_libre_devuelve_los_activos_con_sus_etiquetas() -> None:
    neo = FakeNeo4j(busqueda=[Nodo("10.0.0.3", "Activo", "Host", role="db")])
    out = run(graph.search_assets(q="db", limit=5, conn=FakePg(), neo4j=neo, _u=ANALISTA))
    assert neo.llamadas[0] == (graph._BUSQUEDA_LIBRE, {"q": "db", "limit": 5})
    assert out == {"count": 1, "items": [
        {"id": "10.0.0.3", "labels": ["Activo", "Host"], "role": "db"}
    ]}


def test_con_alcance_no_hay_busqueda_libre() -> None:
    with pytest.raises(HTTPException) as exc:
        run(graph.search_assets(q="10.", limit=5, conn=FakePg(), neo4j=FakeNeo4j(),
                                _u=RESTRINGIDO))
    assert exc.value.status_code == 403


def test_enmascarado_se_busca_por_seudonimo_exacto_o_por_rol() -> None:
    m = _enmascarado()
    alias = m.entidad(JPEREZ)
    pg = FakePg()
    pg.alias[alias] = JPEREZ
    neo = FakeNeo4j(busqueda=[Nodo(JPEREZ, name="Juan Pérez", owner="Juan", notes="x")])

    out = run(graph.search_assets(q=alias, limit=5, conn=pg, neo4j=neo, _u=ANALISTA,
                                  masker=_enmascarado()))
    assert neo.llamadas[-1] == (graph._BUSQUEDA_POR_ID, {"id": JPEREZ})
    [item] = out["items"]
    assert item["id"] == alias and (item["owner"], item["notes"]) == (OCULTO, OCULTO)
    assert item["name"] != "Juan Pérez"

    run(graph.search_assets(q="jperez", limit=5, conn=pg, neo4j=neo, _u=ANALISTA,
                            masker=_enmascarado()))
    assert neo.llamadas[-1][0] == graph._BUSQUEDA_POR_ROL, "buscar el nombre real no delata"


# La clase de un host/IP
def _clase(asset_id: str, clase=None, role=None, ad_role=None) -> dict:
    return {"asset_id": asset_id, "clase": clase, "role": role, "ad_role": ad_role}


def test_el_subgrafo_trae_la_clase_elegida_y_la_que_sugiere_el_rol_de_la_ficha() -> None:
    dc = Nodo("10.0.0.6", role="Domain Controller")  # sin ficha: el rol del grafo
    nodos = [A, B, dc, U]
    rels = [Rel(A, "CONECTO", B), Rel(B, "CONECTO", dc), Rel(U, "AUTENTICO_EN", A)]
    pg = FakePg(
        alerta=_alerta(["10.0.0.1"], []),
        clases={
            "10.0.0.1": _clase("10.0.0.1", clase="servidor", role="Workstation"),
            # el rol del directorio gana al del analista, como en la ficha
            "10.0.0.2": _clase("10.0.0.2", role="Workstation", ad_role="Firewall perimetral"),
        },
    )

    out = run(graph.subgraph_for_incident(7, k=1, conn=pg, neo4j=FakeNeo4j(subgrafo=(nodos, rels)),
                                          _u=ANALISTA))

    datos = _por_id(out)
    assert (datos["10.0.0.1"]["clase"], datos["10.0.0.1"]["clase_sugerida"]) == (
        "servidor", "workstation"), "la elegida manda; la sugerencia viaja igual"
    assert (datos["10.0.0.2"]["clase"], datos["10.0.0.2"]["clase_sugerida"]) == (None, "red")
    assert (datos["10.0.0.6"]["clase"], datos["10.0.0.6"]["clase_sugerida"]) == (None, "servidor")
    assert "clase" not in datos[U["id"]], "un usuario se dibuja por su tipo"
    [consulta] = pg.consultas_de_clase
    assert sorted(consulta) == ["10.0.0.1", "10.0.0.2", "10.0.0.6"], "una consulta, sólo hosts/IPs"


def test_el_k_hop_de_un_activo_tambien_trae_su_clase() -> None:
    pg = FakePg(clases={"10.0.0.2": _clase("10.0.0.2", clase="red")})
    out = run(graph.subgraph_for_node("10.0.0.2", k=1, conn=pg, neo4j=FakeNeo4j(subgrafo=_subgrafo()),
                                      _u=ANALISTA))
    assert _por_id(out)["10.0.0.2"]["clase"] == "red"
    assert _por_id(out)["10.0.0.3"]["clase_sugerida"] is None, "sin rol no se adivina"


def test_enmascarado_la_clase_se_resuelve_con_el_id_real_y_no_lo_delata() -> None:
    puesto = Nodo("host:demo:WS-CORP-011", "Activo", "Host")
    neo = FakeNeo4j(subgrafo=([puesto, A], [Rel(puesto, "CONECTO", A)]))
    pg = FakePg(clases={puesto["id"]: _clase(puesto["id"], role="Workstation")})

    out = run(graph.subgraph_for_node(puesto["id"], k=1, conn=pg, neo4j=neo, _u=ANALISTA,
                                      masker=_enmascarado()))

    assert sorted(pg.consultas_de_clase[0]) == ["10.0.0.1", puesto["id"]]
    assert "WS-CORP-011" not in json.dumps(out)
    sugeridas = [d["clase_sugerida"] for d in _por_id(out).values()]
    assert "workstation" in sugeridas, "la clase sobrevive al seudónimo"


def test_la_ficha_trae_la_clase_y_la_sugerencia_del_mismo_rol_que_muestra() -> None:
    neo = FakeNeo4j(ficha=_ficha_neo4j(Nodo("10.0.0.3", role="db")))

    pg = FakePg(ficha=_ficha_pg(role="Workstation", ad_role="Firewall"))
    out = run(graph.node_context("10.0.0.3", conn=pg, neo4j=neo, clickhouse=None, _u=ANALISTA))
    assert out["role"] == "Firewall"
    assert (out["admite_clase"], out["clase"], out["clase_sugerida"]) == (True, None, "red")

    pg = FakePg(ficha=_ficha_pg(clase="servidor"))  # sin rol en la ficha: el del grafo
    out = run(graph.node_context("10.0.0.3", conn=pg, neo4j=neo, clickhouse=None, _u=ANALISTA))
    assert (out["clase"], out["clase_sugerida"]) == ("servidor", "basedatos")


def test_la_ficha_de_un_usuario_no_admite_clase_aunque_su_rol_diga_workstation() -> None:
    neo = FakeNeo4j(ficha=_ficha_neo4j(Nodo(JPEREZ, role="Workstation")))
    out = run(graph.node_context(JPEREZ, conn=FakePg(), neo4j=neo, clickhouse=None, _u=ANALISTA))
    assert (out["admite_clase"], out["clase"], out["clase_sugerida"]) == (False, None, None)


def test_la_clase_se_elige_de_la_lista_y_no_toca_el_grafo() -> None:
    out, pg, neo = _editar({"clase": "servidor"})
    assert out["updated"] == {"clase": "servidor"}
    [(sql, args)] = pg.escrituras
    assert "clase" in sql and args == ("10.0.0.3", "servidor", "mtorres")
    assert neo.llamadas == [], "la clase vive en la ficha, como el resto"

    out, pg, _ = _editar({"clase": None})
    assert out["updated"] == {"clase": None}, "borrarla vuelve a la sugerida"


@pytest.mark.parametrize("valor", ["impresora", "Servidor", "servidor de BD", ""])
def test_una_clase_fuera_de_la_lista_no_llega_al_handler(valor) -> None:
    """Sólo se admite el código: ni texto libre, ni la etiqueta de la interfaz, ni mayúsculas."""
    with pytest.raises(ValidationError):
        graph.AssetPatch(clase=valor)


def test_un_usuario_no_tiene_clase() -> None:
    pg = FakePg()
    with pytest.raises(HTTPException) as exc:
        _editar({"clase": "servidor"}, pg=pg, nodo=JPEREZ)
    assert exc.value.status_code == 422 and "host o una IP" in exc.value.detail
    assert pg.escrituras == [] and pg.auditoria == []
