"""API del backbone de un despliegue nuevo (ADR-29): permisos, aprobación y reversión.

- Sin aprobación no se escribe ninguna arista, y aprueba sólo un admin sin alcance.
- La reversión borra el lote o el par, nunca un `[:VALIDADO]` de un dataset o de la demo
  ni un `[:MANTIENE_AUTORIZADO]`.
- Se excluye por par, por activo y por origen; dos períodos vivos no se superponen.

Las rutas corren con FastAPI y su RBAC; la base y el grafo son dobles. El test
`integration` prueba la guarda del Cypher de reversión contra Neo4j.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from services.common import graph
from services.soc_api import deps, rbac, siembra
from services.soc_api.privacy import masker_completo
from services.soc_api.routers import backbone

AHORA = datetime(2026, 10, 22, 12, 0, tzinfo=UTC)


def _norm(sql: str) -> str:
    return " ".join(sql.split())


class _Tx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class Pg:
    """Las tablas del período de observación en memoria, despachadas por las constantes SQL."""

    def __init__(self):
        self.periodos: dict[int, dict] = {}
        self.propuestas: dict[int, dict] = {}
        self.pares: dict[int, list[dict]] = {}
        self.lotes: dict[int, dict] = {}
        self.pares_lote: dict[int, list[dict]] = {}
        self.audit: list[dict] = []
        self.dias = 7
        self._id = 0

    def _nuevo(self) -> int:
        self._id += 1
        return self._id

    def transaction(self):
        return _Tx()

    def propuesta(self, pares: list[tuple[str, str, list[str]]], periodo: int | None = None):
        pid = self._nuevo()
        self.propuestas[pid] = {"id": pid, "origin": "observation" if periodo else "directory",
                                "period_id": periodo, "status": "pending"}
        self.pares[pid] = [
            {"a": min(s, d), "b": max(s, d), "src": s, "dst": d, "origins": o, "excluded": None}
            for s, d, o in pares
        ]
        return pid

    async def fetch(self, sql, *args):
        if sql == siembra._VIVOS_SQL:
            return [
                {"id": p["id"], "scope_cidrs": p["cidrs"], "scope_assets": p["assets"]}
                for p in self.periodos.values() if p["status"] in ("open", "in_review")
            ]
        if sql == siembra._PARES_SQL:
            return list(self.pares[args[0]])
        if sql == siembra._PARES_VIGENTES_SQL:
            return [p for p in self.pares_lote[args[0]] if p["reverted_at"] is None]
        if sql == backbone._VIVOS_SQL:
            return [
                {"id": p["id"], "status": p["status"], "scope_cidrs": p["cidrs"],
                 "scope_assets": p["assets"], "opened_at": AHORA, "ends_at": AHORA,
                 "closed_at": None, "reeval_status": p.get("reeval")}
                for p in self.periodos.values() if p["status"] in ("open", "in_review")
            ]
        raise AssertionError(f"fetch inesperado: {_norm(sql)[:90]}")

    async def fetchrow(self, sql, *args):
        if sql == siembra._ABRIR_SQL:
            pid = self._nuevo()
            self.periodos[pid] = {"id": pid, "cidrs": args[0], "assets": args[1],
                                  "status": "open", "opened_by": args[2]}
            return {"id": pid, "opened_at": AHORA, "ends_at": AHORA + timedelta(days=self.dias)}
        if sql == siembra._CANCELAR_SQL:
            p = self.periodos.get(args[0])
            if p is None or p["status"] not in ("open", "in_review"):
                return None
            p.update(status="cancelled", cancel_reason=args[2])
            return {"id": p["id"]}
        if sql == siembra._PROPUESTA_SQL:
            return self.propuestas.get(args[0])
        if sql == siembra._LOTE_SQL:
            lid = self._nuevo()
            self.lotes[lid] = {"id": lid, "proposal_id": args[0], "pairs": args[2],
                               "excluded": json.loads(args[3]), "reverted_at": None}
            self.pares_lote[lid] = []
            return {"id": lid, "approved_at": AHORA}
        if sql == siembra._LOTE_POR_ID_SQL:
            return self.lotes.get(args[0])
        if sql == siembra._PAR_VIGENTE_SQL:
            return next(
                (p for p in self.pares_lote.get(args[0], [])
                 if (p["a"], p["b"]) == (args[1], args[2]) and p["reverted_at"] is None),
                None,
            )
        if sql == backbone._CONTEOS_SQL:
            return {"propuestas": sum(p["status"] == "pending" for p in self.propuestas.values()),
                    "reevaluaciones": 0}
        if sql == backbone._ULTIMA_SYNC_SQL:
            return None
        raise AssertionError(f"fetchrow inesperado: {_norm(sql)[:90]}")

    async def fetchval(self, sql, *args):
        if "FROM user_scopes" in sql:
            return None
        raise AssertionError(f"fetchval inesperado: {_norm(sql)[:90]}")

    async def executemany(self, sql, filas):
        assert sql == siembra._PAR_LOTE_SQL
        for lid, a, b, src, dst, origins in filas:
            self.pares_lote[lid].append({"a": a, "b": b, "src": src, "dst": dst,
                                         "origins": origins, "reverted_at": None})

    async def execute(self, sql, *args):
        if "INSERT INTO audit_log" in sql:
            self.audit.append({"actor": args[0], "action": args[1], "target": args[2],
                               "payload": json.loads(args[3])})
        elif sql == siembra._LOCK_SQL:
            pass
        elif sql == siembra._DESCARTAR_PROPUESTA_SQL:
            for p in self.propuestas.values():
                if p["period_id"] == args[0] and p["status"] == "pending":
                    p["status"] = "discarded"
        elif sql == siembra._MARCAR_EXCLUIDO_SQL:
            for p in self.pares[args[0]]:
                if (p["a"], p["b"]) == (args[1], args[2]):
                    p["excluded"] = args[3]
        elif sql == siembra._APROBAR_PROPUESTA_SQL:
            self.propuestas[args[0]]["status"] = "approved"
        elif sql == siembra._ENCOLAR_REEVAL_SQL:
            self.periodos[args[0]].update(status="approved", reeval="pending")
        elif sql == siembra._REVERTIR_PARES_SQL:
            for p in self.pares_lote[args[0]]:
                if p["reverted_at"] is None and (args[3] is None or (p["a"], p["b"]) == (args[3], args[4])):
                    p["reverted_at"] = AHORA
        elif sql == siembra._REVERTIR_LOTE_SQL:
            self.lotes[args[0]]["reverted_at"] = AHORA
        else:
            raise AssertionError(f"execute inesperado: {_norm(sql)[:90]}")


class Grafo:
    """Doble de Neo4j con las aristas de backbone y su `source`.

    El `MERGE` de la siembra no pisa una arista existente (`ON CREATE`), y la reversión
    borra sólo `VALIDADO` con el `lote` y el `source` exactos.
    """

    def __init__(self):
        # (rel, a, b) → propiedades
        self.aristas: dict[tuple[str, str, str], dict] = {}
        self.escrituras = 0
        self.falla_en: int | None = None  # qué escritura falla
        self.hilos: set[int] = set()

    def con(self, rel, a, b, **props):
        self.aristas[(rel, *sorted((a, b)))] = props

    def session(self):
        grafo = self

        class S:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def begin_transaction(self):
                return T()

            def run(self, cypher, **p):
                grafo.hilos.add(threading.get_ident())
                if cypher == siembra._VIVO_CYPHER:
                    return iter([])
                grafo.escrituras += 1
                if grafo.escrituras == grafo.falla_en:
                    raise RuntimeError("ServiceUnavailable")
                if "MERGE (s)-[r:VALIDADO]->(d)" in cypher:
                    for e in p["edges"]:
                        clave = ("VALIDADO", *sorted((e["src"], e["dst"])))
                        grafo.aristas.setdefault(
                            clave, {"source": p["source"], "lote": p["lote"], "origen": e["origen"]}
                        )
                    return _Uno({"escritas": len(p["edges"])})
                if "DELETE r" in cypher:
                    assert "[r:VALIDADO]" in cypher
                    assert "r.lote = $lote AND r.source = $source" in cypher
                    borradas = 0
                    for e in p["edges"]:
                        clave = ("VALIDADO", *sorted((e["src"], e["dst"])))
                        props = grafo.aristas.get(clave)
                        if props and props.get("lote") == p["lote"] and props.get("source") == p["source"]:
                            del grafo.aristas[clave]
                            borradas += 1
                    return _Uno({"borradas": borradas})
                raise AssertionError(cypher)

        class T(S):
            """Transacción: sin `commit`, las aristas vuelven a como estaban."""

            def __enter__(self):
                self.antes = dict(grafo.aristas)
                return self

            def commit(self):
                self.antes = None

            def __exit__(self, *exc):
                if self.antes is not None:
                    grafo.aristas = self.antes
                return False

        return S()


class _Uno:
    def __init__(self, rec):
        self.rec = rec

    def single(self):
        return self.rec


ADMIN = rbac.CurrentUser(id=1, username="admin", segment=None, permissions={"admin:all"})
ADMIN_CON_ALCANCE = rbac.CurrentUser(
    id=2, username="admin-sucursal", segment=None, permissions={"admin:all"}, restringido=True
)
LEAD = rbac.CurrentUser(
    id=3, username="jefe", segment=None,
    permissions={"alerts:read", "alerts:write", "dashboard:read", "backbone:read"},
)
LEAD_CON_ALCANCE = rbac.CurrentUser(
    id=4, username="jefe-sucursal", segment=None, permissions={"backbone:read"}, restringido=True
)
TERCERO = rbac.CurrentUser(
    id=5, username="mssp", segment=None,
    permissions=set(rbac.PERMISOS_DE_TERCERO), party_id=1, restringido=True,
)


def _app(pg: Pg, grafo: Grafo, usuario: rbac.CurrentUser) -> FastAPI:
    app = FastAPI()
    app.include_router(backbone.router)

    async def _pg():
        yield pg

    app.dependency_overrides[deps.get_pg] = _pg
    app.dependency_overrides[deps.get_neo4j] = lambda: grafo
    app.dependency_overrides[rbac.current_user] = lambda: usuario
    app.dependency_overrides[rbac.masker_del_usuario] = masker_completo
    return app


def _llamar(app, metodo: str, path: str, cuerpo=None):
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else b""
    salida: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": datos, "more_body": False}

    async def send(m):
        salida.append(m)

    asyncio.run(app(
        {"type": "http", "method": metodo, "path": path, "raw_path": path.encode(),
         "query_string": b"", "root_path": "", "scheme": "http", "http_version": "1.1",
         "headers": [(b"content-type", b"application/json")] if cuerpo is not None else [],
         "server": ("test", 80), "client": ("127.0.0.1", 9)},
        receive, send,
    ))
    estado = next(m["status"] for m in salida if m["type"] == "http.response.start")
    cuerpo_resp = b"".join(m.get("body", b"") for m in salida if m["type"] == "http.response.body")
    return estado, json.loads(cuerpo_resp or b"null")


@pytest.fixture(autouse=True)
def _cache_limpio():
    siembra.olvidar_cache()
    yield
    siembra.olvidar_cache()


PARES = [
    ("usuario::jdoe", "host::ws01", ["observed", "directory"]),
    ("usuario::ana", "host::ws02", ["directory"]),
    ("10.0.0.1", "10.0.0.2", ["observed"]),
    ("10.0.0.1", "10.0.0.3", ["observed"]),
]


# --- Permisos ---
@pytest.mark.parametrize("usuario", [LEAD, TERCERO, ADMIN_CON_ALCANCE], ids=["lead", "tercero", "admin-con-alcance"])
def test_aprobar_sin_ser_admin_sin_alcance_es_403_y_no_escribe(usuario):
    pg, grafo = Pg(), Grafo()
    pid = pg.propuesta(PARES)
    estado, _ = _llamar(_app(pg, grafo, usuario), "POST", f"/backbone/proposals/{pid}/approve", {})
    assert estado == 403
    assert grafo.escrituras == 0 and grafo.aristas == {}
    assert pg.propuestas[pid]["status"] == "pending"


@pytest.mark.parametrize("usuario", [LEAD, TERCERO], ids=["lead", "tercero"])
def test_abrir_revertir_y_configurar_son_solo_del_admin(usuario):
    pg, grafo = Pg(), Grafo()
    app = _app(pg, grafo, usuario)
    assert _llamar(app, "POST", "/backbone/periods", {})[0] == 403
    assert _llamar(app, "POST", "/backbone/batches/1/revert", {"reason": "x"})[0] == 403
    assert _llamar(app, "POST", "/backbone/periods/1/cancel", {})[0] == 403
    assert pg.periodos == {}


def test_el_lead_lee_y_un_tercero_o_un_lead_con_alcance_no():
    pg, grafo = Pg(), Grafo()
    assert _llamar(_app(pg, grafo, LEAD), "GET", "/backbone/status")[0] == 200
    assert _llamar(_app(pg, grafo, TERCERO), "GET", "/backbone/status")[0] == 403
    assert _llamar(_app(pg, grafo, LEAD_CON_ALCANCE), "GET", "/backbone/status")[0] == 403
    assert "backbone:read" not in rbac.PERMISOS_DE_TERCERO


def test_la_migracion_le_da_backbone_read_solo_al_lead():
    from pathlib import Path

    sql = (Path(__file__).resolve().parents[1]
           / "db/postgres/migrations/0026_periodo_de_observacion.sql").read_text(encoding="utf-8")
    assert "WHERE r.name = 'lead' AND p.name = 'backbone:read'" in sql


# --- Aprobación ---
def test_sin_exclusiones_entra_todo_y_se_siembra_con_el_source_del_lote():
    pg, grafo = Pg(), Grafo()
    pid = pg.propuesta(PARES)
    estado, out = _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/proposals/{pid}/approve")
    assert estado == 200 and out["pairs"] == 4
    lote = out["batch_id"]
    assert out["source"] == f"seed:t38:{lote}"
    assert all(p["source"] == f"seed:t38:{lote}" and p["lote"] == lote
               for p in grafo.aristas.values())
    assert grafo.aristas[("VALIDADO", "host::ws01", "usuario::jdoe")]["origen"] == "observado,directorio"
    assert pg.propuestas[pid]["status"] == "approved"
    assert pg.audit[-1]["action"] == "backbone.approved"


def test_exclusiones_por_par_por_activo_y_por_origen():
    pg, grafo = Pg(), Grafo()
    pid = pg.propuesta(PARES)
    estado, out = _llamar(
        _app(pg, grafo, ADMIN), "POST", f"/backbone/proposals/{pid}/approve",
        {"exclude_pairs": [["10.0.0.3", "10.0.0.1"]], "exclude_assets": ["host::ws02"],
         "exclude_origins": ["directory"]},
    )
    assert estado == 200
    assert out["excluded"] == {"pair": 1, "asset": 1}
    # ws01 entra igual: excluir el origen `directory` le deja `observed`
    assert set(grafo.aristas) == {
        ("VALIDADO", "host::ws01", "usuario::jdoe"), ("VALIDADO", "10.0.0.1", "10.0.0.2"),
    }
    assert grafo.aristas[("VALIDADO", "host::ws01", "usuario::jdoe")]["origen"] == "observado"
    excluidos = {(p["a"], p["b"]): p["excluded"] for p in pg.pares[pid]}
    assert excluidos[("10.0.0.1", "10.0.0.3")] == "pair"
    assert excluidos[("host::ws02", "usuario::ana")] == "asset"


def test_excluir_el_unico_origen_de_un_par_lo_saca():
    pg, grafo = Pg(), Grafo()
    pid = pg.propuesta([("usuario::ana", "host::ws02", ["directory"])])
    _, out = _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/proposals/{pid}/approve",
                     {"exclude_origins": ["directory"]})
    assert out["excluded"] == {"origin": 1} and grafo.aristas == {}


def test_aprobar_un_periodo_encola_la_reevaluacion():
    pg, grafo = Pg(), Grafo()
    estado, periodo = _llamar(_app(pg, grafo, ADMIN), "POST", "/backbone/periods", {})
    assert estado == 201 and periodo["global"]
    pg.periodos[periodo["id"]]["status"] = "in_review"
    pid = pg.propuesta(PARES[:1], periodo=periodo["id"])
    _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/proposals/{pid}/approve")
    assert pg.periodos[periodo["id"]]["reeval"] == "pending"


def test_una_propuesta_ya_aprobada_no_se_aprueba_dos_veces():
    pg, grafo = Pg(), Grafo()
    pid = pg.propuesta(PARES)
    app = _app(pg, grafo, ADMIN)
    assert _llamar(app, "POST", f"/backbone/proposals/{pid}/approve")[0] == 200
    assert _llamar(app, "POST", f"/backbone/proposals/{pid}/approve")[0] == 409


def test_un_origen_desconocido_es_422():
    pg, grafo = Pg(), Grafo()
    pid = pg.propuesta(PARES)
    estado, _ = _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/proposals/{pid}/approve",
                        {"exclude_origins": ["rumor"]})
    assert estado == 422 and grafo.aristas == {}


# --- Reversión ---
def _sembrado():
    pg, grafo = Pg(), Grafo()
    # aristas que la reversión nunca puede tocar, sobre los mismos nodos
    grafo.con("VALIDADO", "10.0.0.1", "10.0.0.9", source="seed:lanl-auth:lanl")
    grafo.con("VALIDADO", "host:demo:SRV-DC-01", "10.20.0.10", source="seed:demo-scenario")
    grafo.con("MANTIENE_AUTORIZADO", "10.0.0.1", "10.0.0.2", alert_id=7)
    pid = pg.propuesta(PARES + [("10.0.0.1", "10.0.0.9", ["observed"])])
    _, out = _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/proposals/{pid}/approve")
    return pg, grafo, out["batch_id"]


def test_el_merge_no_pisa_un_validado_de_dataset():
    _, grafo, _ = _sembrado()
    assert grafo.aristas[("VALIDADO", "10.0.0.1", "10.0.0.9")] == {"source": "seed:lanl-auth:lanl"}


def test_revertir_un_lote_borra_lo_suyo_y_nada_mas():
    pg, grafo, lote = _sembrado()
    estado, out = _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/batches/{lote}/revert",
                          {"reason": "la propuesta incluía el servidor de pruebas"})
    assert estado == 200 and out["deleted"] == 4
    assert set(grafo.aristas) == {
        ("VALIDADO", "10.0.0.1", "10.0.0.9"),
        ("VALIDADO", "10.20.0.10", "host:demo:SRV-DC-01"),
        ("MANTIENE_AUTORIZADO", "10.0.0.1", "10.0.0.2"),
    }
    assert pg.lotes[lote]["reverted_at"] is not None
    assert pg.audit[-1]["action"] == "backbone.batch_reverted"
    assert _llamar(_app(pg, grafo, ADMIN), "POST", f"/backbone/batches/{lote}/revert",
                   {"reason": "otra vez"})[0] == 409


def test_revertir_un_par():
    pg, grafo, lote = _sembrado()
    estado, out = _llamar(
        _app(pg, grafo, ADMIN), "POST", f"/backbone/batches/{lote}/pairs/revert",
        {"a": "10.0.0.2", "b": "10.0.0.1", "reason": "no es tráfico habitual"},
    )
    assert estado == 200 and out["deleted"] == 1 and out["pair"] == ["10.0.0.1", "10.0.0.2"]
    assert ("VALIDADO", "10.0.0.1", "10.0.0.2") not in grafo.aristas
    assert ("VALIDADO", "10.0.0.1", "10.0.0.3") in grafo.aristas
    assert ("MANTIENE_AUTORIZADO", "10.0.0.1", "10.0.0.2") in grafo.aristas
    assert pg.audit[-1]["action"] == "backbone.pair_reverted"


def test_revertir_sin_motivo_es_422():
    pg, grafo, lote = _sembrado()
    app = _app(pg, grafo, ADMIN)
    assert _llamar(app, "POST", f"/backbone/batches/{lote}/revert", {})[0] == 422
    assert _llamar(app, "POST", f"/backbone/batches/{lote}/revert", {"reason": "  "})[0] == 422
    assert len([k for k in grafo.aristas if k[0] == "VALIDADO"]) == 6


def test_la_guarda_de_la_reversion_esta_en_el_cypher():
    cypher = graph.unseed_t38_cypher("ip", "ip")
    assert "[r:VALIDADO]" in cypher and "MANTIENE_AUTORIZADO" not in cypher
    assert "WHERE r.lote = $lote AND r.source = $source" in cypher
    assert graph.seed_t38_source(12) == "seed:t38:12"
    assert graph.seed_t38_source(12).startswith(graph.SEED_SOURCE_PREFIX)
    for ajeno in ("seed:lanl-auth:lanl", "seed:demo-scenario", "seed:nf-benign:unsw"):
        assert not ajeno.startswith(graph.SEED_T38_PREFIX)


# --- Períodos ---
def test_dos_periodos_vivos_no_se_superponen():
    pg, grafo = Pg(), Grafo()
    app = _app(pg, grafo, ADMIN)
    assert _llamar(app, "POST", "/backbone/periods", {"cidrs": ["10.30.0.0/16"]})[0] == 201
    estado, cuerpo = _llamar(app, "POST", "/backbone/periods", {"cidrs": ["10.30.4.0/24"]})
    assert estado == 409 and "se superpone" in cuerpo["detail"]
    assert _llamar(app, "POST", "/backbone/periods", {"assets": ["10.30.0.7"]})[0] == 409
    assert _llamar(app, "POST", "/backbone/periods", {})[0] == 409, "un global choca con todo"
    assert _llamar(app, "POST", "/backbone/periods", {"cidrs": ["10.31.0.0/16"]})[0] == 201


def test_el_alcance_se_normaliza_como_el_worker():
    pg, grafo = Pg(), Grafo()
    _, out = _llamar(_app(pg, grafo, ADMIN), "POST", "/backbone/periods",
                     {"cidrs": ["10.30.0.7/16"], "assets": ["host::WS01.corp.local"]})
    assert out["cidrs"] == ["10.30.0.0/16"] and out["assets"] == ["host::ws01"]
    assert _llamar(_app(pg, grafo, ADMIN), "POST", "/backbone/periods",
                   {"cidrs": ["no-es-un-rango"]})[0] == 422


def test_cancelar_con_motivo_opcional_descarta_la_propuesta():
    pg, grafo = Pg(), Grafo()
    app = _app(pg, grafo, ADMIN)
    _, periodo = _llamar(app, "POST", "/backbone/periods", {})
    pid = pg.propuesta(PARES, periodo=periodo["id"])
    estado, _ = _llamar(app, "POST", f"/backbone/periods/{periodo['id']}/cancel")
    assert estado == 200
    assert pg.periodos[periodo["id"]]["status"] == "cancelled"
    assert pg.propuestas[pid]["status"] == "discarded"
    assert pg.audit[-1]["payload"] == {"reason": None}
    assert _llamar(app, "POST", f"/backbone/periods/{periodo['id']}/cancel")[0] == 409


def test_status_avisa_el_backbone_vivo_vacio():
    pg, grafo = Pg(), Grafo()
    estado, out = _llamar(_app(pg, grafo, LEAD), "GET", "/backbone/status")
    assert estado == 200 and out["live_backbone_empty"] is True and out["periods"] == []


def test_neo4j_nunca_corre_en_el_hilo_del_event_loop():
    """El driver es síncrono: en el hilo del loop, un Neo4j lento congela toda la API."""
    pg, grafo, lote = _sembrado()
    app = _app(pg, grafo, ADMIN)
    assert _llamar(app, "GET", "/backbone/status")[0] == 200
    assert _llamar(app, "POST", f"/backbone/batches/{lote}/revert", {"reason": "x"})[0] == 200
    assert grafo.hilos and threading.get_ident() not in grafo.hilos


def test_si_un_grupo_de_tipos_falla_no_queda_ninguna_arista_del_lote():
    pares = [{"src": s, "dst": d, "origen": "observado"} for s, d, _ in PARES]
    grafo = Grafo()
    grafo.falla_en = 2  # el primer grupo de tipos ya se escribió
    with pytest.raises(RuntimeError):
        siembra.sembrar(grafo, 1, pares)
    assert grafo.escrituras == 2 and grafo.aristas == {}

    grafo = Grafo()
    siembra.sembrar(grafo, 1, pares)
    antes = dict(grafo.aristas)
    grafo.falla_en = grafo.escrituras + 2
    with pytest.raises(RuntimeError):
        siembra.desembrar(grafo, 1, pares)
    assert len(antes) == 4 and grafo.aristas == antes


# --- Integración: la guarda contra un Neo4j real ---
@pytest.mark.integration
def test_integracion_la_reversion_no_toca_backbone_ajeno():
    """Siembra y revierte un lote con un `VALIDADO` de dataset y un `MANTIENE_AUTORIZADO`
    sobre los mismos nodos: los dos quedan como estaban."""
    os.environ.setdefault("NEO4J_URI", "bolt://127.0.0.1:7687")
    from services.common.clients import get_neo4j_driver

    driver = get_neo4j_driver()
    try:
        driver.verify_connectivity()
    except Exception as exc:  # noqa: BLE001
        driver.close()
        pytest.skip(f"Neo4j no alcanzable: {exc}")
    a, b, c = "ip::203.0.113.250", "ip::203.0.113.251", "ip::203.0.113.252"
    lote = 990_000_001
    try:
        with driver.session() as s:
            s.run("MATCH (n:Activo) WHERE n.id IN $ids DETACH DELETE n", ids=[a, b, c])
            # anclados como los escribe el worker: `:Host:Activo:Ip` (graph.anchor_label)
            s.run(
                "MERGE (x:Host {id: $a}) SET x:Activo:Ip "
                "MERGE (y:Host {id: $b}) SET y:Activo:Ip "
                "MERGE (z:Host {id: $c}) SET z:Activo:Ip "
                "MERGE (x)-[:VALIDADO {source: 'seed:prueba-dataset'}]->(y) "
                "MERGE (x)-[:MANTIENE_AUTORIZADO {alert_id: -1}]->(z)",
                a=a, b=b, c=c,
            )
        pares = [{"src": a, "dst": b, "origen": "observado"},
                 {"src": a, "dst": c, "origen": "observado"}]
        siembra.sembrar(driver, lote, pares)
        siembra.desembrar(driver, lote, pares)
        with driver.session() as s:
            quedan = {
                (r["t"], r["src"]) for r in s.run(
                    "MATCH (x:Activo {id: $a})-[r]-() RETURN type(r) AS t, r.source AS src", a=a
                )
            }
        assert quedan == {("VALIDADO", "seed:prueba-dataset"), ("MANTIENE_AUTORIZADO", None)}
    finally:
        with driver.session() as s:
            s.run("MATCH (n:Activo) WHERE n.id IN $ids DETACH DELETE n", ids=[a, b, c])
        driver.close()
