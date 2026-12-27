"""Sandbox de la demo remota, `POST /admin/demo/seed` y `/admin/demo/reset`: no toca nada
fuera de su namespace y no se puede usar sin querer.

1. Protección: apagado → 404 antes de autenticar; sin `admin:all` o con alcance → 403;
   namespace o claves ajenas → 422.
2. El flujo contra dobles con estado de PostgreSQL, Neo4j y ClickHouse, que levantan ante
   una sentencia desconocida.
3. `integration`: contra las bases reales, en un namespace único y con PostgreSQL en una
   transacción que se deshace.
"""

from __future__ import annotations

import asyncio
import copy
import re
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from pydantic import ValidationError
from services.common.auditoria import SQL_REGISTRO
from services.common.config import Settings, settings
from services.common.schemas import ENTITY_TYPES
from services.soc_api.app import app
from services.soc_api.deps import get_clickhouse, get_neo4j, get_pg
from services.soc_api.rbac import CurrentUser, current_user
from services.soc_api.routers import sandbox

_RAIZ = Path(__file__).resolve().parents[1]

ADMIN = CurrentUser(id=1, username="admin", segment=None, permissions={"admin:all"},
                    roles=["admin"])
ANALISTA = CurrentUser(id=3, username="mtorres", segment=None,
                       permissions={"alerts:read", "feedback:write"}, roles=["analyst"])
ADMIN_CON_ALCANCE = CurrentUser(id=9, username="admin-sucursal", segment=None,
                                permissions={"admin:all"}, roles=["admin"], restringido=True)

BACKUP = "host:demo:SRV-BACKUP-02"
WS = "host:demo:WS-CORP-011"
SOPORTE = "usuario:demo:u.soporte"
HOME = "url:demo:/intranet/home"


@pytest.fixture(autouse=True)
def _sandbox_encendido(monkeypatch):
    """Sandbox encendido sobre `demo`. El default es apagado: lo fija
    `test_el_sandbox_viene_apagado`."""
    monkeypatch.setattr(settings, "soc_demo_sandbox_enabled", True)
    monkeypatch.setattr(settings, "soc_demo_namespaces", "demo")
    yield
    app.dependency_overrides.clear()


# --- Dobles ---
def _del_ns(valor: str, ns: str, tipos: list[str]) -> bool:
    """`sandbox._del_namespace` en Python: `split_part` por `:` como PostgreSQL."""
    p = valor.split(":")
    return len(p) >= 3 and p[0] in tipos and p[1] == ns and p[2] != ""


class _Tx:
    def __init__(self, pg: FakePg) -> None:
        self.pg = pg

    async def __aenter__(self) -> _Tx:
        self.snap = copy.deepcopy(self.pg.__dict__)
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self.pg.__dict__.update(self.snap)
        return False


class FakePg:
    """PostgreSQL mínimo: alertas (con cascada), fichas, notas, preservaciones, auditoría."""

    def __init__(self) -> None:
        self.alerts: dict[int, dict] = {}
        self.resolutions: list[int] = []      # alert_id de cada resolución
        self.explanations: list[int] = []     # alert_id de cada explicación
        self.asset_metadata: dict[str, dict] = {}
        self.edge_metadata: set[tuple[str, str]] = set()
        self.legal_holds: list[dict] = []
        self.audit: list[dict] = []
        self.falla_al_borrar = False

    # --- siembra ---------------------------------------------------------
    def alerta(self, aid: int, nodes: list[str], *, merged_into: int | None = None,
               resuelta: bool = False, explicada: bool = False) -> None:
        self.alerts[aid] = {"id": aid, "target_nodes": nodes, "merged_into_id": merged_into}
        if resuelta:
            self.resolutions.append(aid)
        if explicada:
            self.explanations.append(aid)

    def transaction(self) -> _Tx:
        return _Tx(self)

    def _alertas_del_ns(self, ns: str, tipos: list[str]) -> list[int]:
        return sorted(
            aid for aid, a in self.alerts.items()
            if any(_del_ns(n, ns, tipos) for n in a["target_nodes"])
        )

    # --- lectura ---------------------------------------------------------
    async def fetch(self, sql: str, *args):
        if sql == sandbox._IDS_ALERTAS_SQL:
            ns, tipos = args
            return [{"id": aid} for aid in self._alertas_del_ns(ns, tipos)]
        if sql == sandbox._PRESERVACIONES_SQL:
            ns, tipos, ids = args
            return [
                h for h in self.legal_holds
                if h["state"] in ("pending", "active")
                and (set(h["alert_ids"]) & set(ids) or any(_del_ns(n, ns, tipos) for n in h["nodes"]))
            ]
        if sql == sandbox._FUSIONADAS_AJENAS_SQL:
            (ids,) = args
            return [
                {"id": aid} for aid, a in sorted(self.alerts.items())
                if a["merged_into_id"] in ids and aid not in ids
            ]
        raise AssertionError(f"fetch inesperado: {sql[:80]}")

    async def fetchrow(self, sql: str, *args):
        if sql == sandbox._INVENTARIO_PG_SQL:
            ns, tipos, ids = args
            return {
                "resoluciones": sum(1 for a in self.resolutions if a in ids),
                "explicaciones": sum(1 for a in self.explanations if a in ids),
                "fichas": sum(1 for a in self.asset_metadata if _del_ns(a, ns, tipos)),
                "notas": sum(1 for s, d in self.edge_metadata
                             if _del_ns(s, ns, tipos) or _del_ns(d, ns, tipos)),
            }
        if sql == sandbox._BORRAR_PG_SQL:
            if self.falla_al_borrar:
                raise RuntimeError("ConnectionDoesNotExistError")
            ns, tipos = args
            ids = self._alertas_del_ns(ns, tipos)
            for aid in ids:
                del self.alerts[aid]
            # ON DELETE CASCADE (0001)
            self.resolutions = [a for a in self.resolutions if a not in ids]
            self.explanations = [a for a in self.explanations if a not in ids]
            fichas = [a for a in self.asset_metadata if _del_ns(a, ns, tipos)]
            for a in fichas:
                del self.asset_metadata[a]
            notas = {(s, d) for s, d in self.edge_metadata
                     if _del_ns(s, ns, tipos) or _del_ns(d, ns, tipos)}
            self.edge_metadata -= notas
            return {"alertas": len(ids), "fichas": len(fichas), "notas": len(notas)}
        raise AssertionError(f"fetchrow inesperado: {sql[:80]}")

    # --- escritura -------------------------------------------------------
    async def execute(self, sql: str, *args):
        if sql == SQL_REGISTRO:
            import json

            self.audit.append({"actor": args[0], "action": args[1], "target": args[2],
                               "payload": json.loads(args[3]), "outcome": args[7]})
            return "INSERT 0 1"
        raise AssertionError(f"execute inesperado: {sql[:80]}")

    async def executemany(self, sql: str, filas):
        if sql == sandbox._UPSERT_FICHA_SQL:
            for asset_id, nombre, rol, crit, dueno, por in filas:
                self.asset_metadata[asset_id] = {
                    "display_name": nombre, "role": rol, "criticality": crit,
                    "owner": dueno, "updated_by": por,
                }
            return None
        raise AssertionError(f"executemany inesperado: {sql[:80]}")


class _Resultado(list):
    def single(self):
        return self[0] if self else None


class _Sesion:
    def __init__(self, g: FakeGrafo) -> None:
        self.g = g

    def __enter__(self) -> _Sesion:
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def run(self, query: str, **params) -> _Resultado:
        g = self.g
        g.consultas.append(query)
        if "UNWIND $nodes AS a" in query:
            ancla = re.search(r"MERGE \(n:(\w+) \{id: a\.id\}\)", query).group(1)
            extra = re.search(r"SET n((?::\w+)+), n\.name", query)
            etiquetas = {ancla, *(extra.group(1).strip(":").split(":") if extra else [])}
            for a in params["nodes"]:
                nodo = g.merge_nodo(a["id"], ancla, etiquetas)
                nodo["props"].update({k: a[k] for k in ("name", "role", "criticality", "owner")})
                nodo["props"]["source"] = params["source"]
            return _Resultado([{"escritos": len(params["nodes"])}])
        if "MERGE (s)-[r:" in query:
            rel = re.search(r"\[r:(\w+)\]", query).group(1)
            ext = {}
            for v, campo in (("s", "src"), ("d", "dst")):
                ancla = re.search(rf"MERGE \({v}:(\w+) \{{id: e\.{campo}\}}\)", query).group(1)
                extra = re.search(rf"\nSET {v}((?::\w+)+)", query)
                ext[campo] = (ancla, {ancla, *(extra.group(1).strip(":").split(":") if extra else [])})
            for e in params["edges"]:
                g.merge_nodo(e["src"], *ext["src"])
                g.merge_nodo(e["dst"], *ext["dst"])
                clave = (rel, e["src"], e["dst"])
                if clave not in g.aristas.values():
                    g.aristas[f"e{len(g.aristas) + 1}-{uuid.uuid4().hex[:4]}"] = clave
                    g.fuente[clave] = params.get("source")
            return _Resultado([{"escritas": len(params["edges"])}])
        if "DETACH DELETE n" in query:
            if g.caido_al_borrar:
                raise RuntimeError("ServiceUnavailable")
            label = re.search(r"MATCH \(n:(\w+)\)", query).group(1)
            ids = g.con_prefijo(label, params["prefijos"])
            for i in ids:
                del g.nodos[i]
            for eid, (_r, s, d) in list(g.aristas.items()):
                if s in ids or d in ids:
                    del g.aristas[eid]
            return _Resultado([{"borrados": len(ids)}])
        if "OPTIONAL MATCH (n)-[r]-()" in query:
            label = re.search(r"MATCH \(n:(\w+)\)", query).group(1)
            filas = []
            for i in g.con_prefijo(label, params["prefijos"]):
                rels = [[r, eid] for eid, (r, s, d) in g.aristas.items() if i in (s, d)]
                filas.append({"id": i, "rels": rels or [[None, None]]})
            return _Resultado(filas)
        raise AssertionError(f"Cypher inesperado: {query[:80]}")


class FakeGrafo:
    """Neo4j mínimo: nodos con etiquetas y aristas `(tipo, src, dst)` con id propio."""

    def __init__(self) -> None:
        self.nodos: dict[str, dict] = {}
        self.aristas: dict[str, tuple[str, str, str]] = {}
        self.fuente: dict[tuple[str, str, str], str | None] = {}
        self.consultas: list[str] = []
        self.caido_al_borrar = False

    def session(self) -> _Sesion:
        return _Sesion(self)

    def merge_nodo(self, nid: str, ancla: str, etiquetas: set[str]) -> dict:
        nodo = self.nodos.get(nid)
        if nodo is not None and ancla not in nodo["labels"]:
            # el MERGE por otra ancla crearía un duplicado: `activo_id_unique` lo rechaza
            raise AssertionError(f"constraint: {nid} ya existe sin la etiqueta {ancla}")
        if nodo is None:
            nodo = self.nodos[nid] = {"labels": set(), "props": {}}
        nodo["labels"] |= etiquetas
        return nodo

    def con_prefijo(self, label: str, prefijos: list[str]) -> list[str]:
        return sorted(
            i for i, n in self.nodos.items()
            if label in n["labels"] and any(i.startswith(p) for p in prefijos)
        )

    def arista(self, rel: str, src: str, dst: str) -> None:
        self.aristas[f"x{len(self.aristas) + 1}"] = (rel, src, dst)


class FakeClickHouse:
    """Sólo admite lecturas: cualquier `command` (ALTER, DELETE, INSERT) es un fallo."""

    def __init__(self, eventos: int = 0, ultimo: datetime | None = None) -> None:
        self.eventos, self.ultimo = eventos, ultimo
        self.consultas: list[tuple[str, dict]] = []

    def query(self, sql: str, params: dict):
        self.consultas.append((sql, params))

        class _R:
            result_rows = [(self.eventos, self.ultimo or datetime(1970, 1, 1, tzinfo=UTC))]

        return _R()

    def command(self, *a, **kw):  # pragma: no cover - si se llama, el test falla
        raise AssertionError("el sandbox nunca muta ClickHouse")


def _seed_body(**extra) -> sandbox.SeedIn:
    base = {
        "namespace": "demo",
        "assets": [
            {"id": BACKUP, "name": "SRV-BACKUP-02", "role": "Backup Server",
             "criticality": "media", "owner": "Infraestructura"},
            {"id": WS, "name": "WS-CORP-011", "role": "Workstation", "criticality": "baja"},
            {"id": SOPORTE, "name": "u.soporte", "role": "Cuenta de soporte",
             "criticality": "media"},
            {"id": HOME, "name": "/intranet/home", "role": "Endpoint", "criticality": "baja"},
        ],
        "validated": [{"src": WS, "dst": HOME}],
    }
    base.update(extra)
    return sandbox.SeedIn.model_validate(base)


def _sembrar(pg, grafo, body=None, user=ADMIN) -> dict:
    return asyncio.run(sandbox.seed(body or _seed_body(), conn=pg, neo4j=grafo, user=user))


def _resetear(pg, grafo, ch=None, *, dry_run=False, confirm="demo", ns="demo", user=ADMIN) -> dict:
    body = sandbox.ResetIn(namespace=ns, confirm=confirm, dry_run=dry_run)
    return asyncio.run(
        sandbox.reset(body, conn=pg, neo4j=grafo, clickhouse=ch or FakeClickHouse(), user=user)
    )


def _status(fn, *a, **kw) -> int:
    with pytest.raises(HTTPException) as exc:
        fn(*a, **kw)
    return exc.value.status_code


def _cliente(pg, grafo, ch, user) -> TestClient:
    async def _pg():
        yield pg

    app.dependency_overrides[get_pg] = _pg
    app.dependency_overrides[get_neo4j] = lambda: grafo
    app.dependency_overrides[get_clickhouse] = lambda: ch
    app.dependency_overrides[current_user] = lambda: user
    return TestClient(app)


def _escenario_mixto() -> tuple[FakePg, FakeGrafo]:
    """El namespace `demo` sembrado y con veredictos, junto a datos ajenos a la demo."""
    pg, grafo = FakePg(), FakeGrafo()
    _sembrar(pg, grafo)
    # lo que deja una corrida: actividad, graduación, confirmación, alertas, notas
    grafo.arista("CONECTO", BACKUP, WS)
    grafo.arista("MANTIENE_AUTORIZADO", BACKUP, WS)
    grafo.arista("AUTENTICO_EN", SOPORTE, WS)
    grafo.arista("CONFIRMADO_MALICIOSO", WS, HOME)
    pg.alerta(1, [BACKUP], resuelta=True, explicada=True)
    pg.alerta(2, [SOPORTE], explicada=True)
    pg.edge_metadata.add((BACKUP, WS))
    # lo ajeno, que tiene que sobrevivir: una IP, otro namespace, uno que empieza igual y
    # la telemetría en vivo (namespace vacío)
    for ajeno in ("10.20.0.30", "host:lanl:C123", "host:demolab:X", "host::srv-prod"):
        grafo.merge_nodo(ajeno, "Host", {"Host", "Activo"})
        pg.asset_metadata[ajeno] = {"criticality": "alta"}
    grafo.arista("VALIDADO", "10.20.0.30", "host:lanl:C123")
    grafo.arista("CONECTO", "host:demolab:X", BACKUP)  # una arista que cruza: se va con el nodo demo
    pg.alerta(10, ["10.20.0.30"], resuelta=True)
    pg.alerta(11, ["host:demolab:X"])
    pg.edge_metadata.add(("10.20.0.30", "host:lanl:C123"))
    return pg, grafo


# --- 1) Protección ---
def test_el_sandbox_viene_apagado() -> None:
    """El default del repo es apagado, en el código y en la plantilla del `.env`."""
    assert Settings.model_fields["soc_demo_sandbox_enabled"].default is False
    assert Settings.model_fields["soc_demo_namespaces"].default == "demo"
    ejemplo = (_RAIZ / ".env.example").read_text(encoding="utf-8")
    assert re.search(r"^SOC_DEMO_SANDBOX_ENABLED=false$", ejemplo, re.MULTILINE)


@pytest.mark.parametrize("ruta", ["/admin/demo/seed", "/admin/demo/reset"])
def test_apagado_responde_404_antes_de_autenticar(monkeypatch, ruta) -> None:
    monkeypatch.setattr(settings, "soc_demo_sandbox_enabled", False)
    pg, grafo = FakePg(), FakeGrafo()
    cliente = _cliente(pg, grafo, FakeClickHouse(), ADMIN)
    resp = cliente.post(ruta, json={"namespace": "demo", "confirm": "demo"})
    assert resp.status_code == 404
    # ni siquiera un `authz.denied`: para un escaneo, la ruta no existe
    assert pg.audit == [] and grafo.consultas == []


def test_sin_admin_all_403_y_queda_auditado() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    cliente = _cliente(pg, grafo, FakeClickHouse(), ANALISTA)
    resp = cliente.post("/admin/demo/reset", json={"namespace": "demo", "confirm": "demo"})
    assert resp.status_code == 403
    assert [a["action"] for a in pg.audit] == ["authz.denied"]
    assert grafo.consultas == []


def test_un_admin_con_alcance_no_opera_el_sandbox() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    assert _status(_resetear, pg, grafo, user=ADMIN_CON_ALCANCE) == 403
    assert _status(_sembrar, pg, grafo, user=ADMIN_CON_ALCANCE) == 403
    assert {a["outcome"] for a in pg.audit} == {"denied"}
    assert grafo.consultas == []


def test_por_http_el_admin_siembra_y_resetea() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    cliente = _cliente(pg, grafo, FakeClickHouse(), ADMIN)
    r = cliente.post("/admin/demo/seed", json=_seed_body().model_dump())
    assert r.status_code == 200, r.text
    r = cliente.post("/admin/demo/reset", json={"namespace": "demo", "confirm": "demo"})
    assert r.status_code == 200, r.text
    assert r.json()["clean"] is True


@pytest.mark.parametrize("ns", ["lanl", "", "Demo", "demo:x", "-demo"])
def test_un_namespace_no_habilitado_o_malformado_es_422(ns) -> None:
    pg, grafo = FakePg(), FakeGrafo()
    cuerpo = {"namespace": ns, "confirm": ns}
    cliente = _cliente(pg, grafo, FakeClickHouse(), ADMIN)
    assert cliente.post("/admin/demo/reset", json=cuerpo).status_code == 422
    assert grafo.consultas == []


def test_la_lista_de_namespaces_ignora_lo_malformado(monkeypatch) -> None:
    monkeypatch.setattr(settings, "soc_demo_namespaces", "demo, ensayo ,, BAD,x:y,")
    assert sandbox.namespaces_habilitados() == {"demo", "ensayo"}


@pytest.mark.parametrize(
    "intruso",
    ["10.20.0.30", "host:lanl:C123", "host:demolab:X", "host::srv-prod", "vaca:demo:x", "host:demo:"],
)
def test_el_seed_rechaza_todo_lo_que_no_sea_del_namespace(intruso) -> None:
    pg, grafo = FakePg(), FakeGrafo()
    body = _seed_body()
    body.assets.append(sandbox.ActivoSemilla(id=intruso, name="x", role="x", criticality="alta"))
    assert _status(_sembrar, pg, grafo, body) == 422
    assert grafo.nodos == {} and pg.asset_metadata == {}


def test_el_seed_rechaza_un_par_con_extremo_sin_ficha_o_ajeno() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    sin_ficha = _seed_body(validated=[{"src": WS, "dst": "host:demo:FANTASMA"}])
    assert _status(_sembrar, pg, grafo, sin_ficha) == 422
    ajeno = _seed_body(validated=[{"src": WS, "dst": "10.0.0.1"}])
    assert _status(_sembrar, pg, grafo, ajeno) == 422
    repetido = _seed_body()
    repetido.assets.append(repetido.assets[0])
    assert _status(_sembrar, pg, grafo, repetido) == 422
    assert grafo.nodos == {}


def test_la_criticidad_es_la_escala_de_la_matriz() -> None:
    with pytest.raises(ValidationError):
        sandbox.ActivoSemilla(id=BACKUP, name="x", role="x", criticality="critical")


def test_el_reset_exige_repetir_el_namespace() -> None:
    pg, grafo = _escenario_mixto()
    antes = copy.deepcopy(grafo.nodos)
    assert _status(_resetear, pg, grafo, confirm="si") == 422
    assert grafo.nodos == antes


# --- 2) Seed ---
def test_el_seed_ancla_cada_tipo_como_el_worker() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    out = _sembrar(pg, grafo)
    # host/ip anclan en :Host (legacy); el resto en :Activo, con su etiqueta propia
    assert grafo.nodos[BACKUP]["labels"] == {"Host", "Activo"}
    assert grafo.nodos[SOPORTE]["labels"] == {"Activo", "Usuario"}
    assert grafo.nodos[HOME]["labels"] == {"Activo", "Url"}
    assert grafo.nodos[BACKUP]["props"] == {
        "name": "SRV-BACKUP-02", "role": "Backup Server", "criticality": "media",
        "owner": "Infraestructura", "source": "sandbox:demo",
    }
    assert out["nodes_written"] == 4 and out["validated_written"] == 1
    assert out["assets_by_type"] == {"host": 2, "url": 1, "usuario": 1}


def test_el_seed_escribe_backbone_validado_de_siembra() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    _sembrar(pg, grafo)
    assert list(grafo.aristas.values()) == [("VALIDADO", WS, HOME)]
    # `seed:` (graph.SEED_SOURCE_PREFIX) lo marca como backbone de siembra
    assert grafo.fuente[("VALIDADO", WS, HOME)] == "seed:sandbox:demo"


def test_el_seed_carga_la_ficha_que_lee_la_matriz_de_severidad() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    _sembrar(pg, grafo)
    assert pg.asset_metadata[BACKUP] == {
        "display_name": "SRV-BACKUP-02", "role": "Backup Server", "criticality": "media",
        "owner": "Infraestructura", "updated_by": "admin",
    }
    (asiento,) = pg.audit
    assert asiento["action"] == "demo.seed" and asiento["target"] == "demo"


def test_el_seed_es_idempotente() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    _sembrar(pg, grafo)
    nodos, aristas, fichas = copy.deepcopy((grafo.nodos, grafo.aristas, pg.asset_metadata))
    _sembrar(pg, grafo)
    assert grafo.nodos == nodos and len(grafo.aristas) == len(aristas)
    assert pg.asset_metadata == fichas


# --- 3) Reset ---
def test_el_reset_borra_el_namespace_y_nada_mas() -> None:
    pg, grafo = _escenario_mixto()
    ultimo = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
    ch = FakeClickHouse(eventos=5120, ultimo=ultimo)

    out = _resetear(pg, grafo, ch)

    # lo de la demo, fuera
    assert not [i for i in grafo.nodos if ":demo:" in i]
    assert set(pg.alerts) == {10, 11}
    assert set(pg.asset_metadata) == {"10.20.0.30", "host:lanl:C123", "host:demolab:X", "host::srv-prod"}
    assert pg.edge_metadata == {("10.20.0.30", "host:lanl:C123")}
    assert pg.resolutions == [10] and pg.explanations == []
    # lo ajeno, intacto
    assert set(grafo.nodos) == {"10.20.0.30", "host:lanl:C123", "host:demolab:X", "host::srv-prod"}
    assert ("VALIDADO", "10.20.0.30", "host:lanl:C123") in grafo.aristas.values()

    # el resumen es verificable: lo que había, y lo que quedó (contado después)
    assert out["clean"] is True and out["dry_run"] is False
    assert out["remaining"] == {"neo4j_nodes": 0, "alerts": 0, "asset_metadata": 0, "edge_metadata": 0}
    assert out["neo4j"]["nodes"] == {"host": 2, "url": 1, "usuario": 1}
    assert out["neo4j"]["relationships"] == {
        "AUTENTICO_EN": 1, "CONECTO": 2, "CONFIRMADO_MALICIOSO": 1,
        "MANTIENE_AUTORIZADO": 1, "VALIDADO": 1,
    }
    assert out["postgres"] == {"alerts": 2, "alert_resolutions": 1, "explanations": 2,
                               "asset_metadata": 4, "edge_metadata": 1}
    asiento = pg.audit[-1]
    assert asiento["action"] == "demo.reset" and asiento["payload"]["remaining"] == out["remaining"]


def test_clickhouse_se_cuenta_y_no_se_borra() -> None:
    pg, grafo = _escenario_mixto()
    ultimo = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)
    ch = FakeClickHouse(eventos=5120, ultimo=ultimo)
    out = _resetear(pg, grafo, ch)["clickhouse"]
    assert out["deleted"] == 0 and out["events_last_24h"] == 5120 and out["available"] is True
    assert out["last_event_at"] == ultimo.isoformat()
    assert out["window_clear_at"] == (
        ultimo + timedelta(seconds=settings.inference_window_seconds)
    ).isoformat()
    ((sql, params),) = ch.consultas
    assert sql.lstrip().upper().startswith("SELECT") and "ALTER" not in sql.upper()
    assert params == {"prefijos": sandbox.prefijos_del_namespace("demo")}


def test_sin_eventos_no_hay_ventana_que_esperar() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    out = _resetear(pg, grafo, FakeClickHouse(eventos=0))["clickhouse"]
    assert out["events_last_24h"] == 0 and out["window_clear_at"] is None


def test_sin_clickhouse_el_reset_sigue() -> None:
    pg, grafo = _escenario_mixto()
    body = sandbox.ResetIn(namespace="demo", confirm="demo")
    out = asyncio.run(sandbox.reset(body, conn=pg, neo4j=grafo, clickhouse=None, user=ADMIN))
    assert out["clean"] is True and out["clickhouse"]["available"] is False


def test_dry_run_cuenta_sin_borrar() -> None:
    pg, grafo = _escenario_mixto()
    nodos, alertas = copy.deepcopy((grafo.nodos, pg.alerts))
    out = _resetear(pg, grafo, dry_run=True)
    assert grafo.nodos == nodos and pg.alerts == alertas
    assert out["dry_run"] is True and out["clean"] is False
    assert out["remaining"]["neo4j_nodes"] == 4 and out["remaining"]["alerts"] == 2
    assert pg.audit[-1]["action"] == "demo.reset.dry_run"
    assert not any("DETACH DELETE" in q for q in grafo.consultas)


def test_el_reset_es_idempotente() -> None:
    pg, grafo = _escenario_mixto()
    _resetear(pg, grafo)
    out = _resetear(pg, grafo)
    assert out["clean"] is True and out["neo4j"]["total_nodes"] == 0


@pytest.mark.parametrize("estado, bloquea", [("pending", True), ("active", True),
                                              ("released", False), ("rejected", False)])
def test_una_preservacion_viva_bloquea_el_reset(estado, bloquea) -> None:
    pg, grafo = _escenario_mixto()
    pg.legal_holds.append({"id": 7, "case_ref": "CAUSA-1", "state": estado,
                           "alert_ids": [], "nodes": [BACKUP]})
    nodos = copy.deepcopy(grafo.nodos)
    if not bloquea:
        assert _resetear(pg, grafo)["clean"] is True
        return
    with pytest.raises(HTTPException) as exc:
        _resetear(pg, grafo)
    assert exc.value.status_code == 409
    assert exc.value.detail["conflicts"] == [
        {"kind": "legal_hold", "id": 7, "case_ref": "CAUSA-1", "state": estado}
    ]
    assert grafo.nodos == nodos and set(pg.alerts) == {1, 2, 10, 11}
    assert pg.audit[-1]["outcome"] == "failure"


def test_una_preservacion_que_cita_una_alerta_de_la_demo_bloquea() -> None:
    pg, grafo = _escenario_mixto()
    pg.legal_holds.append({"id": 8, "case_ref": "C-2", "state": "active",
                           "alert_ids": [2], "nodes": []})
    assert _status(_resetear, pg, grafo) == 409


def test_una_alerta_ajena_fusionada_en_una_de_la_demo_bloquea() -> None:
    pg, grafo = _escenario_mixto()
    pg.alerts[10]["merged_into_id"] = 1
    with pytest.raises(HTTPException) as exc:
        _resetear(pg, grafo)
    assert exc.value.status_code == 409
    assert exc.value.detail["conflicts"] == [{"kind": "merged_from_outside", "alert_id": 10}]


def test_si_neo4j_cae_postgres_no_se_toca() -> None:
    pg, grafo = _escenario_mixto()
    grafo.caido_al_borrar = True
    assert _status(_resetear, pg, grafo) == 503
    assert set(pg.alerts) == {1, 2, 10, 11}


def test_si_postgres_falla_despues_el_reintento_completa() -> None:
    pg, grafo = _escenario_mixto()
    pg.falla_al_borrar = True
    assert _status(_resetear, pg, grafo) == 503
    assert set(pg.alerts) == {1, 2, 10, 11}  # la transacción se deshizo entera
    pg.falla_al_borrar = False
    assert _resetear(pg, grafo)["clean"] is True


# --- El texto del SQL y del Cypher ---
def test_el_borrado_sql_no_toca_auditoria_ni_preservaciones() -> None:
    sql = sandbox._BORRAR_PG_SQL.lower()
    assert "audit_log" not in sql and "legal_holds" not in sql
    assert "delete from alerts" in sql and "delete from asset_metadata" in sql
    # exacto por segmento, nunca LIKE '%:demo:%'
    assert "like" not in sql and "split_part" in sql


def test_los_prefijos_cubren_los_ocho_tipos_y_nada_mas() -> None:
    prefijos = sandbox.prefijos_del_namespace("demo")
    assert prefijos == [f"{t}:demo:" for t in ENTITY_TYPES]
    assert all(p.count(":") == 2 and p.endswith(":demo:") for p in prefijos)


def test_el_cypher_de_borrado_es_por_prefijo_y_etiqueta_conocida() -> None:
    for label in ("Activo", "Host"):
        q = sandbox._borrar_nodos_cypher(label)
        assert f"MATCH (n:{label}) WHERE n.id STARTS WITH p" in q and "DETACH DELETE n" in q
    with pytest.raises(ValueError):
        sandbox._borrar_nodos_cypher("Activo) DETACH DELETE (m")


# --- 4) Contra las bases reales ---
def _neo4j_o_skip():
    from services.common.clients import get_neo4j_driver

    driver = get_neo4j_driver()
    try:
        driver.verify_connectivity()
    except Exception as exc:  # noqa: BLE001
        driver.close()
        pytest.skip(f"Neo4j no alcanzable: {exc}")
    return driver


@pytest.mark.integration
def test_seed_y_reset_contra_las_bases_reales(monkeypatch) -> None:
    driver = _neo4j_o_skip()
    ns = f"t-sbx-{uuid.uuid4().hex[:8]}"
    monkeypatch.setattr(settings, "soc_demo_namespaces", ns)
    try:
        asyncio.run(_flujo_real(driver, ns))
    finally:
        with driver.session() as s:
            for p in sandbox.prefijos_del_namespace(ns):
                s.run("MATCH (n) WHERE n.id STARTS WITH $p DETACH DELETE n", p=p).consume()
        driver.close()


async def _flujo_real(driver, ns: str) -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    a, b = f"host:{ns}:SRV-A", f"usuario:{ns}:u.b"
    tx = conn.transaction()
    await tx.start()
    try:
        body = sandbox.SeedIn.model_validate({
            "namespace": ns,
            "assets": [
                {"id": a, "name": "SRV-A", "role": "Server", "criticality": "alta"},
                {"id": b, "name": "u.b", "role": "Cuenta", "criticality": "baja"},
            ],
            "validated": [{"src": b, "dst": a}],
        })
        out = await sandbox.seed(body, conn=conn, neo4j=driver, user=ADMIN)
        assert out["nodes_written"] == 2 and out["validated_written"] == 1
        await conn.execute(
            "INSERT INTO alerts (window_start, window_end, score, severity, title, target_nodes) "
            "VALUES (now(), now(), 0.99, 'high', 'sandbox', $1::jsonb)",
            f'["{b}"]',
        )
        dry = await sandbox.reset(
            sandbox.ResetIn(namespace=ns, confirm=ns, dry_run=True),
            conn=conn, neo4j=driver, clickhouse=None, user=ADMIN,
        )
        assert dry["neo4j"]["total_nodes"] == 2 and dry["postgres"]["alerts"] == 1
        assert dry["neo4j"]["relationships"] == {"VALIDADO": 1}
        out = await sandbox.reset(
            sandbox.ResetIn(namespace=ns, confirm=ns),
            conn=conn, neo4j=driver, clickhouse=None, user=ADMIN,
        )
        assert out["clean"] is True
        assert out["postgres"]["asset_metadata"] == 2
    finally:
        await tx.rollback()  # audit_log es de sólo agregar: así no deja rastro
        await conn.close()
