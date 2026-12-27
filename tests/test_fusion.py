"""Fusión de alertas: las absorbidas pasan a `merged` y la principal es la unión del grupo
con la severidad máxima (`services.common.fusion`).

El doble de PostgreSQL despacha por las mismas constantes SQL de `fusion` y `scoring`: una
consulta nueva sin su doble rompe acá. El test `integration` corre el SQL real.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.common import fusion
from services.common.auditoria import SQL_REGISTRO
from services.common.escalacion import SLA_POR_DEFECTO
from services.inference import scoring
from services.inference.loader import WindowGraph
from services.soc_api.privacy import Masker

RAIZ = Path(__file__).resolve().parents[1]
MIGRACION = (RAIZ / "db/postgres/migrations/0025_fusion_y_playbooks.sql").read_text(
    encoding="utf-8"
)
TERMINALES = {"resolved", "merged"}


def run(coro):
    return asyncio.run(coro)


def _norm(sql: str) -> str:
    return " ".join(sql.split())


def arista(src: str, dst: str, rel: str = "CONECTO") -> dict:
    return {"src": src, "dst": dst, "rel": rel}


# --- Doble de PostgreSQL ---
class FakePg:
    """La tabla `alerts` y `audit_log`, con lo que tocan la fusión y la inferencia."""

    def __init__(self) -> None:
        self.alertas: dict[int, dict] = {}
        self.auditoria: list[dict] = []
        #: `soc_settings.sla_minutes_by_severity` como texto; None = el default de 0024
        self.sla: str | None = None
        self._id = 1

    # --- helpers de test ------------------------------------------------
    def nueva(
        self,
        nodo: str,
        *,
        severity: str = "high",
        score: float = 0.9,
        status: str = "open",
        aristas: list[dict] | None = None,
        mitre: list[dict] | None = None,
        minutos_atras: int = 0,
        **over,
    ) -> dict:
        creada = datetime.now(UTC) - timedelta(minutes=minutos_atras)
        a = {
            "id": self._id, "status": status, "severity": severity, "score": score,
            "dedup_key": nodo, "created_at": creada, "last_seen_at": creada,
            "window_start": creada - timedelta(minutes=5), "window_end": creada,
            "title": f"Alerta de {nodo}", "description": "",
            "target_nodes": [nodo],
            "target_edges": aristas if aristas is not None else [arista(nodo, "10.0.0.99")],
            "mitre": mitre if mitre is not None else [{"id": "T1021", "name": "Remote Services"}],
            "merge_base": None, "merged_into_id": None, "merged_prev_status": None,
            "merged_at": None, "merged_by": None,
            "sla_deadline": creada + timedelta(minutes=SLA_POR_DEFECTO[severity]),
            "sla_breached": False, "occurrences": 1, "suppressed": False,
            "auto_close_rule": None, "auto_resolution_proposed": False,
        }
        a.update(over)
        self.alertas[a["id"]] = a
        self._id += 1
        return a

    def acciones(self) -> list[str]:
        return [x["action"] for x in self.auditoria]

    def _fila(self, a: dict) -> dict:
        """Como la devuelve asyncpg: JSONB en texto."""
        f = dict(a)
        for k in ("target_nodes", "target_edges", "mitre"):
            f[k] = json.dumps(a[k])
        f["merge_base"] = None if a["merge_base"] is None else json.dumps(a["merge_base"])
        f["es_principal"] = a["merge_base"] is not None
        f["terminal"] = a["status"] in TERMINALES
        return f

    def _auditar(self, args) -> None:
        self.auditoria.append(
            {"actor": args[0], "action": args[1], "target": args[2], "payload": json.loads(args[3])}
        )

    # --- superficie de asyncpg -----------------------------------------
    def transaction(self):
        pg = self

        class _Tx:
            async def __aenter__(self):
                self.foto = copy.deepcopy((pg.alertas, pg.auditoria))
                return self

            async def __aexit__(self, exc_type, exc, tb):
                if exc_type is not None:
                    pg.alertas, pg.auditoria = self.foto
                return False

        return _Tx()

    async def fetch(self, sql: str, *args):
        if sql == fusion._FILAS_SQL:
            assert "FOR UPDATE" in sql
            return [self._fila(self.alertas[i]) for i in sorted(args[0]) if i in self.alertas]
        if sql == fusion._ABSORBIDAS_SQL:
            return [
                self._fila(a)
                for a in sorted(self.alertas.values(), key=lambda a: a["id"])
                if a["merged_into_id"] == args[0]
            ]
        if "FROM alert_resolutions" in sql:  # `fetch_prior_verdicts`: sin veredictos previos
            return []
        if sql == scoring._PERIODOS_ABIERTOS_SQL:  # ningún período de observación
            return []
        raise AssertionError(f"fetch inesperado: {_norm(sql)[:90]}")

    async def fetchrow(self, sql: str, *args):
        s = _norm(sql)
        if sql == fusion._PRINCIPAL_SQL:
            a = self.alertas.get(args[0])
            return None if a is None else self._fila(a)
        if sql == scoring._FIND_DUPLICATE_SQL:
            nodo, enfriamiento = args
            corte = datetime.now(UTC) - timedelta(seconds=enfriamiento)
            vivas = [
                a for a in self.alertas.values()
                if (a["dedup_key"] == nodo
                    or (a["merge_base"] is not None and nodo in a["target_nodes"]))
                and a["status"] not in TERMINALES and not a["suppressed"]
                and a["created_at"] >= corte
            ]
            if not vivas:
                return None
            return self._fila(max(vivas, key=lambda a: (a["dedup_key"] == nodo, a["created_at"])))
        if s == "SELECT id, merged_into_id, status FROM alerts WHERE id = $1":
            a = self.alertas.get(args[0])
            return None if a is None else {
                "id": a["id"], "merged_into_id": a["merged_into_id"], "status": a["status"],
            }
        if s == ("SELECT id, target_nodes, target_edges, merged_into_id, status FROM alerts "
                 "WHERE id = $1 FOR UPDATE"):
            a = self.alertas.get(args[0])
            return None if a is None else self._fila(a)
        if "FROM soc_settings" in s:
            return {"auto_resolve_severities": [], "default_environment": "corp",
                    "sla_minutes_by_severity": self.sla}
        if s.startswith("INSERT INTO alerts"):
            nueva = self.nueva(
                args[16], severity=args[3], score=args[2], status=args[4],
                aristas=json.loads(args[10]), mitre=json.loads(args[8]),
            )
            return {"id": nueva["id"]}
        raise AssertionError(f"fetchrow inesperado: {s[:90]}")

    async def fetchval(self, sql: str, *args):
        s = _norm(sql)
        if sql == fusion._PLAZOS_SQL:
            return self.sla
        if s == "SELECT merged_into_id FROM alerts WHERE id = $1":
            a = self.alertas.get(args[0])
            return None if a is None else a["merged_into_id"]
        if s == "SELECT 1 FROM alerts WHERE id = $1":
            return 1 if args[0] in self.alertas else None
        if s == "SELECT status FROM alerts WHERE id = $1":
            a = self.alertas.get(args[0])
            return None if a is None else a["status"]
        if "FROM user_scopes" in s:  # alcance de un usuario restringido: nada
            return None
        if sql == scoring._ABSORBED_OF_NODE_SQL:
            hijas = [
                a for a in self.alertas.values()
                if a["merged_into_id"] == args[0] and a["dedup_key"] == args[1]
            ]
            return max(hijas, key=lambda a: a["created_at"])["id"] if hijas else None
        if sql == scoring._ABSORB_OWN_MERGED_SQL:
            pid, inicio, fin, score, titulo, descripcion, base = args
            a = self.alertas[pid]
            a.update(merge_base=json.loads(base), window_start=inicio, window_end=fin,
                     score=max(a["score"], score), title=titulo, description=descripcion,
                     last_seen_at=datetime.now(UTC))
            a["occurrences"] += 1
            return a["occurrences"]
        if sql == scoring._TOUCH_MERGED_SQL:
            a = self.alertas[args[0]]
            a["occurrences"] += 1
            a["last_seen_at"] = datetime.now(UTC)
            return a["occurrences"]
        if sql == scoring._ABSORB_SQL:
            aid, inicio, fin, score, sev, aristas, mitre, titulo, descripcion, minutos = args
            a = self.alertas[aid]
            a["occurrences"] += 1
            if (minutos is not None and score > a["score"] and a["sla_deadline"] is not None
                    and not a["sla_breached"] and fusion.rango(sev) > fusion.rango(a["severity"])):
                a["sla_deadline"] = a["created_at"] + timedelta(minutes=minutos)
            if score > a["score"] and fusion.rango(sev) > fusion.rango(a["severity"]):
                a["severity"] = sev
            a["score"] = max(a["score"], score)
            a.update(window_start=inicio, window_end=fin, target_edges=json.loads(aristas),
                     mitre=json.loads(mitre), title=titulo, description=descripcion)
            return a["occurrences"]
        raise AssertionError(f"fetchval inesperado: {s[:90]}")

    async def execute(self, sql: str, *args):
        s = _norm(sql)
        if sql == SQL_REGISTRO or s.startswith("INSERT INTO audit_log"):
            self._auditar(args)
        elif sql == fusion._FIJAR_BASE_SQL:
            self.alertas[args[0]]["merge_base"] = json.loads(args[1])
        elif sql == fusion._ABSORBER_SQL:
            principal, ids, actor_id = args
            for i in ids:
                a = self.alertas[i]
                a.update(merged_prev_status=a["status"], status="merged", merged_into_id=principal,
                         merged_at=datetime.now(UTC), merged_by=actor_id)
        elif sql == fusion._LIBERAR_SQL:
            a = self.alertas[args[0]]
            a.update(status=a["merged_prev_status"] or "open", merged_into_id=None,
                     merged_prev_status=None, merged_at=None, merged_by=None)
        elif sql == fusion._CONSOLIDAR_SQL:
            pid, nodos, aristas, mitre, sev, minutos, base = args
            a = self.alertas[pid]
            a.update(target_nodes=json.loads(nodos), target_edges=json.loads(aristas),
                     mitre=json.loads(mitre), severity=sev,
                     merge_base=None if base is None else json.loads(base))
            if minutos is not None and a["sla_deadline"] is not None and not a["sla_breached"]:
                a["sla_deadline"] = a["created_at"] + timedelta(minutes=minutos)
        else:
            raise AssertionError(f"execute inesperado: {s[:90]}")
        return "OK"


@dataclass
class _Yo:
    id: int
    username: str
    restringido: bool = False

    def can(self, permiso: str) -> bool:
        return True


def grupo(pg: FakePg) -> tuple[dict, dict, dict]:
    """Principal `medium` y dos para absorber: una `critical` y otra `low`."""
    p = pg.nueva("host:corp:ws-01", severity="medium", score=0.82, status="investigating")
    a = pg.nueva("usuario:corp:jperez", severity="critical", score=0.97,
                 aristas=[arista("usuario:corp:jperez", "host:corp:ws-01", "AUTENTICO_EN")],
                 mitre=[{"id": "T1078", "name": "Valid Accounts"}])
    b = pg.nueva("host:corp:ws-02", severity="low", score=0.8, status="in_progress")
    return p, a, b


def fusionar(pg: FakePg, principal: int, absorber: list[int]) -> fusion.Consolidacion:
    return run(fusion.fusionar(pg, principal, absorber, actor="ana", actor_id=4))


# --- 1 · La consolidación (pura) ---
def test_la_union_conserva_el_orden_no_repite_y_toma_la_severidad_maxima():
    base = {"target_nodes": ["h1"], "target_edges": [arista("h1", "x")],
            "mitre": [{"id": "T1021", "name": "a"}], "severity": "medium"}
    otra = {"target_nodes": '["u1"]',  # JSONB en texto, como asyncpg
            "target_edges": json.dumps([arista("h1", "x"), arista("u1", "h1", "AUTENTICO_EN")]),
            "mitre": json.dumps([{"id": "T1021", "name": "otra"}, {"id": "T1078", "name": "b"}]),
            "severity": "critical"}

    c = fusion.consolidar(base, [otra])

    assert c["target_nodes"] == ["h1", "u1"], "la principal primero"
    assert c["target_edges"] == [arista("h1", "x"), arista("u1", "h1", "AUTENTICO_EN")]
    assert [m["id"] for m in c["mitre"]] == ["T1021", "T1078"]
    assert c["mitre"][0]["name"] == "a", "ante un repetido queda el de la principal"
    assert c["severity"] == "critical"


def test_la_misma_pareja_con_otra_clase_de_arista_es_otra_conexion():
    c = fusion.consolidar(
        {"target_edges": [arista("u", "h", "AUTENTICO_EN")]}, [{"target_edges": [arista("u", "h")]}]
    )
    assert len(c["target_edges"]) == 2


def test_una_severidad_desconocida_no_gana():
    assert fusion.severidad_maxima([None, "rara", "low"]) == "low"
    assert fusion.severidad_maxima([None]) is None


def test_la_base_reobservada_se_comporta_como_la_reobservacion_comun():
    base = {"target_nodes": ["h1"], "target_edges": [arista("h1", "x")],
            "mitre": [{"id": "T1021"}], "severity": "medium"}
    nueva = {"score": 0.97, "severity": "critical", "novel_edges": [arista("h1", "y")],
             "mitre": [{"id": "T1046"}]}

    sube = fusion.base_reobservada(base, nueva, score_anterior=0.82)
    assert sube["severity"] == "critical"
    assert sube["target_edges"] == [arista("h1", "y")], "la última ventana, como `_ABSORB_SQL`"
    assert sube["target_nodes"] == ["h1"]

    baja = fusion.base_reobservada(base, {**nueva, "score": 0.5}, score_anterior=0.82)
    assert baja["severity"] == "medium", "la severidad cambia sólo si sube el score"

    # más score con menos severidad (bajó la criticidad del activo): sube, nunca baja
    menor = fusion.base_reobservada(
        base, {**nueva, "score": 0.99, "severity": "low"}, score_anterior=0.82
    )
    assert menor["severity"] == "medium"


# --- 2 · Fusionar ---
def test_fusionar_deja_la_principal_como_union_y_las_absorbidas_en_merged():
    pg = FakePg()
    p, a, b = grupo(pg)

    c = fusionar(pg, p["id"], [a["id"], b["id"]])

    assert (c.severidad_antes, c.severidad, c.activos) == ("medium", "critical", 3)
    principal = pg.alertas[p["id"]]
    assert principal["target_nodes"] == ["host:corp:ws-01", "usuario:corp:jperez", "host:corp:ws-02"]
    assert {m["id"] for m in principal["mitre"]} == {"T1021", "T1078"}
    assert principal["severity"] == "critical"
    assert principal["status"] == "investigating", "la principal sigue en su estado"
    assert principal["merge_base"]["severity"] == "medium", "su propia evidencia, aparte"
    assert principal["merge_base"]["target_nodes"] == ["host:corp:ws-01"]
    # el plazo sigue a la severidad consolidada: 15 min desde la creación
    assert principal["sla_deadline"] == principal["created_at"] + timedelta(minutes=15)

    for hija, antes in ((a, "open"), (b, "in_progress")):
        fila = pg.alertas[hija["id"]]
        assert (fila["status"], fila["merged_into_id"]) == ("merged", p["id"])
        assert fila["merged_prev_status"] == antes and fila["merged_by"] == 4
    assert pg.acciones() == ["alert.merged", "alert.absorbed", "alert.absorbed"]
    assert pg.auditoria[0]["payload"]["absorbidas"] == [a["id"], b["id"]]


def test_sumar_alertas_a_una_principal_no_pisa_su_base():
    pg = FakePg()
    p, a, b = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    c = fusionar(pg, p["id"], [b["id"]])

    assert c.absorbidas == [a["id"], b["id"]]
    assert pg.alertas[p["id"]]["merge_base"]["target_nodes"] == ["host:corp:ws-01"], (
        "la base es la evidencia propia, no la unión de la primera fusión"
    )


def test_un_plazo_ya_vencido_no_se_mueve():
    pg = FakePg()
    p, a, _ = grupo(pg)
    vencido = pg.alertas[p["id"]]["sla_deadline"]
    pg.alertas[p["id"]]["sla_breached"] = True
    fusionar(pg, p["id"], [a["id"]])
    assert pg.alertas[p["id"]]["sla_deadline"] == vencido


@pytest.mark.parametrize(
    ("preparar", "codigo"),
    [
        (lambda pg, p, a: pg.alertas[a].update(status="resolved"), "cerrada"),
        (lambda pg, p, a: pg.alertas[p].update(status="resolved"), "cerrada"),
        (lambda pg, p, a: pg.alertas[a].update(merge_base={"target_nodes": []}), "anidada"),
        (lambda pg, p, a: pg.alertas.pop(a), "no_encontrada"),
    ],
    ids=["absorbida-cerrada", "principal-cerrada", "absorbida-ya-agrupa", "inexistente"],
)
def test_lo_que_no_se_puede_fusionar_no_toca_nada(preparar, codigo):
    pg = FakePg()
    p, a, b = grupo(pg)
    preparar(pg, p["id"], a["id"])
    antes = copy.deepcopy(pg.alertas)

    with pytest.raises(fusion.NoFusionable) as exc:
        fusionar(pg, p["id"], [a["id"], b["id"]])

    assert exc.value.codigo == codigo
    assert pg.alertas == antes and pg.auditoria == []


def test_una_ya_fusionada_no_se_vuelve_a_fusionar():
    pg = FakePg()
    p, a, b = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    with pytest.raises(fusion.NoFusionable) as exc:
        fusionar(pg, b["id"], [a["id"]])
    assert exc.value.codigo == "cerrada" and "INC-0002" in exc.value.motivo


@pytest.mark.parametrize("absorber", [[], [1], list(range(2, 2 + fusion.MAX_ABSORBIDAS + 1))])
def test_una_lista_invalida_se_rechaza_sin_consultar(absorber):
    pg = FakePg()
    with pytest.raises(fusion.NoFusionable) as exc:
        fusionar(pg, 1, absorber)
    assert exc.value.codigo == "invalida"


# --- 3 · Desagrupar ---
def test_desagrupar_devuelve_el_estado_y_recalcula_la_principal():
    pg = FakePg()
    p, a, b = grupo(pg)
    fusionar(pg, p["id"], [a["id"], b["id"]])

    c = run(fusion.desagrupar(pg, a["id"], actor="ana"))

    assert c.absorbidas == [b["id"]] and c.severidad == "medium"
    liberada = pg.alertas[a["id"]]
    assert (liberada["status"], liberada["merged_into_id"], liberada["merged_prev_status"]) == (
        "open", None, None,
    )
    principal = pg.alertas[p["id"]]
    assert principal["target_nodes"] == ["host:corp:ws-01", "host:corp:ws-02"]
    assert {m["id"] for m in principal["mitre"]} == {"T1021"}, "T1078 venía sólo de la liberada"
    assert principal["merge_base"] is not None, "le queda una absorbida"
    # el plazo vuelve al de la severidad consolidada nueva
    assert principal["sla_deadline"] == principal["created_at"] + timedelta(minutes=240)
    assert pg.acciones()[-2:] == ["alert.unmerged", "alert.released"]


def test_desagrupar_la_ultima_la_devuelve_a_su_evidencia_propia():
    pg = FakePg()
    p, a, _ = grupo(pg)
    propia = copy.deepcopy(pg.alertas[p["id"]])
    fusionar(pg, p["id"], [a["id"]])

    run(fusion.desagrupar(pg, a["id"], actor="ana"))

    principal = pg.alertas[p["id"]]
    assert principal["merge_base"] is None, "dejó de ser principal"
    for campo in ("target_nodes", "target_edges", "mitre", "severity", "sla_deadline"):
        assert principal[campo] == propia[campo], campo


def test_no_se_desagrupa_de_una_principal_cerrada():
    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    pg.alertas[p["id"]]["status"] = "resolved"

    with pytest.raises(fusion.NoFusionable) as exc:
        run(fusion.desagrupar(pg, a["id"], actor="ana"))
    assert exc.value.codigo == "principal_cerrada" and "revertí el veredicto" in exc.value.motivo
    assert pg.alertas[a["id"]]["status"] == "merged"


@pytest.mark.parametrize(("alert_id", "codigo"), [(1, "no_fusionada"), (99, "no_encontrada")])
def test_desagrupar_una_que_no_esta_fusionada(alert_id, codigo):
    pg = FakePg()
    grupo(pg)
    with pytest.raises(fusion.NoFusionable) as exc:
        run(fusion.desagrupar(pg, alert_id, actor="ana"))
    assert exc.value.codigo == codigo


# --- 4 · La inferencia sigue viendo los activos del grupo ---
@pytest.fixture(autouse=True)
def _sin_registro_de_modelos(monkeypatch):
    async def _sin_promovido(_conn):
        return None

    monkeypatch.setattr("models.registry.get_promoted", _sin_promovido)


def ventana() -> WindowGraph:
    fin = datetime.now(UTC)
    return WindowGraph(
        node_ids=[], adjacency=None, features=None, feature_names=[], edges=[],
        window_start=fin - timedelta(minutes=5), window_end=fin, bucket_seconds=60,
        confirmed_pairs=set(),
    )


def inferida(nodo: str, *, score: float, severity: str, aristas: list[dict],
             mitre: list[dict] | None = None) -> dict:
    return {"node_id": nodo, "score": score, "severity": severity,
            "title": f"Ventana nueva de {nodo}", "description": "d",
            "mitre": mitre or [{"id": "T1021", "name": "Remote Services"}], "novel_edges": aristas}


def test_la_reobservacion_de_un_activo_absorbido_la_absorbe_la_principal():
    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    nueva = arista("usuario:corp:jperez", "host:corp:srv-09", "AUTENTICO_EN")

    ids = run(scoring.persist_alerts(pg, ventana(), [
        inferida("usuario:corp:jperez", score=0.99, severity="critical", aristas=[nueva]),
    ]))

    assert ids == [p["id"]] and len(pg.alertas) == 3, "no nace un incidente nuevo"
    hija = pg.alertas[a["id"]]
    assert hija["target_edges"] == [nueva] and hija["occurrences"] == 2, "su propia evidencia"
    principal = pg.alertas[p["id"]]
    assert nueva in principal["target_edges"], "la principal es la unión"
    assert arista("host:corp:ws-01", "10.0.0.99") in principal["target_edges"]
    assert principal["occurrences"] == 2 and principal["score"] == 0.82, (
        "el score de la principal es el de su activo: la explicación es de su ventana"
    )
    (reobs,) = [x for x in pg.auditoria if x["action"] == "alert.reobserved"]
    assert reobs["target"] == str(p["id"]) and reobs["payload"]["absorbed_alert"] == a["id"]


def test_la_reobservacion_del_activo_de_la_principal_no_pisa_la_union():
    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    nueva = arista("host:corp:ws-01", "10.0.0.50")

    run(scoring.persist_alerts(pg, ventana(), [
        inferida("host:corp:ws-01", score=0.85, severity="high", aristas=[nueva],
                 mitre=[{"id": "T1046", "name": "Network Service Discovery"}]),
    ]))

    principal = pg.alertas[p["id"]]
    assert principal["merge_base"]["target_edges"] == [nueva]
    assert principal["merge_base"]["severity"] == "high", "subió el score de su activo"
    assert principal["target_edges"] == [
        nueva, arista("usuario:corp:jperez", "host:corp:ws-01", "AUTENTICO_EN"),
    ], "lo de la absorbida sigue"
    assert {m["id"] for m in principal["mitre"]} == {"T1046", "T1078"}
    assert principal["severity"] == "critical", "la máxima del grupo"
    assert principal["title"] == "Ventana nueva de host:corp:ws-01"


def test_desagrupar_despues_de_reobservar_devuelve_la_evidencia_nueva():
    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    nueva = arista("usuario:corp:jperez", "host:corp:srv-09", "AUTENTICO_EN")
    run(scoring.persist_alerts(pg, ventana(), [
        inferida("usuario:corp:jperez", score=0.99, severity="critical", aristas=[nueva]),
    ]))

    run(fusion.desagrupar(pg, a["id"], actor="ana"))

    assert pg.alertas[a["id"]]["target_edges"] == [nueva]
    assert nueva not in pg.alertas[p["id"]]["target_edges"]


def test_si_el_grupo_se_desarmo_en_el_medio_la_reobservacion_no_lo_toca():
    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    run(fusion.desagrupar(pg, a["id"], actor="ana"))
    antes = copy.deepcopy(pg.alertas)

    out = run(scoring._absorb_into_merged(
        pg, p["id"], inferida("usuario:corp:jperez", score=0.9, severity="high", aristas=[]),
        ventana(),
    ))

    assert out is None and pg.alertas == antes


# --- 5 · La API ---
def test_el_endpoint_fusiona_y_traduce_los_errores():
    from services.soc_api.routers import alerts

    pg = FakePg()
    p, a, b = grupo(pg)
    out = run(alerts.merge(alerts.MergeIn(target_id=p["id"], source_ids=[a["id"]]),
                           conn=pg, user=_Yo(4, "ana")))
    assert out["merged"] == [a["id"]] and out["severity"] == "critical" and out["assets"] == 2

    for cuerpo, status in (
        (alerts.MergeIn(target_id=b["id"], source_ids=[a["id"]]), 409),   # ya fusionada
        (alerts.MergeIn(target_id=b["id"], source_ids=[b["id"]]), 422),   # a sí misma
        (alerts.MergeIn(target_id=b["id"], source_ids=[99]), 404),        # no existe
    ):
        with pytest.raises(HTTPException) as exc:
            run(alerts.merge(cuerpo, conn=pg, user=_Yo(4, "ana")))
        assert exc.value.status_code == status


def test_fuera_de_alcance_responde_404_sin_fusionar():
    from services.soc_api.routers import alerts

    pg = FakePg()
    p, a, _ = grupo(pg)
    with pytest.raises(HTTPException) as exc:
        run(alerts.merge(alerts.MergeIn(target_id=p["id"], source_ids=[a["id"]]),
                         conn=pg, user=_Yo(4, "ana", restringido=True)))
    assert exc.value.status_code == 404
    assert pg.alertas[a["id"]]["status"] == "open"


def test_el_cuerpo_de_la_fusion_tiene_topes():
    from services.soc_api.routers.alerts import MergeIn

    with pytest.raises(ValidationError):
        MergeIn(target_id=1, source_ids=[])
    with pytest.raises(ValidationError):
        MergeIn(target_id=1, source_ids=list(range(2, 2 + fusion.MAX_ABSORBIDAS + 1)))


def test_el_endpoint_de_desagrupar():
    from services.soc_api.routers import alerts

    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])
    out = run(alerts.unmerge(a["id"], conn=pg, user=_Yo(4, "ana")))
    assert out["released"] == a["id"] and out["merged"] == []

    with pytest.raises(HTTPException) as exc:
        run(alerts.unmerge(a["id"], conn=pg, user=_Yo(4, "ana")))
    assert exc.value.status_code == 409


def test_fusionar_pide_alerts_write():
    import inspect

    from services.soc_api.rbac import PERMISOS_DE_TERCERO
    from services.soc_api.routers import alerts

    for endpoint in (alerts.merge, alerts.unmerge):
        assert 'require_permission("alerts:write")' in inspect.getsource(endpoint)
    assert "alerts:write" not in PERMISOS_DE_TERCERO, "un tercero no fusiona (ADR-27)"


def test_merged_no_se_pone_a_mano_y_una_absorbida_no_cambia_de_estado():
    from services.soc_api.routers import alerts

    pg = FakePg()
    p, a, _ = grupo(pg)
    with pytest.raises(HTTPException) as exc:
        run(alerts.patch_alert(p["id"], alerts.AlertPatch(status="merged"),
                               conn=pg, user=_Yo(4, "ana")))
    assert exc.value.status_code == 422

    fusionar(pg, p["id"], [a["id"]])
    with pytest.raises(HTTPException) as exc:
        run(alerts.patch_alert(a["id"], alerts.AlertPatch(status="open"),
                               conn=pg, user=_Yo(4, "ana")))
    assert exc.value.status_code == 409 and "INC-0001" in exc.value.detail


def test_una_absorbida_no_recibe_veredicto_propio():
    from services.soc_api.routers import feedback

    pg = FakePg()
    p, a, _ = grupo(pg)
    fusionar(pg, p["id"], [a["id"]])

    with pytest.raises(HTTPException) as exc:
        run(feedback.submit_feedback(
            a["id"], feedback.FeedbackIn(verdict="false_positive"),
            conn=pg, neo4j=None, user=_Yo(4, "ana"),
        ))
    assert exc.value.status_code == 409 and "principal" in exc.value.detail
    assert pg.alertas[a["id"]]["status"] == "merged"


@pytest.mark.parametrize("operacion", ["upsert", "delete"])
def test_el_estado_merged_esta_reservado(operacion):
    from services.soc_api.routers import statuses

    with pytest.raises(HTTPException) as exc:
        if operacion == "upsert":
            run(statuses.upsert_status(
                statuses.StatusIn(name="merged", display="X", is_terminal=False),
                conn=None, user=_Yo(1, "admin"),
            ))
        else:
            run(statuses.delete_status("merged", conn=None, user=_Yo(1, "admin")))
    assert exc.value.status_code == 409


@pytest.mark.parametrize(("nombre", "terminal"), [("open", False), ("resolved", True)])
def test_open_y_resolved_no_se_borran_ni_cambian_de_clase(nombre, terminal):
    """El código los usa por nombre: sólo se puede cambiar cómo se muestran."""
    from services.soc_api.routers import statuses

    ejecutadas: list[str] = []

    class _Conn:
        async def fetchval(self, sql, *args):
            return None  # ninguna alerta lo usa

        async def execute(self, sql, *args):
            ejecutadas.append(sql)

    with pytest.raises(HTTPException) as exc:
        run(statuses.delete_status(nombre, conn=_Conn(), user=_Yo(1, "admin")))
    assert exc.value.status_code == 409
    with pytest.raises(HTTPException) as exc:
        run(statuses.upsert_status(
            statuses.StatusIn(name=nombre, display="X", is_terminal=not terminal),
            conn=_Conn(), user=_Yo(1, "admin"),
        ))
    assert exc.value.status_code == 409 and ejecutadas == []

    run(statuses.upsert_status(
        statuses.StatusIn(name=nombre, display="Otro nombre", is_terminal=terminal),
        conn=_Conn(), user=_Yo(1, "admin"),
    ))
    assert any("INSERT INTO alert_statuses" in q for q in ejecutadas)


# --- asignación ----------------------------------------------------------
class _PgAsignar:
    """Una alerta abierta y las cuentas activas 4 y 7."""

    def __init__(self) -> None:
        self.updates: list[tuple] = []
        self.auditoria: list[dict] = []

    async def fetchrow(self, sql, *args):
        return {"id": 1, "merged_into_id": None, "status": "open"}

    async def fetchval(self, sql, *args):
        if "FROM users" in sql:
            assert "is_active" in sql
            return 1 if args[0] in (4, 7) else None
        return "open"

    async def execute(self, sql, *args):
        if sql == SQL_REGISTRO:
            self.auditoria.append(json.loads(args[3]))
        else:
            self.updates.append((sql, args))


def test_asignar_a_una_cuenta_inexistente_o_inactiva_es_400_y_no_escribe():
    from services.soc_api.routers import alerts

    for llamada in (
        lambda pg: alerts.assign(1, alerts.AssignIn(analyst_id=99), conn=pg, user=_Yo(4, "ana")),
        lambda pg: alerts.patch_alert(1, alerts.AlertPatch(status="investigating", assigned_to=99),
                                      conn=pg, user=_Yo(4, "ana")),
    ):
        pg = _PgAsignar()
        with pytest.raises(HTTPException) as exc:
            run(llamada(pg))
        assert exc.value.status_code == 400 and pg.updates == []


def test_assigned_to_null_desasigna_y_ausente_no_toca_la_asignacion():
    from services.soc_api.routers import alerts

    pg = _PgAsignar()
    cuerpo = alerts.AlertPatch.model_validate({"assigned_to": None})
    run(alerts.patch_alert(1, cuerpo, conn=pg, user=_Yo(4, "ana")))
    [(sql, args)] = pg.updates
    assert "SET assigned_to = $1" in sql and args == (None, 1)
    assert pg.auditoria == [{"assigned_to": None}]

    pg = _PgAsignar()
    run(alerts.patch_alert(1, alerts.AlertPatch(status="investigating"), conn=pg,
                           user=_Yo(4, "ana")))
    assert not any("assigned_to" in sql for sql, _ in pg.updates)


# --- listado y detalle -------------------------------------------------
_T = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


def _fila_select(**over) -> dict:
    """Fila con las columnas de `alerts._SELECT`: una principal que absorbió una."""
    fila = {
        "id": 1, "created_at": _T, "window_start": _T, "window_end": _T, "score": 0.9,
        "severity": "critical", "status": "open",
        "title": "Autenticación nunca vista — usuario::jperez ↔ host::WS-017",
        "description": "", "environment": "corp", "mitre": "[]",
        "target_nodes": '["host::WS-017", "usuario::jperez"]',
        "target_edges": '[{"src": "usuario::jperez", "dst": "host::WS-017"}]',
        "assigned_to": None, "auto_resolution_proposed": False, "auto_close_rule": None,
        "suppressed": False, "suppressed_reason": None, "severity_reason": None,
        "prior_alert_id": None, "occurrences": 1, "last_seen_at": _T,
        "analyst_name": None, "analyst_initials": None, "team": None,
        "sla_deadline": None, "sla_breached": False, "escalated_at": None,
        "escalated_by": None, "escalated_to": None, "escalation_reason": None,
        "escalated_by_name": None, "escalated_by_initials": None,
        "escalated_to_name": None, "escalated_to_initials": None,
        "merged_into_id": None, "merged_at": None, "merged_count": 1,
    }
    fila.update(over)
    return fila


_ABSORBIDA = {
    "id": 2, "merged_into_id": 1, "title": "Inicio de sesión de usuario::jperez",
    "severity": "high", "created_at": _T, "merged_at": _T, "merged_prev_status": "open",
}


class _PgListado:
    def __init__(self, fila: dict) -> None:
        self.fila = fila
        self.consultas: list[str] = []

    async def fetch(self, sql: str, *args):
        self.consultas.append(sql)
        if "merged_into_id = ANY" in sql:
            assert args[0] == [1]
            return [_ABSORBIDA]
        if "id <> $1" in sql or "verdict_proposals" in sql:
            return []
        return [self.fila]

    async def fetchrow(self, sql: str, *args):
        if "FROM explanations" in sql or "FROM alert_resolutions" in sql:
            return None
        if sql.startswith("SELECT id, title, severity, status, target_nodes"):
            return {"id": 1, "title": "Autenticación nunca vista — usuario::jperez",
                    "severity": "critical", "status": "open",
                    "target_nodes": '["usuario::jperez"]', "target_edges": "[]"}
        return self.fila

    async def fetchval(self, sql: str, *args):
        return None if "privacy_aliases" in sql else 1

    async def execute(self, sql: str, *args):
        return "OK"


def _analista() -> Masker:
    return Masker(
        niveles={"usuario": "seudonimo", "host_usuario": "seudonimo", "personal_soc": "oculto"},
        clave=b"clave-de-prueba",
    )


def test_el_listado_trae_las_absorbidas_de_cada_principal_enmascaradas():
    from services.soc_api.routers import alerts

    pg = _PgListado(_fila_select())
    out = run(alerts.list_alerts(
        status=None, severity=None, team=None, q=None, analyst=None, include_suppressed=False,
        limit=50, offset=0, conn=pg, _u=None, masker=_analista(),
    ))

    (item,) = out["items"]
    assert item["merged_count"] == 1
    assert [m["id"] for m in item["merged"]] == [2]
    assert item["merged"][0]["previous_status"] == "open"
    assert "jperez" not in json.dumps(out), "el título de la absorbida, con el nivel del rol"


def test_el_listado_no_consulta_absorbidas_si_ninguna_principal_absorbio():
    from services.soc_api.routers import alerts

    pg = _PgListado(_fila_select(merged_count=0))
    run(alerts.list_alerts(
        status=None, severity=None, team=None, q=None, analyst=None, include_suppressed=False,
        limit=50, offset=0, conn=pg, _u=None,
    ))
    assert not any("merged_into_id = ANY" in s for s in pg.consultas)


def test_las_absorbidas_salen_del_listado_salvo_que_se_filtre_por_su_estado():
    from services.soc_api.routers import alerts

    assert "(a.merged_into_id IS NULL OR $1::text = 'merged')" in alerts._WHERE


def test_el_detalle_de_una_absorbida_nombra_su_principal_enmascarada():
    from services.soc_api.routers import alerts

    fila = _fila_select(id=2, merged_into_id=1, merged_at=_T, merged_count=0, status="merged",
                        title="Inicio de sesión", target_nodes='["host::WS-017"]',
                        target_edges="[]")
    out = run(alerts.get_alert(2, conn=_PgListado(fila), _u=None, masker=_analista()))

    assert out["merged_into"]["id"] == 1 and out["merged_into"]["severity"] == "critical"
    assert "jperez" not in out["merged_into"]["title"], (
        "la principal cita activos que la absorbida no: se enmascaran con los del grupo"
    )


def test_el_tablero_no_cuenta_las_absorbidas():
    import inspect

    from services.soc_api.routers import dashboard

    assert "a.merged_into_id IS NULL" in dashboard._CLOSED, "no se cerraron: las cubre la principal"
    assert "a.merged_into_id IS NULL" in dashboard.EN_BANDEJA
    assert "{EN_BANDEJA}" in inspect.getsource(dashboard.trend)


def test_la_tendencia_cuenta_lo_mismo_que_el_total():
    """Reportes muestra los dos juntos: una suprimida en uno solo no cerraría la suma."""
    from services.soc_api.routers import dashboard

    consultas: list[str] = []

    class _Conn:
        async def fetch(self, sql, *args):
            consultas.append(sql)
            return []

    run(dashboard.trend(days=30, conn=_Conn(), _u=None))
    assert "NOT a.suppressed" in consultas[0] and dashboard.EN_BANDEJA in consultas[0]


# --- 6 · La migración y el código dicen lo mismo ---
def test_merged_es_un_estado_terminal_de_la_migracion():
    assert re.search(r"\('merged', 'FUSIONADA', \d+, TRUE\)", MIGRACION)
    assert fusion.ESTADO_FUSIONADA == "merged"


def test_la_migracion_ata_el_estado_a_la_principal():
    assert "CHECK ((status = 'merged') = (merged_into_id IS NOT NULL))" in MIGRACION
    assert "CHECK (merged_into_id IS DISTINCT FROM id)" in MIGRACION


def test_el_indice_de_principales_cubre_la_busqueda_de_la_deduplicacion():
    assert "USING gin (target_nodes) WHERE merge_base IS NOT NULL" in MIGRACION
    assert "a.merge_base IS NOT NULL AND a.target_nodes ? $1" in scoring._FIND_DUPLICATE_SQL


# --- 7 · Contra PostgreSQL real ---
@pytest.mark.integration
def test_fusion_contra_postgres_real():
    """El doble no valida el SQL: tipos, `FOR UPDATE OF`, los CHECK de 0025 y la
    deduplicación de la inferencia corren contra la base."""
    run(_contra_postgres())


async def _contra_postgres() -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    sufijo = uuid.uuid4().hex[:8]
    tx = conn.transaction()
    await tx.start()
    try:
        async def alerta(nodo: str, severidad: str, aristas: list[dict]) -> int:
            return await conn.fetchval(
                "INSERT INTO alerts (window_start, window_end, score, severity, title, mitre, "
                "target_nodes, target_edges, dedup_key, sla_deadline) VALUES (now(), now(), 0.9, "
                "$2, $1, '[{\"id\": \"T1021\"}]', jsonb_build_array($1::text), $3::jsonb, $1, "
                "now() + interval '4 hours') RETURNING id",
                nodo, severidad, json.dumps(aristas),
            )

        h1, u1 = f"host:m02:{sufijo}", f"usuario:m02:{sufijo}"
        p = await alerta(h1, "medium", [arista(h1, "10.0.0.1")])
        a = await alerta(u1, "critical", [arista(u1, h1, "AUTENTICO_EN")])

        c = await fusion.fusionar(conn, p, [a], actor="m02", actor_id=None)
        assert c.severidad == "critical" and c.activos == 2
        fila = await conn.fetchrow(
            "SELECT severity, target_nodes, merge_base, sla_deadline - created_at AS plazo "
            "FROM alerts WHERE id = $1", p,
        )
        assert fila["severity"] == "critical" and fila["plazo"] == timedelta(minutes=15)
        assert set(json.loads(fila["target_nodes"])) == {h1, u1}
        assert await conn.fetchval("SELECT status FROM alerts WHERE id = $1", a) == "merged"

        # la inferencia reobserva el activo absorbido: lo absorbe la principal
        nueva = arista(u1, f"host:m02:srv-{sufijo}", "AUTENTICO_EN")
        ids = await scoring.persist_alerts(conn, ventana(), [
            inferida(u1, score=0.99, severity="critical", aristas=[nueva]),
        ])
        assert ids == [p]
        assert nueva in json.loads(
            await conn.fetchval("SELECT target_edges FROM alerts WHERE id = $1", p)
        )

        # el CHECK de 0025: `merged` sin principal no se puede escribir
        with pytest.raises(Exception, match="alerts_fusion_coherente"):
            async with conn.transaction():
                await conn.execute("UPDATE alerts SET status = 'merged' WHERE id = $1", p)

        c = await fusion.desagrupar(conn, a, actor="m02")
        assert c.absorbidas == [] and c.severidad == "medium"
        fila = await conn.fetchrow(
            "SELECT status, merged_into_id FROM alerts WHERE id = $1", a
        )
        assert (fila["status"], fila["merged_into_id"]) == ("open", None)
        assert await conn.fetchval("SELECT merge_base FROM alerts WHERE id = $1", p) is None
    finally:
        await tx.rollback()
        await conn.close()
