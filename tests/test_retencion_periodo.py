"""Retención de alertas durante un período de observación y reevaluación al aprobar (ADR-29).

Un sujeto del alcance no llega a la bandeja: se guarda una retenida por activo y por día. Al
aprobar, la que sigue sobre el umbral genera una alerta y la que no queda como histórico. Usa
el scoring real de arranque en frío; lo único simulado es la base.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest
from services.inference import runner, scoring
from services.inference.loader import build_window_graph

T0 = datetime(2026, 10, 22, 12, 0, tzinfo=UTC)
T1 = T0 + timedelta(minutes=5)


@pytest.fixture(autouse=True)
def _sin_registro_de_modelos(monkeypatch):
    async def _sin_promovido(_conn):
        return None

    monkeypatch.setattr("models.registry.get_promoted", _sin_promovido)


class _Tx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class Pg:
    """Doble de asyncpg: `alerts` (vivas y retenidas), períodos y auditoría."""

    def __init__(self, periodos: list[dict] | None = None):
        self.periodos = periodos or []
        self.alerts: dict[int, dict] = {}
        self.audit: list[dict] = []
        self.hoy = "2026-10-22"
        self.reeval: dict[int, dict] = {}
        self.falsos_positivos: list[str] = []
        self.principal: dict | None = None
        self._id = 100

    def transaction(self):
        return _Tx()

    def _nuevo_id(self) -> int:
        self._id += 1
        return self._id

    def retenidas(self) -> list[dict]:
        return [a for a in self.alerts.values() if a["status"] == "retained"]

    def bandeja(self) -> list[dict]:
        return [a for a in self.alerts.values() if a["status"] == "open"]

    async def fetch(self, sql, *args):
        if sql == scoring._PERIODOS_ABIERTOS_SQL:
            return [
                {"id": p["id"], "scope_cidrs": p["cidrs"], "scope_assets": p["assets"],
                 "timezone": "America/Argentina/Buenos_Aires"}
                for p in self.periodos if p["status"] == "open"
            ]
        if sql == runner._ULTIMAS_VENTANAS_SQL:
            ultimas: dict[str, dict] = {}
            for a in self.retenidas():
                if a["period"] == args[0]:
                    previa = ultimas.get(a["dedup_key"])
                    if previa is None or a["window_end"] > previa["window_end"]:
                        ultimas[a["dedup_key"]] = a
            return [{"dedup_key": k, "window_start": a["window_start"],
                     "window_end": a["window_end"]} for k, a in sorted(ultimas.items())]
        if sql == runner._DEDUP_DE_SQL:
            return [{"id": i, "dedup_key": self.alerts[i]["dedup_key"],
                     "target_nodes": json.dumps(self.alerts[i]["target_nodes"])}
                    for i in args[0]]
        if "FROM alert_resolutions r" in sql:
            return [{"id": 1, "target_nodes": [n], "verdict": "false_positive"}
                    for n in self.falsos_positivos if n in args[0]]
        # sin criticidad de la ficha
        return []

    async def fetchrow(self, sql, *args):
        s = " ".join(sql.split())
        if "FROM soc_settings" in s:
            return {"auto_resolve_severities": [], "default_environment": "corp",
                    "sla_minutes_by_severity": None}
        if sql == scoring._RETENER_SQL:
            nodo, periodo = args[11], args[12]
            previa = next(
                (a for a in self.retenidas()
                 if (a["period"], a["dedup_key"], a["day"]) == (periodo, nodo, self.hoy)),
                None,
            )
            if previa is None:
                aid = self._nuevo_id()
                self.alerts[aid] = {
                    "id": aid, "status": "retained", "period": periodo, "dedup_key": nodo,
                    "day": self.hoy, "score": args[2], "severity": args[3], "occurrences": 1,
                    "window_start": args[0], "window_end": args[1], "promoted": None,
                }
                return {"id": aid, "occurrences": 1, "nueva": True}
            previa["occurrences"] += 1
            previa["score"] = max(previa["score"], args[2])
            previa["window_start"], previa["window_end"] = args[0], args[1]
            return {"id": previa["id"], "occurrences": previa["occurrences"], "nueva": False}
        if "JOIN alert_statuses" in s and "dedup_key" in s:
            return self.principal  # sin alerta viva que absorba, salvo una fusionada
        if "AND a.suppressed AND a.prior_alert_id" in s:
            return None
        if s.startswith("INSERT INTO alerts"):
            aid = self._nuevo_id()
            self.alerts[aid] = {"id": aid, "status": args[4], "dedup_key": args[16],
                                "score": args[2], "period": None, "model_id": args[11],
                                "target_nodes": json.loads(args[9])}
            return {"id": aid}
        raise AssertionError(f"fetchrow inesperado: {s[:90]}")

    async def execute(self, sql, *args):
        if "INSERT INTO audit_log" in sql:
            self.audit.append({"action": args[1], "target": args[2]})
        elif sql == runner._PROMOVER_SQL:
            for a in self.retenidas():
                if a["period"] == args[0] and a["dedup_key"] == args[1]:
                    a["promoted"] = args[2]
        elif sql == runner._REEVAL_HECHA_SQL:
            self.reeval[args[0]] = json.loads(args[1])
        elif "INSERT INTO alert_resolutions" in sql or "auto_resolution_proposed" in sql:
            pass  # la resolución automática de una suprimida
        else:
            raise AssertionError(f"execute inesperado: {sql[:90]}")


def _alerta(nodo: str, score: float = 0.9) -> dict:
    return {
        "node_id": nodo, "score": score, "severity": "high", "title": f"Alerta {nodo}",
        "description": "", "mitre": [], "novel_edges": [{"src": nodo, "dst": "10.9.9.9"}],
    }


class _Ventana:
    window_start, window_end = T0, T1
    confirmed_pairs: set = set()


def _persistir(pg, *alertas):
    return asyncio.run(scoring.persist_alerts(pg, _Ventana(), list(alertas)))


def test_un_sujeto_en_el_alcance_no_llega_a_la_bandeja_y_uno_de_afuera_si():
    pg = Pg([{"id": 1, "status": "open", "cidrs": ["10.30.0.0/16"], "assets": []}])
    ids = _persistir(pg, _alerta("10.30.0.7"), _alerta("10.20.0.5"))
    assert [a["dedup_key"] for a in pg.bandeja()] == ["10.20.0.5"]
    assert [a["dedup_key"] for a in pg.retenidas()] == ["10.30.0.7"]
    assert ids == [pg.bandeja()[0]["id"]], "una retenida no se devuelve como alerta"
    assert [e["action"] for e in pg.audit] == ["alert.retained", "alert.created"]


def test_un_periodo_global_retiene_todo():
    pg = Pg([{"id": 1, "status": "open", "cidrs": [], "assets": []}])
    assert _persistir(pg, _alerta("10.20.0.5"), _alerta("usuario::jdoe")) == []
    assert len(pg.retenidas()) == 2 and pg.bandeja() == []


def test_un_periodo_cerrado_no_retiene():
    pg = Pg([{"id": 1, "status": "in_review", "cidrs": [], "assets": []}])
    _persistir(pg, _alerta("10.20.0.5"))
    assert len(pg.bandeja()) == 1 and pg.retenidas() == []


def test_una_retenida_por_activo_y_por_dia():
    pg = Pg([{"id": 1, "status": "open", "cidrs": [], "assets": ["10.20.0.5"]}])
    _persistir(pg, _alerta("10.20.0.5", 0.85))
    _persistir(pg, _alerta("10.20.0.5", 0.97))
    _persistir(pg, _alerta("10.20.0.5", 0.90))
    [r] = pg.retenidas()
    assert (r["occurrences"], r["score"]) == (3, 0.97)
    assert [e["action"] for e in pg.audit] == ["alert.retained"], "se audita al nacer"
    pg.hoy = "2026-10-23"
    _persistir(pg, _alerta("10.20.0.5", 0.81))
    assert len(pg.retenidas()) == 2


def test_el_dia_se_corta_en_la_zona_del_soc():
    assert "(now() AT TIME ZONE $14)::date" in scoring._RETENER_SQL
    assert "ON CONFLICT (observation_period_id, dedup_key, retained_day)" in scoring._RETENER_SQL


# Reevaluación al aprobar
class Neo4jVacio:
    def session(self):
        class S:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def run(self, *a, **k):
                return []

        return S()


def test_la_que_sigue_sobre_el_umbral_pasa_a_la_bandeja_y_la_que_no_queda_como_historico(
    monkeypatch,
):
    """A sigue con una conexión que el backbone aprobado no cubre; B quedó cubierta."""
    pg = Pg([{"id": 1, "status": "open", "cidrs": [], "assets": []}])
    _persistir(pg, _alerta("10.0.0.1"), _alerta("10.0.0.2"))
    pg.periodos[0]["status"] = "approved"
    assert len(pg.retenidas()) == 2

    actividad = [
        {"src": "10.0.0.1", "dst": "10.0.0.9", "rel": "CONECTO", "proto": "TCP",
         "count": 3, "bytes": 900},
        {"src": "10.0.0.2", "dst": "10.0.0.8", "rel": "CONECTO", "proto": "TCP",
         "count": 3, "bytes": 900},
    ]
    aprobado = {("10.0.0.2", "10.0.0.8")}

    def ventana(_neo, _ch, inicio, fin, bucket_seconds=None):
        assert (inicio, fin) == (T0, T1), "la última ventana guardada en la retenida"
        return build_window_graph(aprobado, actividad, {}, inicio, fin, 60)

    monkeypatch.setattr("services.inference.loader.load_window_ch", ventana)
    resultado = asyncio.run(runner.reevaluar_periodo(pg, 1, None, Neo4jVacio(), None))

    assert resultado["a_bandeja"] == 1 and resultado["historico"] == 1
    [nueva] = pg.bandeja()
    assert nueva["dedup_key"] == "10.0.0.1"
    por_nodo = {a["dedup_key"]: a for a in pg.retenidas()}
    assert por_nodo["10.0.0.1"]["promoted"] == nueva["id"]
    assert por_nodo["10.0.0.2"]["promoted"] is None
    assert pg.reeval[1]["alertas"] == [nueva["id"]]
    assert "backbone.period_reevaluated" in [e["action"] for e in pg.audit]


# Una retenida no se trabaja ni aparece en la bandeja, el SLA o los KPIs
def _reevaluar_10_0_0_2(monkeypatch, pg, estado=None):
    """Reevalúa la retenida de 10.0.0.2, sobre el umbral y sin ninguna novedad."""
    actividad = [{"src": "10.0.0.2", "dst": "10.0.0.8", "rel": "CONECTO", "proto": "TCP",
                  "count": 3, "bytes": 900}]
    monkeypatch.setattr(
        "services.inference.loader.load_window_ch",
        lambda _n, _c, inicio, fin: build_window_graph(
            {("10.0.0.2", "10.0.0.8")}, actividad, {}, inicio, fin, 60
        ),
    )
    monkeypatch.setattr(
        scoring, "score_window",
        lambda w, _m: [0.95 if n == "10.0.0.2" else 0.1 for n in w.node_ids],
    )
    monkeypatch.setattr(scoring.settings, "inference_min_nodes", 1)
    return asyncio.run(runner.reevaluar_periodo(pg, 1, None, Neo4jVacio(), None, estado))


def test_la_que_cierra_la_regla_de_supresion_no_cuenta_como_a_la_bandeja(monkeypatch):
    pg = Pg([{"id": 1, "status": "open", "cidrs": [], "assets": []}])
    _persistir(pg, _alerta("10.0.0.2"))
    pg.periodos[0]["status"] = "approved"
    pg.falsos_positivos = ["10.0.0.2"]

    resultado = _reevaluar_10_0_0_2(monkeypatch, pg)

    assert [a["status"] for a in pg.alerts.values()] == ["retained", "resolved"]
    assert (resultado["a_bandeja"], resultado["historico"]) == (0, 1)
    assert resultado["alertas"] == [] and pg.retenidas()[0]["promoted"] is None


def test_la_que_absorbe_un_incidente_fusionado_cuenta_como_a_la_bandeja(monkeypatch):
    """La principal del incidente lleva el `dedup_key` de otro activo."""
    pg = Pg([{"id": 1, "status": "open", "cidrs": [], "assets": []}])
    _persistir(pg, _alerta("10.0.0.2"))
    pg.periodos[0]["status"] = "approved"
    pg.alerts[50] = {"id": 50, "status": "open", "dedup_key": "10.0.0.7", "period": None,
                     "target_nodes": ["10.0.0.7", "10.0.0.2"]}
    pg.principal = {"id": 50, "score": 0.9, "severity": "high", "es_principal": True,
                    "auto_close_rule": None, "auto_resolution_proposed": False}

    async def _absorbida(_conn, _principal, _alerta, _ventana):
        return 2, 51

    monkeypatch.setattr(scoring, "_absorb_into_merged", _absorbida)
    resultado = _reevaluar_10_0_0_2(monkeypatch, pg)

    assert (resultado["a_bandeja"], resultado["historico"]) == (1, 0)
    assert pg.retenidas()[0]["promoted"] == 50


@pytest.mark.parametrize("sirve", [True, False])
def test_la_alerta_guarda_el_modelo_solo_si_puntuo_el(monkeypatch, sirve: bool):
    async def _promovido(_conn):
        return {"id": 7, "path": "models/checkpoints/a.pt"}

    monkeypatch.setattr("models.registry.get_promoted", _promovido)
    pg = Pg([{"id": 1, "status": "open", "cidrs": [], "assets": []}])
    _persistir(pg, _alerta("10.0.0.2"))
    pg.periodos[0]["status"] = "approved"
    estado = scoring.EstadoDelMotor(
        engine=scoring.ENGINE_STGCN if sirve else scoring.ENGINE_BASELINE, served=sirve,
        checkpoint="models/checkpoints/a.pt", reason=None, schema_version=None,
        schema_columns=None, window_schema_version="v", window_columns=1,
    )

    _reevaluar_10_0_0_2(monkeypatch, pg, estado)

    assert pg.bandeja()[0]["model_id"] == (7 if sirve else None)


def test_una_retenida_no_admite_veredicto():
    from fastapi import HTTPException
    from services.soc_api.routers import feedback

    with pytest.raises(HTTPException) as exc:
        feedback._exigir_no_fusionada({"status": "retained", "merged_into_id": None})
    assert exc.value.status_code == 409 and "retenida" in exc.value.detail
    feedback._exigir_no_fusionada({"status": "open", "merged_into_id": None})


def test_una_retenida_no_se_asigna_ni_cambia_de_estado():
    from fastapi import HTTPException
    from services.soc_api.routers import alerts

    with pytest.raises(HTTPException) as exc:
        alerts._rechazar_retenida("retained")
    assert exc.value.status_code == 409
    alerts._rechazar_retenida("open")


def test_las_superficies_que_leen_alerts_excluyen_la_retenida():
    from services.soc_api.routers import alerts, dashboard, statuses

    assert "a.status <> 'retained'" in alerts._WHERE
    assert "a.status <> 'retained'" in dashboard.EN_BANDEJA
    assert "a.status <> 'retained'" in dashboard._CLOSED
    assert "retained" in statuses._RESERVADOS
    # `_OPEN` cuenta no terminales: la retenida es terminal (migración 0026)
    assert "NOT IN (SELECT name FROM alert_statuses WHERE is_terminal)" in dashboard._OPEN


def test_el_xai_no_explica_retenidas():
    import inspect

    from services.xai_nlg import run

    assert "WHERE a.status <> 'retained'" in inspect.getsource(run)


def test_el_sla_solo_mira_abiertas_y_la_retenida_nace_sin_plazo():
    from services.maintenance import sla

    assert "a.status = 'open'" in sla._SIN_RESPUESTA
    assert "sla_deadline" not in scoring._RETENER_SQL


def test_la_migracion_hace_terminal_a_la_retenida():
    from pathlib import Path

    sql = (Path(__file__).resolve().parents[1]
           / "db/postgres/migrations/0026_periodo_de_observacion.sql").read_text(encoding="utf-8")
    assert "('retained', 'RETENIDA', 70, TRUE)" in sql
