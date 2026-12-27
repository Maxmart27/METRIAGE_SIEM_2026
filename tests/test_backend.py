"""Inferencia, NLG, listado y detalle de alertas, y dashboard del SOC.

1. Puros: novedad, NLG determinista, configuración y decodificación del stream.
2. Con torch (se saltan si no está): STGCN, grafo de ventana, selección y XAI.
3. Con dobles de asyncpg: la regla que cerró la alerta, expuesta en `/alerts` y
   `/dashboard/summary` y nombrada en el NLG.
4. El MTTR excluye los cierres automáticos: con doble y, `integration`, en PostgreSQL.
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from services.common.config import Settings, settings
from services.common.schemas import Event
from services.common.streams import decodificar_entradas
from services.inference.loader import (
    FEATURE_IDX,
    FEATURE_NAMES,
    build_node_index,
    classify_novelty,
)
from services.xai_nlg.nlg import render_explanation, top_features


# --- 1) Puros ---
def test_classify_novelty_no_dirigido() -> None:
    backbone = {("10.0.0.1", "10.0.0.2")}  # par no dirigido (ordenado)
    activity = [
        ("10.0.0.1", "10.0.0.2"),  # validado (mismo orden)
        ("10.0.0.2", "10.0.0.1"),  # validado (orden inverso → también cubierto)
        ("10.0.0.1", "10.0.0.9"),  # novedoso
    ]
    assert classify_novelty(backbone, activity) == [False, False, True]


def test_build_node_index() -> None:
    idx = build_node_index(["a", "b", "c"])
    assert idx == {"a": 0, "b": 1, "c": 2}


def test_config_duration_parsing() -> None:
    assert Settings._duration_to_seconds("5m") == 300
    assert Settings._duration_to_seconds("90s") == 90
    assert Settings._duration_to_seconds("2h") == 7200
    assert Settings._duration_to_seconds("1d") == 86400
    assert settings.inference_window_seconds == settings._duration_to_seconds(
        settings.inference_window
    )


def test_stream_decode_roundtrip() -> None:
    ev = Event(src_ip="1.1.1.1", dst_ip="2.2.2.2", proto="TCP")
    raw = ev.model_dump_json().encode("utf-8")
    entries = [(b"12-0", {b"data": raw})]
    out = decodificar_entradas(entries).validos
    assert len(out) == 1
    msg_id, decoded, _ = out[0]
    assert msg_id == "12-0"
    assert decoded.src_ip == "1.1.1.1"
    assert decoded.dst_ip == "2.2.2.2"


def test_nlg_determinista_movimiento_lateral() -> None:
    text = render_explanation(
        node_id="10.0.0.5",
        severity="high",
        score=0.91,
        method="gnnexplainer",
        feature_attribution={"novel_edges": 2.4, "out_flows": 0.2},
        attribution_method="integrated_gradients", logit=2.0, baseline_logit=-0.6,
        subgraph_edges=[{"src": "10.0.0.5", "dst": "10.0.0.9", "proto": "TCP", "novel": True}],
        top_peers=["10.0.0.9"],
    )
    assert "10.0.0.5" in text
    assert "movimiento lateral" in text
    assert "10.0.0.9" in text
    # determinismo: misma entrada → mismo texto
    text2 = render_explanation(
        node_id="10.0.0.5",
        severity="high",
        score=0.91,
        method="gnnexplainer",
        feature_attribution={"novel_edges": 2.4, "out_flows": 0.2},
        attribution_method="integrated_gradients", logit=2.0, baseline_logit=-0.6,
        subgraph_edges=[{"src": "10.0.0.5", "dst": "10.0.0.9", "proto": "TCP", "novel": True}],
        top_peers=["10.0.0.9"],
    )
    assert text == text2


def _nlg(node_id: str, aristas: list[dict], top_peers: list[str], **kw) -> str:
    return render_explanation(
        node_id=node_id, severity="high", score=0.97, method="gnnexplainer",
        subgraph_edges=aristas, top_peers=top_peers, **kw,
    )


def test_nlg_redacta_cada_pilar_con_su_lectura() -> None:
    """Cada clase de arista tiene su frase; sólo la de red habla de movimiento lateral."""
    casos = {
        "AUTENTICO_EN": ("usuario:demo:u.corp016", "host:demo:SRV-ERP-01",
                         "se autenticó en 1 host(s) donde nunca lo había hecho: SRV-ERP-01",
                         "uso indebido de una credencial"),
        "EJECUTO": ("host:demo:WS-CORP-017", "proceso:demo:mimikatz.exe",
                    "ejecutó 1 binario(s) que nunca había ejecutado: mimikatz.exe",
                    "herramientas no autorizadas"),
        "PIDIO": ("host:demo:WS-CORP-012", "url:demo:/admin/export",
                  "pidió 1 endpoint(s) que nunca había pedido: /admin/export",
                  "acceso indebido a una aplicación"),
        "CONSULTO": ("cuenta:demo:svc_bi", "objeto_db:demo:rrhh.salarios",
                     "consultó 1 objeto(s) de base de datos que nunca había consultado: "
                     "rrhh.salarios", "recolección de datos desde una base"),
    }
    for rel, (sujeto, objeto, frase, lectura) in casos.items():
        texto = _nlg(sujeto, [{"src": sujeto, "dst": objeto, "rel": rel, "novel": True}], [])
        assert frase in texto, (rel, texto)
        assert lectura in texto, (rel, texto)
        assert "movimiento lateral" not in texto, rel
        assert texto.startswith(f"El activo {sujeto.split(':', 2)[2]} generó"), rel


def test_nlg_solo_nombra_pares_novedosos_aunque_gnnexplainer_rankee_otros() -> None:
    """El ranking de GNNExplainer ordena los pares novedosos: no agrega los que ya están
    en el backbone."""
    sujeto = "host:demo:WS-CONTA-014"
    aristas = [
        {"src": sujeto, "dst": "host:demo:SRV-DC-01", "rel": "CONECTO", "proto": "TCP",
         "ports": [88], "novel": False},
        {"src": sujeto, "dst": "host:demo:WS-CORP-010", "rel": "CONECTO", "proto": "TCP",
         "ports": [445], "novel": True},
        {"src": sujeto, "dst": "host:demo:WS-CORP-011", "rel": "CONECTO", "proto": "TCP",
         "ports": [445], "novel": True},
    ]
    texto = _nlg(sujeto, aristas, ["host:demo:SRV-DC-01", "host:demo:WS-CORP-011"])
    assert "SRV-DC-01" not in texto
    assert ("abrió 2 conexión(es) de red nunca antes validada(s) (TCP · puerto 445) hacia: "
            "WS-CORP-011, WS-CORP-010") in texto
    assert "movimiento lateral" in texto


def test_nlg_cuenta_la_otra_clase_y_la_direccion() -> None:
    sujeto = "host:demo:WS-CORP-012"
    aristas = [
        *({"src": sujeto, "dst": f"url:demo:/admin/{x}", "rel": "PIDIO", "novel": True}
          for x in "abcdefg"),
        {"src": "usuario:demo:u.soporte", "dst": sujeto, "rel": "AUTENTICO_EN", "novel": True},
    ]
    texto = _nlg(sujeto, aristas, [])
    assert "pidió 7 endpoint(s) que nunca había pedido: /admin/a, /admin/b" in texto
    assert "y 2 más" in texto
    assert ("Además, recibió 1 autenticación(es) de cuentas que nunca habían entrado en él: "
            "u.soporte.") in texto


def test_nlg_cita_el_dueno_del_activo() -> None:
    texto = _nlg("host:demo:WS-CONTA-014", [], [],
                 asset_ctx={"role": "Workstation", "criticality": "alta", "owner": "Contaduría"})
    assert "Contexto empresarial — rol del activo: Workstation; criticidad: alta; " \
           "dueño: Contaduría." in texto


def test_top_features_orden() -> None:
    tops = top_features({"a": 0.1, "b": 0.9, "c": 0.5}, k=2)
    assert [name for name, _ in tops] == ["b", "c"]


# --- 2) Torch (STGCN / grafo de ventana / scoring / XAI) ---
def _window_fixture():
    import torch
    from services.inference.loader import WindowGraph

    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(minutes=5)
    return WindowGraph(
        node_ids=["a", "b"],
        adjacency=torch.tensor([[0.0, 1.0], [1.0, 0.0]]),
        features=torch.zeros((1, 2, len(FEATURE_NAMES))),
        feature_names=FEATURE_NAMES,
        edges=[{"src": "a", "dst": "b", "proto": "TCP", "bytes": 10, "novel": True}],
        window_start=start,
        window_end=end,
        bucket_seconds=60,
        node_index={"a": 0, "b": 1},
    )


def test_stgcn_forward_shape() -> None:
    torch = pytest.importorskip("torch")
    from models.stgcn import STGCN, normalize_adjacency

    model = STGCN(in_features=len(FEATURE_NAMES), hidden=8)
    x = torch.randn(3, 4, len(FEATURE_NAMES))
    a = torch.ones(4, 4)
    scores = model.anomaly_score(x, normalize_adjacency(a))
    assert scores.shape == (4,)
    assert bool((scores >= 0).all()) and bool((scores <= 1).all())


def test_build_window_graph_novedad() -> None:
    pytest.importorskip("torch")
    from services.inference.loader import build_window_graph

    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(minutes=5)
    backbone = {("10.0.0.1", "10.0.0.2")}
    activity = [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 3, "bytes": 100},
        {"src": "10.0.0.1", "dst": "10.0.0.9", "proto": "TCP", "count": 1, "bytes": 50},
    ]
    feats = {
        ("10.0.0.1", 0): {
            "out_flows": 4.0, "in_flows": 0.0, "out_bytes": 150.0,
            "in_bytes": 0.0, "distinct_peers": 2.0,
        }
    }
    wg = build_window_graph(backbone, activity, feats, start, end, 60)
    assert set(wg.node_ids) == {"10.0.0.1", "10.0.0.2", "10.0.0.9"}
    # el par novedoso (…1,…9) deja señal de novedad en ambos extremos
    idx9 = wg.node_index["10.0.0.9"]
    assert float(wg.features[:, idx9, FEATURE_IDX["novel_edges"]].max()) > 0
    # la adyacencia es simétrica e incluye la arista validada del backbone
    i1, i2 = wg.node_index["10.0.0.1"], wg.node_index["10.0.0.2"]
    assert float(wg.adjacency[i1, i2]) == 1.0
    assert float(wg.adjacency[i2, i1]) == 1.0


def test_select_alerts_por_umbral() -> None:
    torch = pytest.importorskip("torch")
    from services.inference.scoring import select_alerts

    wg = _window_fixture()
    scores = torch.tensor([0.9, 0.1])
    alerts = select_alerts(wg, scores, threshold=0.8)
    assert len(alerts) == 1
    assert alerts[0]["node_id"] == "a"
    assert alerts[0]["severity"] in ("medium", "high", "critical")
    assert alerts[0]["novel_edges"][0]["dst"] == "b"


def test_heuristic_scores_favorece_novedad() -> None:
    pytest.importorskip("torch")
    from services.inference.scoring import _heuristic_scores

    wg = _window_fixture()
    # nodo 'a' con novedad alta vs 'b' sin novedad
    wg.features[:, 0, FEATURE_IDX["novel_edges"]] = 3.0
    wg.features[:, 1, FEATURE_IDX["validated_frac"]] = 1.0
    scores = _heuristic_scores(wg)
    assert float(scores[0]) > float(scores[1])


def test_explain_heuristico_cold_start() -> None:
    pytest.importorskip("torch")
    from services.xai_nlg.explain import explain_alert

    wg = _window_fixture()
    wg.features[:, 0, FEATURE_IDX["novel_edges"]] = 2.0
    expl = explain_alert(wg, "a", model=None)
    assert expl.method == "cold-start-heuristic"
    assert "b" in expl.top_peers
    assert set(expl.mask_importance) == set(FEATURE_NAMES)


# --- 3) Vocabulario de automatización: la regla, expuesta ---
# La plataforma cierra (o propone cerrar) sólo bajo una de dos reglas deterministas,
# y la API, la pantalla y el NLG dicen cuál.
_RAIZ = Path(__file__).resolve().parents[1]
_AHORA = datetime(2026, 9, 30, 12, 0, tzinfo=UTC)


#: Columnas de SLA y escalación de `alerts._SELECT` de una alerta sin escalar.
SIN_ESCALAR = {
    "sla_deadline": None, "sla_breached": False, "escalated_at": None, "escalated_by": None,
    "escalated_to": None, "escalation_reason": None,
    "escalated_by_name": None, "escalated_by_initials": None,
    "escalated_to_name": None, "escalated_to_initials": None,
    # fusión: ni absorbida ni principal
    "merged_into_id": None, "merged_at": None, "merged_count": 0,
}


def _fila_alerta(**over) -> dict:
    """Fila con las columnas de `alerts._SELECT`, como la devuelve asyncpg."""
    fila = {
        "id": 7, "created_at": _AHORA, "window_start": _AHORA - timedelta(minutes=5),
        "window_end": _AHORA, "score": 0.93, "severity": "high", "status": "resolved",
        "title": "Actividad anómala", "description": "", "environment": "corp",
        "mitre": "[]", "target_nodes": '["10.20.0.30"]', "target_edges": "[]",
        "assigned_to": None, "auto_resolution_proposed": True,
        "auto_close_rule": "feedback_fp_sin_novedad",
        "suppressed": True, "suppressed_reason": "Cerrada por regla determinista de supresión",
        "severity_reason": None, "prior_alert_id": 3, "occurrences": 1,
        "last_seen_at": _AHORA, "analyst_name": None, "analyst_initials": None, "team": None,
        **SIN_ESCALAR,
    }
    fila.update(over)
    return fila


class _PgAlertas:
    """Conexión asyncpg mínima para el listado y el detalle de `/alerts`."""

    def __init__(
        self, fila: dict, resolucion: dict | None = None, explicacion: dict | None = None
    ) -> None:
        self.fila, self.resolucion, self.explicacion = fila, resolucion, explicacion

    async def fetchrow(self, sql: str, *args):
        if "FROM explanations" in sql:
            return self.explicacion
        if "FROM alert_resolutions" in sql:
            return self.resolucion
        return self.fila

    async def fetch(self, sql: str, *args):
        # correlacionadas y propuestas pendientes: ninguna
        return [] if "id <> $1" in sql or "verdict_proposals" in sql else [self.fila]

    async def fetchval(self, sql: str, *args):
        return 1  # total del listado


def test_listado_expone_la_regla_que_cerro_la_alerta() -> None:
    from services.soc_api.routers import alerts as alerts_router

    pg = _PgAlertas(_fila_alerta())
    out = asyncio.run(alerts_router.list_alerts(
        status=None, severity=None, team=None, q=None, analyst=None,
        include_suppressed=True, limit=50, offset=0, conn=pg, _u=None,
    ))
    assert out["items"][0]["auto_close_rule"] == "feedback_fp_sin_novedad"


def test_detalle_expone_la_regla_de_severidad_y_la_alerta_sigue_abierta() -> None:
    from services.soc_api.routers import alerts as alerts_router

    fila = _fila_alerta(
        severity="low", status="open", suppressed=False, suppressed_reason=None,
        prior_alert_id=None, auto_close_rule="severidad_auto_resuelta",
    )
    resolucion = {
        "verdict": "inconclusive", "notes": "Cierre propuesto por regla",
        "graduated_edges": "[]", "confirmed_edges": "[]", "resolved_at": _AHORA,
        "analyst_id": None,
        "auto": True, "reviewed": False,
    }
    out = asyncio.run(alerts_router.get_alert(7, conn=_PgAlertas(fila, resolucion), _u=None))

    assert out["auto_close_rule"] == "severidad_auto_resuelta"
    assert out["status"] == "open"
    assert out["resolution"]["auto"] is True and out["resolution"]["reviewed"] is False


def test_detalle_sin_regla_expone_none() -> None:
    from services.soc_api.routers import alerts as alerts_router

    fila = _fila_alerta(
        status="open", suppressed=False, suppressed_reason=None, prior_alert_id=None,
        auto_resolution_proposed=False, auto_close_rule=None,
    )
    out = asyncio.run(alerts_router.get_alert(7, conn=_PgAlertas(fila), _u=None))
    assert out["auto_close_rule"] is None


def test_detalle_expone_los_dos_bloques_del_xai() -> None:
    """ADR-15: la máscara sin signo y la atribución firmada, por separado."""
    from services.soc_api.routers import alerts as alerts_router

    fila = _fila_alerta(status="open", suppressed=False, suppressed_reason=None)
    explicacion = {
        "nlg_text": "texto", "generated_at": _AHORA,
        "features": '{"novel_edges": 0.97}',
        "subgraph": '{"method": "gnnexplainer", "edges": [], "top_peers": []}',
        "method": "integrated_gradients",
        "params": '{"steps": 50, "logit": 2.1, "baseline_logit": -1.4, "target_share": 1.0}',
        "model_version": "t23b-s9",
        "feature_attribution": '{"novel_edges": 2.8, "validated_frac": 0.7}',
    }
    out = asyncio.run(
        alerts_router.get_alert(7, conn=_PgAlertas(fila, explicacion=explicacion), _u=None)
    )

    expl = out["explanation"]
    assert expl["features"] == {"novel_edges": 0.97}
    assert expl["feature_attribution"] == {"novel_edges": 2.8, "validated_frac": 0.7}
    assert (expl["method"], expl["model_version"]) == ("integrated_gradients", "t23b-s9")
    assert expl["params"]["logit"] - expl["params"]["baseline_logit"] == pytest.approx(3.5)


class _PgDashboard:
    """Conexión asyncpg mínima para `/dashboard/summary`; captura los argumentos."""

    def __init__(
        self, cerradas: int, por_regla: int, pendientes: int, mttr: dict | None = None
    ) -> None:
        self.cerradas, self.por_regla, self.pendientes = cerradas, por_regla, pendientes
        self.mttr = mttr or {"alertas": 0, "minutos": 0}
        self.args: dict[str, tuple] = {}
        self.sql_mttr = ""

    async def fetchrow(self, sql: str, *args):
        self.sql_mttr = " ".join(sql.split())
        return self.mttr

    async def fetchval(self, sql: str, *args):
        s = " ".join(sql.split())
        if "auto_close_rule = ANY" in s:
            self.args["cerradas_por_regla"] = args
            return self.por_regla
        if "auto_close_rule = $1" in s:
            self.args["pendientes"] = args
            return self.pendientes
        if s.startswith("SELECT count(*) FROM alerts a WHERE a.status IN"):
            return self.cerradas
        return 0


def test_dashboard_cuenta_solo_los_cierres_de_la_regla_de_supresion() -> None:
    from services.soc_api.routers import dashboard

    pg = _PgDashboard(cerradas=8, por_regla=3, pendientes=2)
    out = asyncio.run(dashboard.summary(conn=pg, _u=None))

    assert "ai_resolved_pct" not in out, "el KPI «Resueltos por IA» no vuelve"
    assert out["rule_closed_pct"] == 37.5
    assert (out["rule_closed"], out["closed_total"]) == (3, 8)
    assert out["rule_proposals_pending"] == 2
    # sólo la regla que cierra entra al numerador; la de severidad, sólo a pendientes
    assert pg.args["cerradas_por_regla"] == (["feedback_fp_sin_novedad"],)
    assert pg.args["pendientes"] == ("severidad_auto_resuelta",)


def test_dashboard_sin_alertas_cerradas_no_divide_por_cero() -> None:
    from services.soc_api.routers import dashboard

    out = asyncio.run(dashboard.summary(conn=_PgDashboard(0, 0, 0), _u=None))
    assert out["rule_closed_pct"] == 0.0
    assert (out["mttr_min"], out["mttr_alerts"]) == (0.0, 0)


def test_mttr_sale_del_primer_veredicto_humano_vigente() -> None:
    """El SQL filtra los veredictos humanos vigentes; los números los comprueba
    `test_mttr_contra_postgres_real`."""
    from decimal import Decimal

    from services.soc_api.routers import dashboard

    pg = _PgDashboard(8, 3, 2, mttr={"alertas": 2, "minutos": Decimal("60.04")})
    out = asyncio.run(dashboard.summary(conn=pg, _u=None))

    assert (out["mttr_min"], out["mttr_alerts"]) == (60.0, 2)
    # sólo veredictos humanos vigentes, una fila por alerta
    assert "WHERE NOT auto AND reverted_at IS NULL" in pg.sql_mttr
    assert "min(resolved_at)" in pg.sql_mttr and "GROUP BY alert_id" in pg.sql_mttr


def test_nlg_nombra_la_regla_en_vez_de_la_plataforma() -> None:
    base = dict(
        node_id="10.0.0.5", score=0.91, method="gnnexplainer",
        feature_attribution={"novel_edges": 0.8}, attribution_method="integrated_gradients",
        subgraph_edges=[], top_peers=[],
    )
    cerrada = render_explanation(
        severity="high", suppressed_reason="Cerrada por regla determinista de supresión.",
        auto_close_rule="feedback_fp_sin_novedad", **base,
    )
    assert "feedback_fp_sin_novedad" in cerrada
    assert "plataforma resolvió" not in cerrada

    propuesta = render_explanation(
        severity="low", auto_close_rule="severidad_auto_resuelta", **base
    )
    assert "severidad_auto_resuelta" in propuesta
    assert "no cierra la alerta" in propuesta, "la regla de severidad propone, no cierra"

    sin_regla = render_explanation(severity="high", **base)
    assert "feedback_fp_sin_novedad" not in sin_regla
    assert "severidad_auto_resuelta" not in sin_regla


def test_las_dos_reglas_coinciden_en_backend_frontend_y_migracion() -> None:
    """El módulo común, el CHECK de 0011 y el frontend (tipo + etiquetas) tienen que
    enumerar las mismas reglas: si no, alguna pantalla mostraría una sin nombre."""
    from services.common.auto_close import AUTO_CLOSE_RULES

    etiquetas = (_RAIZ / "frontend/src/lib/autoClose.ts").read_text(encoding="utf-8")
    claves_ts = set(re.findall(r"^  (\w+): \{", etiquetas.split("AUTO_CLOSE_RULES", 1)[1], re.M))

    tipos = (_RAIZ / "frontend/src/api/types.ts").read_text(encoding="utf-8")
    union = re.search(r"export type AutoCloseRule = ([^;]+);", tipos)
    assert union is not None
    claves_tipo = set(re.findall(r'"(\w+)"', union.group(1)))

    sql = (_RAIZ / "db/postgres/migrations/0011_auto_close_rule.sql").read_text(encoding="utf-8")
    check = re.search(r"auto_close_rule IN \(([^)]*)\)", sql)
    assert check is not None
    claves_sql = set(re.findall(r"'(\w+)'", check.group(1)))

    assert claves_ts == claves_tipo == claves_sql == set(AUTO_CLOSE_RULES)


# --- 4) MTTR sin los cierres automáticos, contra PostgreSQL real ---
@pytest.mark.integration
def test_mttr_contra_postgres_real() -> None:
    asyncio.run(_mttr_real())


async def _mttr_real() -> None:
    from services.common.clients import connect_postgres
    from services.soc_api.routers import dashboard

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    # El MTTR promedia toda la tabla: se mide con la tabla vacía. El DELETE vive en la
    # transacción que siempre se revierte, y REPEATABLE READ deja afuera las alertas que
    # la inferencia persista en paralelo.
    tx = conn.transaction(isolation="repeatable_read")
    await tx.start()
    try:
        await conn.execute("DELETE FROM alerts")  # cascada a alert_resolutions
        analista = await conn.fetchval("SELECT id FROM users WHERE username = 'mtorres'")
        t0 = datetime.now(UTC) - timedelta(hours=12)

        async def alerta(clave: str, status: str, regla: str | None = None) -> int:
            return await conn.fetchval(
                """
                INSERT INTO alerts (created_at, window_start, window_end, score, severity,
                    status, title, auto_close_rule, dedup_key)
                VALUES ($1::timestamptz, $1::timestamptz - interval '5 minutes', $1::timestamptz,
                        0.9, 'high', $2, 'T-33', $3, $4)
                RETURNING id
                """,
                t0, status, regla, f"t33-{clave}",
            )

        async def resolucion(
            aid: int, minutos: int, *, auto: bool, verdict: str = "false_positive",
            revertida: bool = False,
        ) -> None:
            en = t0 + timedelta(minutes=minutos)
            await conn.execute(
                """
                INSERT INTO alert_resolutions (alert_id, analyst_id, verdict, notes, auto,
                    reviewed, resolved_at, reverted_at, reverted_by, revert_reason)
                VALUES ($1, $2, $3::alert_verdict, 'T-33', $4, NOT $4, $5, $6, $7, $8)
                """,
                aid, None if auto else analista, verdict, auto, en,
                en + timedelta(minutes=1) if revertida else None,
                analista if revertida else None,
                "veredicto equivocado" if revertida else None,
            )

        # cerrada por la regla determinista de supresión: la fila automática nace a +0
        cerrada = await alerta("regla", "resolved", "feedback_fp_sin_novedad")
        await resolucion(cerrada, 0, auto=True)
        # propuesta de la regla de severidad (+0) que el analista revisa a +30
        propuesta = await alerta("propuesta", "resolved", "severidad_auto_resuelta")
        await resolucion(propuesta, 0, auto=True, verdict="inconclusive")
        await resolucion(propuesta, 30, auto=False)
        # veredicto humano a +90; de los de una misma alerta cuenta el primero
        humana = await alerta("humano", "resolved")
        await resolucion(humana, 90, auto=False, verdict="true_positive")
        await resolucion(humana, 400, auto=False, verdict="true_positive")
        # su único veredicto se revirtió y la alerta volvió a la bandeja
        revertida = await alerta("revertida", "open")
        await resolucion(revertida, 5, auto=False, revertida=True)

        out = await dashboard.summary(conn=conn, _u=None)
        # (30 + 90) / 2: la automática, la segunda resolución y la revertida no cuentan
        assert out["mttr_min"] == 60.0
        assert out["mttr_alerts"] == 2
    finally:
        await tx.rollback()
        await conn.close()
