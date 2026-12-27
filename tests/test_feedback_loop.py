"""Bucle de feedback: qué le hace el veredicto del analista a las alertas siguientes
(`scoring.apply_feedback_policy`).

- Falso positivo: la alerta se suprime mientras el activo no establezca una conexión
  estructuralmente nueva.
- Amenaza confirmada: las alertas del activo confirmado suben un escalón de severidad, no
  las de sus víctimas.

Cubre también la severidad base, score × criticidad (`assign_severity`), y la regla de
cierre automático. Puros: sin bases ni red.
"""

from __future__ import annotations

import pytest
from services.common.auto_close import (
    AUTO_CLOSE_RULES,
    CLOSING_RULES,
    FEEDBACK_FP_SIN_NOVEDAD,
    SEVERIDAD_AUTO_RESUELTA,
    auto_close_rule,
)
from services.inference.scoring import (
    _SEVERITY_ORDER,
    _escalate,
    _severity,
    apply_feedback_policy,
    assign_severity,
    normalizar_criticidad,
)


def _alerta(node: str, severity: str = "high", novel: list[dict] | None = None, **kw) -> dict:
    """Alerta con la forma que produce `select_alerts`."""
    return {
        "node_id": node,
        "score": 0.9,
        "severity": severity,
        "title": f"Actividad anómala en {node}",
        "description": "",
        "mitre": [],
        "novel_edges": novel if novel is not None else [],
        "peers": kw.get("peers", []),
    }


_ARISTA = [{"src": "10.20.0.30", "dst": "10.20.1.11", "proto": "TCP", "bytes": 1}]


# --- Escalada de severidad ---
def test_escalate_sube_un_escalon() -> None:
    assert _escalate("low") == "medium"
    assert _escalate("medium") == "high"
    assert _escalate("high") == "critical"


def test_escalate_respeta_el_techo() -> None:
    assert _escalate("critical") == "critical"
    assert _SEVERITY_ORDER[-1] == "critical"


def test_escalate_ignora_severidades_desconocidas() -> None:
    assert _escalate("informational") == "informational"


# --- Severidad base: score (en logit) × criticidad del activo ---
def test_sin_criticidad_se_usa_la_fila_media() -> None:
    assert _severity(0.81) == "medium"      # moderada (logit < 4)
    assert _severity(0.985) == "high"       # fuerte (4 ≤ logit < 6)
    assert _severity(0.999) == "critical"   # extrema (logit ≥ 6)


def test_la_matriz_cruza_score_y_criticidad() -> None:
    assert _severity(0.85, "baja") == "low"
    assert _severity(0.85, "alta") == "high"
    assert _severity(0.985, "baja") == "medium"
    assert _severity(0.985, "alta") == "critical"
    assert _severity(0.999, "baja") == "high"


def test_cortes_en_logit() -> None:
    """4,0 y 6,0 de logit son score ≈ 0,9820 y ≈ 0,9975."""
    assert _severity(0.9819) == "medium" and _severity(0.9821) == "high"
    assert _severity(0.9974) == "high" and _severity(0.9976) == "critical"


def test_monotona_en_el_score_para_una_criticidad_fija() -> None:
    """A igual criticidad, más score nunca da menos severidad."""
    scores = [0.80, 0.85, 0.95, 0.98, 0.982, 0.99, 0.9975, 0.999, 0.99999]
    for crit in ("baja", "media", "alta", None):
        rangos = [_SEVERITY_ORDER.index(_severity(s, crit)) for s in scores]
        assert rangos == sorted(rangos), crit


def test_las_alertas_medidas_de_la_demo_ya_no_saturan() -> None:
    """Scores medidos en la demo, con la criticidad que siembra: ninguna llega a
    `critical`, así que la escalada tiene margen para subir."""
    medidas = [
        (0.9669, "media"),   # backup
        (0.9851, "media"),   # puesto comprometido
        (0.9851, "media"),
        (0.9993, "baja"),    # cliente P4
        (0.9876, "baja"),    # host P2
        (0.9641, "media"),   # u.soporte
        (0.9984, "baja"),
        (0.9971, "baja"),
    ]
    severidades = [_severity(s, c) for s, c in medidas]
    assert severidades.count("critical") == 0
    assert set(severidades) == {"medium", "high"}


def test_normalizar_criticidad() -> None:
    assert normalizar_criticidad("Alta") == "alta"
    assert normalizar_criticidad(" crítica ") == "alta"
    assert normalizar_criticidad("HIGH") == "alta"
    assert normalizar_criticidad("medium") == "media"
    assert normalizar_criticidad("baja") == "baja"
    for raro in ("tier-1", "", None, 3):
        assert normalizar_criticidad(raro) is None


def test_assign_severity_la_ficha_pisa_al_grafo() -> None:
    alertas = [
        {"node_id": "a", "score": 0.985},
        {"node_id": "b", "score": 0.985},
        {"node_id": "c", "score": 0.985},
        {"node_id": "d", "score": 0.985},
    ]
    grafo = {"a": "baja", "b": "baja", "c": "alta"}
    ficha = {"a": "alta", "c": "tier-1"}
    assign_severity(alertas, grafo=grafo, ficha=ficha)

    a, b, c, d = alertas
    assert (a["criticality"], a["severity"]) == ("alta", "critical")   # ficha
    assert (b["criticality"], b["severity"]) == ("baja", "medium")     # grafo
    assert (c["criticality"], c["severity"]) == ("alta", "critical")   # ficha ilegible → grafo
    assert (d["criticality"], d["severity"]) == (None, "high")         # por defecto: media


def test_la_escalada_sube_sobre_la_severidad_base() -> None:
    """Con una base que no satura, la escalada se ve: `high → critical`."""
    alerta = {**_alerta("10.20.1.14"), "score": 0.985}
    [a] = assign_severity([alerta], grafo={"10.20.1.14": "media"})
    [a] = apply_feedback_policy([a], {"10.20.1.14": {"true_positive": 559}}, set())

    assert a["severity"] == "critical"
    assert a["severity_reason"].startswith("Severidad elevada de high a critical")


# --- Sin historial → la política no toca nada ---
def test_sin_feedback_previo_no_cambia_nada() -> None:
    [a] = apply_feedback_policy([_alerta("10.20.1.14", "high")], {}, set())
    assert a["severity"] == "high"
    assert a["suppressed"] is False
    assert a["severity_reason"] is None
    assert a["prior_alert_id"] is None


# --- Falso positivo previo → supresión ---
def test_fp_previo_sin_novedad_suprime() -> None:
    """Las aristas ya graduaron al backbone: no queda novedad."""
    prior = {"10.20.0.30": {"false_positive": 41}}
    [a] = apply_feedback_policy([_alerta("10.20.0.30", novel=[])], prior, set())

    assert a["suppressed"] is True
    assert a["prior_alert_id"] == 41
    assert "INC-41" in a["suppressed_reason"]
    assert a["severity"] == "high"  # la severidad no se toca: sólo no llega a la bandeja


def test_fp_previo_con_novedad_nueva_vuelve_a_alertar() -> None:
    """La supresión no silencia al activo: un peer nuevo la reactiva."""
    prior = {"10.20.0.30": {"false_positive": 41}}
    [a] = apply_feedback_policy([_alerta("10.20.0.30", novel=_ARISTA)], prior, set())

    assert a["suppressed"] is False
    assert a["suppressed_reason"] is None


# --- Amenaza confirmada → escalada ---
def test_tp_previo_escala_la_severidad() -> None:
    """El activo ya fue confirmado como amenaza."""
    prior = {"10.20.1.14": {"true_positive": 42}}
    [a] = apply_feedback_policy([_alerta("10.20.1.14", "high")], prior, set())

    assert a["severity"] == "critical"
    assert a["suppressed"] is False
    assert a["prior_alert_id"] == 42
    assert "INC-42" in a["severity_reason"]


def test_la_victima_de_un_par_confirmado_no_escala() -> None:
    """`[:CONFIRMADO_MALICIOSO]` marca todas las aristas de la alerta del atacante; el
    destino del barrido no hereda la escalada."""
    alerta = _alerta("10.20.1.11", "medium", peers=["10.20.1.14", "10.20.0.10"])
    confirmed = {("10.20.1.11", "10.20.1.14")}
    [a] = apply_feedback_policy([alerta], {}, confirmed)

    assert a["severity"] == "medium"
    assert a["severity_reason"] is None
    assert a["prior_alert_id"] is None


def test_la_victima_con_fp_propio_se_suprime_aunque_comparta_un_par_confirmado() -> None:
    """Un TP sobre otro activo confirmó el par y un FP sobre éste lo graduó: gana el
    veredicto sobre el propio activo."""
    alerta = _alerta("usuario:demo:u.soporte", novel=[], peers=["10.20.1.12"])
    prior = {"usuario:demo:u.soporte": {"false_positive": 563}}
    [a] = apply_feedback_policy([alerta], prior, {("10.20.1.12", "usuario:demo:u.soporte")})

    assert a["suppressed"] is True
    assert a["prior_alert_id"] == 563
    assert a["severity_reason"] is None


def test_el_origen_cita_sus_pares_confirmados_en_el_motivo() -> None:
    """Los pares confirmados no disparan la escalada, pero informan. El par es no dirigido,
    como en `loader.classify_novelty`."""
    alerta = _alerta("10.20.1.14", "medium", peers=["10.20.1.11", "10.20.0.10"])
    prior = {"10.20.1.14": {"true_positive": 42}}
    [a] = apply_feedback_policy([alerta], prior, {("10.20.1.11", "10.20.1.14")})

    assert a["severity"] == "high"
    assert "INC-42" in a["severity_reason"]
    assert "10.20.1.11" in a["severity_reason"]
    assert "10.20.0.10" not in a["severity_reason"]


# --- Precedencia: un activo comprometido nunca se suprime ---
def test_tp_gana_sobre_fp_en_el_mismo_activo() -> None:
    prior = {"10.20.1.14": {"false_positive": 41, "true_positive": 42}}
    [a] = apply_feedback_policy([_alerta("10.20.1.14", "medium", novel=[])], prior, set())

    assert a["suppressed"] is False, "un activo confirmado como amenaza no se silencia"
    assert a["severity"] == "high"
    assert a["prior_alert_id"] == 42


# --- Qué regla determinista cierra (o propone cerrar) la alerta ---
# `auto_close_rule` recibe la alerta ya pasada por `apply_feedback_policy`, igual que en
# `persist_alerts`.
_AUTO_SEVS = {"low"}  # el default de `soc_settings.auto_resolve_severities`


def test_fp_previo_sin_novedad_es_la_regla_de_supresion() -> None:
    prior = {"10.20.0.30": {"false_positive": 41}}
    [a] = apply_feedback_policy([_alerta("10.20.0.30", novel=[])], prior, set())

    assert auto_close_rule(a, _AUTO_SEVS) == FEEDBACK_FP_SIN_NOVEDAD
    # el motivo que ven la pantalla y el NLG nombra la regla, no un «feedback» genérico
    assert FEEDBACK_FP_SIN_NOVEDAD in a["suppressed_reason"]


def test_severidad_configurada_es_la_regla_de_severidad() -> None:
    [a] = apply_feedback_policy([_alerta("10.20.1.14", "low")], {}, set())
    assert auto_close_rule(a, _AUTO_SEVS) == SEVERIDAD_AUTO_RESUELTA


def test_la_regla_de_supresion_gana_sobre_la_de_severidad() -> None:
    """Misma precedencia que las ramas `if`/`elif` de `persist_alerts`."""
    prior = {"10.20.0.30": {"false_positive": 41}}
    [a] = apply_feedback_policy([_alerta("10.20.0.30", "low", novel=[])], prior, set())
    assert auto_close_rule(a, _AUTO_SEVS) == FEEDBACK_FP_SIN_NOVEDAD


def test_fp_previo_con_novedad_no_activa_ninguna_regla() -> None:
    """Un peer nuevo reactiva la alerta: ninguna regla la cierra."""
    prior = {"10.20.0.30": {"false_positive": 41}}
    [a] = apply_feedback_policy([_alerta("10.20.0.30", novel=_ARISTA)], prior, set())
    assert auto_close_rule(a, _AUTO_SEVS) is None


def test_la_escalada_saca_a_la_alerta_de_la_regla_de_severidad() -> None:
    """Una amenaza confirmada sube de `low` a `medium`: ya no se propone cerrarla."""
    prior = {"10.20.1.14": {"true_positive": 42}}
    [a] = apply_feedback_policy([_alerta("10.20.1.14", "low")], prior, set())

    assert a["severity"] == "medium"
    assert auto_close_rule(a, _AUTO_SEVS) is None


def test_sin_severidades_configuradas_no_se_propone_nada() -> None:
    [a] = apply_feedback_policy([_alerta("10.20.1.14", "low")], {}, set())
    assert auto_close_rule(a, set()) is None


def test_solo_la_regla_de_supresion_cierra() -> None:
    """La de severidad propone y deja la alerta abierta."""
    assert set(AUTO_CLOSE_RULES) == {FEEDBACK_FP_SIN_NOVEDAD, SEVERIDAD_AUTO_RESUELTA}
    assert {FEEDBACK_FP_SIN_NOVEDAD} == CLOSING_RULES


# --- `confirmed_pairs` en el loader ---
def test_build_window_graph_sin_confirmed_pairs() -> None:
    """`confirmed_pairs` es opcional y no cambia la dimensión de features."""
    pytest.importorskip("torch")
    from datetime import UTC, datetime, timedelta

    from services.inference.loader import FEATURE_NAMES, build_window_graph

    end = datetime.now(UTC)
    start = end - timedelta(minutes=5)
    activity = [{"src": "a", "dst": "b", "proto": "TCP", "count": 3, "bytes": 100}]

    g = build_window_graph(set(), activity, {}, start, end, 60)

    # el largo es del contrato del loader: `confirmed_pairs` no lo mueve
    assert g.features.shape[2] == len(FEATURE_NAMES)
    assert g.confirmed_pairs == set()
    assert g.edges[0]["confirmed"] is False


def test_build_window_graph_marca_aristas_confirmadas() -> None:
    pytest.importorskip("torch")
    from datetime import UTC, datetime, timedelta

    from services.inference.loader import FEATURE_NAMES, build_window_graph

    end = datetime.now(UTC)
    start = end - timedelta(minutes=5)
    activity = [
        {"src": "b", "dst": "a", "proto": "TCP", "count": 3, "bytes": 100},  # orden inverso
        {"src": "a", "dst": "c", "proto": "TCP", "count": 1, "bytes": 10},
    ]

    g = build_window_graph(set(), activity, {}, start, end, 60, {("a", "b")})

    assert [e["confirmed"] for e in g.edges] == [True, False]
    # el flag no altera X: el checkpoint entrenado sigue sirviendo
    assert g.features.shape[2] == len(FEATURE_NAMES)
