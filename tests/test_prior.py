"""Opción `prior="heuristico"` del STGCN: corrección aprendida sobre la heurística de arranque
en frío.

El modelo entregado no la usa (se evaluó y no se adoptó), pero sigue en el código y viaja en
el checkpoint. Sin entrenar, el modelo es exactamente el prior, y el prior fija los signos de
la novedad (ADR-2) y de lo validado (ADR-4).
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from models.stgcn import (  # noqa: E402
    PRIOR_COLUMNAS,
    STGCN,
    prepare_adjacency,
    prepare_input,
    prior_logit,
)
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    LEGACY_FEATURE_NAMES,
    build_window_graph,
    feature_index,
)

NODO = "10.0.0.1"


def _modelo(prior: str | None = "heuristico", seed: int = 3) -> STGCN:
    torch.manual_seed(seed)
    model = STGCN(
        in_features=len(FEATURE_NAMES), hidden=8, self_weight=True, prior=prior,
        relations=None,
    )
    model.eval()
    return model


def _ventana():
    """`NODO` abre tres conexiones nunca vistas; el resto de la red, validada."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    backbone = {("10.0.0.1", "10.0.0.2"), ("10.0.0.2", "10.0.0.3"), ("10.0.0.3", "10.0.0.4")}
    activity = [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 2, "bytes": 100},
        {"src": "10.0.0.2", "dst": "10.0.0.3", "proto": "TCP", "count": 2, "bytes": 100},
        {"src": "10.0.0.3", "dst": "10.0.0.4", "proto": "TCP", "count": 2, "bytes": 100},
        *(
            {"src": "10.0.0.1", "dst": f"10.0.0.{d}", "proto": "TCP", "count": 1, "bytes": 50}
            for d in (5, 6, 7)
        ),
    ]
    return build_window_graph(backbone, activity, {}, start, start + timedelta(minutes=5), 60)


def _logits(model: STGCN, x: torch.Tensor, adj: torch.Tensor) -> torch.Tensor:
    with torch.no_grad():
        return model(prepare_input(x, model, FEATURE_NAMES), prepare_adjacency(model, adj))


# Antes de entrenar, el modelo es el prior
def test_sin_entrenar_el_logit_es_el_prior() -> None:
    w = _ventana()
    model = _modelo()
    x = prepare_input(w.features, model, FEATURE_NAMES)
    col = feature_index()
    esperado = prior_logit(x, {c: col[c] for c in PRIOR_COLUMNAS})
    assert torch.allclose(_logits(model, w.features, w.adjacency), esperado, atol=1e-6)


def test_el_prior_es_la_cuenta_del_baseline() -> None:
    x = torch.zeros(2, 3, len(FEATURE_NAMES))
    col = feature_index()
    x[:, 0, col["novel_edges"]] = 2.0
    x[:, 1, col["validated_frac"]] = 1.0
    x[:, 2, col["out_flows"]] = 1.0
    x[:, 2, col["in_flows"]] = -3.0  # actividad media −1 → relu la apaga
    p = prior_logit(x, {c: col[c] for c in PRIOR_COLUMNAS})
    assert p.tolist() == pytest.approx([3.0, -1.0, 0.0])


def test_sin_prior_nada_cambia() -> None:
    model = _modelo(prior=None)
    assert model.prior is None
    assert float(model.head.weight.detach().abs().sum()) > 0, "la cabeza se inicializa como siempre"


# Los signos del diseño
def test_mas_novedad_sube_y_mas_validado_baja() -> None:
    col = feature_index()
    cols = {c: col[c] for c in PRIOR_COLUMNAS}
    base = torch.zeros(3, 4, len(FEATURE_NAMES))
    mas_nov, mas_val = base.clone(), base.clone()
    mas_nov[:, 0, col["novel_edges"]] += 1.0
    mas_val[:, 0, col["validated_frac"]] += 0.5
    assert prior_logit(mas_nov, cols)[0] > prior_logit(base, cols)[0]
    assert prior_logit(mas_val, cols)[0] < prior_logit(base, cols)[0]


# El checkpoint
def test_el_prior_viaja_en_el_checkpoint(tmp_path) -> None:
    from models.registry import load_checkpoint, save_checkpoint

    w = _ventana()
    model = _modelo()
    with torch.no_grad():
        model.head.weight.add_(0.3)  # corrección no nula, como tras entrenar
    ruta = save_checkpoint(model, tmp_path / "m.pt")
    cargado = load_checkpoint(ruta)
    assert cargado.prior == "heuristico"
    assert torch.allclose(_logits(model, w.features, w.adjacency),
                          _logits(cargado, w.features, w.adjacency), atol=1e-6)


def test_un_pt_anterior_se_carga_sin_prior(tmp_path) -> None:
    from models.registry import load_checkpoint, save_checkpoint

    ruta = save_checkpoint(_modelo(prior=None), tmp_path / "viejo.pt")
    crudo = torch.load(ruta, map_location="cpu")
    crudo.pop("prior")
    torch.save(crudo, ruta)
    assert load_checkpoint(ruta).prior is None


# Lo que no se construye
def test_un_prior_desconocido_levanta() -> None:
    with pytest.raises(ValueError, match="prior='otro'"):
        STGCN(in_features=len(FEATURE_NAMES), self_weight=True, prior="otro")


def test_un_esquema_sin_las_columnas_del_prior_levanta() -> None:
    sin = [n for n in LEGACY_FEATURE_NAMES if n != "validated_frac"] + ["x"]
    with pytest.raises(ValueError, match="no trae"):
        STGCN(in_features=len(sin), self_weight=True, feature_names=sin, prior="heuristico")


# Integrated Gradients con el prior adentro
def test_ig_cumple_la_completitud_con_el_prior() -> None:
    from services.xai_nlg.explain import explain_alert

    model = _modelo()
    with torch.no_grad():
        model.head.weight.add_(0.5)
    expl = explain_alert(_ventana(), NODO, model, steps=5)
    suma = math.fsum(expl.feature_attribution.values())
    assert abs(suma - (expl.logit - expl.baseline_logit)) <= 1e-4
    assert expl.feature_attribution["novel_edges"] > 0, (
        "el atacante del ejemplo abre tres pares nuevos: el prior lo atribuye a la novedad"
    )
