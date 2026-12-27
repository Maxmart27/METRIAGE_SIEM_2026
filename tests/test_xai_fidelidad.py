"""Fidelidad de los dos bloques de la explicación (ADR-15).

`fidelity_plus` mide cuánto baja el score al sacar lo señalado, `fidelity_minus` cuánto se
reproduce sólo con eso y `sparsity` qué tan corto es. Las cuentas se verifican contra un
recálculo independiente.
"""

from __future__ import annotations

import asyncio
import json
import math
from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from models.stgcn import STGCN  # noqa: E402
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    build_window_graph,
    feature_index,
)
from services.xai_nlg import run as xai_run  # noqa: E402
from services.xai_nlg.explain import (  # noqa: E402
    IG_BASELINE_TARGET,
    _conjunto_explicado,
    _entradas_ig,
    _sigmoide,
    _subgrafo_khop,
    explain_alert,
)

NODO = "10.0.0.1"


def _ventana():
    """El objetivo abre tres conexiones nunca vistas; el resto está validado."""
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


def _modelo(window, seed: int = 3) -> STGCN:
    torch.manual_seed(seed)
    model = STGCN(
        in_features=len(FEATURE_NAMES), hidden=16, self_weight=True,
        relations=window.rel_channels,
    )
    col = feature_index(FEATURE_NAMES)
    with torch.no_grad():
        for columna in IG_BASELINE_TARGET:
            model.block1.t1.conv.weight[:, col[columna], :] *= 25.0
    model.eval()
    model.version = "t17-test"
    return model


@pytest.fixture(scope="module")
def caso():
    window = _ventana()
    model = _modelo(window)
    expl = explain_alert(window, NODO, model, steps=20, max_nodes=0)
    return window, model, expl


# Forma y rangos
def test_los_dos_bloques_traen_sus_tres_metricas(caso) -> None:
    _, _, expl = caso
    assert set(expl.fidelity) == {"aristas", "features"}
    for bloque in expl.fidelity.values():
        for clave in ("fidelity_plus", "fidelity_minus", "sparsity",
                      "fidelity_plus_logit", "fidelity_minus_logit"):
            assert clave in bloque
            assert bloque[clave] is None or math.isfinite(bloque[clave])
        assert 0.0 <= bloque["sparsity"] <= 1.0
        assert 0 <= bloque["explicados"] <= bloque["total"]


def test_la_fidelidad_viaja_en_los_params_que_se_persisten(caso) -> None:
    _, _, expl = caso

    class _Conn:
        args: tuple = ()

        async def execute(self, sql, *args):
            self.args = args

    conn = _Conn()
    asyncio.run(xai_run._persist_explanation(conn, 7, expl, "texto"))
    params = json.loads(conn.args[5])
    assert params["fidelity"] == json.loads(json.dumps(expl.fidelity))


def test_el_conjunto_de_features_es_el_que_explica_la_masa(caso) -> None:
    _, _, expl = caso
    f = expl.fidelity["features"]
    assert f["conjunto"] == _conjunto_explicado(expl.feature_attribution, 0.9)
    assert f["explicados"] == len(f["conjunto"]) and f["total"] == len(FEATURE_NAMES)
    assert set(f["conjunto"]) <= set(IG_BASELINE_TARGET), (
        "con la baseline del ADR-15 sólo esas columnas tienen atribución"
    )


# Recálculo independiente
def test_fidelity_features_coincide_con_un_recalculo(caso) -> None:
    window, model, expl = caso
    t_full = window.node_index[NODO]
    x_full, b_full = _entradas_ig(window, t_full, model, IG_BASELINE_TARGET)
    sg = _subgrafo_khop(window, NODO, model, 2, None)
    x = x_full[:, sg.sub, :].double()
    b = b_full[:, sg.sub, :].double()
    m = _copia(model)  # la misma copia float64 que usa IG
    a_hat = sg.a_hat(m, dtype=torch.float64)
    t = sg.target
    cols = [FEATURE_NAMES.index(c) for c in expl.fidelity["features"]["conjunto"]]
    sin = x.clone()
    for k in cols:
        sin[:, t, k] = b[:, t, k]
    with torch.no_grad():
        l_todo = float(m(x, a_hat)[t])
        l_sin = float(m(sin, a_hat)[t])
    esperado = _sigmoide(l_todo) - _sigmoide(l_sin)
    assert expl.fidelity["features"]["fidelity_plus"] == pytest.approx(esperado, abs=1e-9)
    assert expl.fidelity["features"]["fidelity_plus_logit"] == pytest.approx(
        l_todo - l_sin, abs=1e-9
    )


def _copia(model):
    import copy

    c = copy.deepcopy(model).double()
    c.eval()
    return c


def test_sin_novedad_las_fidelidades_de_features_son_cero() -> None:
    """Un activo que ya es su propia referencia no tiene nada que explicar."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    activity = [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 2, "bytes": 100},
        {"src": "10.0.0.2", "dst": "10.0.0.3", "proto": "TCP", "count": 2, "bytes": 100},
    ]
    backbone = {("10.0.0.1", "10.0.0.2"), ("10.0.0.2", "10.0.0.3")}
    window = build_window_graph(backbone, activity, {}, start, start + timedelta(minutes=5), 60)
    expl = explain_alert(window, NODO, _modelo(window), steps=10, max_nodes=0)
    f = expl.fidelity["features"]
    assert f["conjunto"] == [] and f["explicados"] == 0 and f["sparsity"] == 1.0
    assert f["fidelity_plus"] == 0.0 and f["fidelity_minus"] == 0.0


def test_fidelidad_de_aristas_respeta_su_definicion(caso) -> None:
    """`fidelity_plus` coincide con quitar a mano las aristas explicadas, normalizando con el
    grado del grafo completo."""
    window, model, expl = caso
    a = expl.fidelity["aristas"]
    assert a["explicados"] == len(expl.top_peers)
    assert a["total"] >= a["explicados"]
    from models.stgcn import prepare_input

    sg = _subgrafo_khop(window, NODO, model, 2, None)
    x = prepare_input(window.features, model, window.feature_names)[:, sg.sub, :]
    t = sg.target
    quitar = torch.zeros_like(sg.adj)
    for peer in expl.top_peers:
        j = int((sg.sub == window.node_index[peer]).nonzero().item())
        quitar[t, j] = quitar[j, t] = 1.0
    union = sg.adj * (1.0 - quitar)
    por_rel = None if sg.adj_rel is None else sg.adj_rel * (1.0 - quitar)
    with torch.no_grad():
        l_todo = float(model(x, sg.a_hat(model))[t])
        l_sin = float(model(x, sg.a_hat(model, union, por_rel))[t])
    assert a["fidelity_plus_logit"] == pytest.approx(l_todo - l_sin, abs=1e-5)


def test_la_fidelidad_es_determinista() -> None:
    window = _ventana()
    a = explain_alert(window, NODO, _modelo(window), steps=15, max_nodes=0).fidelity
    b = explain_alert(window, NODO, _modelo(window), steps=15, max_nodes=0).fidelity
    assert a == b


def test_cold_start_no_inventa_fidelidad() -> None:
    expl = explain_alert(_ventana(), NODO, None)
    assert expl.fidelity == {}


# Piezas
def test_conjunto_explicado_cubre_la_masa_pedida() -> None:
    atr = {"a": 5.0, "b": -3.0, "c": 1.5, "d": 0.5, "e": 0.0}
    assert _conjunto_explicado(atr, 0.9) == ["a", "b", "c"]   # 9.5 / 10 ≥ 0,9
    assert _conjunto_explicado(atr, 0.5) == ["a"]
    assert _conjunto_explicado({"x": 0.0}, 0.9) == []


def test_sigmoide_estable_en_los_extremos() -> None:
    assert _sigmoide(0.0) == 0.5
    assert _sigmoide(-1000.0) == pytest.approx(0.0, abs=1e-300)
    assert _sigmoide(1000.0) == 1.0
    assert _sigmoide(-161.8) > 0.0
