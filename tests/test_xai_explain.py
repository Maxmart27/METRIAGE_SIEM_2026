"""Explicación de una alerta: GNNExplainer e Integrated Gradients (ADR-5, ADR-15).

Explicar no debe dejar rastro en el modelo, que es un objeto compartido: sus parámetros salen
con el mismo `requires_grad` y sin gradientes. La atribución debe ser completa (suma
`logit − baseline_logit`), reproducible bit a bit y tomar el signo del modelo.
"""

from __future__ import annotations

import asyncio
import json
import math
import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

torch = pytest.importorskip("torch")

from models.stgcn import (  # noqa: E402
    STGCN,
    Z_CLAMP,
    normalize_adjacency,
    normalize_features,
    prepare_input,
    window_norm_stats,
)
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    WindowGraph,
    build_window_graph,
    feature_index,
)
from services.xai_nlg import run as xai_run  # noqa: E402
from services.xai_nlg.explain import (  # noqa: E402
    ATTRIBUTION_UNAVAILABLE,
    IG_BASELINE_TARGET,
    IG_METHOD,
    _entradas_ig,
    _integrar_camino,
    explain_alert,
)
from services.xai_nlg.nlg import _FEATURE_LABELS, render_explanation  # noqa: E402

NODO = "10.0.0.1"


# Utilidades
def _ventana():
    """Ventana chica con una arista validada y dos novedosas."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(minutes=5)
    backbone = {("10.0.0.1", "10.0.0.2")}
    activity = [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 3, "bytes": 100},
        {"src": "10.0.0.1", "dst": "10.0.0.9", "proto": "TCP", "count": 1, "bytes": 50},
        {"src": "10.0.0.2", "dst": "10.0.0.9", "proto": "UDP", "count": 7, "bytes": 900},
    ]
    feats = {
        ("10.0.0.1", 0): {
            "out_flows": 4.0, "in_flows": 1.0, "out_bytes": 150.0,
            "in_bytes": 20.0, "distinct_peers": 2.0,
        },
        ("10.0.0.2", 1): {
            "out_flows": 7.0, "in_flows": 3.0, "out_bytes": 900.0,
            "in_bytes": 100.0, "distinct_peers": 1.0,
        },
        ("10.0.0.9", 2): {
            "out_flows": 0.0, "in_flows": 8.0, "out_bytes": 0.0,
            "in_bytes": 950.0, "distinct_peers": 2.0,
        },
    }
    return build_window_graph(backbone, activity, feats, start, end, 60)


def _modelo(seed: int = 5) -> STGCN:
    torch.manual_seed(seed)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    model.eval()
    return model


def _estado_de_gradientes(model: STGCN) -> dict[str, bool]:
    return {n: p.requires_grad for n, p in model.named_parameters()}


def _un_paso_de_entrenamiento(model: STGCN, window) -> float:
    """Un paso de entrenamiento mínimo. Devuelve el desplazamiento máximo de los pesos, para
    comprobar que el `step()` hizo algo."""
    antes = {n: p.detach().clone() for n, p in model.named_parameters()}
    opt = torch.optim.Adam(model.parameters(), lr=0.1)
    criterion = torch.nn.BCEWithLogitsLoss()

    model.train()
    x = prepare_input(window.features, model, window.feature_names)
    a_hat = normalize_adjacency(window.adjacency)
    y = torch.zeros(window.adjacency.size(0))
    y[window.node_index[NODO]] = 1.0

    opt.zero_grad()
    loss = criterion(model(x, a_hat), y)
    loss.backward()  # falla si la explicación dejó los parámetros congelados
    opt.step()

    return max(
        float((p.detach() - antes[n]).abs().max()) for n, p in model.named_parameters()
    )


# Explicar y después entrenar
def test_explicar_y_despues_entrenar_sobre_el_mismo_modelo() -> None:
    """Con los parámetros congelados, el `backward()` siguiente fallaría lejos de su causa."""
    model = _modelo()
    window = _ventana()

    expl = explain_alert(window, NODO, model, steps=20)
    assert expl.method == "gnnexplainer", "el test tiene que pasar por el camino con modelo"

    assert all(_estado_de_gradientes(model).values()), (
        "explicar dejó parámetros congelados: el modelo salió mudo de `explain_alert`"
    )
    assert _un_paso_de_entrenamiento(model, window) > 0.0, (
        "el paso de entrenamiento no movió un solo peso"
    )


# La restauración es por parámetro
def test_restaura_el_estado_por_parametro() -> None:
    """Un modelo con capas congeladas a propósito tiene que salir como entró: reactivar todos
    los gradientes no alcanza."""
    model = _modelo()
    model.head.weight.requires_grad_(False)
    model.head.bias.requires_grad_(False)
    esperado = _estado_de_gradientes(model)
    assert not all(esperado.values()), "la fixture tiene que entrar parcialmente congelada"

    explain_alert(_ventana(), NODO, model, steps=20)

    assert _estado_de_gradientes(model) == esperado


# La restauración ocurre aunque la explicación falle
class _ModeloQueFalla(STGCN):
    """STGCN que falla en la segunda llamada a `forward`, ya dentro del bucle de optimización y
    con el modelo congelado."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.llamadas = 0

    def forward(self, x, a_hat):
        self.llamadas += 1
        if self.llamadas > 1:
            raise RuntimeError("fallo simulado a mitad de la optimización")
        return super().forward(x, a_hat)


def test_restaura_aunque_la_explicacion_falle() -> None:
    """`xai-nlg` registra la excepción y sigue: el modelo quedaría congelado sin aviso."""
    torch.manual_seed(5)
    model = _ModeloQueFalla(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    model.eval()
    esperado = _estado_de_gradientes(model)

    with pytest.raises(RuntimeError, match="fallo simulado"):
        explain_alert(_ventana(), NODO, model, steps=20)

    assert _estado_de_gradientes(model) == esperado
    assert all(esperado.values())


# El congelado durante la explicación
def test_la_explicacion_no_acumula_gradientes_en_el_modelo() -> None:
    """Sin congelar, cada paso de GNNExplainer acumularía gradiente en los pesos."""
    model = _modelo()
    assert all(p.grad is None for p in model.parameters())

    explain_alert(_ventana(), NODO, model, steps=20)

    assert all(p.grad is None for p in model.parameters()), (
        "la explicación dejó gradientes acumulados en los pesos del modelo"
    )


# Determinismo de GNNExplainer
def test_dos_explicaciones_seguidas_dan_lo_mismo() -> None:
    """Las máscaras arrancan de una constante y Adam es determinista: dos corridas coinciden
    bit a bit."""
    model = _modelo()
    primera = explain_alert(_ventana(), NODO, model, steps=20)
    segunda = explain_alert(_ventana(), NODO, model, steps=20)

    assert segunda.score == primera.score
    assert segunda.mask_importance == primera.mask_importance
    assert segunda.top_peers == primera.top_peers


# Integrated Gradients (ADR-15)
def _ventana_estrella():
    """El objetivo abre tres conexiones nunca vistas; el resto de la red está validado.

    Así su `novel_edges` normalizada queda por encima de la media y la de la referencia, por
    debajo.
    """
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


def _ventana_grande(seed: int, n: int = 60, m: int = 70, bb: int = 25):
    """Ventana aleatoria y rala, como la de `test_xai_khop.py`."""
    rng = random.Random(seed)
    nodos = [f"10.0.{i // 250}.{i % 250}" for i in range(n)]
    actividad, pares = [], set()
    while len(actividad) < m:
        s, d = rng.sample(nodos, 2)
        if (s, d) in pares or (d, s) in pares:
            continue
        pares.add((s, d))
        actividad.append(
            {"src": s, "dst": d, "proto": "TCP", "count": rng.randint(1, 9), "bytes": 100}
        )
    backbone = {tuple(sorted(p)) for p in rng.sample(sorted(pares), bb)}
    feats = {
        (nodo, bkt): {
            "out_flows": float(rng.randint(0, 20)),
            "in_flows": float(rng.randint(0, 20)),
            "out_bytes": float(rng.randint(0, 100_000)),
            "in_bytes": float(rng.randint(0, 100_000)),
            "distinct_peers": float(rng.randint(0, 6)),
        }
        for nodo in nodos
        for bkt in range(5)
    }
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return build_window_graph(backbone, actividad, feats, start, start + timedelta(minutes=5), 60)


def _completitud(expl) -> float:
    return math.fsum(expl.feature_attribution.values()) - (expl.logit - expl.baseline_logit)


# La referencia: explícita y con las estadísticas de la ventana real
def _normalize_features_previa(x, names, clamp):
    """Copia de referencia de `normalize_features` sin `stats=`, para comparar bit a bit."""
    from services.inference.loader import scaling_policy

    eps = 1e-6
    out = x.clone()
    for k, name in enumerate(names):
        policy = scaling_policy(name)
        if policy == "bounded":
            continue
        col = out[:, :, k]
        if policy == "count":
            col = col.clamp(min=0.0)
            col = torch.log1p(col / col.mean(dim=1, keepdim=True).clamp(min=eps))
        mean = col.mean(dim=1, keepdim=True)
        std = col.std(dim=1, unbiased=False, keepdim=True).clamp(min=eps)
        z = (col - mean) / std
        if clamp is not None:
            z = z.clamp(-clamp, clamp)
        out[:, :, k] = z
    return torch.nan_to_num(out, nan=0.0, posinf=0.0, neginf=0.0)


@pytest.mark.parametrize("clamp", [None, Z_CLAMP])
def test_normalize_features_no_cambia_su_comportamiento_por_defecto(clamp) -> None:
    g = torch.Generator().manual_seed(3)
    x = torch.rand((5, 12, len(FEATURE_NAMES)), generator=g) * 20.0
    x[:, :4, :] = 0.0  # nodos sin actividad: baja la media de las `count`
    for bounded in ("validated_frac", "local_clustering", "mask_host"):
        x[:, :, feature_index()[bounded]] = torch.rand((5, 12), generator=g)

    previa = _normalize_features_previa(x, FEATURE_NAMES, clamp)
    assert torch.equal(normalize_features(x, FEATURE_NAMES, clamp), previa)
    assert torch.equal(
        normalize_features(x, FEATURE_NAMES, clamp, stats=window_norm_stats(x, FEATURE_NAMES)),
        previa,
    )


def test_la_baseline_se_normaliza_con_las_estadisticas_de_la_ventana_real() -> None:
    """La ventana de referencia difiere de la real sólo en las celdas pisadas.

    Normalizada con sus propias estadísticas se moverían los z-scores de los demás nodos, y
    dejaría de ser «este activo sin novedad».
    """
    window = _ventana_estrella()
    model = _modelo()
    target = window.node_index[NODO]
    col = feature_index(window.feature_names)

    x, b = _entradas_ig(window, target, model, IG_BASELINE_TARGET)

    pisadas = torch.zeros_like(x, dtype=torch.bool)
    for columna in IG_BASELINE_TARGET:
        pisadas[:, target, col[columna]] = True
    assert torch.equal(x[~pisadas], b[~pisadas]), "la baseline tocó celdas fuera de la fila objetivo"
    assert bool((x[pisadas] != b[pisadas]).any()), "la baseline no cambió nada"
    # `validated_frac` es `bounded`: sale sin normalizar, en 1 (todo validado)
    assert bool((b[:, target, col["validated_frac"]] == 1.0).all())

    cruda = window.features.clone()
    for columna, valor in IG_BASELINE_TARGET.items():
        cruda[:, target, col[columna]] = valor
    con_sus_estadisticas = prepare_input(cruda, model, window.feature_names)
    otros = [i for i in range(window.num_nodes) if i != target]
    assert not torch.equal(con_sus_estadisticas[:, otros], x[:, otros]), (
        "el control es vacuo: normalizar con las estadísticas propias no movió a nadie"
    )


def test_la_baseline_pisa_sin_novedad_y_todo_validado() -> None:
    """Novedad agregada y por pilar en 0, `validated_frac` en 1 (ADR-15)."""
    assert IG_BASELINE_TARGET == {
        "novel_edges": 0.0,
        "p1_novel_auth": 0.0,
        "p2_novel_binaries": 0.0,
        "p3_novel_peers": 0.0,
        "p4_novel_objects": 0.0,
        "validated_frac": 1.0,
    }


# Completitud: las barras suman el score
def test_completitud_en_la_ventana_chica() -> None:
    model = _modelo()
    expl = explain_alert(_ventana_estrella(), NODO, model, steps=5)

    assert expl.attribution_method == IG_METHOD
    assert set(expl.feature_attribution) == set(FEATURE_NAMES)
    assert abs(_completitud(expl)) <= 1e-4
    assert expl.attribution_params["completeness_ok"] is True
    # el logit que explica IG es el del score que puntuó el modelo
    assert abs(1.0 / (1.0 + math.exp(-expl.logit)) - expl.score) < 1e-5


def _modelo_sensible_a_la_novedad(window, seed: int, relaciones: bool) -> STGCN:
    """STGCN sin entrenar cuya primera capa amplifica las columnas de la referencia.

    Sin amplificar, la novedad casi no mueve el logit, el camino de IG no cruza ninguna ReLU y
    la completitud se cumple sola: el test no probaría nada.
    """
    torch.manual_seed(seed)
    model = STGCN(
        in_features=len(FEATURE_NAMES),
        hidden=16,
        self_weight=True,
        relations=window.rel_channels if relaciones else None,
    )
    col = feature_index(FEATURE_NAMES)
    with torch.no_grad():
        for columna in IG_BASELINE_TARGET:
            model.block1.t1.conv.weight[:, col[columna], :] *= 25.0
    model.eval()
    return model


def _candidatos(window, model) -> list[str]:
    """Los tres activos con novedad de mayor score: los que alertarían."""
    from services.inference.scoring import score_window

    scores = score_window(window, model)
    novedosos = {n for e in window.edges if e["novel"] for n in (e["src"], e["dst"])}
    return sorted(novedosos, key=lambda n: -float(scores[window.node_index[n]]))[:3]


@pytest.mark.parametrize("relaciones", [False, True])
@pytest.mark.parametrize("seed", [21, 22])
def test_completitud_en_una_ventana_de_60_nodos(seed: int, relaciones: bool) -> None:
    """También con adyacencia multirrelación (`Σ_r w_r·Â_r`), la del modelo servido."""
    window = _ventana_grande(seed)
    model = _modelo_sensible_a_la_novedad(window, seed, relaciones)
    candidatos = _candidatos(window, model)
    assert candidatos, "la fixture tiene que tener activos con novedad"

    for node_id in candidatos:
        expl = explain_alert(window, node_id, model, steps=3, max_nodes=0)
        assert abs(_completitud(expl)) <= 1e-4, (node_id, expl.attribution_params)
        assert expl.target_share in (None, pytest.approx(1.0)), (
            "con la baseline del ADR-15 sólo difiere la fila objetivo"
        )


def test_sin_refinar_la_completitud_no_se_cumple_y_refinando_si() -> None:
    """Control del test anterior: el trapecio uniforme de 50 intervalos supera la tolerancia
    sobre las mismas ventanas y el refinamiento la cumple."""
    from services.xai_nlg.explain import _integrated_gradients

    window = _ventana_grande(21)
    model = _modelo_sensible_a_la_novedad(window, 21, relaciones=False)
    uniformes, refinadas = [], []
    for node_id in _candidatos(window, model):
        kw = dict(k_hops=2, max_nodes=0, tolerance=1e-4)
        uniformes.append(
            _integrated_gradients(window, node_id, model, 50, IG_BASELINE_TARGET,
                                  max_evals=51, **kw).params
        )
        refinadas.append(
            _integrated_gradients(window, node_id, model, 50, IG_BASELINE_TARGET,
                                  max_evals=2000, **kw).params
        )

    assert any(abs(p["completeness_gap"]) > 1e-4 for p in uniformes)
    assert any(p["completeness_ok"] is False for p in uniformes), "se tiene que decir, no callar"
    assert all(abs(p["completeness_gap"]) <= 1e-4 for p in refinadas)
    assert all(p["refined_intervals"] > 0 for p in refinadas)


# Determinismo bit a bit
def test_integrated_gradients_es_reproducible_bit_a_bit() -> None:
    """La cola de intervalos y el orden de acumulación dependen sólo de la entrada."""
    window = _ventana_grande(21)
    model = _modelo_sensible_a_la_novedad(window, 21, relaciones=True)
    node_id = _candidatos(window, model)[0]

    primera = explain_alert(window, node_id, model, steps=3)
    segunda = explain_alert(window, node_id, model, steps=3)

    assert segunda.feature_attribution == primera.feature_attribution
    assert (segunda.logit, segunda.baseline_logit) == (primera.logit, primera.baseline_logit)
    assert segunda.target_share == primera.target_share
    assert segunda.attribution_params == primera.attribution_params
    assert primera.attribution_params["seed"] is None
    assert primera.attribution_params["refined_intervals"] > 0, "sin refinar el test es más débil"


# El signo sale del modelo, no de una tabla
def _modelo_de_una_feature(feature: str, signo: float) -> STGCN:
    """STGCN armado a mano: `logit = signo · media_t ReLU(z_feature)`.

    Un solo canal: cada convolución temporal lee su tap central y el `GraphConv`, su camino
    propio.
    """
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=1, self_weight=True)
    columna = feature_index(FEATURE_NAMES)[feature]
    with torch.no_grad():
        for p in model.parameters():
            p.zero_()
        for bloque, entrada in ((model.block1, columna), (model.block2, 0)):
            bloque.t1.conv.weight[0, entrada, 1] = 1.0
            bloque.g.lin_self.weight[0, 0] = 1.0
            bloque.t2.conv.weight[0, 0, 1] = 1.0
        model.head.weight[0, 0] = signo
    model.eval()
    return model


@pytest.mark.parametrize("signo", [-1.0, 1.0])
def test_el_signo_de_la_barra_es_el_del_modelo(signo: float) -> None:
    """Un modelo que lee `novel_edges` al revés tiene que mostrar una barra negativa: el panel
    dice lo que el modelo hace, no lo que el diseño espera."""
    expl = explain_alert(
        _ventana_estrella(), NODO, _modelo_de_una_feature("novel_edges", signo), steps=5
    )
    atr = expl.feature_attribution

    assert math.copysign(1.0, atr["novel_edges"]) == signo and abs(atr["novel_edges"]) > 0.1
    # el modelo no lee otras columnas: aunque la referencia las pise, aportan 0
    assert atr["validated_frac"] == 0.0
    assert atr["p3_novel_peers"] == 0.0
    assert abs(_completitud(expl)) <= 1e-4

    texto = render_explanation(
        node_id=NODO, severity="high", score=expl.score, method=expl.method,
        subgraph_edges=expl.subgraph_edges, top_peers=expl.top_peers,
        feature_attribution=atr, attribution_method=expl.attribution_method,
        logit=expl.logit, baseline_logit=expl.baseline_logit,
    )
    esperado = "reduce el riesgo" if signo < 0 else "aumenta el riesgo"
    assert f"conexiones estructuralmente novedosas ({atr['novel_edges']:+.2f}, {esperado})" in texto


def test_un_activo_sin_novedad_y_validado_no_tiene_nada_que_atribuir() -> None:
    """Si el activo ya es su propia referencia, IG da 0 y el texto lo dice."""
    window = _ventana_estrella()
    expl = explain_alert(window, "10.0.0.4", _modelo(), steps=5)  # sólo aristas validadas

    assert set(expl.feature_attribution.values()) == {0.0}
    assert expl.logit == expl.baseline_logit
    assert expl.target_share is None
    texto = render_explanation(
        node_id="10.0.0.4", severity="medium", score=expl.score, method=expl.method,
        subgraph_edges=expl.subgraph_edges, top_peers=expl.top_peers,
        feature_attribution=expl.feature_attribution,
        attribution_method=expl.attribution_method,
        logit=expl.logit, baseline_logit=expl.baseline_logit,
    )
    assert "no explican este score" in texto


# La integral: trapecio con refinamiento en los quiebres
def _camino_con_quiebres(q0: float, q1: float):
    """`f(z) = 2·ReLU(z₀ − q0) − 1,5·ReLU(q1 − z₁)` sobre `z = α·(1, 1)`.

    Lineal por tramos como el STGCN, con atribución exacta `(2·(1 − q0), 1,5·q1)`.
    """
    d = torch.tensor([1.0, 1.0], dtype=torch.float64)

    def ev(alpha: float):
        z = (alpha * d).requires_grad_(True)
        out = 2.0 * torch.relu(z[0] - q0) - 1.5 * torch.relu(q1 - z[1])
        (g,) = torch.autograd.grad(out, z)
        return float(out.detach()), g, float((d * g).sum())

    exacta = torch.tensor([2.0 * (1.0 - q0), 1.5 * q1], dtype=torch.float64)
    return ev, d, exacta


def test_el_trapecio_uniforme_se_equivoca_en_los_quiebres_y_el_refinamiento_no() -> None:
    ev, d, exacta = _camino_con_quiebres(0.3137, 0.7071)

    # presupuesto = la grilla: trapecio uniforme de 4 intervalos, sin refinar
    uniforme, f0, f1, meta = _integrar_camino(ev, 4, 1e-10, max_evals=5)
    assert meta["refined_intervals"] == 0
    assert abs(float((d * uniforme).sum()) - (f1 - f0)) > 1e-3, "el control es vacuo"

    refinada, f0, f1, meta = _integrar_camino(ev, 4, 1e-10, max_evals=100)
    assert meta["refined_intervals"] >= 2
    assert torch.allclose(d * refinada, exacta, atol=1e-12, rtol=0)
    assert abs(float((d * refinada).sum()) - (f1 - f0)) < 1e-12
    assert meta["completeness_bound"] < 1e-12


def test_dos_quiebres_en_el_mismo_intervalo_tambien_se_resuelven() -> None:
    """Con un único intervalo, la estimación del quiebre no verifica y se parte."""
    ev, d, exacta = _camino_con_quiebres(0.31, 0.62)
    integral, f0, f1, meta = _integrar_camino(ev, 1, 1e-10, max_evals=100)
    assert torch.allclose(d * integral, exacta, atol=1e-9, rtol=0)
    assert meta["evals"] < 100


def test_integrar_camino_rechaza_cero_pasos() -> None:
    ev, _, _ = _camino_con_quiebres(0.3, 0.6)
    with pytest.raises(ValueError, match="steps"):
        _integrar_camino(ev, 0, 1e-4, max_evals=10)


# Arranque en frío, etiquetas y persistencia
def test_cold_start_no_inventa_una_atribucion() -> None:
    window = _ventana_estrella()
    expl = explain_alert(window, NODO, model=None)

    assert expl.method == "cold-start-heuristic"
    assert expl.feature_attribution == {}
    assert expl.attribution_method == ATTRIBUTION_UNAVAILABLE
    assert set(expl.mask_importance) == set(FEATURE_NAMES)  # la heurística no depende del modelo
    texto = render_explanation(
        node_id=NODO, severity="high", score=expl.score, method=expl.method,
        subgraph_edges=expl.subgraph_edges, top_peers=expl.top_peers,
        feature_attribution=expl.feature_attribution,
        attribution_method=expl.attribution_method,
    )
    assert "Atribución por feature no disponible" in texto


def test_toda_feature_del_esquema_tiene_etiqueta_legible() -> None:
    assert [n for n in FEATURE_NAMES if n not in _FEATURE_LABELS] == []


class _ConnCaptura:
    def __init__(self) -> None:
        self.llamadas: list[tuple[str, tuple]] = []

    async def execute(self, sql: str, *args) -> None:
        self.llamadas.append((sql, args))


def test_la_explicacion_se_persiste_con_sus_dos_bloques_y_como_se_produjo() -> None:
    model = _modelo()
    model.version = "t16-test"
    expl = explain_alert(_ventana_estrella(), NODO, model, steps=5)
    conn = _ConnCaptura()

    asyncio.run(xai_run._persist_explanation(conn, 42, expl, "texto"))

    sql, args = conn.llamadas[0]
    for columna in ("method", "params", "model_version", "feature_attribution"):
        assert columna in sql
    alert_id, _subgrafo, features, texto, method, params, version, atribucion = args
    assert (alert_id, texto, method, version) == (42, "texto", IG_METHOD, "t16-test")
    assert json.loads(features) == expl.mask_importance
    assert json.loads(atribucion) == expl.feature_attribution
    p = json.loads(params)
    assert (p["logit"], p["baseline_logit"], p["target_share"]) == (
        expl.logit, expl.baseline_logit, expl.target_share
    )
    assert p["completeness_gap"] == expl.attribution_params["completeness_gap"]
    assert p["baseline"]["target_row"] == IG_BASELINE_TARGET


def test_el_score_heuristico_es_el_de_la_inferencia() -> None:
    from services.inference.scoring import heuristic_scores

    window = _ventana()
    esperado = heuristic_scores(window.features, window.feature_names)
    for nodo, i in window.node_index.items():
        assert explain_alert(window, nodo, None).score == pytest.approx(float(esperado[i]), abs=1e-4)


# Un activo que no está en la ventana, y de dónde sale la ventana
def _explicar_alerta(monkeypatch, nodo: str, fin: datetime, **alerta) -> tuple[list[str], tuple]:
    """Corre `_explicar` con las bases simuladas. Devuelve qué cargador usó y lo que guardó."""
    import asyncio

    cargadores: list[str] = []
    guardado: list[tuple] = []

    def _cargador(nombre):
        def _cargar(_neo, _ch, _inicio, _fin):
            cargadores.append(nombre)
            return _ventana()
        return _cargar

    async def _persist(_conn, alert_id, expl, text, **_kw):
        guardado.append((expl, text))

    async def _ficha(_conn, _node):
        return {}

    for nombre in ("load_window", "load_window_ch"):
        monkeypatch.setattr(f"services.inference.loader.{nombre}", _cargador(nombre))
    monkeypatch.setattr(xai_run, "_persist_explanation", _persist)
    monkeypatch.setattr(xai_run, "_asset_context", lambda _neo, _node: {})
    monkeypatch.setattr(xai_run, "_ficha_del_activo", _ficha)
    fila = {"id": 1, "window_start": fin - timedelta(minutes=5), "window_end": fin,
            "score": 0.91, "severity": "high", "severity_reason": None,
            "suppressed_reason": None, **alerta}
    asyncio.run(xai_run._explicar(None, None, None, None, {}, fila, nodo))
    return cargadores, guardado[0]


def test_un_activo_ausente_de_la_ventana_no_recibe_un_texto_inventado(monkeypatch) -> None:
    _, (expl, texto) = _explicar_alerta(
        monkeypatch, "10.9.9.9", datetime.now(UTC), severity_reason="escalada por INC-4"
    )
    assert expl.method == ATTRIBUTION_UNAVAILABLE
    assert "No hay explicación disponible: el activo no está en la ventana" in texto
    assert "severidad alta" in texto and "0.91" in texto and "INC-4" in texto
    for falso in ("modelo entrenado", "heurística", "patrón temporal", "Método de explicación"):
        assert falso not in texto


@pytest.mark.parametrize(
    ("demora", "cargador"),
    [(timedelta(seconds=30), "load_window"), (timedelta(hours=2), "load_window_ch")],
)
def test_una_alerta_demorada_se_explica_con_su_ventana_de_clickhouse(
    monkeypatch, demora, cargador: str
) -> None:
    """El grafo vivo ya sumó actividad posterior a la alerta, o perdió la suya por TTL."""
    usados, (expl, _) = _explicar_alerta(monkeypatch, NODO, datetime.now(UTC) - demora)
    assert usados == [cargador]
    assert expl.method == "cold-start-heuristic"


def test_load_checkpoint_declara_su_version(tmp_path: Path) -> None:
    from models.registry import load_checkpoint, save_checkpoint

    save_checkpoint(_modelo(), tmp_path / "con-meta.pt", meta={"version": "t16-test"})
    assert load_checkpoint(tmp_path / "con-meta.pt").version == "t16-test"
    save_checkpoint(_modelo(), tmp_path / "stgcn-sin-meta.pt")
    assert load_checkpoint(tmp_path / "stgcn-sin-meta.pt").version == "stgcn-sin-meta"


# Sobre un checkpoint entrenado
_SERVIDO = Path(__file__).resolve().parents[1] / "models" / "checkpoints" / "stgcn-t37s-s11.pt"


@pytest.mark.skipif(not _SERVIDO.is_file(), reason="el .pt servido no está en disco")
@pytest.mark.parametrize("pilar", ["network", "identity", "host", "appdb"])
def test_completitud_sobre_el_checkpoint_servido(pilar: str) -> None:
    """El refinamiento cumple completitud sobre los pesos entregados."""
    from models.gates import lateral_movement_window
    from models.registry import load_checkpoint

    model = load_checkpoint(_SERVIDO)
    # se usa el esquema de features del checkpoint, no el vigente
    propias = list(model.feature_names)
    x, adj, atacante = lateral_movement_window(pillar=pilar, feature_names=propias)
    ids = [f"n{i}" for i in range(x.shape[1])]
    start = datetime(2026, 1, 1, tzinfo=UTC)
    window = WindowGraph(
        node_ids=ids, adjacency=adj, features=x, feature_names=propias,
        edges=[], window_start=start, window_end=start + timedelta(minutes=5),
        bucket_seconds=60, node_index={n: i for i, n in enumerate(ids)},
    )

    expl = explain_alert(window, ids[atacante], model, steps=5)

    assert abs(_completitud(expl)) <= 1e-4, expl.attribution_params
    assert expl.attribution_params["completeness_ok"] is True
    assert expl.model_version == "t37s-s11"
    # el atacante es la novedad de su pilar: la barra agregada empuja hacia arriba
    assert expl.feature_attribution["novel_edges"] > 0
