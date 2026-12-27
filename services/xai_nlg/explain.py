"""Explica el score de un nodo por dos ejes: qué parte del grafo y qué variables.

- **Aristas: GNNExplainer** (Ying et al., 2019; ADR-5). Optimiza máscaras sobre las aristas
  y las features del subgrafo. La máscara de features es una magnitud, sin signo.
- **Features: Integrated Gradients** (Sundararajan et al., 2017; ADR-15). Contribución con
  signo de cada variable; las contribuciones suman `logit − baseline_logit`.

Los dos métodos son deterministas. Sin modelo servido se usa una heurística para las
aristas y la atribución por feature queda `unavailable`. El texto lo redacta `nlg.py`.
"""

from __future__ import annotations

import copy
import heapq
import math
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from services.common.config import settings
from services.common.logging import get_logger
from services.inference.loader import PILLAR_NOVELTY

if TYPE_CHECKING:  # pragma: no cover
    from collections.abc import Iterator

    import torch
    from models.stgcn import STGCN

    from services.inference.loader import WindowGraph

log = get_logger("xai.explain")

#: Valor de `Explanation.attribution_method` cuando hubo Integrated Gradients.
IG_METHOD = "integrated_gradients"
#: Sin modelo servido no hay gradiente del que derivar una atribución. También es el
#: `Explanation.method` de una alerta que no se pudo explicar.
ATTRIBUTION_UNAVAILABLE = "unavailable"

#: Baseline de IG (ADR-15): la misma ventana, con el activo objetivo sin novedad en ningún
#: pilar y con todas sus aristas validadas. Los valores son crudos, antes de normalizar.
#:
#: Como la ventana real y la baseline difieren sólo en estas celdas, IG da 0 en las demás
#: columnas y en los vecinos. No mide qué feature pesó en general, sino cuánto del logit se
#: debe a la novedad y a la falta de validación de este activo.
IG_BASELINE_NAME = "sin_novedad_todo_validado"
IG_BASELINE_TARGET: dict[str, float] = {
    "novel_edges": 0.0,
    **{columna: 0.0 for columna in PILLAR_NOVELTY.values()},
    "validated_frac": 1.0,
}

#: Qué se considera «lo explicado» al medir la fidelidad. Aristas: hasta 5 incidentes al
#: objetivo con peso de máscara > 0,05. Features: el menor conjunto que cubre el 90 % de la
#: masa |atribución|.
_FID_UMBRAL_ARISTA = 0.05
_FID_TOP_ARISTAS = 5
_FID_MASA_FEATURES = 0.9

# Tolerancia relativa para dar por lineal un tramo del camino (float64). El STGCN es lineal
# por tramos: en uno sin quiebre, el residuo es sólo error de redondeo.
_LIN_TOL = 1e-9
# Un intervalo más angosto no se parte: su residuo queda en la cota que se informa.
_ANCHO_MINIMO = 1e-12


@dataclass
class Explanation:
    """La explicación de un activo en una ventana.

    `method`, `subgraph_edges`, `top_peers` y `mask_importance` son de GNNExplainer;
    `feature_attribution`, los logits y los campos `attribution_*`, de Integrated Gradients.
    `mask_importance` es la magnitud de una máscara y `feature_attribution`, una
    contribución al logit con signo: no son comparables.
    """

    node_id: str
    method: str
    score: float
    mask_importance: dict[str, float]
    subgraph_edges: list[dict] = field(default_factory=list)
    top_peers: list[str] = field(default_factory=list)
    # Recorte K-hop: nodos incluidos, radio, y si el tope de tamaño descartó vecinos.
    subgraph_nodes: int = 0
    k_hops: int = 0
    truncated: bool = False
    feature_attribution: dict[str, float] = field(default_factory=dict)
    # Fracción de |atribución| que cae en el nodo objetivo; `None` si no hay atribución.
    target_share: float | None = None
    logit: float | None = None
    baseline_logit: float | None = None
    attribution_method: str = ATTRIBUTION_UNAVAILABLE
    attribution_params: dict[str, Any] = field(default_factory=dict)
    model_version: str | None = None
    # Fidelidad por bloque, `{"aristas": {...}, "features": {...}}` (ver `_fidelidad`).
    # Vacío sin modelo.
    fidelity: dict[str, dict[str, Any]] = field(default_factory=dict)


def explain_alert(
    window: WindowGraph,
    node_id: str,
    model: STGCN | None,
    steps: int | None = None,
    *,
    k_hops: int | None = None,
    max_nodes: int | None = None,
    ig_steps: int | None = None,
) -> Explanation:
    """Explica el score de `node_id` en la ventana dada.

    Los parámetros omitidos salen de `XAI_STEPS`, `XAI_KHOP`, `XAI_MAX_SUBGRAPH_NODES` y
    `XAI_IG_STEPS`. `max_nodes <= 0` significa sin tope.
    """
    if node_id not in window.node_index:
        return Explanation(
            node_id=node_id,
            method=ATTRIBUTION_UNAVAILABLE,
            score=0.0,
            mask_importance={},
            attribution_params={"motivo": "el activo no está en la ventana"},
        )
    if model is None:
        return _heuristic_attribution(window, node_id)

    radio = settings.xai_khop if k_hops is None else k_hops
    tope = settings.xai_max_subgraph_nodes if max_nodes is None else max_nodes
    expl = _gnn_explainer(window, node_id, model, steps or settings.xai_steps, radio, tope)
    atrib = _integrated_gradients(
        window,
        node_id,
        model,
        ig_steps or settings.xai_ig_steps,
        IG_BASELINE_TARGET,
        k_hops=radio,
        max_nodes=tope,
        tolerance=settings.xai_ig_tolerance,
        max_evals=settings.xai_ig_max_evals,
    )
    expl.feature_attribution = atrib.feature_attribution
    expl.target_share = atrib.target_share
    expl.logit = atrib.logit
    expl.baseline_logit = atrib.baseline_logit
    expl.attribution_method = IG_METHOD
    expl.model_version = getattr(model, "version", None)
    expl.fidelity = {"aristas": expl.fidelity.get("aristas", {}), "features": atrib.fidelity}
    # la fidelidad se persiste dentro de `params` (`run._persist_explanation`)
    expl.attribution_params = {**atrib.params, "fidelity": expl.fidelity}
    return expl


# --- Fidelidad de la explicación ---
def _sigmoide(v: float) -> float:
    """Sigmoide que no desborda con logits muy negativos."""
    if v >= 0:
        return 1.0 / (1.0 + math.exp(-v))
    e = math.exp(v)
    return e / (1.0 + e)


def _fidelidad(
    score: Callable[[torch.Tensor, torch.Tensor], float],
    logit: Callable[[torch.Tensor, torch.Tensor], float],
    completo: tuple[torch.Tensor, torch.Tensor],
    sin_lo_explicado: tuple[torch.Tensor, torch.Tensor],
    solo_lo_explicado: tuple[torch.Tensor, torch.Tensor],
    explicados: int,
    total: int,
) -> dict[str, Any]:
    """`fidelity_plus`, `fidelity_minus` y `sparsity` de una explicación (Yuan et al., 2022).

    - `fidelity_plus` = score(todo) − score(sin lo explicado). Alto: lo señalado era necesario.
    - `fidelity_minus` = score(todo) − score(sólo lo explicado). Cerca de 0: era suficiente.
    - `sparsity` = 1 − |explicado| / |total|. Cerca de 1: la explicación es corta.

    Se informan también en logit, porque con scores saturados la diferencia en probabilidad
    se aplasta contra el techo de la sigmoide.
    """
    s_todo, l_todo = score(*completo), logit(*completo)
    return {
        "fidelity_plus": s_todo - score(*sin_lo_explicado),
        "fidelity_minus": s_todo - score(*solo_lo_explicado),
        "fidelity_plus_logit": l_todo - logit(*sin_lo_explicado),
        "fidelity_minus_logit": l_todo - logit(*solo_lo_explicado),
        "sparsity": (1.0 - explicados / total) if total else None,
        "explicados": explicados,
        "total": total,
    }


# --- El subgrafo K-hop compartido por los dos métodos ---
@contextmanager
def _parametros_congelados(model: STGCN) -> Iterator[None]:
    """Congela los parámetros del modelo durante el bloque y los restaura al salir.

    GNNExplainer optimiza dos máscaras y no debe acumular gradiente en los pesos, que
    comparten todas las alertas de la pasada. El estado se guarda por parámetro para
    respetar un modelo parcialmente congelado, y se restaura aunque la explicación falle.
    """
    previo = [(p, p.requires_grad) for p in model.parameters()]
    for p, _ in previo:
        p.requires_grad_(False)
    try:
        yield
    finally:
        for p, estado in previo:
            p.requires_grad_(estado)


def khop_subgraph(
    adj: torch.Tensor,
    target: int,
    k: int,
    max_nodes: int | None = None,
    weights: torch.Tensor | None = None,
) -> tuple[torch.Tensor, bool]:
    """Índices ordenados del subgrafo K-hop de `target`, y si hubo que truncarlo.

    Con `k` igual a las capas de grafo del modelo (2), nada fuera del subgrafo influye en el
    logit del objetivo (Ying et al., 2019). El tope `max_nodes` sí aproxima: de la capa que no
    entra pasan los nodos de mayor `weights` y no se abren más capas. `None` o ≤ 0 = sin tope.
    """
    import torch

    n = adj.size(0)
    if not 0 <= target < n:
        raise IndexError(f"target {target} fuera de [0, {n})")
    tope = None if (max_nodes is None or max_nodes <= 0) else max(1, int(max_nodes))
    visitados = {target}
    elegidos = [target]
    frontera = [target]
    truncado = False
    for _ in range(max(0, k)):
        if not frontera:
            break
        vecinos = adj[frontera].sum(dim=0) > 0
        candidatos = [j for j in vecinos.nonzero().flatten().tolist() if j not in visitados]
        if not candidatos:
            break
        if tope is not None and len(elegidos) + len(candidatos) > tope:
            truncado = True
            if weights is not None:
                candidatos.sort(key=lambda j: (-float(weights[j]), j))
            candidatos = candidatos[: max(0, tope - len(elegidos))]
        visitados.update(candidatos)
        elegidos.extend(candidatos)
        frontera = candidatos
        if truncado:
            break
    return torch.tensor(sorted(elegidos), dtype=torch.long), truncado


def _node_weights(window: WindowGraph) -> torch.Tensor:
    """Actividad por nodo (suma de `count` de sus aristas): criterio de recorte del K-hop."""
    import torch

    w = torch.zeros(window.num_nodes)
    for e in window.edges:
        c = float(e.get("count", 1) or 1)
        w[window.node_index[e["src"]]] += c
        w[window.node_index[e["dst"]]] += c
    return w


@dataclass
class _Subgrafo:
    """El recorte K-hop de un objetivo, con los grados del grafo **completo**.

    Al normalizar con esos grados, el logit del objetivo coincide con el del grafo entero
    (lo verifica `tests/test_xai_khop.py`) y enmascarar una arista no re-pondera a las demás.
    """

    sub: torch.Tensor                # índices de la ventana, ordenados
    truncated: bool
    target: int                      # posición del objetivo dentro de `sub`
    adj: torch.Tensor                # (n, n) unión
    adj_rel: torch.Tensor | None     # (R, n, n), sólo si el modelo declara relaciones
    deg: torch.Tensor                # (n,) grado del grafo completo (+1 del self-loop)
    deg_rel: torch.Tensor | None     # (R, n) grado por canal del grafo completo

    @property
    def n(self) -> int:
        return int(self.adj.size(0))

    def a_hat(
        self,
        model: STGCN,
        union: torch.Tensor | None = None,
        por_rel: torch.Tensor | None = None,
        dtype: torch.dtype | None = None,
    ) -> torch.Tensor:
        """Adyacencia normalizada como la consume el modelo.

        Sin `union` ni `por_rel` usa la del subgrafo; GNNExplainer pasa la enmascarada.
        """
        from models.stgcn import prepare_adjacency

        union = self.adj if union is None else union
        por_rel = self.adj_rel if por_rel is None and union is self.adj else por_rel
        deg, deg_rel = self.deg, self.deg_rel
        if dtype is not None:
            union = union.to(dtype)
            por_rel = None if por_rel is None else por_rel.to(dtype)
            deg = deg.to(dtype)
            deg_rel = None if deg_rel is None else deg_rel.to(dtype)
        return prepare_adjacency(model, union, por_rel, degree=deg, degree_by_rel=deg_rel)


def _subgrafo_khop(
    window: WindowGraph, node_id: str, model: STGCN, k_hops: int, max_nodes: int | None
) -> _Subgrafo:
    """El subgrafo sobre el que explican los dos métodos."""
    target_full = window.node_index[node_id]
    adj_full = window.adjacency                                            # (N, N)
    # +1: el self-loop que agrega `normalize_adjacency`
    deg_full = adj_full.sum(dim=1) + 1.0
    # Grado por clase de relación, sin el +1: `normalize_adjacency_stack` no agrega
    # self-loops por canal.
    adj_rel_full = window.adjacency_by_rel if model.relations else None
    deg_rel_full = None if adj_rel_full is None else adj_rel_full.sum(dim=2)

    sub, truncated = khop_subgraph(
        adj_full, target_full, k_hops, max_nodes, _node_weights(window)
    )
    return _Subgrafo(
        sub=sub,
        truncated=truncated,
        target=int((sub == target_full).nonzero().item()),
        adj=adj_full[sub][:, sub],
        adj_rel=None if adj_rel_full is None else adj_rel_full[:, sub][:, :, sub],
        deg=deg_full[sub],
        deg_rel=None if deg_rel_full is None else deg_rel_full[:, sub],
    )


# --- GNNExplainer: el eje de las aristas ---
def _gnn_explainer(
    window: WindowGraph,
    node_id: str,
    model: STGCN,
    steps: int,
    k_hops: int,
    max_nodes: int | None,
) -> Explanation:
    import torch
    from models.stgcn import prepare_input, served_feature_names

    # Las máscaras tienen que perturbar la entrada en la escala que consume el modelo. La
    # normalización es un z-score entre nodos, así que se aplica antes de recortar.
    x_full = prepare_input(window.features, model, window.feature_names)  # (T, N, F)
    sg = _subgrafo_khop(window, node_id, model, k_hops, max_nodes)
    x = x_full[:, sg.sub, :]
    adj, adj_rel, target = sg.adj, sg.adj_rel, sg.target
    n, f_dim = sg.n, x.size(2)

    with torch.no_grad():
        base_score = float(torch.sigmoid(model(x, sg.a_hat(model))[target])[()])

    # máscaras aprendibles, inicializadas cerca de «todo activo»
    edge_mask = torch.nn.Parameter(torch.full((n, n), 3.0))
    feat_mask = torch.nn.Parameter(torch.full((f_dim,), 3.0))
    opt = torch.optim.Adam([edge_mask, feat_mask], lr=0.05)

    with _parametros_congelados(model):
        for _ in range(steps):
            opt.zero_grad()
            # Una sola máscara `(N,N)` para todos los canales: la pregunta es qué par de
            # nodos sostiene el score, no por qué clase de relación.
            em_union = torch.sigmoid(edge_mask) * adj
            em_rel = None if adj_rel is None else torch.sigmoid(edge_mask) * adj_rel
            fm = torch.sigmoid(feat_mask)
            logits = model(x * fm, sg.a_hat(model, em_union, em_rel))
            pred = torch.sigmoid(logits[target])
            # fidelidad al score original + tamaño (L1) + entropía
            loss_fid = (pred - base_score) ** 2
            loss_size = (
                0.005 * torch.sigmoid(edge_mask).mean()
                + 0.005 * torch.sigmoid(feat_mask).mean()
            )
            ent = torch.sigmoid(feat_mask)
            loss_ent = 0.1 * -(
                ent * torch.log(ent + 1e-9) + (1 - ent) * torch.log(1 - ent + 1e-9)
            ).mean()
            (loss_fid + loss_size + loss_ent).backward()
            opt.step()

    fm_final = torch.sigmoid(feat_mask).detach()
    # Se rotula con el esquema que consumió el modelo, no con el de la ventana.
    nombres = served_feature_names(model, window.feature_names)
    # Magnitud de la máscara, sin signo: el signo lo da IG.
    importance = {
        name: round(float(fm_final[i]), 4) for i, name in enumerate(nombres)
    }
    # Aristas incidentes de mayor máscara; `sub` lleva los índices a los de la ventana.
    em_final = (torch.sigmoid(edge_mask).detach() * adj)[target]
    top_idx = torch.argsort(em_final, descending=True)[:_FID_TOP_ARISTAS]
    subgraph = _incident_edges(window, node_id)
    elegidas = [int(j) for j in top_idx if float(em_final[int(j)]) > _FID_UMBRAL_ARISTA]
    top_peers = [window.node_ids[int(sg.sub[j])] for j in elegidas]

    expl = Explanation(
        node_id=node_id,
        method="gnnexplainer",
        score=base_score,
        mask_importance=importance,
        subgraph_edges=subgraph,
        top_peers=top_peers,
        subgraph_nodes=n,
        k_hops=k_hops,
        truncated=sg.truncated,
    )
    expl.fidelity["aristas"] = _fidelidad_aristas(model, sg, x, elegidas)
    return expl


def _fidelidad_aristas(
    model: STGCN, sg: _Subgrafo, x: torch.Tensor, elegidas: list[int]
) -> dict[str, Any]:
    """Fidelidad del bloque de aristas: las incidentes al objetivo que cita el NLG.

    Se sacan (o se dejan) de la unión y de todos los canales, con la normalización anclada al
    grado del grafo completo.
    """
    import torch

    t = sg.target
    explicada = torch.zeros_like(sg.adj)
    for j in elegidas:
        explicada[t, j] = explicada[j, t] = 1.0
    explicada = explicada * (sg.adj > 0)
    # conserva la diagonal (el camino propio): se miden las aristas, no los self-loops
    solo = explicada.clone()
    solo.fill_diagonal_(1.0)

    def _con(mascara: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        union = sg.adj * mascara
        por_rel = None if sg.adj_rel is None else sg.adj_rel * mascara
        return x, sg.a_hat(model, union, por_rel)

    def _logit(xx: torch.Tensor, a_hat: torch.Tensor) -> float:
        with torch.no_grad():
            return float(model(xx, a_hat)[t])

    def _score(xx: torch.Tensor, a_hat: torch.Tensor) -> float:
        return _sigmoide(_logit(xx, a_hat))

    sin_diag = sg.adj.clone()
    sin_diag.fill_diagonal_(0.0)
    total = int((torch.triu(sin_diag, diagonal=1) > 0).sum())
    return _fidelidad(
        _score, _logit,
        completo=(x, sg.a_hat(model)),
        sin_lo_explicado=_con(1.0 - explicada),
        solo_lo_explicado=_con(solo),
        explicados=len(elegidas),
        total=total,
    )


# --- Integrated Gradients: el eje de las features ---
@dataclass
class _Atribucion:
    feature_attribution: dict[str, float]
    target_share: float | None
    logit: float
    baseline_logit: float
    params: dict[str, Any]
    fidelity: dict[str, Any] = field(default_factory=dict)


def _conjunto_explicado(atribucion: dict[str, float], masa: float) -> list[str]:
    """El menor conjunto de features que cubre `masa` de Σ|atribución|; vacío si es 0."""
    total = math.fsum(abs(v) for v in atribucion.values())
    if total <= 0:
        return []
    elegidas: list[str] = []
    acumulada = 0.0
    for nombre, valor in sorted(atribucion.items(), key=lambda kv: (-abs(kv[1]), kv[0])):
        if abs(valor) == 0:
            break
        elegidas.append(nombre)
        acumulada += abs(valor)
        if acumulada >= masa * total:
            break
    return elegidas


def _entradas_ig(
    window: WindowGraph, target: int, model: STGCN, baseline: dict[str, float]
) -> tuple[torch.Tensor, torch.Tensor]:
    """`(x, b)` de la ventana completa, en la escala que consume el modelo.

    `b` es la ventana con la fila `target` pisada por `baseline`. Las dos se normalizan con
    las estadísticas de la ventana real: con las suyas propias, `b` cambiaría los z-scores de
    todos los nodos y no sólo las celdas pisadas.

    Raises:
        ValueError: si la ventana no tiene alguna columna de la baseline.
    """
    from models.stgcn import prepare_input, window_norm_stats

    from services.inference.loader import feature_index

    col = feature_index(window.feature_names)
    faltan = [c for c in baseline if c not in col]
    if faltan:
        raise ValueError(
            f"la baseline de Integrated Gradients pisa columnas que la ventana no "
            f"tiene: {faltan}. Esquema de la ventana: {list(window.feature_names)}"
        )
    stats = window_norm_stats(window.features, window.feature_names)
    x = prepare_input(window.features, model, window.feature_names, stats=stats)
    cruda = window.features.clone()
    for columna, valor in baseline.items():
        cruda[:, target, col[columna]] = valor
    b = prepare_input(cruda, model, window.feature_names, stats=stats)
    return x, b


def _copia_float64(model: STGCN) -> STGCN:
    """Copia del modelo en float64, sin gradiente en los pesos.

    IG sólo necesita el gradiente de la entrada, y la copia deja intacto el modelo compartido.
    Con float32, el ruido de redondeo (~1e-6) impediría decidir si un tramo es lineal.
    """
    copia = copy.deepcopy(model).double()
    for p in copia.parameters():
        p.requires_grad_(False)
    copia.eval()
    return copia


def _quiebre(a: float, b: float, fa: float, fb: float, sa: float, sb: float) -> float:
    """Dónde está el quiebre de `[a, b]` si hay uno solo; si no, el punto medio.

    Con un único quiebre `c`, `fb − fa = sa·(c − a) + sb·(b − c)`, y `c` se despeja.
    """
    if abs(sa - sb) > 1e-12 * (1.0 + abs(sa) + abs(sb)):
        c = a + (fb - fa - sb * (b - a)) / (sa - sb)
        if a < c < b:
            return c
    return (a + b) / 2.0


def _integrar_camino(
    ev: Callable[[float], tuple[float, torch.Tensor, float]],
    steps: int,
    tolerance: float,
    max_evals: int,
) -> tuple[torch.Tensor, float, float, dict[str, Any]]:
    """`∫₀¹ ∇f(α) dα` sobre el camino recto de IG, acotando el error de completitud.

    `ev(α)` devuelve `(f(α), ∇f(α), f'(α))`: el logit, su gradiente respecto de la entrada y
    la derivada a lo largo del camino (`⟨x − b, ∇f⟩`).

    Usa la regla del trapecio sobre la grilla `k/steps` y refina en los quiebres. El STGCN es
    lineal por tramos: el trapecio es exacto salvo donde una ReLU cambia de estado, y ahí
    agregar pasos converge muy lento. El residuo de un intervalo,

        r = (b − a)·(f'(a) + f'(b))/2 − (f(b) − f(a)),

    es su error de completitud. Mientras `Σ|r|` supere `tolerance` y quede presupuesto, se
    parte el intervalo de mayor `|r|` en su quiebre (`_quiebre`); si los dos tramos resultan
    lineales, se integran exactos.

    Returns:
        `(integral, f(0), f(1), meta)`; `meta["completeness_bound"]` es el `Σ|r|` de lo que
        quedó sin refinar y acota el error de completitud.
    """
    if steps < 1:
        raise ValueError(f"steps tiene que ser ≥ 1 (llegó {steps})")
    puntos: dict[float, tuple[float, torch.Tensor, float]] = {}

    def punto(alpha: float) -> tuple[float, torch.Tensor, float]:
        if alpha not in puntos:
            puntos[alpha] = ev(alpha)
        return puntos[alpha]

    grilla = [k / steps for k in range(steps + 1)]
    for alpha in grilla:
        punto(alpha)
    escala = 1.0 + max(abs(puntos[a][0]) for a in grilla)
    lin_tol = _LIN_TOL * escala

    def residuo(a: float, b: float) -> float:
        fa, _, sa = puntos[a]
        fb, _, sb = puntos[b]
        return (b - a) * (sa + sb) / 2.0 - (fb - fa)

    cola = [(-abs(residuo(a, b)), a, b) for a, b in zip(grilla, grilla[1:], strict=False)]
    heapq.heapify(cola)
    trapecio: list[tuple[float, float]] = []  # intervalos que no se parten más
    exacta = None
    refinados = 0
    pendiente = math.fsum(-r for r, _, _ in cola)

    while cola and pendiente > tolerance and len(puntos) < max_evals and -cola[0][0] > lin_tol:
        neg_r, a, b = heapq.heappop(cola)
        pendiente -= -neg_r
        if b - a <= _ANCHO_MINIMO:
            trapecio.append((a, b))
            pendiente += -neg_r
            continue
        fa, ga, sa = puntos[a]
        fb, gb, sb = puntos[b]
        c = _quiebre(a, b, fa, fb, sa, sb)
        fc, _, _ = punto(c)
        refinados += 1
        lineal_izq = abs(fc - (fa + sa * (c - a))) <= lin_tol
        lineal_der = abs(fc - (fb - sb * (b - c))) <= lin_tol
        if lineal_izq and lineal_der:
            tramo = (c - a) * ga + (b - c) * gb
            exacta = tramo if exacta is None else exacta + tramo
            continue
        for u, v in ((a, c), (c, b)):
            r = residuo(u, v)
            heapq.heappush(cola, (-abs(r), u, v))
            pendiente += abs(r)

    restantes = sorted([(a, b) for _, a, b in cola] + trapecio)
    integral = exacta
    for a, b in restantes:
        tramo = (b - a) * (puntos[a][1] + puntos[b][1]) / 2.0
        integral = tramo if integral is None else integral + tramo
    cota = math.fsum(abs(residuo(a, b)) for a, b in restantes)
    meta = {"evals": len(puntos), "refined_intervals": refinados, "completeness_bound": cota}
    return integral, puntos[0.0][0], puntos[1.0][0], meta


def _integrated_gradients(
    window: WindowGraph,
    node_id: str,
    model: STGCN,
    steps: int,
    baseline: dict[str, float],
    *,
    k_hops: int,
    max_nodes: int | None,
    tolerance: float,
    max_evals: int,
) -> _Atribucion:
    """Atribución con signo, por feature, del logit de `node_id` (ADR-15).

    La de cada celda es `(x − b)·∫₀¹∇f(b + α(x − b))dα`; por feature se suma sobre los T
    buckets y los nodos del subgrafo, que es el mismo de GNNExplainer.
    """
    import torch
    from models.stgcn import served_feature_names

    target_full = window.node_index[node_id]
    x_full, b_full = _entradas_ig(window, target_full, model, baseline)
    sg = _subgrafo_khop(window, node_id, model, k_hops, max_nodes)
    modelo = _copia_float64(model)
    x = x_full[:, sg.sub, :].to(torch.float64)
    b = b_full[:, sg.sub, :].to(torch.float64)
    delta = x - b
    t = sg.target

    with torch.enable_grad():  # por si quien llama apagó el autograd global
        a_hat = sg.a_hat(modelo, dtype=torch.float64)

        def ev(alpha: float) -> tuple[float, torch.Tensor, float]:
            entrada = (b + alpha * delta).requires_grad_(True)
            logit = modelo(entrada, a_hat)[t]
            (grad,) = torch.autograd.grad(logit, entrada)
            return float(logit.detach()), grad, float((delta * grad).sum())

        if bool(delta.any()):
            integral, baseline_logit, logit, meta = _integrar_camino(
                ev, steps, tolerance, max_evals
            )
            atr = delta * integral
        else:
            # El activo ya coincide con su baseline: no hay nada que atribuir.
            logit, _, _ = ev(1.0)
            baseline_logit = logit
            atr = torch.zeros_like(x)
            meta = {"evals": 1, "refined_intervals": 0, "completeness_bound": 0.0}

    nombres = served_feature_names(model, window.feature_names)
    atribucion = {name: float(atr[:, :, k].sum()) for k, name in enumerate(nombres)}
    total = float(atr.abs().sum())
    target_share = float(atr[:, t, :].abs().sum()) / total if total > 0 else None

    # Fidelidad: «sin lo explicado» lleva las columnas señaladas a la baseline; «sólo lo
    # explicado» parte de la baseline y deja reales únicamente esas.
    conjunto = _conjunto_explicado(atribucion, _FID_MASA_FEATURES)
    cols = [nombres.index(c) for c in conjunto]
    sin_explicado, solo_explicado = x.clone(), b.clone()
    for k in cols:
        sin_explicado[:, t, k] = b[:, t, k]
        solo_explicado[:, t, k] = x[:, t, k]

    def _logit_f(xx: torch.Tensor, a: torch.Tensor) -> float:
        with torch.no_grad():
            return float(modelo(xx, a)[t])

    def _score_f(xx: torch.Tensor, a: torch.Tensor) -> float:
        return _sigmoide(_logit_f(xx, a))

    fidelidad = _fidelidad(
        _score_f, _logit_f,
        completo=(x, a_hat),
        sin_lo_explicado=(sin_explicado, a_hat),
        solo_lo_explicado=(solo_explicado, a_hat),
        explicados=len(conjunto),
        total=len(nombres),
    )
    fidelidad["conjunto"] = conjunto
    fidelidad["masa"] = _FID_MASA_FEATURES
    gap = math.fsum(atribucion.values()) - (logit - baseline_logit)
    completa = abs(gap) <= tolerance
    if not completa:
        log.warning(
            "IG sobre %s: completitud %.2e > tolerancia %.0e tras %d evaluaciones "
            "(presupuesto %d): las barras no suman exacto el score",
            node_id, gap, tolerance, meta["evals"], max_evals,
        )
    params = {
        "steps": steps,
        "rule": "trapecio",
        "refinement": "quiebres_relu",
        "tolerance": tolerance,
        "max_evals": max_evals,
        **meta,
        "completeness_gap": gap,
        "completeness_ok": completa,
        "baseline": {"name": IG_BASELINE_NAME, "target_row": dict(baseline)},
        "normalization": "estadisticas_de_la_ventana_real",
        "dtype": "float64",
        "k_hops": k_hops,
        "subgraph_nodes": sg.n,
        "truncated": sg.truncated,
        "seed": None,  # sin ninguna fuente de azar
    }
    return _Atribucion(
        feature_attribution=atribucion,
        target_share=target_share,
        logit=logit,
        baseline_logit=baseline_logit,
        params=params,
        fidelity=fidelidad,
    )


# --- Atribución heurística (sin modelo) ---
def _heuristic_attribution(window: WindowGraph, node_id: str) -> Explanation:
    from services.inference.scoring import heuristic_scores

    target = window.node_index[node_id]
    x = window.features
    per_feature = x[:, target, :].mean(dim=0)              # (F,)
    total = float(per_feature.abs().sum()) or 1.0
    importance = {
        name: round(float(per_feature[i].abs() / total), 4)
        for i, name in enumerate(window.feature_names)
    }
    subgraph = _incident_edges(window, node_id)
    novel_peers = [
        (e["dst"] if e["src"] == node_id else e["src"]) for e in subgraph if e["novel"]
    ]
    score = float(heuristic_scores(x, window.feature_names)[target])
    return Explanation(
        node_id=node_id,
        method="cold-start-heuristic",
        score=round(score, 4),
        mask_importance=importance,
        subgraph_edges=subgraph,
        top_peers=novel_peers[:5],
        # Sin modelo no hay gradiente: no se inventa una atribución con signo.
        attribution_method=ATTRIBUTION_UNAVAILABLE,
        attribution_params={"motivo": "cold-start: no hay modelo entrenado servido"},
    )


def _incident_edges(window: WindowGraph, node_id: str) -> list[dict[str, Any]]:
    return [e for e in window.edges if node_id in (e["src"], e["dst"])]
