"""El XAI explica sobre el subgrafo K-hop del activo sin cambiar su score (ADR-5).

El STGCN tiene dos capas de grafo, así que el logit de un nodo depende sólo de su vecindario de
2 saltos (el *computation graph* de Ying et al., 2019). Recortar ahí es exacto si la
normalización usa los grados del grafo completo. También se fija que el poller arme una ventana
por par de tiempos, no una por alerta.
"""

from __future__ import annotations

import asyncio
import json
import random
from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from models.stgcn import STGCN, normalize_adjacency, prepare_input  # noqa: E402
from services.common.config import settings  # noqa: E402
from services.inference.loader import FEATURE_NAMES, build_window_graph  # noqa: E402
from services.inference.scoring import score_window  # noqa: E402
from services.xai_nlg import run as xai_run  # noqa: E402
from services.xai_nlg.explain import Explanation, explain_alert, khop_subgraph  # noqa: E402


# Utilidades
def _ventana(seed: int, n: int = 60, m: int = 70, bb: int = 25):
    """Ventana aleatoria y rala: un vecindario de 2 saltos típico no la cubre entera."""
    rng = random.Random(seed)
    nodos = [f"10.0.{i // 250}.{i % 250}" for i in range(n)]
    actividad = []
    pares = set()
    while len(actividad) < m:
        s, d = rng.sample(nodos, 2)
        if (s, d) in pares or (d, s) in pares:
            continue
        pares.add((s, d))
        actividad.append({"src": s, "dst": d, "proto": "TCP", "count": rng.randint(1, 9), "bytes": 100})
    backbone = {tuple(sorted(p)) for p in rng.sample(sorted(pares), bb)}
    feats = {}
    for nodo in nodos:
        for bkt in range(5):
            feats[(nodo, bkt)] = {
                "out_flows": float(rng.randint(0, 20)),
                "in_flows": float(rng.randint(0, 20)),
                "out_bytes": float(rng.randint(0, 100_000)),
                "in_bytes": float(rng.randint(0, 100_000)),
                "distinct_peers": float(rng.randint(0, 6)),
            }
    start = datetime(2026, 1, 1, tzinfo=UTC)
    return build_window_graph(backbone, actividad, feats, start, start + timedelta(minutes=5), 60)


def _modelo(seed: int = 5) -> STGCN:
    torch.manual_seed(seed)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    model.eval()
    return model


# normalize_adjacency con grado explícito
def test_grado_explicito_igual_al_grado_calculado() -> None:
    torch.manual_seed(1)
    adj = (torch.rand(12, 12) > 0.6).float()
    adj = ((adj + adj.t()) > 0).float().fill_diagonal_(0)
    deg = (adj + torch.eye(12)).sum(dim=1)
    assert torch.allclose(normalize_adjacency(adj), normalize_adjacency(adj, degree=deg))


# El logit del objetivo no cambia al recortar a 2 saltos
@pytest.mark.parametrize("seed", [1, 2, 3, 4])
def test_el_logit_del_objetivo_es_exacto_en_el_subgrafo_de_dos_saltos(seed: int) -> None:
    window = _ventana(seed)
    model = _modelo(seed)
    adj = window.adjacency
    x_full = prepare_input(window.features, model, window.feature_names)
    with torch.no_grad():
        logits_full = model(x_full, normalize_adjacency(adj))

    deg_full = adj.sum(dim=1) + 1.0
    recortes = 0
    for target in range(window.num_nodes):
        sub, truncated = khop_subgraph(adj, target, k=2)
        assert not truncated
        recortes += int(sub.numel() < window.num_nodes)
        a_s = normalize_adjacency(adj[sub][:, sub], degree=deg_full[sub])
        t_s = int((sub == target).nonzero().item())
        with torch.no_grad():
            logit_s = model(x_full[:, sub, :], a_s)[t_s]
        assert torch.allclose(logit_s, logits_full[target], atol=1e-5), (
            f"nodo {target}: el subgrafo de 2 saltos cambió el logit"
        )
    assert recortes > window.num_nodes // 2, "el test sería vacuo si el 2-hop fuera la ventana"


def test_el_logit_es_exacto_en_el_subgrafo_tambien_con_gin() -> None:
    """Con la suma de `gin` no hay ponderación por grado, así que el recorte es exacto aunque
    `prepare_adjacency` ignore el `degree` que le pasa el XAI. Normalizar esa adyacencia
    rompería la explicación sin aviso.
    """
    from models.stgcn import prepare_adjacency

    window = _ventana(3)
    torch.manual_seed(3)
    model = STGCN(
        in_features=len(FEATURE_NAMES), hidden=8, self_weight=True, conv="gin"
    )
    model.eval()

    adj = window.adjacency
    x_full = prepare_input(window.features, model, window.feature_names)
    deg_full = adj.sum(dim=1) + 1.0  # lo que pasa explain.py; con `gin` no tiene efecto
    with torch.no_grad():
        logits_full = model(x_full, prepare_adjacency(model, adj))

    recortes = 0
    for target in range(window.num_nodes):
        sub, truncated = khop_subgraph(adj, target, k=2)
        assert not truncated
        recortes += int(sub.numel() < window.num_nodes)
        a_s = prepare_adjacency(model, adj[sub][:, sub], degree=deg_full[sub])
        t_s = int((sub == target).nonzero().item())
        with torch.no_grad():
            logit_s = model(x_full[:, sub, :], a_s)[t_s]
        assert torch.allclose(logit_s, logits_full[target], atol=1e-5), (
            f"nodo {target}: con `gin`, el subgrafo de 2 saltos cambió el logit"
        )
    assert recortes > window.num_nodes // 2, "el test sería vacuo si el 2-hop fuera la ventana"


def test_con_un_salto_menos_el_logit_si_cambia() -> None:
    """Control: el radio 2 es el campo receptivo del modelo, no un número arbitrario."""
    window = _ventana(7)
    model = _modelo(7)
    adj = window.adjacency
    x_full = prepare_input(window.features, model, window.feature_names)
    with torch.no_grad():
        logits_full = model(x_full, normalize_adjacency(adj))
    deg_full = adj.sum(dim=1) + 1.0
    distintos = 0
    for target in range(window.num_nodes):
        sub, _ = khop_subgraph(adj, target, k=1)
        sub2, _ = khop_subgraph(adj, target, k=2)
        if sub.numel() == sub2.numel():
            continue  # el 1-hop ya era el 2-hop: no hay nada que perder
        a_s = normalize_adjacency(adj[sub][:, sub], degree=deg_full[sub])
        t_s = int((sub == target).nonzero().item())
        with torch.no_grad():
            logit_s = model(x_full[:, sub, :], a_s)[t_s]
        distintos += int(not torch.allclose(logit_s, logits_full[target], atol=1e-5))
    assert distintos > 0


# khop_subgraph: determinista, contiene al objetivo y respeta el tope
def _estrella_con_anillo(n: int = 12) -> torch.Tensor:
    adj = torch.zeros(n, n)
    for j in range(1, 9):            # el nodo 0 tiene 8 vecinos directos
        adj[0, j] = adj[j, 0] = 1.0
    for j in range(9, n):            # el resto cuelga del nodo 8 (a dos saltos del 0)
        adj[8, j] = adj[j, 8] = 1.0
    return adj


def test_khop_sin_tope_no_trunca_y_esta_ordenado() -> None:
    adj = _estrella_con_anillo()
    sub, truncated = khop_subgraph(adj, 0, k=2)
    assert not truncated
    assert sub.tolist() == sorted(sub.tolist())
    assert sub.tolist() == list(range(12))
    sub1, _ = khop_subgraph(adj, 0, k=1)
    assert sub1.tolist() == list(range(9))
    sub0, _ = khop_subgraph(adj, 0, k=0)
    assert sub0.tolist() == [0]


def test_khop_con_tope_se_queda_con_los_vecinos_mas_activos() -> None:
    adj = _estrella_con_anillo()
    pesos = torch.zeros(12)
    pesos[3], pesos[7], pesos[5] = 30.0, 20.0, 10.0
    sub, truncated = khop_subgraph(adj, 0, k=2, max_nodes=4, weights=pesos)
    assert truncated
    assert sub.tolist() == [0, 3, 5, 7], "objetivo + los 3 vecinos de mayor peso"
    # sin pesos, desempata por índice: determinista
    sub2, _ = khop_subgraph(adj, 0, k=2, max_nodes=4)
    assert sub2.tolist() == [0, 1, 2, 3]


def test_khop_tope_exacto_en_la_capa_marca_truncado_si_quedaba_mas() -> None:
    adj = _estrella_con_anillo()
    sub, truncated = khop_subgraph(adj, 0, k=2, max_nodes=9)  # 0 + sus 8 vecinos: justo
    assert sub.tolist() == list(range(9))
    assert truncated, "la segunda capa existía y no entró: eso es truncar"


def test_khop_tope_cero_o_negativo_es_sin_tope() -> None:
    adj = _estrella_con_anillo()
    sin_tope, trunc_none = khop_subgraph(adj, 0, k=2, max_nodes=None)
    for tope in (0, -5):
        sub, truncated = khop_subgraph(adj, 0, k=2, max_nodes=tope)
        assert sub.tolist() == sin_tope.tolist()
        assert truncated is trunc_none is False


def test_khop_objetivo_fuera_de_rango() -> None:
    with pytest.raises(IndexError):
        khop_subgraph(torch.zeros(3, 3), 3, k=1)


# explain_alert corre sobre el subgrafo y reporta el score real
def test_explain_alert_corre_sobre_el_subgrafo_y_conserva_el_score() -> None:
    window = _ventana(21, n=200, m=260, bb=80)
    model = _modelo(21)
    scores = score_window(window, model)
    node_id = window.node_ids[int(torch.argmax(scores))]

    expl = explain_alert(window, node_id, model, steps=3, k_hops=2, max_nodes=50)

    assert expl.method == "gnnexplainer"
    assert expl.k_hops == 2
    assert 0 < expl.subgraph_nodes <= 50
    assert expl.subgraph_nodes < window.num_nodes
    assert set(expl.mask_importance) == set(FEATURE_NAMES)
    assert all(p in window.node_ids for p in expl.top_peers)
    if not expl.truncated:
        # sin truncar, el score explicado es el que calculó la inferencia
        assert abs(expl.score - float(scores[window.node_index[node_id]])) < 1e-5


def test_explain_alert_sin_truncar_reproduce_el_score_de_la_inferencia() -> None:
    window = _ventana(3)
    model = _modelo(3)
    scores = score_window(window, model)
    for node_id in window.node_ids[:10]:
        expl = explain_alert(window, node_id, model, steps=1, k_hops=2, max_nodes=0)
        assert not expl.truncated
        assert abs(expl.score - float(scores[window.node_index[node_id]])) < 1e-5


def test_explain_alert_toma_los_defaults_de_settings(monkeypatch) -> None:
    monkeypatch.setattr(settings, "xai_khop", 1)
    monkeypatch.setattr(settings, "xai_max_subgraph_nodes", 3)
    monkeypatch.setattr(settings, "xai_steps", 2)
    window = _ventana(4)
    expl = explain_alert(window, window.node_ids[0], _modelo(4))
    assert expl.k_hops == 1
    assert expl.subgraph_nodes <= 3


def test_el_recorte_no_cambia_lo_que_ya_funcionaba_en_una_ventana_chica() -> None:
    """En una ventana de 3 nodos, el vecindario de 2 saltos es la ventana entera."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    backbone = {("10.0.0.1", "10.0.0.2")}
    activity = [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 3, "bytes": 100},
        {"src": "10.0.0.1", "dst": "10.0.0.9", "proto": "TCP", "count": 1, "bytes": 50},
    ]
    window = build_window_graph(backbone, activity, {}, start, start + timedelta(minutes=5), 60)
    expl = explain_alert(window, "10.0.0.1", _modelo(), steps=5)
    assert expl.subgraph_nodes == 3
    assert not expl.truncated


# El poller arma una ventana por par de tiempos, no por alerta
class _Cerrable:
    def close(self) -> None:  # neo4j / clickhouse
        pass


class _ConnFalsa:
    async def close(self) -> None:
        pass


def test_process_pending_reconstruye_una_ventana_por_par_de_tiempos(monkeypatch) -> None:
    import services.common.clients as clients
    import services.inference.loader as loader_mod
    import services.inference.scoring as scoring_mod

    t0 = datetime(2026, 1, 1, tzinfo=UTC)
    t1 = t0 + timedelta(minutes=5)
    pendientes = [
        {"id": 1, "window_start": t0, "window_end": t1, "score": 0.9, "severity": "high",
         "target_nodes": json.dumps(["a"]), "severity_reason": None, "suppressed_reason": None},
        {"id": 2, "window_start": t0, "window_end": t1, "score": 0.8, "severity": "high",
         "target_nodes": json.dumps(["b"]), "severity_reason": None, "suppressed_reason": None},
        {"id": 3, "window_start": t0 - timedelta(minutes=1), "window_end": t1 - timedelta(minutes=1),
         "score": 0.85, "severity": "medium", "target_nodes": json.dumps(["a"]),
         "severity_reason": None, "suppressed_reason": None},
    ]
    cargas: list[tuple] = []

    async def _connect():
        return _ConnFalsa()

    async def _pending(conn, limit):
        return pendientes

    async def _persist(conn, alert_id, expl, text, **_kw):
        pass

    async def _ficha(conn, node_id):
        return {}

    def _load_window(neo4j, clickhouse, start, end):
        cargas.append((start, end))
        return object()

    monkeypatch.setattr(clients, "connect_postgres", _connect)
    monkeypatch.setattr(clients, "get_neo4j_driver", lambda: _Cerrable())
    monkeypatch.setattr(clients, "get_clickhouse_client", lambda: _Cerrable())
    monkeypatch.setattr(loader_mod, "load_window_ch", _load_window)
    monkeypatch.setattr(scoring_mod, "load_model", lambda: None)
    monkeypatch.setattr(xai_run, "_fetch_pending", _pending)
    monkeypatch.setattr(xai_run, "_persist_explanation", _persist)
    monkeypatch.setattr(xai_run, "_asset_context", lambda neo4j, node_id: {})
    monkeypatch.setattr(xai_run, "_ficha_del_activo", _ficha)
    monkeypatch.setattr(
        xai_run, "explain_alert",
        lambda window, node_id, model: Explanation(node_id, "cold-start-heuristic", 0.5, {}),
    )
    monkeypatch.setattr(xai_run, "render_explanation", lambda **kw: "texto")

    hechas = asyncio.run(xai_run.process_pending())

    assert hechas == 3
    assert len(cargas) == 2, "tres alertas, dos ventanas distintas → dos reconstrucciones"
    assert cargas[0] == (t0, t1)
