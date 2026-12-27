"""`Sample` disperso (ADR-18): el mismo grafo que la adyacencia densa, con menos memoria.

El resto del escalado del loader se prueba en `tests/test_loader_scale.py`.
"""
from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

import pytest
from services.inference.loader import (
    build_window_graph,
    undirected_pair,
)


# Utilidades
def _grafo_aleatorio(seed: int, n_total: int = 80, n_win: int = 30, n_bb: int = 400, n_act: int = 50):
    rng = random.Random(seed)
    nodos = [f"h{i}" for i in range(n_total)]
    backbone = set()
    while len(backbone) < n_bb:
        a, b = rng.sample(nodos, 2)
        backbone.add(undirected_pair(a, b))
    ventana = rng.sample(nodos, n_win)
    actividad = []
    for _ in range(n_act):
        s, d = rng.sample(ventana, 2)
        actividad.append({"src": s, "dst": d, "proto": "TCP", "count": rng.randint(1, 9), "bytes": 100})
    feats = {}
    for nodo in ventana:
        for bkt in range(5):
            if rng.random() < 0.7:
                feats[(nodo, bkt)] = {
                    "out_flows": float(rng.randint(0, 20)),
                    "in_flows": float(rng.randint(0, 20)),
                    "out_bytes": float(rng.randint(0, 100_000)),
                    "in_bytes": float(rng.randint(0, 100_000)),
                    "distinct_peers": float(rng.randint(0, 6)),
                }
    return backbone, actividad, feats


# Sample disperso (ADR-18)
def test_sample_reconstruye_la_adyacencia_exacta_desde_edge_index() -> None:
    torch = pytest.importorskip("torch")
    from entrenamiento.dataset import Sample

    backbone, actividad, feats = _grafo_aleatorio(9)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    wg = build_window_graph(backbone, actividad, feats, start, start + timedelta(minutes=5), 60)
    muestra = Sample.from_window(wg, torch.zeros(wg.num_nodes), start)

    assert torch.equal(muestra.adjacency, wg.adjacency)
    assert muestra.edge_index.shape[0] == 2
    assert muestra.edge_index.dtype == torch.long
    assert muestra.edge_index.shape[1] == int(torch.triu(wg.adjacency).sum())
    assert muestra.num_nodes == wg.num_nodes and muestra.node_ids == wg.node_ids
    denso = wg.adjacency.element_size() * wg.adjacency.nelement()
    disperso = muestra.edge_index.element_size() * muestra.edge_index.nelement()
    assert disperso < denso


def test_sample_dispersa_escala_con_las_aristas_no_con_los_nodos() -> None:
    """Una ventana del tamaño de las de LANL pasa de 39 MB a menos de 1 MB."""
    torch = pytest.importorskip("torch")
    from entrenamiento.dataset import edge_index_from_dense

    n, m = 3130, 6000
    rng = random.Random(0)
    adj = torch.zeros(n, n)
    for _ in range(m):
        i, j = rng.sample(range(n), 2)
        adj[i, j] = adj[j, i] = 1.0
    ei = edge_index_from_dense(adj)
    assert adj.element_size() * adj.nelement() > 39_000_000
    assert ei.element_size() * ei.nelement() < 1_000_000


def test_sample_vacio_y_self_loop() -> None:
    torch = pytest.importorskip("torch")
    from entrenamiento.dataset import Sample, edge_index_from_dense

    assert tuple(edge_index_from_dense(torch.zeros(0, 0)).shape) == (2, 0)
    vacia = Sample(torch.zeros(1, 0, 7), torch.zeros(2, 0, dtype=torch.long), 0,
                   torch.zeros(0), [], datetime(2026, 1, 1, tzinfo=UTC))
    assert tuple(vacia.adjacency.shape) == (0, 0)

    adj = torch.tensor([[1.0, 1.0], [1.0, 0.0]])  # self-loop en el nodo 0
    ei = edge_index_from_dense(adj)
    assert ei.tolist() == [[0, 0], [0, 1]]
    con_loop = Sample(torch.zeros(1, 2, 7), ei, 2, torch.zeros(2), ["a", "b"],
                      datetime(2026, 1, 1, tzinfo=UTC))
    assert torch.equal(con_loop.adjacency, adj)


def test_temporal_split_sigue_ordenando_por_ventana() -> None:
    torch = pytest.importorskip("torch")
    from entrenamiento.dataset import Sample, temporal_split

    t0 = datetime(2026, 1, 1, tzinfo=UTC)

    def _m(k: int) -> Sample:
        return Sample(torch.zeros(1, 1, 7), torch.zeros(2, 0, dtype=torch.long), 1,
                      torch.zeros(1), ["a"], t0 + timedelta(minutes=k))

    train, val = temporal_split([_m(3), _m(1), _m(2), _m(4), _m(0)], val_frac=0.4)
    assert [s.window_start.minute for s in train] == [0, 1, 2]
    assert [s.window_start.minute for s in val] == [3, 4]
