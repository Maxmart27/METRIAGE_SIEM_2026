"""El loader escala con la ventana, no con el grafo.

La adyacencia de una ventana sólo consume los pares del backbone con ambos extremos activos:
leer el grafo entero en cada pasada no es viable con cientos de miles de pares.

1. La consulta acotada arranca por los nodos de la ventana y el índice `activo_id_unique`.
2. Acotar el backbone no cambia el grafo de la ventana.
3. El ensamblado vectorizado equivale a una referencia escrita con bucles.
4. El checkpoint se cachea y las features de una ventana grande se piden por tandas.

Puros. Los casos que dependen de `entrenamiento/` están en
`entrenamiento/tests/test_loader_scale.py`.
"""

from __future__ import annotations

import math
import random
from datetime import UTC, datetime, timedelta

import pytest
from services.inference import loader
from services.inference.loader import (
    FEATURE_NAMES,
    BackboneIndex,
    build_window_graph,
    classify_novelty,
    feature_index,
    fetch_backbone,
    fetch_confirmed,
    undirected_pair,
)


# --- Dobles de prueba ---
class _FakeSession:
    def __init__(self, capturas: list[tuple[str, dict]], filas: list[dict]) -> None:
        self._capturas = capturas
        self._filas = filas

    def run(self, query: str, **params):  # noqa: ANN201
        self._capturas.append((query, params))
        return list(self._filas)

    def __enter__(self) -> _FakeSession:
        return self

    def __exit__(self, *exc) -> bool:
        return False


class _FakeDriver:
    def __init__(self, filas: list[dict] | None = None) -> None:
        self.capturas: list[tuple[str, dict]] = []
        self._filas = filas or []

    def session(self) -> _FakeSession:
        return _FakeSession(self.capturas, self._filas)


# --- 1) La consulta acotada ---
def test_backbone_acotado_arranca_por_los_nodos_de_la_ventana() -> None:
    driver = _FakeDriver([{"src": "b", "dst": "a"}])
    pares = fetch_backbone(driver, ["c", "a", "b"])

    ((consulta, params),) = driver.capturas
    assert "UNWIND $nodes AS nid" in consulta
    assert "MATCH (a:Activo {id: nid})" in consulta, "sin etiqueta no hay índice"
    assert "VALIDADO|MANTIENE_AUTORIZADO" in consulta
    assert "b.id IN $nodes" in consulta and "a.id < b.id" in consulta
    assert params == {"nodes": ["a", "b", "c"]}, "ordenada: la consulta es determinista"
    assert pares == {("a", "b")}, "el par vuelve normalizado aunque Neo4j lo dé al revés"


def test_modo_incidente_no_exige_el_segundo_extremo() -> None:
    """Devuelve las conexiones que tocan a los nodos pedidos, sin acotar el otro extremo."""
    driver = _FakeDriver([{"src": "x", "dst": "10.20.0.30"}])
    pares = fetch_backbone(driver, ["10.20.0.30"], incident=True)

    ((consulta, _),) = driver.capturas
    assert "b.id IN $nodes" not in consulta
    assert "a.id <> b.id" in consulta
    assert pares == {undirected_pair("x", "10.20.0.30")}


def test_sin_nodos_no_se_consulta() -> None:
    driver = _FakeDriver([{"src": "a", "dst": "b"}])
    assert fetch_backbone(driver, []) == set()
    assert driver.capturas == [], "una ventana vacía no le pregunta nada al grafo"


def test_sin_lista_se_lee_el_grafo_entero() -> None:
    """El camino del entrenamiento, una vez por corrida."""
    driver = _FakeDriver([])
    fetch_backbone(driver)
    ((consulta, params),) = driver.capturas
    assert "UNWIND" not in consulta
    assert params == {}
    assert "a.id < b.id" in consulta


def test_confirmados_usan_la_misma_cota() -> None:
    driver = _FakeDriver([])
    fetch_confirmed(driver, ["a"])
    ((consulta, params),) = driver.capturas
    assert "CONFIRMADO_MALICIOSO" in consulta
    assert "UNWIND $nodes AS nid" in consulta
    assert params == {"nodes": ["a"]}


# --- 2) BackboneIndex ---
def test_backbone_index_responde_en_las_dos_direcciones() -> None:
    ix = BackboneIndex({("b", "a"), ("a", "c"), ("a", "b")})  # ("a","b") repetido
    assert len(ix) == 2
    assert ("a", "b") in ix and ("b", "a") in ix
    assert ("a", "z") not in ix
    assert "no-es-par" not in ix
    assert ix.peers("a") == {"b", "c"}
    assert ix.peers("zzz") == frozenset()
    assert ix.pairs_within(["a", "b", "z"]) == {("a", "b")}
    assert classify_novelty(ix, [("b", "a"), ("a", "z")]) == [False, True]


# --- 3) Acotar no cambia el grafo ---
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


def _mismo_grafo(a, b) -> None:
    torch = pytest.importorskip("torch")
    assert a.node_ids == b.node_ids
    assert torch.equal(a.adjacency, b.adjacency)
    assert torch.equal(a.features, b.features)
    assert [e["novel"] for e in a.edges] == [e["novel"] for e in b.edges]


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_acotar_el_backbone_a_la_ventana_no_cambia_el_grafo(seed: int) -> None:
    pytest.importorskip("torch")
    backbone, actividad, feats = _grafo_aleatorio(seed)
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(minutes=5)
    nodos = sorted({e["src"] for e in actividad} | {e["dst"] for e in actividad})

    completo = build_window_graph(backbone, actividad, feats, start, end, 60)
    acotado = build_window_graph(
        BackboneIndex(backbone).pairs_within(nodos), actividad, feats, start, end, 60
    )
    indexado = build_window_graph(BackboneIndex(backbone), actividad, feats, start, end, 60)

    _mismo_grafo(completo, acotado)
    _mismo_grafo(completo, indexado)
    # el backbone aporta aristas a esta ventana: sin él, la adyacencia es otra
    import torch

    sin_backbone = build_window_graph(set(), actividad, feats, start, end, 60)
    assert not torch.equal(completo.adjacency, sin_backbone.adjacency)


# --- 4) Vectorización ≡ referencia ---
def _referencia(backbone_pairs, activity_edges, node_features, start, end, bucket_seconds):
    """`build_window_graph` escrito con bucles."""
    import torch

    active = set()
    for e in activity_edges:
        active.add(e["src"])
        active.add(e["dst"])
    node_ids = sorted(active)
    idx = {nid: i for i, nid in enumerate(node_ids)}
    n = len(node_ids)
    pairs = [(e["src"], e["dst"]) for e in activity_edges]
    novelty = classify_novelty(backbone_pairs, pairs)
    adj = torch.zeros((n, n), dtype=torch.float32)
    novel_count = [0.0] * n
    validated_count = [0.0] * n
    for e, is_novel in zip(activity_edges, novelty, strict=True):
        i, j = idx[e["src"]], idx[e["dst"]]
        adj[i, j] = 1.0
        adj[j, i] = 1.0
        if is_novel:
            novel_count[i] += 1.0
            novel_count[j] += 1.0
        else:
            validated_count[i] += 1.0
            validated_count[j] += 1.0
    for a, b in backbone_pairs:
        if a in idx and b in idx:
            adj[idx[a], idx[b]] = 1.0
            adj[idx[b], idx[a]] = 1.0
    n_buckets = max(1, math.ceil((end - start).total_seconds() / bucket_seconds))
    col = feature_index()
    x = torch.zeros((n_buckets, n, len(FEATURE_NAMES)), dtype=torch.float32)
    for (node, bkt), cell in node_features.items():
        if node not in idx or bkt < 0 or bkt >= n_buckets:
            continue
        ni = idx[node]
        x[bkt, ni, col["out_flows"]] = cell["out_flows"]
        x[bkt, ni, col["in_flows"]] = cell["in_flows"]
        x[bkt, ni, col["out_bytes_log"]] = math.log1p(cell["out_bytes"])
        x[bkt, ni, col["in_bytes_log"]] = math.log1p(cell["in_bytes"])
        x[bkt, ni, col["distinct_peers"]] = cell["distinct_peers"]
    for k in range(n):
        total = novel_count[k] + validated_count[k]
        x[:, k, col["novel_edges"]] = novel_count[k]
        x[:, k, col["validated_frac"]] = (validated_count[k] / total) if total > 0 else 0.0
        # `_grafo_aleatorio` no declara `rel`: toda la actividad es del pilar de red. Por eso
        # se mueven `p3_novel_peers` y `mask_network`, y los bloques y máscaras de P1, P2 y P4
        # quedan en 0.
        x[:, k, col["degree"]] = adj[k].sum()
        x[:, k, col["total_events"]] = x[:, k, col["out_flows"]] + x[:, k, col["in_flows"]]
        x[:, k, col["p3_novel_peers"]] = novel_count[k]
        x[:, k, col["mask_network"]] = 1.0
    # Las estructurales van a fuerza bruta y no con las funciones del loader: la referencia
    # no puede invocar el código que verifica. Excluyen el self-loop que inyecta el test.
    clustering, kcore = _estructura_a_fuerza_bruta(adj, n)
    for k in range(n):
        x[:, k, col["local_clustering"]] = clustering[k]
        x[:, k, col["k_core"]] = float(kcore[k])
    return node_ids, adj, x


def _estructura_a_fuerza_bruta(adj, n: int) -> tuple[list[float], list[int]]:
    """Clustering local y número de core, por definición y sin optimizar."""
    import itertools

    clustering = [0.0] * n
    for v in range(n):
        vecinos = [u for u in range(n) if u != v and adj[v][u] > 0]
        grado = len(vecinos)
        if grado < 2:
            continue
        enlaces = sum(1 for a, b in itertools.combinations(vecinos, 2) if adj[a][b] > 0)
        clustering[v] = 2.0 * enlaces / (grado * (grado - 1))

    restantes = set(range(n))
    core = [0] * n
    k = 0
    while restantes:
        grados = {v: sum(1 for u in restantes if u != v and adj[v][u] > 0) for v in restantes}
        minimo = min(grados.values())
        k = max(k, minimo)
        v = min(x for x in restantes if grados[x] == minimo)
        core[v] = k
        restantes.discard(v)
    return clustering, core


@pytest.mark.parametrize("seed", [11, 12, 13])
def test_vectorizacion_equivale_a_la_referencia(seed: int) -> None:
    torch = pytest.importorskip("torch")
    backbone, actividad, feats = _grafo_aleatorio(seed, n_win=20, n_act=30)
    # casos de borde: self-loop, bucket fuera de rango y nodo ajeno a la ventana
    nodo = actividad[0]["src"]
    actividad.append({"src": nodo, "dst": nodo, "proto": "TCP", "count": 1, "bytes": 1})  # self-loop
    celda = {"out_flows": 1.0, "in_flows": 1.0, "out_bytes": 1.0, "in_bytes": 1.0,
             "distinct_peers": 1.0}
    fuera_de_rango = (nodo, 99)                 # bucket que no existe en la ventana
    ajeno = ("no-esta-en-la-ventana", 0)        # nodo sin actividad
    feats[fuera_de_rango] = celda
    feats[ajeno] = celda
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(minutes=5)

    wg = build_window_graph(backbone, actividad, feats, start, end, 60)
    node_ids, adj, x = _referencia(backbone, actividad, feats, start, end, 60)

    assert wg.node_ids == node_ids
    assert torch.equal(wg.adjacency, adj)
    assert torch.allclose(wg.features, x, atol=1e-6)


def test_ventana_sin_actividad_produce_tensores_vacios() -> None:
    torch = pytest.importorskip("torch")
    start = datetime(2026, 1, 1, tzinfo=UTC)
    wg = build_window_graph({("a", "b")}, [], {}, start, start + timedelta(minutes=5), 60)
    assert wg.num_nodes == 0
    assert tuple(wg.adjacency.shape) == (0, 0)
    assert tuple(wg.features.shape) == (5, 0, len(FEATURE_NAMES))
    assert isinstance(wg.features, torch.Tensor)


# --- 5) load_window pide el backbone SOLO para los nodos activos ---
def test_load_window_acota_el_backbone_a_la_actividad(monkeypatch) -> None:
    pytest.importorskip("torch")
    llamadas: list[tuple] = []

    def _actividad(driver, start):
        llamadas.append(("activity",))
        return [
            {"src": "b", "dst": "a", "rel": "CONECTO", "proto": "TCP", "count": 2, "bytes": 10},
            {"src": "a", "dst": "c", "rel": "CONECTO", "proto": "TCP", "count": 1, "bytes": 10},
        ]

    def _backbone(driver, node_ids=None, *, incident=False):
        llamadas.append(("backbone", tuple(node_ids or ()), incident))
        return {("a", "b")}

    def _confirmados(driver, node_ids=None, *, incident=False):
        llamadas.append(("confirmed", tuple(node_ids or ()), incident))
        return set()

    def _features(client, node_ids, start, end, bucket):
        llamadas.append(("features", tuple(node_ids)))
        return {}

    monkeypatch.setattr(loader, "fetch_activity", _actividad)
    monkeypatch.setattr(loader, "fetch_backbone", _backbone)
    monkeypatch.setattr(loader, "fetch_confirmed", _confirmados)
    monkeypatch.setattr(loader, "fetch_node_features", _features)

    start = datetime(2026, 1, 1, tzinfo=UTC)
    wg = loader.load_window(object(), object(), start, start + timedelta(minutes=5), 60)

    assert [c[0] for c in llamadas] == ["activity", "backbone", "confirmed", "features"], (
        "la actividad va primero: define los nodos con los que se acota todo lo demás"
    )
    assert llamadas[1] == ("backbone", ("a", "b", "c"), False)
    assert llamadas[2] == ("confirmed", ("a", "b", "c"), False)
    assert [e["novel"] for e in wg.edges] == [False, True]


def test_load_window_sin_actividad_no_toca_el_backbone(monkeypatch) -> None:
    pytest.importorskip("torch")
    driver = _FakeDriver([])
    monkeypatch.setattr(loader, "fetch_activity", lambda d, s: [])
    monkeypatch.setattr(loader, "fetch_node_features", lambda *a, **k: {})
    start = datetime(2026, 1, 1, tzinfo=UTC)
    wg = loader.load_window(driver, object(), start, start + timedelta(minutes=5), 60)
    assert wg.num_nodes == 0
    assert driver.capturas == [], "sin nodos, fetch_backbone/fetch_confirmed no consultan"


# --- 6) El checkpoint se lee del disco una vez, no en cada pasada ---
def test_load_model_cachea_el_checkpoint_por_ruta_y_mtime(monkeypatch, tmp_path) -> None:
    import os
    import time

    from models import registry
    from services.inference import scoring
    from services.inference.loader import FEATURE_NAMES

    class _Servible:
        """Lo mínimo para pasar la guarda de esquema de `load_model`."""

        feature_names = list(FEATURE_NAMES)
        feature_schema = {"version": "stub", "names": list(FEATURE_NAMES)}

    ruta = tmp_path / "stgcn.pt"
    ruta.write_bytes(b"no hace falta que sea un checkpoint real")
    cargas: list[str] = []
    monkeypatch.setattr(registry, "load_checkpoint", lambda p: cargas.append(p) or _Servible())
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))
    scoring._MODEL_CACHE.clear()

    primero = scoring.load_model()
    segundo = scoring.load_model()
    assert primero is segundo and len(cargas) == 1, "misma ruta y mtime → mismo objeto"

    futuro = time.time() + 10
    os.utime(ruta, (futuro, futuro))
    tercero = scoring.load_model()
    assert tercero is not primero and len(cargas) == 2, "cambió el .pt → se recarga"
    scoring._MODEL_CACHE.clear()


# --- 7) Las features de una ventana grande van por tandas (ADR-23) ---
class _CHPorTandas:
    """Doble de ClickHouse: devuelve una fila por nodo recibido y anota el tamaño."""

    def __init__(self) -> None:
        self.tandas: list[int] = []

    def query(self, sql, parameters=None):
        nodos = parameters["nodes"]
        self.tandas.append(len(nodos))
        if "src_ip AS node" in sql:  # salientes: 15 columnas
            filas = [(n, 0, 2, 100, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0) for n in nodos]
        else:  # entrantes: 8 columnas
            filas = [(n, 0, 3, 50, 0, 0, 1, 0) for n in nodos]

        class _R:
            result_rows = filas

        return _R()


def test_las_features_de_una_ventana_grande_van_por_tandas() -> None:
    """Con miles de nodos, un solo `{nodes:Array(String)}` supera el campo HTTP de ClickHouse."""
    nodos = [f"usuario:lanl:U{i}@DOM1" for i in range(2 * loader.NODES_PER_QUERY + 7)]
    ch = _CHPorTandas()
    t0 = datetime(2026, 10, 1, tzinfo=UTC)
    agg = loader.fetch_node_features(ch, nodos, t0, t0 + timedelta(minutes=5), 60)
    assert max(ch.tandas) <= loader.NODES_PER_QUERY
    assert sum(ch.tandas) == 2 * len(nodos), "cada nodo, una vez por consulta (salida y entrada)"
    assert len(agg) == len(nodos)
    celda = agg[(nodos[-1], 0)]
    assert celda["out_flows"] == 2.0 and celda["in_flows"] == 3.0, "las dos mitades se juntan"
    assert celda["seen_identity"] == 1.0 and celda["seen_network"] == 1.0
