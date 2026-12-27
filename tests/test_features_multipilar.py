"""Features por bloque de pilar, máscara de disponibilidad y adyacencia multi-relación.

El modo de fallo que protege es mudo: una columna que nadie escribe queda en 0, el z-score
la colapsa y el modelo la lee como «no pasó».

1. Los bloques particionan `FEATURE_NAMES` y toda columna tiene un único productor.
2. Las 7 columnas originales conservan su valor y su posición.
3. La máscara (ADR-12) distingue «sin sensor» de «el sensor no vio nada».
4. La novedad se imputa por clase de arista (ADR-2).
5. Adyacencia `Σ_r w_r·Â_r`: `w_r` recibe gradiente sólo de los canales con aristas.
6. Un checkpoint de otro esquema no se sirve (ADR-12).
7. El entrenamiento deriva la misma clase de arista que el servicio.

Puros. Los casos que dependen de `entrenamiento/` están en
`entrenamiento/tests/test_features_multipilar.py`.
"""

from __future__ import annotations

import math
from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from models.gates import gate_feature_sign, gate_schema, gate_small_graph_ranking  # noqa: E402
from models.registry import load_checkpoint, save_checkpoint  # noqa: E402
from models.stgcn import (  # noqa: E402
    STGCN,
    normalize_adjacency,
    normalize_adjacency_stack,
    prepare_adjacency,
    prepare_input,
    served_feature_names,
)
from services.common.graph import (  # noqa: E402
    BACKBONE_CHANNEL,
    PILLARS,
    REL_CHANNELS,
    rel_channel_index,
    rel_for_pillar,
)
from services.inference.loader import (  # noqa: E402
    _CELL_SPEC,
    FEATURE_BLOCKS,
    FEATURE_NAMES,
    FEATURE_SCALING,
    LEGACY_FEATURE_NAMES,
    PILLAR_BLOCKS,
    PILLAR_EVENTS,
    PILLAR_MASKS,
    PILLAR_NOVELTY,
    assert_every_feature_written,
    build_window_graph,
    feature_index,
)

INICIO = datetime(2026, 1, 1, tzinfo=UTC)
FIN = INICIO + timedelta(minutes=5)


def _ventana(activity, feats=None, backbone=frozenset()):
    return build_window_graph(set(backbone), activity, feats or {}, INICIO, FIN, 60)


def _col(wg, nombre: str) -> torch.Tensor:
    return wg.features[:, :, feature_index(wg.feature_names)[nombre]]


def _valor(wg, nodo: str, nombre: str) -> float:
    return float(_col(wg, nombre)[:, wg.node_index[nodo]].max())


# --- 1) El esquema en sí ---
def test_los_bloques_particionan_el_esquema() -> None:
    """Ni columna huérfana ni columna en dos bloques: el `pillar dropout` no anularía la
    primera y anularía dos veces la segunda, sin error."""
    de_bloques: list[str] = []
    for nombres in FEATURE_BLOCKS.values():
        de_bloques.extend(nombres)

    assert sorted(de_bloques) == sorted(FEATURE_NAMES), (
        "los bloques y FEATURE_NAMES tienen que cubrirse exactamente"
    )
    assert len(de_bloques) == len(set(de_bloques)), "una columna en dos bloques"
    assert de_bloques == FEATURE_NAMES, (
        "FEATURE_NAMES se compone de los bloques en ese orden: si difiere, "
        "alguien la escribió a mano y los dos se van a desincronizar"
    )


def test_toda_columna_tiene_exactamente_un_productor() -> None:
    """La guarda de import `assert_every_feature_written`, ejecutada."""
    assert_every_feature_written()  # no levanta

    productores = (
        [c for c, _, _ in _CELL_SPEC]
        + ["novel_edges", "validated_frac", "degree", "total_events",
           "local_clustering", "k_core"]
        + list(PILLAR_NOVELTY.values())
        + list(PILLAR_MASKS.values())
    )
    assert sorted(productores) == sorted(FEATURE_NAMES)


def test_la_guarda_de_productores_falla_si_falta_uno(monkeypatch) -> None:
    """Una feature sin productor levanta nombrándola."""
    from services.inference import loader as loader_mod

    monkeypatch.setattr(loader_mod, "FEATURE_NAMES", [*FEATURE_NAMES, "p9_inventada"])
    with pytest.raises(KeyError, match="p9_inventada"):
        loader_mod.assert_every_feature_written()


def test_las_claves_de_celda_y_las_columnas_no_se_desincronizan() -> None:
    """`_CELL_SPEC` contra `_empty_cell`: el barrido lee la celda con `.get(clave, 0.0)`, así
    que una clave no declarada dejaría su columna en 0 sin error."""
    from services.inference import loader as loader_mod

    loader_mod.assert_cell_keys_declared()  # no levanta

    monkeypatched = (*loader_mod._CELL_SPEC, ("degree", "clave_inventada", False))
    original = loader_mod._CELL_SPEC
    loader_mod._CELL_SPEC = monkeypatched
    try:
        with pytest.raises(KeyError, match="clave_inventada"):
            loader_mod.assert_cell_keys_declared()
    finally:
        loader_mod._CELL_SPEC = original


def test_las_mascaras_son_bounded_y_no_se_normalizan() -> None:
    """Una máscara suele ser constante entre los nodos de la ventana y su z-score es 0:
    `bounded` preserva la señal «no lo veo» (ADR-12)."""
    for pilar in PILLARS:
        assert FEATURE_SCALING[PILLAR_MASKS[pilar]] == "bounded"

    x = torch.rand((2, 6, len(FEATURE_NAMES)))
    col = feature_index()
    for pilar in PILLARS:
        x[:, :, col[PILLAR_MASKS[pilar]]] = 1.0          # constante entre nodos
    from models.stgcn import normalize_features

    out = normalize_features(x, FEATURE_NAMES)
    for pilar in PILLARS:
        k = col[PILLAR_MASKS[pilar]]
        assert torch.allclose(out[:, :, k], x[:, :, k]), (
            f"la máscara {PILLAR_MASKS[pilar]} se normalizó: con el z-score "
            "entre nodos queda en 0 y el ADR-12 se apaga sin un solo error"
        )


def test_las_siete_originales_van_primeras_y_en_orden() -> None:
    """El esquema vigente conserva como prefijo las columnas legacy."""
    assert FEATURE_NAMES[: len(LEGACY_FEATURE_NAMES)] == LEGACY_FEATURE_NAMES
    # las 7 legacy, los bloques por pilar, la máscara y las dos estructurales del ADR-13
    assert len(FEATURE_NAMES) == 29, (
        "si cambia el ancho, revisá los checkpoints promovidos: dejan de servirse"
    )



# --- 1b) Las dos estructurales del ADR-13 ---
def test_las_estructurales_describen_la_adyacencia_de_la_ventana() -> None:
    """Un triángulo cerrado contra una estrella: con grados parecidos, en el triángulo los
    vecinos se conocen entre sí (C=1, core=2) y en la estrella no (C=0, core=1). `degree`
    solo no los separa (ADR-13)."""
    actividad = [
        # triángulo cerrado
        {"src": "t1", "dst": "t2", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "t2", "dst": "t3", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "t1", "dst": "t3", "proto": "TCP", "count": 1, "bytes": 1},
        # estrella: el centro habla con tres hojas que no se hablan entre sí
        {"src": "s0", "dst": "s1", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "s0", "dst": "s2", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "s0", "dst": "s3", "proto": "TCP", "count": 1, "bytes": 1},
    ]
    wg = _ventana(actividad)

    for nodo in ("t1", "t2", "t3"):
        assert _valor(wg, nodo, "local_clustering") == pytest.approx(1.0)
        assert _valor(wg, nodo, "k_core") == pytest.approx(2.0)
    for nodo in ("s0", "s1", "s2", "s3"):
        assert _valor(wg, nodo, "local_clustering") == pytest.approx(0.0)
        assert _valor(wg, nodo, "k_core") == pytest.approx(1.0)

    # el centro de la estrella tiene un grado más que un nodo del triángulo
    assert _valor(wg, "s0", "degree") == 3.0
    assert _valor(wg, "t1", "degree") == 2.0


def test_el_backbone_entra_en_las_estructurales_igual_que_en_degree() -> None:
    """Se calculan sobre la adyacencia unión, la que propaga la GNN: un par validado es una
    arista de la ventana aunque no haya tenido actividad."""
    actividad = [
        {"src": "a", "dst": "b", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "b", "dst": "c", "proto": "TCP", "count": 1, "bytes": 1},
    ]
    sin_backbone = _ventana(actividad)
    # el par a—c cierra el triángulo, y viene del backbone
    con_backbone = _ventana(actividad, backbone={("a", "c")})

    assert _valor(sin_backbone, "b", "local_clustering") == pytest.approx(0.0)
    assert _valor(con_backbone, "b", "local_clustering") == pytest.approx(1.0)
    assert _valor(sin_backbone, "b", "k_core") == pytest.approx(1.0)
    assert _valor(con_backbone, "b", "k_core") == pytest.approx(2.0)


def test_las_estructurales_se_difunden_sobre_los_buckets() -> None:
    """Son señales de ventana, como `degree` y `novel_edges`: constantes sobre T."""
    wg = _ventana([
        {"src": "a", "dst": "b", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "b", "dst": "c", "proto": "TCP", "count": 1, "bytes": 1},
        {"src": "a", "dst": "c", "proto": "TCP", "count": 1, "bytes": 1},
    ])
    for nombre in ("local_clustering", "k_core"):
        col = _col(wg, nombre)
        assert col.shape[0] == 5
        assert torch.allclose(col, col[0].expand_as(col))


def test_local_clustering_es_bounded_y_k_core_no() -> None:
    """`local_clustering` ya es una fracción en [0,1] y un z-score la colapsaría cuando todos
    valen lo mismo. `k_core` es un entero sin cota y se normaliza como `degree`."""
    assert FEATURE_SCALING["local_clustering"] == "bounded"
    assert FEATURE_SCALING["k_core"] == FEATURE_SCALING["degree"] == "count"


def test_las_estructurales_van_en_comunes_y_el_dropout_no_las_anula() -> None:
    """Se calculan sobre la unión de todas las clases de arista: son cross-pilar, y en un
    bloque de pilar el `pillar dropout` las anularía con él."""
    for nombre in ("local_clustering", "k_core"):
        assert nombre in FEATURE_BLOCKS["comunes"]
        for pilar, bloque in PILLAR_BLOCKS.items():
            assert nombre not in bloque, pilar

# --- 2) Las columnas originales no cambian ---
def test_las_columnas_legacy_valen_exactamente_lo_mismo() -> None:
    """Las 7 originales contra valores calculados a mano: si cambian, los resultados dejan
    de ser comparables con los de los modelos anteriores."""
    activity = [
        {"src": "a", "dst": "b", "rel": "CONECTO", "proto": "TCP", "count": 3, "bytes": 100},
        {"src": "a", "dst": "c", "rel": "CONECTO", "proto": "TCP", "count": 1, "bytes": 50},
    ]
    feats = {
        ("a", 0): {"out_flows": 4.0, "in_flows": 1.0, "out_bytes": 150.0,
                   "in_bytes": 20.0, "distinct_peers": 2.0},
        ("b", 1): {"in_flows": 3.0, "in_bytes": 900.0},
    }
    wg = _ventana(activity, feats, backbone={("a", "b")})

    # a: una validada (a-b) y una novedosa (a-c)
    assert _valor(wg, "a", "out_flows") == 4.0
    assert _valor(wg, "a", "in_flows") == 1.0
    assert _valor(wg, "a", "out_bytes_log") == pytest.approx(math.log1p(150.0))
    assert _valor(wg, "a", "in_bytes_log") == pytest.approx(math.log1p(20.0))
    assert _valor(wg, "a", "distinct_peers") == 2.0
    assert _valor(wg, "a", "novel_edges") == 1.0
    assert _valor(wg, "a", "validated_frac") == pytest.approx(0.5)
    assert _valor(wg, "b", "in_bytes_log") == pytest.approx(math.log1p(900.0))
    assert _valor(wg, "c", "validated_frac") == 0.0     # su única arista es novedosa


def test_la_union_de_la_adyacencia_no_cambio() -> None:
    """`adjacency` es la unión binaria: es lo que sirve un checkpoint de un canal."""
    activity = [
        {"src": "a", "dst": "b", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
        {"src": "b", "dst": "c", "rel": "EJECUTO", "proto": "", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity, backbone={("a", "c")})
    esperado = torch.zeros((3, 3))
    i = wg.node_index
    for u, v in (("a", "b"), ("b", "c"), ("a", "c")):
        esperado[i[u], i[v]] = esperado[i[v], i[u]] = 1.0
    assert torch.equal(wg.adjacency, esperado)
    assert torch.equal((wg.adjacency_by_rel.sum(dim=0) > 0).float(), wg.adjacency)


def test_una_clave_desconocida_en_la_celda_levanta() -> None:
    """Un typo en el nombre de una feature no puede ser un 0 silencioso."""
    with pytest.raises(KeyError, match="out_flowss"):
        _ventana(
            [{"src": "a", "dst": "b", "rel": "CONECTO", "proto": "", "count": 1, "bytes": 0}],
            {("a", 0): {"out_flowss": 9.0}},
        )


def test_una_clave_ausente_en_la_celda_es_cero() -> None:
    """La celda de un nodo que sólo recibe no trae agregados de sujeto."""
    wg = _ventana(
        [{"src": "a", "dst": "b", "rel": "CONECTO", "proto": "", "count": 1, "bytes": 0}],
        {("b", 0): {"in_flows": 2.0}},
    )
    assert _valor(wg, "b", "in_flows") == 2.0
    assert _valor(wg, "b", "p1_auth_events") == 0.0


# --- 3) La máscara de disponibilidad ---
def test_la_mascara_prende_solo_el_pilar_con_evidencia() -> None:
    activity = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity)
    for nodo in ("u", "h"):
        assert _valor(wg, nodo, "mask_identity") == 1.0
        for pilar in ("host", "network", "appdb"):
            assert _valor(wg, nodo, PILLAR_MASKS[pilar]) == 0.0, (
                f"{nodo}: {PILLAR_MASKS[pilar]} prendida sin evidencia de {pilar}"
            )


def test_un_nodo_con_dos_sensores_prende_dos_mascaras() -> None:
    """El mismo host visto por dos pilares."""
    activity = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
        {"src": "h", "dst": "bin", "rel": "EJECUTO", "proto": "", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity)
    assert _valor(wg, "h", "mask_identity") == 1.0
    assert _valor(wg, "h", "mask_host") == 1.0
    assert _valor(wg, "h", "mask_network") == 0.0


def test_la_mascara_del_receptor_sale_de_clickhouse() -> None:
    """Los agregados por pilar describen lo que hizo el sujeto: en un nodo que sólo recibe,
    `seen_<pilar>` es la única señal de que hubo sensor."""
    wg = _ventana(
        [{"src": "x", "dst": "y", "rel": "CONECTO", "proto": "TCP", "count": 1, "bytes": 1}],
        {("y", 0): {"in_flows": 5.0, "seen_identity": 1.0}},
    )
    assert _valor(wg, "y", "p1_auth_events") == 0.0
    assert _valor(wg, "y", "mask_identity") == 1.0, (
        "la mitad ClickHouse de la máscara no llegó: el receptor quedó sin sensor"
    )


# --- 4) La novedad por clase de arista ---
def test_la_novedad_se_imputa_al_pilar_de_su_arista() -> None:
    activity = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
        {"src": "h", "dst": "bin", "rel": "EJECUTO", "proto": "", "count": 1, "bytes": 0},
        {"src": "c", "dst": "url", "rel": "PIDIO", "proto": "", "count": 1, "bytes": 0},
        {"src": "c", "dst": "tabla", "rel": "CONSULTO", "proto": "", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity)
    assert _valor(wg, "u", "p1_novel_auth") == 1.0
    assert _valor(wg, "u", "p3_novel_peers") == 0.0
    assert _valor(wg, "bin", "p2_novel_binaries") == 1.0
    # P4 junta `PIDIO` y `CONSULTO`: son el mismo pilar
    assert _valor(wg, "c", "p4_novel_objects") == 2.0


def test_la_novedad_por_pilar_suma_la_total() -> None:
    """`novel_edges` es el agregado de las novedades por pilar."""
    activity = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
        {"src": "u", "dst": "h2", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
        {"src": "u", "dst": "p", "rel": "CONECTO", "proto": "TCP", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity)
    por_pilar = sum(_valor(wg, "u", PILLAR_NOVELTY[p]) for p in PILLARS)
    assert por_pilar == _valor(wg, "u", "novel_edges") == 3.0


def test_una_arista_validada_no_suma_novedad_en_ningun_pilar() -> None:
    activity = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity, backbone={("h", "u")})     # par validado, no dirigido
    assert _valor(wg, "u", "novel_edges") == 0.0
    assert _valor(wg, "u", "p1_novel_auth") == 0.0
    assert _valor(wg, "u", "validated_frac") == 1.0


# --- 5) La adyacencia multi-relación ---
def test_el_backbone_es_su_propio_canal() -> None:
    """ADR-4: «validada» es una clase de relación, no sólo un agregado."""
    # `c` tiene actividad: un par de backbone con un extremo inactivo no entra en la ventana
    wg = _ventana(
        [
            {"src": "a", "dst": "b", "rel": "CONECTO", "proto": "TCP", "count": 1, "bytes": 1},
            {"src": "b", "dst": "c", "rel": "CONECTO", "proto": "TCP", "count": 1, "bytes": 1},
        ],
        backbone={("a", "c")},
    )
    canal = rel_channel_index(wg.rel_channels)
    i = wg.node_index
    assert wg.adjacency_by_rel[canal[BACKBONE_CHANNEL], i["a"], i["c"]] == 1.0
    assert wg.adjacency_by_rel[canal["CONECTO"], i["a"], i["c"]] == 0.0
    assert wg.adjacency_by_rel[canal["CONECTO"], i["a"], i["b"]] == 1.0


def test_un_canal_vacio_se_normaliza_a_cero() -> None:
    """`Â_r` va sin self-loops: una clase de arista ausente aporta 0 y no `w_r·I`, que
    modularía la señal propia del nodo con el peso de una evidencia que no existe."""
    n = 4
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    pila[0, 0, 1] = pila[0, 1, 0] = 1.0
    norm = normalize_adjacency_stack(pila)
    assert float(norm[1].abs().sum()) == 0.0
    assert float(norm[0].abs().sum()) > 0.0
    assert float(norm[0].diagonal().abs().sum()) == 0.0, "no debe haber self-loops"


def test_la_via_multirelacion_coincide_con_la_de_un_canal() -> None:
    """Con un solo canal poblado y `softplus(w_0) = 1`, la vía multi-relación da lo mismo que
    un `GraphConv` de un canal con los mismos pesos y la adyacencia normalizada a mano."""
    torch.manual_seed(11)
    n, t, f = 5, 3, len(FEATURE_NAMES)
    adj = torch.zeros((n, n))
    for i, j in ((0, 1), (1, 2), (2, 3), (3, 4)):
        adj[i, j] = adj[j, i] = 1.0
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    pila[0] = adj

    modelo = STGCN(in_features=f, hidden=6, self_weight=True, relations=REL_CHANNELS)
    modelo.eval()
    conv = modelo.block1.g
    un_canal = STGCN(in_features=f, hidden=6, self_weight=True).block1.g
    un_canal.load_state_dict(
        {k: v for k, v in conv.state_dict().items() if k != "rel_weight"}
    )
    h = torch.rand((t, n, 6))
    grado = adj.sum(dim=1)
    a0 = adj / torch.sqrt(grado.unsqueeze(1) * grado.unsqueeze(0))

    with torch.no_grad():
        conv.rel_weight[0] = math.log(math.e - 1.0)
        multi = conv(h, normalize_adjacency_stack(pila))
        assert torch.allclose(multi, un_canal(h, a0), atol=1e-6)


def test_w_r_recibe_gradiente_solo_de_los_canales_que_existen() -> None:
    """Un canal vacío no puede mover `w_r`: dejaría de medir evidencia real."""
    torch.manual_seed(13)
    n, f = 6, len(FEATURE_NAMES)
    adj = torch.zeros((n, n))
    adj[0, 1] = adj[1, 0] = 1.0
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    pila[rel_channel_index()["AUTENTICO_EN"]] = adj

    modelo = STGCN(in_features=f, hidden=6, self_weight=True, relations=REL_CHANNELS)
    x = prepare_input(torch.rand((2, n, f)), modelo)
    modelo(x, prepare_adjacency(modelo, pila)).sum().backward()

    g = modelo.block1.g.rel_weight.grad
    k = rel_channel_index()["AUTENTICO_EN"]
    assert float(g[k]) != 0.0, "el canal poblado no recibió gradiente"
    otros = [float(g[i]) for i in range(len(REL_CHANNELS)) if i != k]
    assert all(v == 0.0 for v in otros), (
        f"un canal vacío recibió gradiente ({otros}): `w_r` dejaría de significar "
        "«cuánto pesa esta clase de evidencia»"
    )


def test_cruzar_las_dos_vias_levanta() -> None:
    """Un desajuste de forma no puede resolverse por adivinanza."""
    n, f = 4, len(FEATURE_NAMES)
    adj = torch.zeros((n, n))
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    x = torch.rand((2, n, f))

    multi = STGCN(in_features=f, hidden=4, self_weight=True, relations=REL_CHANNELS)
    uno = STGCN(in_features=f, hidden=4, self_weight=True)
    with pytest.raises(ValueError, match="clases de relación"):
        multi(prepare_input(x, multi), normalize_adjacency(adj))
    with pytest.raises(ValueError, match="clases de relación"):
        uno(prepare_input(x, uno), normalize_adjacency_stack(pila))


def test_prepare_adjacency_despacha_por_dimension() -> None:
    n = 4
    adj = torch.zeros((n, n))
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    pila[0, 0, 1] = pila[0, 1, 0] = 1.0
    f = len(FEATURE_NAMES)
    multi = STGCN(in_features=f, hidden=4, self_weight=True, relations=REL_CHANNELS)
    uno = STGCN(in_features=f, hidden=4, self_weight=True)

    assert prepare_adjacency(multi, pila).dim() == 3
    assert prepare_adjacency(multi, adj).dim() == 3      # unión → canal CONECTO
    assert prepare_adjacency(uno, pila).dim() == 2       # pila → unión binaria
    assert prepare_adjacency(uno, adj).dim() == 2
    with pytest.raises(ValueError, match="las dos en None"):
        prepare_adjacency(uno)


def test_un_multirelacion_exige_camino_propio() -> None:
    """Sin `self_weight`, un nodo con todos sus canales vacíos no aporta nada a su propio
    score: no falla, puntúa mal."""
    with pytest.raises(ValueError, match="self_weight"):
        STGCN(in_features=len(FEATURE_NAMES), hidden=4, relations=REL_CHANNELS)


# --- 6) El rechazo estricto del ADR-12 ---
def _modelo_legacy() -> STGCN:
    """Un STGCN con el esquema legacy de 7 columnas."""
    m = STGCN(in_features=len(LEGACY_FEATURE_NAMES), hidden=6, self_weight=True)
    m.eval()
    return m


def test_prepare_input_rechaza_otro_esquema_nombrando_las_dos_listas() -> None:
    x = torch.rand((2, 3, len(FEATURE_NAMES)))
    with pytest.raises(ValueError) as exc:
        prepare_input(x, _modelo_legacy(), FEATURE_NAMES)

    msg = str(exc.value)
    assert "7 columnas" in msg and f"{len(FEATURE_NAMES)} columnas" in msg
    assert "mask_appdb" in msg and "out_flows" in msg
    assert "p1_auth_events" in msg, "tiene que decir QUÉ columna sobra"


def test_el_rechazo_va_antes_del_despacho_por_normalizacion() -> None:
    """`INPUT_NORM_NONE` retorna temprano sin normalizar: con la guarda de esquema después,
    un checkpoint viejo llegaría hasta el `Conv1d`."""
    from models.stgcn import INPUT_NORM_NONE

    viejo = _modelo_legacy()
    viejo.input_norm = INPUT_NORM_NONE
    with pytest.raises(ValueError, match="no se puede servir"):
        prepare_input(torch.rand((2, 3, len(FEATURE_NAMES))), viejo, FEATURE_NAMES)


def test_load_model_no_sirve_un_checkpoint_de_otro_esquema(monkeypatch, tmp_path) -> None:
    """No sirve y no levanta: `load_model` corre en bucle en la inferencia y en el XAI, y un
    `raise` los tiraría por un checkpoint viejo. Cae al detector determinista."""
    from models import registry
    from services.inference import scoring

    ruta = tmp_path / "viejo.pt"
    save_checkpoint(_modelo_legacy(), ruta, meta={"version": "legacy"})
    monkeypatch.setattr(scoring.settings, "stgcn_checkpoint", str(ruta))
    scoring._MODEL_CACHE.clear()
    try:
        assert scoring.load_model() is None
    finally:
        scoring._MODEL_CACHE.clear()
    # y el .pt se carga igual: cargar no es poder servir
    assert load_checkpoint(ruta).in_features == len(LEGACY_FEATURE_NAMES)
    assert registry is not None


def test_los_gates_fallan_limpio_ante_otro_esquema() -> None:
    """Un esquema incompatible da un gate bloqueante que falla con su motivo, no un
    traceback."""
    viejo = _modelo_legacy()
    resultado = gate_schema(viejo)
    assert resultado is not None and not resultado.passed and resultado.blocking

    signo = gate_feature_sign(viejo)
    assert [r.name for r in signo] == ["esquema"]
    assert not signo[0].passed
    red_chica = gate_small_graph_ranking(viejo)
    assert red_chica.name == "esquema" and not red_chica.passed


def test_el_esquema_vigente_pasa_la_guarda() -> None:
    """El caso correcto no toca nada."""
    modelo = STGCN(
        in_features=len(FEATURE_NAMES), hidden=6, self_weight=True, relations=REL_CHANNELS
    )
    assert gate_schema(modelo) is None
    x = torch.rand((2, 4, len(FEATURE_NAMES)))
    assert prepare_input(x, modelo, FEATURE_NAMES).shape == x.shape
    assert served_feature_names(modelo) == FEATURE_NAMES
    assert served_feature_names(None, FEATURE_NAMES) == FEATURE_NAMES


def test_el_checkpoint_lleva_esquema_y_relaciones(tmp_path) -> None:
    """`feature_schema = {version, nombres_ordenados}` + `relations`, ida y vuelta."""
    modelo = STGCN(
        in_features=len(FEATURE_NAMES), hidden=6, self_weight=True, relations=REL_CHANNELS
    )
    ruta = tmp_path / "multipilar.pt"
    save_checkpoint(modelo, ruta, meta={"version": "t12"})
    vuelto = load_checkpoint(ruta)

    assert vuelto.feature_schema["version"] == modelo.feature_schema["version"]
    assert vuelto.feature_schema["names"] == FEATURE_NAMES
    assert vuelto.relations == REL_CHANNELS
    assert torch.allclose(
        vuelto.block1.g.rel_weight, modelo.block1.g.rel_weight
    ), "los pesos por clase de relación no viajaron"

    # y el modelo recargado calcula lo mismo
    n = 5
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    pila[0, 0, 1] = pila[0, 1, 0] = 1.0
    x = torch.rand((2, n, len(FEATURE_NAMES)))
    with torch.no_grad():
        a = prepare_adjacency(modelo, pila)
        assert torch.allclose(modelo(prepare_input(x, modelo), a),
                              vuelto(prepare_input(x, vuelto), a), atol=1e-6)


# --- 7) El puente entrenamiento ↔ servicio ---
def test_rel_for_pillar_cubre_los_cuatro_pilares() -> None:
    """El entrenamiento deriva la clase de arista de `pillar`: sin esto, `Â_r` existiría en
    servicio y no en entrenamiento."""
    assert rel_for_pillar("identity", "host:lanl:C17693") == "AUTENTICO_EN"
    assert rel_for_pillar("host", "proceso:lanl:P16") == "EJECUTO"
    assert rel_for_pillar("network", "ip:unsw:10.0.0.1") == "CONECTO"
    assert rel_for_pillar("appdb", "url:csic:/tienda/carrito") == "PIDIO"
    # P4 se parte por el tipo del destino, derivado de la clave del ADR-10
    assert rel_for_pillar("appdb", "objeto_db:demo:ventas.clientes") == "CONSULTO"
    # un id legacy (una IP) no parsea y cae en el default del pilar
    assert rel_for_pillar("network", "10.20.0.30") == "CONECTO"
    assert rel_for_pillar("", "10.20.0.30") == "CONECTO"


def test_los_agregados_por_pilar_se_piden_con_combinadores_if() -> None:
    """Dos consultas en total, y las columnas legacy sin agrupar por pilar: los pares únicos
    de la unión no son la suma de los únicos por grupo."""
    from services.inference import loader as loader_mod

    consultas: list[str] = []

    class _FakeCH:
        def query(self, sql, parameters=None):
            consultas.append(sql)

            class _R:
                result_rows: list = []

            return _R()

    loader_mod.fetch_node_features(_FakeCH(), ["a"], INICIO, FIN, 60)
    assert len(consultas) == 2, "el fan-out por pilar no puede costar una consulta por pilar"
    junto = "\n".join(consultas)
    for pilar in PILLARS:
        assert f"pillar = '{pilar}'" in junto, pilar
    assert "uniqExactIf" in junto and "countIf" in junto
    assert "outcome = 'failure'" in junto, "p1_failed_logins necesita la migración 04"
    assert "uniqExact(dst_ip) AS peers" in junto, (
        "`distinct_peers` tiene que seguir siendo el único de la unión"
    )
    # y el `GROUP BY` de las legacy sigue siendo (node, bkt)
    assert junto.count("GROUP BY node, bkt") == 2


def test_el_fan_out_de_las_filas_a_columnas() -> None:
    """Una fila de cada consulta, y cada valor en la columna de su nombre."""
    from services.inference import loader as loader_mod

    class _FakeCH:
        def __init__(self):
            self.n = 0

        def query(self, sql, parameters=None):
            self.n += 1
            filas = (
                # node, bkt, flows, bytes, peers, p1_ev, p1_tg, p1_fail,
                # p2_ev, p2_bin, p3_ev, p3_ports, p4_ev, p4_obj, p4_payload
                [["n1", 0, 10, 500, 3, 4, 2, 1, 3, 2, 3, 5, 0, 0, 0]]
                if self.n == 1
                # node, bkt, flows, bytes, p1_ev, p2_ev, p3_ev, p4_ev
                else [["n1", 0, 7, 200, 0, 0, 7, 0]]
            )

            class _R:
                result_rows = filas

            return _R()

    agg = loader_mod.fetch_node_features(_FakeCH(), ["n1"], INICIO, FIN, 60)
    celda = agg[("n1", 0)]
    assert celda["out_flows"] == 10 and celda["out_bytes"] == 500
    assert celda["distinct_peers"] == 3
    assert celda["p1_auth_events"] == 4 and celda["p1_auth_targets"] == 2
    assert celda["p1_failed_logins"] == 1
    assert celda["p2_exec_events"] == 3 and celda["p2_distinct_binaries"] == 2
    assert celda["p3_flow_events"] == 3 and celda["p3_distinct_ports"] == 5
    assert celda["p4_req_events"] == 0
    assert celda["in_flows"] == 7 and celda["in_bytes"] == 200
    # las marcas de visibilidad: identidad/host/red sí, appdb no
    assert celda["seen_identity"] == 1.0 and celda["seen_host"] == 1.0
    assert celda["seen_network"] == 1.0 and celda["seen_appdb"] == 0.0
    # y los conteos de eventos por pilar son los que prenden la máscara
    assert set(PILLAR_EVENTS.values()) <= set(FEATURE_NAMES)
