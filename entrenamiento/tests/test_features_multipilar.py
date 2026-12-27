"""`pillar_dropout` y la muestra dispersa con tipo de arista (ADR-12, ADR-18).

El dropout anula el bloque de un pilar y su máscara, y nada más; `Sample` guarda `(2,E)` más
el canal de cada arista y reconstruye la adyacencia. El resto del esquema de features se prueba
en `tests/test_features_multipilar.py`.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from services.common.graph import (  # noqa: E402
    BACKBONE_CHANNEL,
    PILLARS,
    REL_CHANNELS,
    rel_channel_index,
)
from services.inference.loader import (  # noqa: E402
    FEATURE_BLOCKS,
    FEATURE_NAMES,
    PILLAR_BLOCKS,
    PILLAR_MASKS,
    build_window_graph,
    feature_index,
)

from entrenamiento.dataset import Sample, edge_type_from_dense  # noqa: E402
from entrenamiento.train import pillar_dropout  # noqa: E402

INICIO = datetime(2026, 1, 1, tzinfo=UTC)
FIN = INICIO + timedelta(minutes=5)


def _ventana(activity, feats=None, backbone=frozenset()):
    return build_window_graph(set(backbone), activity, feats or {}, INICIO, FIN, 60)


# `pillar_dropout`
def test_pillar_dropout_anula_el_bloque_y_su_mascara() -> None:
    """Con las features en 0 y la máscara en 1, el modelo aprendería «el sensor está y no vio
    nada», lo contrario de lo que se simula (ADR-12)."""
    col = feature_index()
    x = torch.ones((3, 5, len(FEATURE_NAMES)))
    gen = torch.Generator().manual_seed(1)
    out, apagados = pillar_dropout(x, gen, p=1.0)

    assert sorted(apagados) == sorted(PILLARS)
    for pilar in PILLARS:
        for nombre in (*PILLAR_BLOCKS[pilar], PILLAR_MASKS[pilar]):
            assert float(out[:, :, col[nombre]].abs().max()) == 0.0, nombre


def test_pillar_dropout_no_toca_comunes() -> None:
    """Los agregados comunes siguen describiendo al nodo aunque falte un sensor."""
    col = feature_index()
    x = torch.ones((2, 4, len(FEATURE_NAMES)))
    out, _ = pillar_dropout(x, torch.Generator().manual_seed(2), p=1.0)
    for nombre in FEATURE_BLOCKS["comunes"]:
        assert float(out[:, :, col[nombre]].min()) == 1.0, nombre


def test_pillar_dropout_apaga_un_pilar_y_deja_los_otros() -> None:
    col = feature_index()
    x = torch.ones((2, 4, len(FEATURE_NAMES)))
    # una semilla que apaga exactamente un pilar
    for semilla in range(50):
        out, apagados = pillar_dropout(x, torch.Generator().manual_seed(semilla), p=0.3)
        if len(apagados) == 1:
            break
    else:
        pytest.fail("ninguna semilla apagó exactamente un pilar")

    apagado = apagados[0]
    for pilar in PILLARS:
        vivo = float(out[:, :, col[PILLAR_MASKS[pilar]]].min())
        assert vivo == (0.0 if pilar == apagado else 1.0), pilar


def test_pillar_dropout_con_p_cero_es_la_identidad() -> None:
    x = torch.rand((2, 4, len(FEATURE_NAMES)))
    out, apagados = pillar_dropout(x, torch.Generator().manual_seed(9), p=0.0)
    assert apagados == [] and torch.equal(out, x)


def test_pillar_dropout_no_muta_la_entrada() -> None:
    x = torch.ones((2, 3, len(FEATURE_NAMES)))
    copia = x.clone()
    pillar_dropout(x, torch.Generator().manual_seed(3), p=1.0)
    assert torch.equal(x, copia)


def test_sample_reconstruye_la_adyacencia_por_clase() -> None:
    """Se guarda `(2,E)` más `(E,)` y se densifica bajo demanda (ADR-18)."""
    activity = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 1, "bytes": 0},
        {"src": "h", "dst": "b", "rel": "EJECUTO", "proto": "", "count": 1, "bytes": 0},
    ]
    wg = _ventana(activity, backbone={("u", "b")})
    s = Sample.from_window(wg, torch.zeros(wg.num_nodes), INICIO)

    assert s.edge_type is not None and s.edge_type.shape[0] == s.edge_index.shape[1]
    assert torch.equal(s.adjacency, wg.adjacency)
    assert torch.equal(s.adjacency_by_rel, wg.adjacency_by_rel)


def test_sample_sin_tipos_no_inventa_canales() -> None:
    """Una muestra sin `edge_type` se entrena como una sola clase de arista."""
    wg = _ventana(
        [{"src": "a", "dst": "b", "rel": "CONECTO", "proto": "", "count": 1, "bytes": 0}]
    )
    s = Sample(
        features=wg.features,
        edge_index=torch.zeros((2, 0), dtype=torch.long),
        num_nodes=wg.num_nodes,
        labels=torch.zeros(wg.num_nodes),
        node_ids=wg.node_ids,
        window_start=INICIO,
    )
    assert s.edge_type is None and s.adjacency_by_rel is None


def test_un_par_en_dos_canales_conserva_el_de_actividad() -> None:
    """La forma dispersa guarda un canal por arista. En un par con actividad y backbone queda el
    de actividad; que esté validado llega por `validated_frac` y por la novedad."""
    pila = torch.zeros((len(REL_CHANNELS), 2, 2))
    canal = rel_channel_index()
    for c in (canal["CONECTO"], canal[BACKBONE_CHANNEL]):
        pila[c, 0, 1] = pila[c, 1, 0] = 1.0
    ei = torch.tensor([[0], [1]], dtype=torch.long)
    assert edge_type_from_dense(pila, ei).tolist() == [canal["CONECTO"]]
