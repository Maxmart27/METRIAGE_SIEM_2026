"""Inyección de novedad por pilar y penalización de monotonía por columna.

Sin positivos de un pilar, el modelo no aprende su columna de novedad.
`inject_pillar_novelty` agrega un prior sintético (no es evidencia) y `monotonicity_penalty`
fija el signo en cada columna de novedad.
"""
from __future__ import annotations

import pytest

torch = pytest.importorskip("torch")

from models.gates import synthetic_window  # noqa: E402
from models.stgcn import Z_CLAMP, normalize_features  # noqa: E402
from services.common.graph import (  # noqa: E402
    REL_CHANNELS,
    rel_channel_index,
    rel_for_pillar,
)
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    PILLAR_MASKS,
    PILLAR_NOVELTY,
    feature_index,
)

from entrenamiento.train import (  # noqa: E402
    _PILLAR_DISTINCT,
    inject_pillar_novelty,
    monotonicity_penalty,
)

COL = feature_index()
PILARES = ("identity", "host", "appdb")


def _ventana(n: int = 20, relaciones: bool = False):
    """Ventana en cero: todo lo que aparezca lo puso la inyección."""
    feats = torch.zeros((2, n, len(FEATURE_NAMES)))
    adj = torch.zeros((len(REL_CHANNELS), n, n)) if relaciones else torch.zeros((n, n))
    return feats, adj, torch.zeros(n)


class _Stub:
    """Modelo lineal que lee las features por nombre."""

    def __init__(self, pesos: dict[str, float]) -> None:
        self.input_norm = "window_zscore_v2"
        self.feature_names = list(FEATURE_NAMES)
        self.w = torch.tensor(
            [pesos.get(n, 0.0) for n in FEATURE_NAMES], dtype=torch.float32
        )

    def __call__(self, x, a_hat):  # (T,N,F) → (N,)
        return (x.mean(dim=0) * self.w).sum(dim=1)


# La inyección
@pytest.mark.parametrize("pilar", PILARES)
def test_marca_solo_al_origen_y_escribe_la_columna_del_pilar(pilar) -> None:
    """El origen gana la novedad en la columna de su pilar y es el único positivo; las víctimas
    reciben una arista nueva y siguen benignas."""
    feats, adj, labels = _ventana()
    gen = torch.Generator().manual_seed(5)
    f2, a2, y2 = inject_pillar_novelty(feats, adj, labels, gen, p=1.0, pillar=pilar)

    assert int(y2.sum()) == 1, "exactamente un positivo nuevo: el origen"
    i = int(y2.nonzero()[0, 0])
    novedad = COL[PILLAR_NOVELTY[pilar]]
    assert float(f2[0, i, novedad]) >= 3.0
    assert float(f2[0, i, COL["novel_edges"]]) == float(f2[0, i, novedad])
    assert float(f2[0, i, COL[_PILLAR_DISTINCT[pilar]]]) == float(f2[0, i, novedad])
    assert float(f2[0, i, COL[PILLAR_MASKS[pilar]]]) == 1.0, "el sensor que vio la arista"
    assert float(f2[0, i, COL["distinct_peers"]]) == float(f2[0, i, novedad])
    for otro, columna in PILLAR_NOVELTY.items():
        if otro != pilar:
            assert float(f2[:, :, COL[columna]].sum()) == 0.0, f"{otro} no se toca"

    victimas = [j for j in range(20) if j != i and float(f2[0, j, novedad]) > 0]
    assert 3 <= len(victimas) <= 9
    assert all(float(f2[0, j, novedad]) == 1.0 for j in victimas)
    assert all(float(f2[0, j, COL[PILLAR_MASKS[pilar]]]) == 1.0 for j in victimas)
    assert all(float(y2[j]) == 0.0 for j in victimas), "las víctimas siguen benignas"
    assert all(float(a2[i, j]) == 1.0 and float(a2[j, i]) == 1.0 for j in victimas)
    # `total_events` sigue siendo out + in
    assert torch.equal(
        f2[:, :, COL["total_events"]], f2[:, :, COL["out_flows"]] + f2[:, :, COL["in_flows"]]
    )
    # la entrada original no se muta
    assert float(labels.sum()) == 0.0 and float(feats.sum()) == 0.0 and float(adj.sum()) == 0.0


@pytest.mark.parametrize("pilar", PILARES)
def test_las_aristas_entran_por_el_canal_de_su_clase(pilar) -> None:
    """En otro canal, las aristas del atacante las ponderaría el `w_r` equivocado."""
    feats, adj, labels = _ventana(relaciones=True)
    gen = torch.Generator().manual_seed(9)
    _, a2, y2 = inject_pillar_novelty(feats, adj, labels, gen, p=1.0, pillar=pilar)

    canal = rel_channel_index()[rel_for_pillar(pilar)]
    i = int(y2.nonzero()[0, 0])
    assert float(a2[canal, i].sum()) >= 3
    otros = [c for c in range(len(REL_CHANNELS)) if c != canal]
    assert float(a2[otros].sum()) == 0.0, "sólo el canal de la clase del pilar"


def test_p_cero_deja_todo_intacto() -> None:
    feats, adj, labels = _ventana()
    gen = torch.Generator().manual_seed(1)
    f2, a2, y2 = inject_pillar_novelty(feats, adj, labels, gen, p=0.0)
    assert torch.equal(f2, feats) and torch.equal(a2, adj) and torch.equal(y2, labels)


def test_sortea_los_tres_pilares() -> None:
    """Sin `pillar`, cada ventana sortea uno de los tres."""
    feats, adj, labels = _ventana()
    gen = torch.Generator().manual_seed(2)
    vistos: set[str] = set()
    for _ in range(60):
        f2, _, _ = inject_pillar_novelty(feats, adj, labels, gen, p=1.0)
        for pilar, columna in PILLAR_NOVELTY.items():
            if float(f2[:, :, COL[columna]].sum()) > 0:
                vistos.add(pilar)
    assert vistos == set(PILARES), vistos


def test_rechaza_el_pilar_de_red() -> None:
    """La red tiene su propia inyección: pedirla acá es un error."""
    feats, adj, labels = _ventana()
    with pytest.raises(ValueError, match="inject_lateral_movement"):
        inject_pillar_novelty(
            feats, adj, labels, torch.Generator().manual_seed(0), p=1.0, pillar="network"
        )


def test_es_reproducible_con_la_misma_semilla() -> None:
    feats, adj, labels = _ventana()
    a = inject_pillar_novelty(feats, adj, labels, torch.Generator().manual_seed(4), p=1.0)
    b = inject_pillar_novelty(feats, adj, labels, torch.Generator().manual_seed(4), p=1.0)
    assert all(torch.equal(u, v) for u, v in zip(a, b, strict=True))


# La penalización por columna
def test_la_penalizacion_cubre_la_novedad_de_cada_pilar() -> None:
    """El control negativo lee la novedad de red y nada de las otras tres: tiene que pagar."""
    x, adj = synthetic_window()
    suben = [
        COL["novel_edges"],
        *(COL[c] for c in PILLAR_NOVELTY.values()),
        COL["p1_failed_logins"],
    ]
    bajan = [COL["validated_frac"]]

    def pen(model) -> float:
        xi = normalize_features(x, clamp=Z_CLAMP).requires_grad_(True)
        return float(monotonicity_penalty(model(xi, adj), xi, suben, bajan, margin=0.05))

    del_diseno = _Stub(
        {c: 1.0 for c in ("novel_edges", "p1_failed_logins", *PILLAR_NOVELTY.values())}
        | {"validated_frac": -1.0}
    )
    solo_red = _Stub({"novel_edges": 1.0, "p3_novel_peers": 1.0, "validated_frac": -1.0})

    assert pen(del_diseno) < 1e-6
    assert pen(solo_red) > 0.1
