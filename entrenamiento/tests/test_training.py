"""Utilidades del entrenamiento: corte de datasets, métricas, submuestreo, inyección lateral,
penalización de monotonía y selección de época.

La normalización y los gates se prueban en `tests/test_training.py`.
"""
from __future__ import annotations

import pytest

torch = pytest.importorskip("torch")

from models.gates import (  # noqa: E402
    synthetic_window,
)
from models.stgcn import (  # noqa: E402
    INPUT_NORM,
    Z_CLAMP,
    normalize_features,
)
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
)


class _StubModel:
    """Modelo lineal con signos conocidos por feature, para no entrenar nada."""

    def __init__(self, weights: dict[str, float], input_norm: str = INPUT_NORM):
        self.input_norm = input_norm
        self.feature_names = list(FEATURE_NAMES)
        self.w = torch.tensor(
            [weights.get(n, 0.0) for n in FEATURE_NAMES], dtype=torch.float32
        )

    def __call__(self, x, a_hat):  # (T,N,F) → (N,)
        return (x.mean(dim=0) * self.w).sum(dim=1)


# Corte disjunto backbone / entrenamiento
def _csv_falso(tmp_path, filas: int):
    ruta = tmp_path / "nf.csv"
    lineas = ["IPV4_SRC_ADDR,IPV4_DST_ADDR,PROTOCOL,IN_BYTES,OUT_BYTES,Label,Attack"]
    lineas += [f"10.0.0.{i},10.0.1.{i},6,100,200,0,Benign" for i in range(filas)]
    ruta.write_text("\n".join(lineas) + "\n", encoding="utf-8")
    return ruta


def test_iter_nf_rows_offset_y_limit_son_disjuntos(tmp_path) -> None:
    """Separa el período de baseline del tramo de entrenamiento."""
    from entrenamiento.nfdata import iter_nf_rows

    ruta = _csv_falso(tmp_path, 10)
    baseline = [r["IPV4_SRC_ADDR"] for r in iter_nf_rows(ruta, limit=4)]
    entreno = [r["IPV4_SRC_ADDR"] for r in iter_nf_rows(ruta, limit=4, offset=4)]

    assert baseline == [f"10.0.0.{i}" for i in range(4)]
    assert entreno == [f"10.0.0.{i}" for i in range(4, 8)]
    assert not set(baseline) & set(entreno), "los tramos tienen que ser disjuntos"


def test_iter_nf_rows_offset_mayor_al_archivo(tmp_path) -> None:
    from entrenamiento.nfdata import iter_nf_rows

    assert list(iter_nf_rows(_csv_falso(tmp_path, 3), offset=100)) == []


def test_has_time_column_detecta_la_v2(tmp_path) -> None:
    """Los NF-*-v2 no traen tiempo: se cortan por filas, no por fecha."""
    from entrenamiento.nfdata import has_time_column

    assert has_time_column(_csv_falso(tmp_path, 2)) is False


# Utilidades de entrenamiento
def test_un_solo_extremo_del_rango_se_completa_con_los_eventos() -> None:
    import argparse
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from entrenamiento.train import _resolve_range

    lo, hi = datetime(2026, 10, 1, tzinfo=UTC), datetime(2026, 10, 9, tzinfo=UTC)
    ds = SimpleNamespace(data_time_range=lambda *a: (lo, hi))

    def rango(start=None, end=None):
        return _resolve_range(argparse.Namespace(start=start, end=end), None, ds)

    medio = datetime(2026, 10, 5, tzinfo=UTC)
    assert rango() == (lo, hi)
    assert rango(start="2026-10-05") == (medio, hi), "sin zona se toma como UTC"
    assert rango(end="2026-10-05T00:00:00+00:00") == (lo, medio)
    assert rango("2026-10-05", "2026-10-06") == (medio, datetime(2026, 10, 6, tzinfo=UTC))


def test_roc_auc_con_empates() -> None:
    from entrenamiento.train import _roc_auc

    assert _roc_auc([0.9, 0.8, 0.2, 0.1], [1, 1, 0, 0]) == 1.0
    assert _roc_auc([0.5, 0.5, 0.5, 0.5], [1, 1, 0, 0]) == 0.5


def test_roc_auc_sin_una_de_las_clases_es_nan() -> None:
    import math

    from entrenamiento.train import _roc_auc

    assert math.isnan(_roc_auc([0.9, 0.8], [1, 1]))


def test_split_list() -> None:
    from entrenamiento.train import _split_list

    assert _split_list("unsw, cse-cic ") == ["unsw", "cse-cic"]
    assert _split_list("") is None
    assert _split_list(None) is None


def _muestra_trazable(n: int = 30):
    """Tensores donde cada posición delata el nodo original, para ver si el submuestreo recorta
    todo en el mismo orden."""
    feats = torch.zeros((2, n, len(FEATURE_NAMES)))
    for i in range(n):
        feats[:, i, 0] = float(i)
    adj = torch.zeros((n, n))
    for i in range(n):
        for j in range(n):
            adj[i, j] = i * 100.0 + j
    labels = torch.arange(n, dtype=torch.float32)
    return feats, adj, labels


def test_subsample_recorta_alineado() -> None:
    from entrenamiento.train import subsample_nodes

    feats, adj, labels = _muestra_trazable()
    gen = torch.Generator().manual_seed(3)
    f2, a2, y2 = subsample_nodes(feats, adj, labels, gen, min_nodes=5)

    k = y2.shape[0]
    assert 5 <= k <= 30
    assert f2.shape == (2, k, len(FEATURE_NAMES)) and a2.shape == (k, k)
    for p in range(k):
        nodo = float(y2[p])
        assert float(f2[0, p, 0]) == nodo, "features y labels desalineados"
        for q in range(k):
            assert float(a2[p, q]) == nodo * 100.0 + float(y2[q])


def test_subsample_es_reproducible_y_respeta_el_minimo() -> None:
    from entrenamiento.train import subsample_nodes

    feats, adj, labels = _muestra_trazable()
    a = subsample_nodes(feats, adj, labels, torch.Generator().manual_seed(9), min_nodes=10)
    b = subsample_nodes(feats, adj, labels, torch.Generator().manual_seed(9), min_nodes=10)
    assert torch.equal(a[2], b[2])
    assert a[2].shape[0] >= 10

    # ventana ya chica: intacta
    chica = subsample_nodes(feats[:, :8], adj[:8, :8], labels[:8],
                            torch.Generator().manual_seed(9), min_nodes=10)
    assert chica[2].shape[0] == 8


def test_monotonicity_penalty_castiga_el_signo_invertido() -> None:
    """Un modelo con los signos del diseño (ADR-2, ADR-4) no paga; uno invertido, sí. Las columnas
    por pilar se prueban en `test_novedad_multipilar.py`."""
    from entrenamiento.train import monotonicity_penalty

    k_novel = FEATURE_NAMES.index("novel_edges")
    k_val = FEATURE_NAMES.index("validated_frac")
    x, adj = synthetic_window()

    def pen(model) -> float:
        xi = normalize_features(x, clamp=Z_CLAMP).requires_grad_(True)
        logits = model(xi, adj)
        return float(monotonicity_penalty(logits, xi, [k_novel], [k_val], margin=0.05))

    alineado = _StubModel({"novel_edges": +1.0, "validated_frac": -1.0})
    invertido = _StubModel({"novel_edges": -1.0, "validated_frac": +1.0})
    assert pen(alineado) < 1e-6
    assert pen(invertido) > 0.1


def test_inject_lateral_marca_solo_al_origen() -> None:
    """Sólo el origen del barrido queda positivo; las víctimas siguen benignas, y así se distingue
    al activo comprometido de sus receptores."""
    from entrenamiento.train import inject_lateral_movement

    feats, adj, labels = _muestra_trazable(20)
    labels = torch.zeros(20)
    gen = torch.Generator().manual_seed(5)
    f2, a2, y2 = inject_lateral_movement(feats, adj, labels, gen, p=1.0)

    assert int(y2.sum()) == 1, "exactamente un positivo nuevo: el origen"
    i = int(y2.nonzero()[0, 0])
    k_novel = FEATURE_NAMES.index("novel_edges")
    k_val = FEATURE_NAMES.index("validated_frac")
    assert float(f2[0, i, k_novel]) >= 3.0, "el origen gana aristas novedosas"
    assert float(f2[0, i, k_val]) <= float(feats[0, i, k_val]) + 1e-6
    # las víctimas ganaron UNA novedosa pero siguen con label 0
    victimas = [j for j in range(20) if j != i and float(f2[0, j, k_novel]) > float(feats[0, j, k_novel])]
    assert 3 <= len(victimas) <= 9
    # la entrada original no se muta
    assert float(labels.sum()) == 0.0
    # p=0 → intacta
    f3, _, y3 = inject_lateral_movement(feats, adj, labels, gen, p=0.0)
    assert torch.equal(f3, feats) and torch.equal(y3, labels)


# El split por grupo y la clave de selección
def test_split_por_grupo_deja_validacion_de_cada_dataset() -> None:
    """Un único split temporal sobre la concatenación mandaría un dataset entero a validación."""
    from datetime import UTC, datetime, timedelta

    from entrenamiento.dataset import Sample
    from entrenamiento.train import _split_por_grupo

    def ventana(t0, i):
        return Sample(
            features=torch.zeros((1, 2, len(FEATURE_NAMES))),
            edge_index=torch.zeros((2, 0), dtype=torch.long),
            num_nodes=2, labels=torch.zeros(2), node_ids=["a", "b"],
            window_start=t0 + timedelta(minutes=i),
        )

    agosto = datetime(2026, 8, 5, tzinfo=UTC)
    septiembre = datetime(2026, 9, 14, tzinfo=UTC)
    g_agosto = [ventana(agosto, i) for i in range(10)]
    g_septiembre = [ventana(septiembre, i) for i in range(10)]

    train_s, val_s = _split_por_grupo([g_agosto, g_septiembre], val_frac=0.2)
    assert len(train_s) == 16 and len(val_s) == 4
    assert {s.window_start.month for s in val_s} == {8, 9}, (
        "la validación tiene que tener ventanas de LOS DOS datasets"
    )
    for s in val_s:  # y dentro de cada grupo son las últimas
        t0 = agosto if s.window_start.month == 8 else septiembre
        assert s.window_start >= t0 + timedelta(minutes=8)


def test_clave_de_seleccion_prefiere_pr_auc_y_tolera_nan() -> None:
    """Con umbral fijo el F1 es ruido: decide PR-AUC. Un PR-AUC indefinido no gana ni bloquea, y la
    elegibilidad manda sobre todo."""
    from entrenamiento.train import _clave_de_seleccion

    assert _clave_de_seleccion(1, {"f1": 0.0, "pr_auc": 0.6}) > _clave_de_seleccion(
        1, {"f1": 0.3, "pr_auc": 0.2}
    )
    assert _clave_de_seleccion(0, {"f1": 0.9, "pr_auc": 0.9}) < _clave_de_seleccion(
        1, {"f1": 0.0, "pr_auc": 0.0}
    )
    indefinido = _clave_de_seleccion(1, {"f1": 0.1, "pr_auc": float("nan")})
    assert indefinido == (1, -1.0, 0.1)
    assert indefinido < _clave_de_seleccion(1, {"f1": 0.0, "pr_auc": 0.0})
    # con PR-AUC empatado, desempata el F1
    assert _clave_de_seleccion(1, {"f1": 0.2, "pr_auc": 0.5}) > _clave_de_seleccion(
        1, {"f1": 0.1, "pr_auc": 0.5}
    )
