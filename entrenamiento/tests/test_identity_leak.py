"""`entrenamiento.identity_leak`: ¿una feature es casi constante por nodo? (ADR-13)

Los casos son construidos y su resultado se conoce de antemano: un id puro, una columna sin
estructura por nodo y muestras sin datos suficientes.
"""
from __future__ import annotations

import math

import pytest

from entrenamiento.identity_leak import (
    MIN_OBS_POR_NODO,
    UMBRAL_FUGA,
    FeatureLeak,
    identity_leak,
    observations_by_node,
    summarize,
    variance_ratio,
)

torch = pytest.importorskip("torch")

from services.inference.loader import FEATURE_NAMES, feature_index  # noqa: E402


# La descomposición de varianza
def test_una_columna_constante_por_nodo_es_fuga_pura() -> None:
    """Varianza intra 0 da ratio 0: un modelo que lea esa columna puede reconocer al activo."""
    por_nodo = {"a": [5.0, 5.0, 5.0], "b": [9.0, 9.0], "c": [1.0, 1.0, 1.0, 1.0]}
    ratio, intra, entre, n_nodos, n_obs = variance_ratio(por_nodo)

    assert ratio == pytest.approx(0.0)
    assert intra == pytest.approx(0.0)
    assert entre > 0.0
    assert (n_nodos, n_obs) == (3, 9)
    assert FeatureLeak("id_disfrazado", ratio, intra, entre, n_nodos, n_obs).fuga


def test_una_columna_sin_estructura_por_nodo_no_es_fuga() -> None:
    """Misma distribución en todos los nodos: la columna no identifica a nadie."""
    por_nodo = {
        "a": [1.0, 2.0, 3.0, 4.0],
        "b": [1.0, 2.0, 3.0, 4.0],
        "c": [1.0, 2.0, 3.0, 4.0],
    }
    ratio, intra, entre, _, _ = variance_ratio(por_nodo)

    # las medias coinciden: la columna no distingue nodos, pero tampoco aporta señal
    assert entre == pytest.approx(0.0)
    assert math.isinf(ratio)
    assert intra > 0.0
    assert FeatureLeak("ruido", ratio, intra, entre, 3, 12).veredicto == "sin-señal"


def test_el_ratio_es_invariante_a_la_escala() -> None:
    """El informe compara en una misma tabla columnas en escalas muy distintas."""
    por_nodo = {"a": [1.0, 2.0, 4.0], "b": [10.0, 11.0, 9.0], "c": [5.0, 5.5, 6.0]}
    escalado = {k: [v * 1000.0 for v in vs] for k, vs in por_nodo.items()}

    assert variance_ratio(escalado)[0] == pytest.approx(variance_ratio(por_nodo)[0])


def test_los_nodos_con_una_sola_observacion_quedan_afuera() -> None:
    """Con una sola observación la varianza intra es 0 por definición: contarla empujaría el
    ratio hacia «fuga» sin evidencia."""
    con_efimeros = {"a": [1.0, 3.0], "b": [10.0, 12.0], "efimero": [7.0]}
    sin_efimeros = {"a": [1.0, 3.0], "b": [10.0, 12.0]}

    assert variance_ratio(con_efimeros) == variance_ratio(sin_efimeros)
    assert variance_ratio(con_efimeros)[3] == 2, "el efímero no cuenta como nodo"
    assert MIN_OBS_POR_NODO == 2


def test_sin_nodos_suficientes_el_ratio_es_nan_y_no_revienta() -> None:
    """Con un corpus demasiado chico el resultado es `nan`, no un número inventado."""
    for degenerado in ({}, {"a": [1.0, 2.0]}, {"a": [1.0], "b": [2.0]}):
        ratio, intra, entre, _, _ = variance_ratio(degenerado)
        assert math.isnan(ratio) and math.isnan(intra) and math.isnan(entre)
        fila = FeatureLeak("corta", ratio, intra, entre, 0, 0)
        assert fila.veredicto == "sin-datos", "no medida no es lo mismo que limpia"
        assert "sin observaciones suficientes para medir: corta" in summarize([fila])


def test_el_orden_de_las_observaciones_no_cambia_el_resultado() -> None:
    por_nodo = {"a": [1.0, 5.0, 3.0], "b": [8.0, 2.0]}
    revertido = {k: list(reversed(v)) for k, v in por_nodo.items()}
    assert variance_ratio(revertido) == pytest.approx(variance_ratio(por_nodo))


# El barrido sobre muestras
class _MuestraFalsa:
    """Lo mínimo que `observations_by_node` consume de un `dataset.Sample`."""

    def __init__(self, node_ids: list[str], features) -> None:
        self.node_ids = node_ids
        self.features = features


def _muestra(node_ids: list[str], valores_por_nodo: dict[str, float], n_buckets: int = 3):
    """Ventana donde todas las columnas valen lo que dice el nodo."""
    x = torch.zeros((n_buckets, len(node_ids), len(FEATURE_NAMES)))
    for i, nid in enumerate(node_ids):
        x[:, i, :] = valores_por_nodo[nid]
    return _MuestraFalsa(node_ids, x)


def test_observations_by_node_promedia_los_buckets_y_agrupa_por_nodo() -> None:
    """Una observación por (nodo, ventana), no una por bucket."""
    k = feature_index()["out_flows"]
    x = torch.zeros((4, 2, len(FEATURE_NAMES)))
    x[:, 0, k] = torch.tensor([0.0, 2.0, 4.0, 6.0])  # media 3
    x[:, 1, k] = 10.0
    obs = observations_by_node([_MuestraFalsa(["a", "b"], x)])

    assert obs["out_flows"]["a"] == [pytest.approx(3.0)]
    assert obs["out_flows"]["b"] == [pytest.approx(10.0)]
    # todas las columnas del esquema aparecen, aunque valgan 0
    assert set(obs) == set(FEATURE_NAMES)


def test_una_ventana_vacia_no_aporta_ni_rompe() -> None:
    vacia = _MuestraFalsa([], torch.zeros((3, 0, len(FEATURE_NAMES))))
    obs = observations_by_node([vacia, _muestra(["a"], {"a": 1.0})])
    assert obs["degree"] == {"a": [pytest.approx(1.0)]}


def test_identity_leak_ordena_las_sospechosas_primero_y_manda_los_nan_al_final() -> None:
    """La corrida mezcla una columna que delata al nodo y una que no: si todas cayeran en el mismo
    régimen, el orden no probaría nada."""
    k_fuga = FEATURE_NAMES.index("degree")
    k_ruido = FEATURE_NAMES.index("out_flows")

    def ventana(valores_a: tuple[float, float], valores_b: tuple[float, float]):
        x = torch.zeros((2, 2, len(FEATURE_NAMES)))
        x[:, 0, k_fuga], x[:, 1, k_fuga] = valores_a[0], valores_b[0]
        x[:, 0, k_ruido], x[:, 1, k_ruido] = valores_a[1], valores_b[1]
        return _MuestraFalsa(["a", "b"], x)

    filas = identity_leak([
        # `degree`: cada nodo con su valor, siempre el mismo  → ratio 0 (fuga)
        # `out_flows`: los dos nodos recorren los mismos valores → ratio alto
        ventana((1.0, 3.0), (100.0, 50.0)),
        ventana((1.0, 50.0), (100.0, 3.0)),
    ])
    por_nombre = {f.name: f for f in filas}

    assert por_nombre["degree"].ratio == pytest.approx(0.0)
    assert por_nombre["degree"].veredicto == "FUGA"
    assert por_nombre["out_flows"].veredicto != "FUGA"
    assert por_nombre["degree"].ratio < por_nombre["out_flows"].ratio

    # el orden del informe: ratio creciente, y los `nan` (sin datos) al final
    ratios = [f.ratio for f in filas]
    assert ratios == sorted(ratios, key=lambda r: (r != r, r)), "nan al final"
    assert filas[0].name == "degree", "la más sospechosa, primera"


def test_el_informe_nombra_las_columnas_que_fugan() -> None:
    muestras = [
        _muestra(["a", "b"], {"a": 1.0, "b": 100.0}),
        _muestra(["a", "b"], {"a": 1.0, "b": 100.0}),
    ]
    texto = summarize(identity_leak(muestras))

    assert "fuga de identidad por feature" in texto
    assert "FUGA" in texto and "degree" in texto
    assert str(UMBRAL_FUGA) in texto
    # una línea por columna, más el encabezado y el resumen
    assert len(texto.splitlines()) >= len(FEATURE_NAMES) + 2


def test_render_no_revienta_con_inf_ni_con_nan() -> None:
    """El informe imprime los dos extremos sin romperse."""
    inf = FeatureLeak("constante", float("inf"), 1.0, 0.0, 3, 9)
    nan = FeatureLeak("sin_datos", float("nan"), float("nan"), float("nan"), 0, 0)
    assert "inf" in inf.render() and inf.veredicto == "sin-señal"
    assert "nan" in nan.render()
    assert not nan.fuga, "sin datos no es un veredicto de fuga"
