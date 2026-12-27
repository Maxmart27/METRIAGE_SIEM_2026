"""Piezas comunes de las herramientas de diagnóstico sobre val."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import Any

import numpy as np


def percentiles(valores: Sequence[float]) -> np.ndarray:
    """Rango promedio normalizado a [0, 1], con los empates promediados."""
    v = np.asarray(valores)
    orden = v.argsort(kind="mergesort")
    rangos = np.empty(len(v))
    ordenados = v[orden]
    i = 0
    while i < len(v):
        j = i
        while j + 1 < len(v) and ordenados[j + 1] == ordenados[i]:
            j += 1
        rangos[orden[i : j + 1]] = (i + j) / 2
        i = j + 1
    return rangos / (len(v) - 1)


def muestras_de_val(unidad: str = "lanl-val") -> Iterator[Any]:
    """Las ventanas de una unidad de val del manifiesto vigente, disjuntas como en
    `entrenamiento.evaluate`.
    """
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.common.config import settings

    from entrenamiento import dataset as ds
    from entrenamiento import splits

    m = splits.load_manifest()
    miembros = next(mi for u, mi in m.window_units(m.datasets_of("val")) if u == unidad)
    clickhouse, neo4j = get_clickhouse_client(), get_neo4j_driver()
    try:
        inicio, fin = ds.data_time_range(clickhouse, miembros)
        ventana = settings._duration_to_seconds(m.window)
        yield from ds.build_samples(
            neo4j, clickhouse, inicio, fin, window_seconds=ventana, stride_seconds=ventana,
            datasets=miembros,
        )
    finally:
        neo4j.close()
        clickhouse.close()
