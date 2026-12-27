"""Una carga masiva de dataset no escribe actividad en el grafo vivo (ADR-19).

La arista de actividad lleva `last_seen` = ahora: una carga la metería en la ventana viva de la
inferencia. El entrenamiento lee la actividad de ClickHouse.
"""

from __future__ import annotations

import pytest


@pytest.mark.parametrize(
    "modulo, funcion",
    [
        ("entrenamiento.datos.loaders.lanl", "run_load"),
        ("entrenamiento.datos.nf_bulk_load", "bulk_load"),
    ],
)
def test_los_cargadores_masivos_no_escriben_actividad_por_defecto(modulo: str, funcion: str) -> None:
    import importlib
    import inspect

    fn = getattr(importlib.import_module(modulo), funcion)
    parametro = inspect.signature(fn).parameters["graph_activity"]
    assert parametro.default is False, f"{modulo}.{funcion}: el default tiene que ser False (ADR-19)"


def test_el_flag_de_los_cargadores_se_llama_igual_en_los_dos() -> None:
    """Los dos cargadores usan el mismo nombre: `--graph-activity`."""
    from pathlib import Path

    repo = Path(__file__).resolve().parents[2]
    for ruta in ("entrenamiento/datos/loaders/lanl.py", "entrenamiento/datos/nf_bulk_load.py"):
        fuente = (repo / ruta).read_text(encoding="utf-8")
        assert '"--graph-activity"' in fuente, ruta
        assert 'dest="graph_activity"' in fuente, ruta
