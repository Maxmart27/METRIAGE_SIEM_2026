"""El sistema no depende de `entrenamiento/`, `demo/` ni `herramientas_dev/`.

Se borran para entregar el sistema sin ellas y ningún Dockerfile las copia: un import desde
`services/` o `models/` rompería la entrega y las imágenes.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def test_el_sistema_no_importa_las_carpetas_de_desarrollo():
    """Además, el shim de `herramientas_dev/`, que repunta las bases a localhost, no puede
    llegar a producción."""
    patron = re.compile(
        r"^\s*(?:from|import)\s+(?:entrenamiento|demo|herramientas_dev)", re.MULTILINE
    )
    ofensores = [
        py.relative_to(REPO).as_posix()
        for raiz in ("services", "models")
        for py in (REPO / raiz).rglob("*.py")
        if patron.search(py.read_text(encoding="utf-8"))
    ]
    assert not ofensores, f"el sistema importa una carpeta de desarrollo: {ofensores}"


def test_el_shim_de_hosts_no_se_importa_desde_los_servicios():
    patron = re.compile(r"db_hosts")
    ofensores = [
        py.relative_to(REPO).as_posix()
        for py in (REPO / "services").rglob("*.py")
        if patron.search(py.read_text(encoding="utf-8"))
    ]
    assert not ofensores, f"servicios referenciando db_hosts: {ofensores}"
