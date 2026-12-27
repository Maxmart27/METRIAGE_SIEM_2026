"""Cada imagen copia los paquetes del repo que su servicio importa, también los transitivos.

La suite corre con todo el repo en el `PYTHONPATH` y no notaría un `COPY` faltante: el
contenedor moriría al arrancar con `ModuleNotFoundError`. Se comprueba sin construir nada.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SERVICES = REPO / "services"

_COPY = re.compile(r"^\s*COPY\s+(services/(\w+)/|models/)\s", re.MULTILINE)
_IMPORT = re.compile(
    r"^\s*(?:from\s+(services|models)\.(\w+)|import\s+(services|models)\.(\w+))",
    re.MULTILINE,
)


def _paquetes_copiados(dockerfile: Path) -> set[str]:
    copiados: set[str] = set()
    for m in _COPY.finditer(dockerfile.read_text(encoding="utf-8")):
        copiados.add("models" if m.group(1) == "models/" else f"services.{m.group(2)}")
    return copiados


def _imports_directos(paquete: str) -> set[str]:
    raiz, nombre = paquete.split(".", 1) if "." in paquete else (paquete, "")
    carpeta = REPO / raiz / nombre if nombre else REPO / raiz
    encontrados: set[str] = set()
    for py in carpeta.rglob("*.py"):
        for m in _IMPORT.finditer(py.read_text(encoding="utf-8")):
            top, sub = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            encontrados.add("models" if top == "models" else f"services.{sub}")
    return encontrados


def _imports_transitivos(semilla: str) -> set[str]:
    vistos: set[str] = set()
    pendientes = [semilla]
    while pendientes:
        actual = pendientes.pop()
        if actual in vistos:
            continue
        vistos.add(actual)
        pendientes.extend(_imports_directos(actual) - vistos)
    return vistos


def test_el_contexto_de_build_no_lleva_secretos_ni_caches():
    """Un patrón sin `**/` sólo alcanza la raíz del contexto."""
    reglas = (REPO / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for regla in ("secrets", "deploy/snmp/inventario.toml", "**/.env", "**/*.pem", "**/__pycache__"):
        assert regla in reglas, regla


@pytest.mark.parametrize(
    "dockerfile",
    sorted(SERVICES.glob("*/Dockerfile")),
    ids=lambda p: p.parent.name,
)
def test_la_imagen_copia_todo_lo_que_el_servicio_importa(dockerfile: Path):
    servicio = f"services.{dockerfile.parent.name}"
    copiados = _paquetes_copiados(dockerfile)
    assert servicio in copiados, f"{dockerfile.parent.name}: el Dockerfile no copia su propio paquete"
    necesarios = _imports_transitivos(servicio)
    faltan = sorted(necesarios - copiados)
    assert not faltan, (
        f"{dockerfile.relative_to(REPO).as_posix()} no copia {faltan}: "
        "el contenedor arranca con ModuleNotFoundError"
    )
