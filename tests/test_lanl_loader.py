"""El tipo entra en la clave del nodo: dos entidades de LANL con el mismo nombre no se fusionan.

Los tests del traductor de LANL están en `entrenamiento/tests/test_lanl_loader.py`.
"""

from __future__ import annotations

from services.common.schemas import node_key


def test_un_usuario_y_un_host_con_el_mismo_nombre_no_son_el_mismo_nodo() -> None:
    """ADR-10: sin el tipo en la clave, la cuenta de máquina de `C1001` y el host `C1001`
    serían un solo nodo."""
    assert node_key("usuario", "lanl", "C1001") != node_key("host", "lanl", "C1001")
