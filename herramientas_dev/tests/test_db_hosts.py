"""`db_hosts.reescribir_uri`: la redirección de bases a localhost desde el host.

Tests puros: sin bases, sin red.
"""

from __future__ import annotations

import os

import pytest

# El shim se desactiva con su escape, para no cambiar variables de entorno.
os.environ.setdefault("SIEM_DEMO_DB_HOST", "none")

from herramientas_dev.db_hosts import reescribir_uri  # noqa: E402


# --- Redirección de bases ---
@pytest.mark.parametrize(
    ("uri", "esperado"),
    [
        ("bolt://neo4j:7687", "bolt://127.0.0.1:7687"),
        ("bolt://neo4j", "bolt://127.0.0.1"),
        ("neo4j+s://neo4j:7687", "neo4j+s://127.0.0.1:7687"),
        # el usuario se llama igual que el host: un str.replace lo rompería
        ("bolt://neo4j:secreto@neo4j:7687", "bolt://neo4j:secreto@127.0.0.1:7687"),
        ("bolt://usuario@neo4j:7687", "bolt://usuario@127.0.0.1:7687"),
    ],
)
def test_reescribir_uri_conserva_esquema_credenciales_y_puerto(uri, esperado):
    assert reescribir_uri(uri, "127.0.0.1") == esperado
