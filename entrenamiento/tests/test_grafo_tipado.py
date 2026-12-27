"""La siembra del backbone desde NF-* usa las etiquetas del grafo tipado (ADR-10).

El `MERGE` ancla en `:Host` y las etiquetas nuevas van en un `SET`: dentro del patrón dejarían
de coincidir los nodos existentes y el grafo se duplicaría.
"""
from __future__ import annotations

import re

from services.common.graph import (
    label_set_suffix,
)


def _asserts_del_ancla(nombre: str, q: str) -> None:
    """Cada `MERGE` de nodo ancla en `:Host` y gana las etiquetas por `SET`."""
    sufijo = label_set_suffix("ip")
    variables = re.findall(r"MERGE \((\w+):Host \{id:", q)
    assert variables, f"{nombre}: no se encontró ningún MERGE de nodo anclado en :Host"
    assert ":Host:Activo" not in q, (
        f"{nombre}: las etiquetas nuevas entraron al patrón del MERGE — deja de "
        f"matchear los nodos existentes y duplica el grafo"
    )
    for var in variables:
        assert f"SET {var}{sufijo}" in q, (
            f"{nombre}: el nodo `{var}` se crea sin las etiquetas del ADR-10 "
            f"(falta `SET {var}{sufijo}`)"
        )


def test_la_siembra_de_datasets_etiqueta_con_activo() -> None:
    """El Cypher de `seed_backbone` cumple la regla del ancla."""
    from entrenamiento.datos.seed_backbone import _SEED_CYPHER

    _asserts_del_ancla("seed_backbone._SEED_CYPHER", _SEED_CYPHER)
