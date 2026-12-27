"""La siembra de la demo usa el vocabulario del grafo tipado (ADR-10 / ADR-11).

Vive en `demo/` porque depende de ella; el resto está en `tests/test_grafo_tipado.py`.
"""

from __future__ import annotations

from services.common.graph import (
    label_set_suffix,
)


def test_los_nodos_de_la_demo_etiquetan_con_activo() -> None:
    """El host ancla en `:Host` y gana sus etiquetas por `SET`, igual que la IP.

    Con las etiquetas en el patrón del `MERGE`, los nodos existentes no matchearían y el
    grafo se duplicaría.
    """
    from services.common.graph import backbone_cypher

    from demo.demo_scenario import _ON_CREATE_SEED, _typed_nodes_cypher

    for tipo, var, q in (
        ("host", "h", _typed_nodes_cypher("host")),
        ("host", "s", backbone_cypher("VALIDADO", "host", "host", on_create=_ON_CREATE_SEED)),
    ):
        assert f"MERGE ({var}:Host {{id:" in q, q
        assert ":Host:Activo" not in q, "las etiquetas nuevas entraron al patrón del MERGE"
        assert f"SET {var}{label_set_suffix(tipo)}" in q, q
    # los demás tipos anclan en `:Activo`
    q = _typed_nodes_cypher("cuenta")
    assert "MERGE (h:Activo {id: n.id})" in q and f"SET h{label_set_suffix('cuenta')}" in q
