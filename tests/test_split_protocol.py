"""El entrenamiento lee sólo el backbone de siembra (`training_backbone_query`).

Las aristas que gradúa el feedback quedan afuera: no deben influir en el entrenamiento. El
resto del protocolo de partición se prueba en `entrenamiento/tests/test_split_protocol.py`.
"""

from __future__ import annotations


def test_el_backbone_de_entrenamiento_es_solo_de_siembra() -> None:
    from services.common.graph import SEED_REL, SEED_SOURCE_PREFIX
    from services.inference.loader import training_backbone_query

    cypher, params = training_backbone_query()
    assert f"[r:{SEED_REL}]" in cypher
    assert "MANTIENE_AUTORIZADO" not in cypher
    assert "r.source STARTS WITH $prefix" in cypher
    assert params == {"prefix": SEED_SOURCE_PREFIX} and SEED_SOURCE_PREFIX == "seed:"


def test_fetch_training_backbone_normaliza_los_pares() -> None:
    from services.inference.loader import fetch_training_backbone

    capturas: list = []

    class _Sesion:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, cypher, **params):
            capturas.append((cypher, params))
            return [{"src": "b", "dst": "a"}, {"src": "a", "dst": "b"}]

    class _D:
        def session(self):
            return _Sesion()

    assert fetch_training_backbone(_D()) == {("a", "b")}
    assert capturas[0][1] == {"prefix": "seed:"}
