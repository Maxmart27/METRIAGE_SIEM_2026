"""Los filtros por pilar y por dataset llegan a `fetch_node_features`, no sólo a las aristas.

Si el filtro no alcanzara a las features, una validación *leave-one-pillar-out* seguiría
leyendo el bloque del pilar excluido. Los casos de entrenamiento viven en
`entrenamiento/tests/test_lopo_pilares.py`.
"""

from __future__ import annotations

from datetime import UTC, datetime

INICIO = datetime(2026, 9, 14, 0, 0, tzinfo=UTC)
FIN = datetime(2026, 9, 14, 0, 5, tzinfo=UTC)


class _FakeCH:
    """Cliente de ClickHouse que sólo recuerda el SQL que le mandaron."""

    def __init__(self, filas: list | None = None) -> None:
        self.consultas: list[str] = []
        self._filas = filas or []

    def query(self, sql, parameters=None):  # noqa: ANN001
        self.consultas.append(sql)
        filas = self._filas

        class _R:
            result_rows = filas

        return _R()

    def close(self) -> None:
        pass

    @property
    def junto(self) -> str:
        return "\n".join(self.consultas)


# Fragmentos SQL
def test_in_filter_es_el_unico_productor_de_la_clausula() -> None:
    from services.inference.loader import in_filter

    assert in_filter("pillar", None) == ""
    assert in_filter("pillar", []) == ""
    assert in_filter("dataset", ["unsw"]) == " AND dataset IN ('unsw')"
    assert in_filter("pillar", ["a", "b"]) == " AND pillar IN ('a', 'b')"


def test_in_filter_escapa_la_comilla() -> None:
    """Una consulta rota se confundiría con «este nodo no hizo nada»."""
    from services.inference.loader import in_filter

    assert in_filter("dataset", ["it's"]) == " AND dataset IN ('it''s')"


# El filtro llega a las features
def test_fetch_node_features_sin_filtros_consulta_como_siempre() -> None:
    """En servicio se mide lo que el nodo hizo con todos sus sensores."""
    from services.inference import loader as loader_mod

    ch = _FakeCH()
    loader_mod.fetch_node_features(ch, ["n1"], INICIO, FIN, 60)
    assert len(ch.consultas) == 2
    assert "AND pillar IN (" not in ch.junto
    assert "AND dataset IN (" not in ch.junto


def test_fetch_node_features_filtra_las_dos_consultas() -> None:
    """Salientes (`src_ip`) y entrantes (`dst_ip`): filtrar una sola prendería la máscara del
    ADR-12 para un pilar excluido."""
    from services.inference import loader as loader_mod

    ch = _FakeCH()
    loader_mod.fetch_node_features(
        ch, ["n1"], INICIO, FIN, 60, pillars=["host"], datasets=["lanl-proc"]
    )
    assert len(ch.consultas) == 2
    for sql in ch.consultas:
        assert " AND pillar IN ('host')" in sql
        assert " AND dataset IN ('lanl-proc')" in sql
