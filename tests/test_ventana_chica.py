"""`scoring.filter_small_window`: ventanas con muy pocos nodos para puntuar por volumen."""

from __future__ import annotations


class _VentanaFalsa:
    def __init__(self, num_nodes: int) -> None:
        self.num_nodes = num_nodes


def _alerta(node_id: str, novel: int):
    return {"node_id": node_id, "novel_edges": [{"src": node_id, "dst": "x"}] * novel}


def test_ventana_chica_descarta_las_alertas_sin_novedad():
    """Con 2 nodos, el z-score entre nodos vale ±0,707 por construcción: no informa nada."""
    from services.inference.scoring import filter_small_window

    alertas = [_alerta("10.20.0.20", 0), _alerta("10.20.1.14", 0)]
    quedan, descartadas = filter_small_window(_VentanaFalsa(2), alertas, min_nodes=10)
    assert quedan == []
    assert len(descartadas) == 2


def test_ventana_chica_conserva_la_novedad_estructural():
    """Un movimiento lateral con media red apagada cae en una ventana chica. La novedad (ADR-2)
    no depende de la estadística entre nodos y tiene que seguir alertando."""
    from services.inference.scoring import filter_small_window

    alertas = [_alerta("10.20.1.14", 9), _alerta("10.20.0.20", 0)]
    quedan, descartadas = filter_small_window(_VentanaFalsa(3), alertas, min_nodes=10)
    assert [a["node_id"] for a in quedan] == ["10.20.1.14"]
    assert [a["node_id"] for a in descartadas] == ["10.20.0.20"]


def test_ventana_grande_no_filtra_nada():
    from services.inference.scoring import filter_small_window

    alertas = [_alerta("10.20.0.40", 0)]
    quedan, descartadas = filter_small_window(_VentanaFalsa(13), alertas, min_nodes=10)
    assert quedan == alertas
    assert descartadas == []
