"""Tope de tamaño del subgrafo que sirve el SOC (`_cap_subgraph`).

El K-hop de Neo4j no tiene cota y sobre un hub trae media red. El recorte lo limita y lo
avisa (`truncated`):

- nunca descarta los activos objetivo, los extremos de la evidencia ni los conservados;
- es determinista: el grafo no cambia solo entre dos refrescos;
- no deja aristas colgando, que hacen fallar a Cytoscape;
- por debajo del tope no toca nada.

Puros: opera sobre los dicts de Cytoscape, sin Neo4j.
"""

from __future__ import annotations

import copy

from services.soc_api.routers.graph import _assign_risk, _cap_subgraph


def _grafo(n_nodos: int, *, targets: tuple[str, ...] = ("n000",)) -> dict:
    """Estrella con `targets[0]` en el centro y el resto colgando."""
    nodes = [{"data": {"id": f"n{i:03d}"}} for i in range(n_nodos)]
    edges = []
    for i in range(1, n_nodos):
        edges.append(
            {
                "data": {
                    "id": f"e{i}",
                    "source": targets[0],
                    "target": f"n{i:03d}",
                    "type": "CONECTO",
                    "validated": False,
                }
            }
        )
    out = {"elements": {"nodes": nodes, "edges": edges}}
    _assign_risk(out, set(targets))
    return out


def test_por_debajo_del_tope_no_recorta() -> None:
    g = _grafo(50)
    antes = copy.deepcopy(g)
    assert _cap_subgraph(g, {"n000"}, 300) is False
    assert g == antes


def test_tope_cero_o_negativo_significa_sin_tope() -> None:
    g = _grafo(500)
    assert _cap_subgraph(g, {"n000"}, 0) is False
    assert len(g["elements"]["nodes"]) == 500


def test_recorta_al_tope_y_lo_dice() -> None:
    g = _grafo(500)
    assert _cap_subgraph(g, {"n000"}, 100) is True
    assert len(g["elements"]["nodes"]) == 100


def test_el_objetivo_sobrevive_aunque_su_riesgo_sea_bajo() -> None:
    """El activo de la alerta es el motivo de la pantalla: nunca se descarta."""
    g = _grafo(500)
    # sin la lista de intocables, el orden por riesgo lo mandaría al fondo
    for n in g["elements"]["nodes"]:
        if n["data"]["id"] == "n000":
            n["data"]["risk"] = "low"
    _cap_subgraph(g, {"n000"}, 10)
    assert "n000" in {n["data"]["id"] for n in g["elements"]["nodes"]}


def test_la_evidencia_durable_sobrevive() -> None:
    """La evidencia (`target_edges`) viene de PostgreSQL porque el TTL puede haberse llevado
    esas aristas del grafo: recortarla deja al analista sin lo que buscaba."""
    g = _grafo(500)
    g["elements"]["edges"].append(
        {
            "data": {
                "id": "evidence:n000->n499",
                "source": "n000",
                "target": "n499",
                "evidence": True,
                "validated": False,
            }
        }
    )
    _cap_subgraph(g, {"n000"}, 10)
    vivos = {n["data"]["id"] for n in g["elements"]["nodes"]}
    assert {"n000", "n499"} <= vivos


def test_el_activo_conservado_sobrevive() -> None:
    g = _grafo(500)
    for n in g["elements"]["nodes"]:
        if n["data"]["id"] == "n400":
            n["data"]["retained"] = True
    _cap_subgraph(g, {"n000"}, 10)
    assert "n400" in {n["data"]["id"] for n in g["elements"]["nodes"]}


def test_el_recorte_es_determinista() -> None:
    a, b = _grafo(500), _grafo(500)
    _cap_subgraph(a, {"n000"}, 77)
    _cap_subgraph(b, {"n000"}, 77)
    assert [n["data"]["id"] for n in a["elements"]["nodes"]] == [
        n["data"]["id"] for n in b["elements"]["nodes"]
    ]


def test_no_quedan_aristas_con_un_extremo_ausente() -> None:
    g = _grafo(500)
    _cap_subgraph(g, {"n000"}, 40)
    vivos = {n["data"]["id"] for n in g["elements"]["nodes"]}
    for e in g["elements"]["edges"]:
        assert e["data"]["source"] in vivos and e["data"]["target"] in vivos


def test_prefiere_conservar_el_riesgo_alto() -> None:
    """Con el mismo grado gana el riesgo, no el orden alfabético del id.

    El riesgo se aplana a mano: en la estrella `_assign_risk` marca `high` a todos y el test
    pasaría por el desempate por `id`.
    """
    g = _grafo(200)
    for n in g["elements"]["nodes"]:
        n["data"]["risk"] = "low"
    for n in g["elements"]["nodes"]:
        # ids altos a propósito: por `id` irían últimos
        if n["data"]["id"] in {"n150", "n151"}:
            n["data"]["risk"] = "high"
    _cap_subgraph(g, {"n000"}, 20)
    vivos = {n["data"]["id"] for n in g["elements"]["nodes"]}
    assert {"n150", "n151"} <= vivos
