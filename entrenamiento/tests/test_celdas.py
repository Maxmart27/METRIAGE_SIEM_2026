"""`herramientas.celdas`: las celdas (unidad, pilar) del criterio de adopción.

Un nodo-ventana está en un pilar si tuvo eventos de él y es positivo si alguno estaba
etiquetado. Sólo cuentan los sujetos; una celda es elegible con 10 o más positivos y las dos
clases.
"""

from __future__ import annotations

from entrenamiento.herramientas import celdas as c

IDEN, HOST, RED, APP = (c.BIT[p] for p in ("identity", "host", "network", "appdb"))


def test_un_nodo_cuenta_en_cada_pilar_que_vio_y_es_positivo_solo_donde_hubo_etiqueta() -> None:
    filas = [
        # el host vio identidad y red; sólo el evento de red estaba etiquetado
        (0, "host:ait-x:vpn", IDEN | RED, RED),
        (0, "usuario:ait-x:jhall", IDEN, 0),
        (1, "host:ait-x:vpn", RED, 0),
    ]
    r = c.resumir(filas, 300)
    assert r["celdas"]["identity"]["nodos_ventana"] == 2
    assert r["celdas"]["identity"]["positivos"] == 0
    assert r["celdas"]["network"] == {
        "nodos_ventana": 2, "positivos": 1, "activos": 1, "elegible": False,
    }
    assert "host" not in r["celdas"] and "appdb" not in r["celdas"]
    assert r["ventanas_con_actividad"] == 2
    assert r["dias"] == round(600 / 86400, 4)


def test_los_objetos_no_cuentan() -> None:
    """Un `url:` o un `proceso:` nunca alerta ni se etiqueta: fuera de la celda."""
    filas = [(0, "url:ait-x:dns/kennedy-mendoza.info", APP, APP), (0, "host:ait-x:internal_share", APP, APP)]
    assert c.resumir(filas, 300)["celdas"]["appdb"]["nodos_ventana"] == 1


def test_elegible_con_diez_positivos_y_las_dos_clases() -> None:
    def _celda(pos: int, neg: int) -> dict:
        filas = [(w, f"host:x:h{w}", RED, RED) for w in range(pos)]
        filas += [(w, f"host:x:n{w}", RED, 0) for w in range(neg)]
        return c.resumir(filas, 300)["celdas"]["network"]

    assert _celda(10, 5)["elegible"]
    assert not _celda(9, 5)["elegible"]
    assert not _celda(10, 0)["elegible"], "sin negativos no hay ROC"


def test_elegibles_por_pilar() -> None:
    medido = {
        "lanl-val": {"celdas": {"identity": {"elegible": True}, "host": {"elegible": False}}},
        "ait-santos": {"celdas": {"network": {"elegible": True}, "identity": {"elegible": False}}},
        "cse-cic-val": {"celdas": {"network": {"elegible": True}}},
    }
    assert c.elegibles(medido) == {
        "identity": ["lanl-val"], "network": ["ait-santos", "cse-cic-val"],
    }


# Las celdas sobre las muestras (train y evaluate)
def _muestra(spec, unidad="ait-santos", pillar_pos=True):
    """`spec`: `[(nodo, pilares con la máscara prendida, pilares positivos)]`."""
    from datetime import UTC, datetime

    import torch
    from services.inference.loader import FEATURE_NAMES, PILLAR_MASKS, feature_index

    from entrenamiento.dataset import Sample

    col = feature_index(FEATURE_NAMES)
    x = torch.zeros((2, len(spec), len(FEATURE_NAMES)))
    for i, (_, vistos, _) in enumerate(spec):
        for p in vistos:
            x[1, i, col[PILLAR_MASKS[p]]] = 1.0  # basta con un bucket
    bits = torch.tensor([sum(c.BIT[p] for p in pos) for *_, pos in spec], dtype=torch.uint8)
    return Sample(
        features=x, edge_index=torch.zeros((2, 0), dtype=torch.long), num_nodes=len(spec),
        labels=torch.tensor([1.0 if pos else 0.0 for *_, pos in spec]),
        node_ids=[n for n, *_ in spec], window_start=datetime(2026, 10, 11, tzinfo=UTC),
        pillar_pos=bits if pillar_pos else None, unidad=unidad,
    )


def test_pertenencia_separa_los_pilares_de_una_ventana_conjunta() -> None:
    """`internal_share` exfiltra por DNS (appdb) y además tiene flujos (red): la etiqueta de la
    unión lo daría positivo en los dos."""
    m = _muestra([
        ("host:ait-santos:internal_share", {"network", "appdb"}, {"appdb"}),
        ("url:ait-santos:dns/kennedy-mendoza.info", {"appdb"}, {"appdb"}),
        ("usuario:ait-santos:jhall", {"identity"}, set()),
        ("ip:ait-santos:10.0.0.9", set(), set()),
    ])
    assert c.pertenencia(m) == {
        "identity": ([2], [0]),
        "network": ([0], [0]),
        "appdb": ([0], [1]),  # el objeto url: no entra
    }


def test_pertenencia_sin_pillar_pos_levanta() -> None:
    import pytest

    with pytest.raises(ValueError, match="pillar_pos"):
        c.pertenencia(_muestra([("host:x:a", {"network"}, set())], pillar_pos=False))


def test_el_acumulador_cuenta_y_mide_cada_celda_por_separado() -> None:
    from entrenamiento.train import _roc_auc

    acc = c.AcumuladorCeldas()
    spec = [("host:x:a", {"network"}, {"network"}), ("host:x:b", {"network", "appdb"}, set())]
    acc.agregar(_muestra(spec, unidad="u1"), [0.9, 0.2])
    acc.agregar(_muestra(spec, unidad="u2"), [0.1, 0.8])
    conteos = acc.conteos()
    assert set(conteos) == {"u1 · network", "u1 · appdb", "u2 · network", "u2 · appdb"}
    assert conteos["u1 · network"] == {
        "unidad": "u1", "pilar": "network", "nodos_ventana": 2, "positivos": 1, "elegible": False,
    }
    auc = acc.auc(_roc_auc)
    assert auc["u1 · network"] == 1.0 and auc["u2 · network"] == 0.0, (
        "dos unidades nunca se juntan en una misma ROC"
    )
    assert auc["u1 · appdb"] != auc["u1 · appdb"], "sin positivos la AUC es nan"


def test_el_puntaje_promedia_por_pilar_y_el_veto_mira_cada_pilar() -> None:
    elegibles = {"identity": ["a · identity"], "network": ["a · network", "b · network"]}
    base = {"a · identity": 0.5, "a · network": 0.5, "b · network": 0.75}
    p = c.puntaje({"a · identity": 0.75, "a · network": 0.75, "b · network": 0.5}, base, elegibles)
    assert p["ventaja_por_pilar"] == {"identity": 0.25, "network": 0.0}
    assert p["puntaje"] == 0.125 and p["veto"] is False, "ventaja 0 no es «por debajo»"

    p = c.puntaje({"a · identity": 1.0, "a · network": 0.5, "b · network": 0.5}, base, elegibles)
    assert p["ventaja_por_pilar"]["network"] == -0.125
    assert p["veto"] is True and p["pilares_con_veto"] == ["network"]
    assert p["puntaje"] == 0.1875, "el veto no cambia el puntaje: lo descalifica"


def test_sin_pilares_elegibles_el_puntaje_es_nan_y_no_hay_veto() -> None:
    p = c.puntaje({}, {}, {})
    assert p["puntaje"] != p["puntaje"] and p["veto"] is False


def test_diferencias_contra_el_manifiesto() -> None:
    esperadas = {
        "lanl-val · identity": {"nodos_ventana": 10, "positivos": 2},
        "ait-santos · host": {"nodos_ventana": 5, "positivos": 1},
    }
    conteos = {
        "lanl-val · identity": {"nodos_ventana": 10, "positivos": 3},
        "ait-santos · appdb": {"nodos_ventana": 4, "positivos": 0},
    }
    assert c.diferencias(conteos, esperadas) == [
        "ait-santos · appdb: no está en el manifiesto",
        "ait-santos · host: falta en las muestras",
        "lanl-val · identity: positivos 3 en las muestras, 2 en el manifiesto",
    ]
    assert c.diferencias(esperadas, esperadas) == []


def test_el_manifiesto_vigente_trae_las_celdas_de_val_y_la_misma_regla() -> None:
    """`es_elegible` reproduce la elegibilidad de las nueve celdas de val del manifiesto."""
    from entrenamiento import splits

    celdas = c.celdas_del_manifiesto(splits.load_manifest())
    assert len(celdas) == 9
    for v in celdas.values():
        assert c.es_elegible(v["nodos_ventana"], v["positivos"]) is v["elegible"]
    assert sorted(k for k, v in celdas.items() if v["elegible"]) == [
        "ait-santos · appdb", "ait-santos · network", "cse-cic-val · network",
        "lanl-val · identity", "ton-iot-val · network",
    ]
