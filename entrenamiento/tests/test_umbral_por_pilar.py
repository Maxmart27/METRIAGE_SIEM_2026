"""`herramientas.umbral_por_pilar`: θ por pilar para una meta de falsas alertas.

El presupuesto redondea hacia abajo y θ nunca deja más negativos que esos. Se calibra en una
unidad y se aplica a las demás celdas del pilar; con menos de 10 positivos se informa la
detección nodo por nodo.
"""

from __future__ import annotations

import json

import pytest

np = pytest.importorskip("numpy")

from entrenamiento.herramientas import umbral_por_pilar as up  # noqa: E402


def test_el_presupuesto_redondea_hacia_abajo() -> None:
    assert up.presupuesto(1000.0) == 25
    assert up.presupuesto(79.9) == 1  # 1,9975
    assert up.presupuesto(4.0) == 0  # host de santos: una sola falsa alerta ya pasa


@pytest.mark.parametrize(("exposicion", "k"), [(120.0, 3), (0.5, 0), (1e6, 10)])
def test_theta_deja_k_falsas_alertas(exposicion: float, k: int) -> None:
    neg = np.array([0.9, 0.8, 0.7, 0.6, 0.5, 0.4, 0.3, 0.2, 0.1, 0.05])
    theta = up.umbral(neg, exposicion)
    assert int((neg >= theta).sum()) == min(k, neg.size)
    if k >= neg.size:
        assert theta == 0.0
    elif k:
        assert neg[k] < theta < neg[k - 1]
    else:
        assert theta > neg[0]


def test_con_empates_theta_no_se_pasa() -> None:
    neg = np.array([0.9, 0.7, 0.7, 0.1])
    theta = up.umbral(neg, 80.0)  # k = 2, pero el 2.º y el 3.º empatan
    assert int((neg >= theta).sum()) == 1


def test_con_mas_negativos_saturados_que_presupuesto_theta_es_inalcanzable() -> None:
    """La sigmoide en float32 da 1,0 exacto con logits altos: si hay más negativos en 1,0 que
    falsas alertas permitidas, ningún θ en [0, 1] cumple y un positivo en 1,0 tampoco lo pasa."""
    crudo = {
        "ait-santos · host": _celda("ait-santos", "host", [1.0, 1.0, 0.3], [0, 1, 0], 4.0),
    }
    res = up.calcular(crudo)
    t = res["evaluadores"]["m"]["theta"]["host"]
    assert not t["alcanzable"] and t["negativos_en_1"] == 1 and t["theta"] > 1.0
    host = res["evaluadores"]["m"]["celdas"]["ait-santos · host"]
    assert host["tp"] == 0 and host["fp"] == 0
    assert [x["sobre_theta"] for x in host["deteccion"]] == [False]
    assert "θ_host=inalcanzable" in up.tabla(res)


def test_percentil_entre_los_negativos() -> None:
    neg = np.array([0.1, 0.2, 0.3, 0.4])
    assert up.percentil(0.35, neg) == pytest.approx(75.0)
    assert up.percentil(0.3, neg) == pytest.approx(62.5)


def _celda(unidad, pilar, scores, y, exposicion):
    y = np.asarray(y, dtype=np.int8)
    return {
        "unidad": unidad, "pilar": pilar, "exposicion": exposicion, "activos": len(y),
        "ids": np.asarray([f"host:x:{i}" for i in range(len(y))], dtype=str),
        "inicio": np.zeros(len(y), dtype=np.int64), "y": y,
        "scores": {"m": np.asarray(scores, dtype=np.float32)},
    }


def test_theta_se_calibra_en_su_unidad_y_se_aplica_a_las_demas_celdas() -> None:
    crudo = {
        # red calibrada en santos: k = 1 → θ apenas sobre 0,8 (el 2.º negativo)
        "ait-santos · network": _celda(
            "ait-santos", "network", [0.95, 0.8, 0.6, 0.5, 0.2] + [0.85] * 10, [0, 0, 0, 0, 0] + [1] * 10, 40.0
        ),
        "cse-cic-val · network": _celda("cse-cic-val", "network", [0.85, 0.7, 0.65], [1, 0, 1], 1.0),
        # host de santos: 2 positivos, presupuesto 0 → θ sobre el negativo más alto
        "ait-santos · host": _celda("ait-santos", "host", [0.4, 0.9, 0.5], [0, 1, 1], 4.0),
    }
    res = up.calcular(crudo)
    e = res["evaluadores"]["m"]
    assert res["calibracion"] == {"network": "ait-santos · network", "host": "ait-santos · host"}
    assert e["theta"]["network"]["presupuesto"] == 1
    santos = e["celdas"]["ait-santos · network"]
    assert santos["fp"] == 1 and santos["recall"] == 1.0
    cse = e["celdas"]["cse-cic-val · network"]
    assert cse["theta"] == e["theta"]["network"]["theta"]
    assert (cse["tp"], cse["fp"]) == (1, 0), "0,85 pasa θ_red (> 0,8); 0,65 no"
    host = e["celdas"]["ait-santos · host"]
    assert host["fp"] == 0 and host["tp"] == 2
    det = host["deteccion"]
    assert [x["sobre_theta"] for x in det] == [True, True]
    assert [x["percentil"] for x in det] == [100.0, 100.0]
    assert "deteccion" not in santos, "con >= 10 positivos la celda tiene ROC propia"
    assert "θ_network" in up.tabla(res)


# θ calibrado en val, aplicado a otro tramo
def _crudo_en_disco(tmp_path, nombre: str, crudo: dict) -> str:
    from entrenamiento import evaluate as ev

    ruta = tmp_path / nombre
    ev.guardar_crudo(crudo, ruta)
    return str(ruta)


def test_con_thetas_se_aplica_el_umbral_de_val_sin_recalibrar(tmp_path) -> None:
    val = _crudo_en_disco(tmp_path, "val.npz", {
        "ait-santos · appdb": _celda("ait-santos", "appdb", [0.6, 0.2, 0.9], [0, 0, 1], 4.0),
    })
    test = _crudo_en_disco(tmp_path, "test.npz", {
        "ait-fox · appdb": _celda("ait-fox", "appdb", [0.95, 0.7, 0.5], [0, 1, 1], 4.0),
    })
    umbral, salida = tmp_path / "umbral.json", tmp_path / "test.json"
    assert up.main(["--crudo", val, "--out", str(umbral)]) == 0

    with pytest.raises(SystemExit, match="--thetas"):
        up.main(["--crudo", test])

    assert up.main(["--crudo", test, "--thetas", str(umbral), "--out", str(salida)]) == 0
    e = json.loads(salida.read_text(encoding="utf-8"))["evaluadores"]["m"]
    de_val = json.loads(umbral.read_text(encoding="utf-8"))["evaluadores"]["m"]["theta"]
    assert e["theta"] == de_val
    fox = e["celdas"]["ait-fox · appdb"]
    assert 0.6 < fox["theta"] < 0.7
    assert (fox["tp"], fox["fp"]) == (1, 1), "recalibrado en fox, 0,95 no sería falsa alerta"


def test_thetas_de_otro_evaluador_no_sirven() -> None:
    celda = _celda("ait-santos", "appdb", [0.6, 0.9], [0, 1], 4.0)
    previo = up.calcular({"ait-santos · appdb": celda})
    otro = {"ait-fox · appdb": {**celda, "unidad": "ait-fox", "scores": {"otro": celda["scores"]["m"]}}}
    with pytest.raises(SystemExit, match="otro"):
        up.exigir_thetas(up.calcular(otro, previo=previo), {"appdb"})
