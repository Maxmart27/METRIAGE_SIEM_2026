"""`herramientas.p4_familias`: la evidencia de P4 de cada nodo-ventana positivo.

Las líneas caen en la ventana del crudo, con su fase y no alineada a la hora en punto; el
resumen cuenta nodos-ventana y detecciones por familia.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest

np = pytest.importorskip("numpy")

from entrenamiento.datos.loaders.ait import Huella  # noqa: E402
from entrenamiento.herramientas import p4_familias as p4  # noqa: E402

T0 = datetime(2026, 10, 11, 0, 0, 2, tzinfo=UTC)  # fase de 2 s, como santos
FASE = int(T0.timestamp()) % 300


def _h(seg: int, src: str, fam: str, fuente: str = "dns") -> Huella:
    return Huella(T0 + timedelta(seconds=seg), fuente, src, f"url:ait:{fuente}/x", 1, fam, "")


def test_las_lineas_caen_en_la_ventana_del_crudo() -> None:
    assert p4.inicio_de_ventana(T0 + timedelta(seconds=299), FASE) == int(T0.timestamp())
    assert p4.inicio_de_ventana(T0 + timedelta(seconds=300), FASE) == int(T0.timestamp()) + 300
    assert p4.inicio_de_ventana(T0 - timedelta(seconds=1), FASE) == int(T0.timestamp()) - 300


def test_la_composicion_es_por_sujeto_y_el_resumen_por_familia() -> None:
    w0, w1 = int(T0.timestamp()), int(T0.timestamp()) + 300
    lineas = [
        (_h(10, "host:ait:share", "dnsteal"), "estructural"),
        (_h(20, "host:ait:share", "dnsteal"), "estructural"),
        (_h(310, "host:ait:share", "dnsteal"), "estructural"),
        (_h(40, "host:ait:vpn", "dirb", "http"), "volumetrica"),
        (_h(50, "host:ait:vpn", "webshell_cmd", "http"), "estructural"),
    ]
    comp = p4.componer(lineas, FASE)
    assert set(comp) == {("host:ait:share", w0), ("host:ait:share", w1), ("host:ait:vpn", w0)}
    assert comp[("host:ait:share", w0)][("dns", "dnsteal", "estructural")] == 2

    celda = {
        "ids": np.asarray(["host:ait:share", "host:ait:share", "host:ait:vpn", "host:ait:otro"]),
        "inicio": np.asarray([w0, w1, w0, w0], dtype=np.int64),
        "y": np.asarray([1, 1, 1, 0], dtype=np.int8),
        "scores": {"m": np.asarray([0.9, 0.3, 0.6, 0.5], dtype=np.float32)},
    }
    res = p4.informe(celda, comp, {"m": 0.55})
    assert res["sin_evidencia_p4"] == 0
    dns = res["por_familia"]["dns · dnsteal"]
    assert dns["nodos_ventana"] == 2 and dns["lineas"] == {"estructural": 3}
    assert dns["detectados"] == {"m": 1}, "0,9 pasa θ; 0,3 no"
    vpn = [nv for nv in res["nodos_ventana"] if nv["nodo"] == "host:ait:vpn"][0]
    assert {e["familia"] for e in vpn["evidencia"]} == {"dirb", "webshell_cmd"}
    assert vpn["evaluadores"]["m"]["percentil"] == pytest.approx(100.0)
    assert res["por_familia"]["http · dirb"]["detectados"] == {"m": 1}

    # θ inalcanzable (apenas > 1): un score float32 de 1,0 no lo pasa
    celda["scores"]["m"][0] = 1.0
    res = p4.informe(celda, comp, {"m": float(np.nextafter(1.0, 2.0))})
    assert res["por_familia"]["dns · dnsteal"]["detectados"] == {"m": 0}


def test_un_testbed_de_test_usa_los_umbrales_de_val(tmp_path, monkeypatch) -> None:
    from types import SimpleNamespace

    from entrenamiento import evaluate as ev
    from entrenamiento.datos.loaders import ait
    from entrenamiento.herramientas import umbral_por_pilar as up

    w0 = int(T0.timestamp())

    def _celda(unidad: str, scores: list[float]) -> dict:
        return {
            "unidad": unidad, "pilar": "appdb", "exposicion": 4.0, "activos": 2,
            "ids": np.asarray(["host:ait:share", "host:ait:otro"]),
            "inicio": np.asarray([w0, w0], dtype=np.int64), "y": np.asarray([1, 0], dtype=np.int8),
            "scores": {"m": np.asarray(scores, dtype=np.float32)},
        }

    crudo, umbral, out = tmp_path / "fox.npz", tmp_path / "umbral.json", tmp_path / "p4.json"
    ev.guardar_crudo({"ait-fox · appdb": _celda("ait-fox", [0.7, 0.9])}, crudo)
    val = up.calcular({"ait-santos · appdb": _celda("ait-santos", [0.9, 0.5])})
    umbral.write_text(json.dumps(val), encoding="utf-8")

    periodo = SimpleNamespace(fin=T0, corte=T0, tramo=lambda _: (T0, T0))
    monkeypatch.setattr(ait, "Testbed", lambda n, permitir_reservado: SimpleNamespace(periodo=periodo))
    monkeypatch.setattr(ait, "huellas_de", lambda *a: ([], None))
    monkeypatch.setattr(ait, "clases_p4", lambda *a: [(_h(10, "host:ait:share", "dnsteal"), "estructural")])
    argv = ["--testbed", "fox", "--rebase-end", T0.isoformat(), "--crudo", str(crudo),
            "--abrir-test", "--out", str(out)]

    with pytest.raises(SystemExit, match="--thetas"):
        p4.main(argv)
    assert p4.main([*argv, "--thetas", str(umbral)]) == 0
    res = json.loads(out.read_text(encoding="utf-8"))
    assert res["theta"]["m"] == val["evaluadores"]["m"]["theta"]["appdb"]["theta"]
    assert res["por_familia"]["dns · dnsteal"]["detectados"] == {"m": 1}
