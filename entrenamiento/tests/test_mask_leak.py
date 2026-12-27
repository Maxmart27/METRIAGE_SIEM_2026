"""`entrenamiento.mask_leak`: cuánto predicen las etiquetas las máscaras de pilar por sí solas.

ROC-AUC de un clasificador que sólo mira qué pilares vio el nodo: 0,5 si no dicen nada, 1 si
separan las clases.
"""
from __future__ import annotations

import math

import pytest

pytest.importorskip("sklearn")

from entrenamiento import mask_leak as ml  # noqa: E402

IDEN, HOST, RED, APP = (ml.BIT[p] for p in ("identity", "host", "network", "appdb"))


def _filas(spec):
    return [ml.Fila(g, c, y) for g, c, y, n in spec for _ in range(n)]


def test_nombre_de_la_configuracion() -> None:
    assert ml.nombre_config(IDEN | RED) == "identity+network"
    assert ml.nombre_config(0) == "-"


def test_mascaras_que_identifican_el_corpus_separan_las_etiquetas() -> None:
    """Un corpus sólo de identidad casi sin positivos y otro sólo de red con muchos."""
    filas = _filas([
        ("lanl-auth", IDEN, 0, 999), ("lanl-auth", IDEN, 1, 1),
        ("unsw", RED, 0, 70), ("unsw", RED, 1, 30),
    ])
    assert ml.auc_mascaras(filas) > 0.8
    tabla = ml.tabla_por_config(filas)
    assert tabla["identity"]["tasa"] == pytest.approx(0.001)
    assert tabla["network"]["tasa"] == pytest.approx(0.3)


def test_mascaras_que_no_dicen_nada_dan_media() -> None:
    filas = _filas([("a", IDEN, 0, 50), ("a", IDEN, 1, 50), ("b", RED, 0, 50), ("b", RED, 1, 50)])
    assert ml.auc_mascaras(filas) == pytest.approx(0.5)


def test_auc_ajustada_en_un_tramo_y_medida_en_otro() -> None:
    train = _filas([("lanl", IDEN, 0, 99), ("lanl", IDEN, 1, 1),
                    ("nf", RED, 0, 9), ("nf", RED, 1, 1)])
    val = _filas([("lanl", IDEN, 1, 5), ("lanl", IDEN, 0, 95),
                  ("nf", RED, 1, 5), ("nf", RED, 0, 95)])
    # en val la tasa es la misma en las dos configs: lo que train aprendió no sirve
    assert ml.auc_mascaras(train, val) == pytest.approx(0.5)


def test_sin_una_clase_la_auc_es_nan() -> None:
    assert math.isnan(ml.auc_mascaras(_filas([("a", IDEN, 0, 10)])))


def test_agrupacion_de_lanl_por_tramo() -> None:
    ds = ["unsw", "lanl-auth", "lanl-proc", "lanl-flows", "lanl-auth-t2", "lanl-proc-t2",
          "csic", "lanl-auth-val"]
    assert len(ml.grupos_de_ventana(ds, agrupar_lanl=False)) == len(ds)
    conjunto = ml.grupos_de_ventana(ds, agrupar_lanl=True)
    assert conjunto["lanl"] == ["lanl-auth", "lanl-proc", "lanl-flows"]
    assert conjunto["lanl-t2"] == ["lanl-auth-t2", "lanl-proc-t2"]
    assert conjunto["lanl-val"] == ["lanl-auth-val"]
    assert conjunto["unsw"] == ["unsw"] and conjunto["csic"] == ["csic"]


def test_familia_del_grupo() -> None:
    assert ml.familia("lanl-t2") == "lanl"
    assert ml.familia("csic-val") == "csic"
    assert ml.familia("cse-cic") == "nf"
    assert ml.familia("ait-santos") == "ait", "split-v3: AIT no es NF"


def test_unidades_del_manifiesto_juntan_las_seis_fuentes_de_ait(tmp_path) -> None:
    """`--unidades-del-manifiesto` usa los grupos del manifiesto, AIT incluido."""
    import json

    from entrenamiento import splits

    ait = [f"ait-rm-{f}" for f in ("auth", "vpn", "audit", "flows", "http", "dns")]
    lanl = ["lanl-auth-t3", "lanl-proc-t3", "lanl-flows-t3"]
    p = tmp_path / "m.json"
    p.write_text(json.dumps({
        "particiones": {"train": ["unsw", *lanl, *ait], "val": ["x"], "test": ["y"]},
        "ventanas_conjuntas": {"grupos": {
            "lanl-t3": {"datasets": lanl, "pilar": "identity"},
            "ait-rm": {"datasets": ait, "pilar": "multipilar"},
        }},
    }), encoding="utf-8")
    m = splits.load_manifest(p)
    grupos = ml.grupos_del_manifiesto(m, m.datasets_of("train"))
    assert grupos == {"unsw": ["unsw"], "lanl-t3": lanl, "ait-rm": ait}
    assert ml.grupos_de_ventana(ait, agrupar_lanl=True) == {d: [d] for d in ait}, (
        "--agrupar-lanl no conoce AIT: por eso la regla de split-v3 usa el manifiesto"
    )


def test_la_familia_sola_es_la_referencia_de_la_transferencia() -> None:
    """Si val comparte corpus con train, las máscaras transfieren lo mismo que la familia."""
    train = _filas([("lanl", IDEN, 0, 99), ("lanl", IDEN, 1, 1),
                    ("ait-rm", IDEN | RED, 0, 8), ("ait-rm", IDEN | RED, 1, 2)])
    val = _filas([("lanl-val", IDEN, 0, 99), ("lanl-val", IDEN, 1, 1),
                  ("ait-santos", IDEN | RED, 0, 9), ("ait-santos", IDEN | RED, 1, 1)])
    assert ml.auc_familia(train, val) == pytest.approx(ml.auc_mascaras(train, val))
    assert ml.auc_familia(train, val) > 0.7, "la identidad del corpus transfiere"
    r = ml.informe(train, val)
    assert r["auc_familia_sola_ajustado_en_train_medido_en_val"] == pytest.approx(
        r["auc_mascaras_ajustado_en_train_medido_en_val"]
    )
    assert not math.isnan(r["por_familia"]["lanl"]["auc_mascaras_en_el_tramo"])


def test_informe_resume_por_familia() -> None:
    filas = _filas([("lanl", IDEN | HOST | RED, 1, 2), ("lanl", IDEN, 0, 8), ("unsw", RED, 1, 3)])
    r = ml.informe(filas, None)
    assert r["por_familia"]["lanl"]["configs"] == ["identity", "identity+host+network"]
    assert r["positivos"] == 5 and r["nodos_ventana"] == 13
    assert ml.BIT["appdb"] == APP


def test_solo_viejo_se_niega_con_un_manifiesto_posterior(monkeypatch, capsys) -> None:
    """Los tramos agregados después de split-v1 no terminan en `-t2`: el filtro los dejaría."""
    def _prohibido():
        raise AssertionError("tiene que cortar antes de leer ClickHouse")

    monkeypatch.setattr("services.common.clients.get_clickhouse_client", _prohibido)
    monkeypatch.setattr("sys.argv", ["mask_leak", "--solo-viejo"])
    with pytest.raises(SystemExit):
        ml.main()
    assert "split-v1.json" in capsys.readouterr().err

    monkeypatch.setattr("sys.argv", [
        "mask_leak", "--solo-viejo", "--split-manifest", "entrenamiento/splits/split-v1.json"])
    with pytest.raises(AssertionError, match="ClickHouse"):
        ml.main()
