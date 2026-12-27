"""`herramientas.medir_observacion` usa los filtros del servicio y sólo lee val (ADR-29)."""

from __future__ import annotations

import pytest

from entrenamiento.herramientas import medir_observacion as m


def test_trata_el_namespace_del_dataset_como_la_organizacion():
    assert m.a_la_organizacion("host:ait-santos:intranet_server") == "host::intranet_server"
    assert m.a_la_organizacion("ip:ait-santos:192.168.1.5") == "ip::192.168.1.5"
    assert m.a_la_organizacion("host:lanl:C17") == "host:lanl:C17"


def test_el_sql_es_el_de_la_propuesta_del_servicio_sobre_santos():
    sql = m.sql_observado()
    assert "dataset IN {ds:Array(String)}" in sql and "dataset = ''" not in sql
    assert "n - nf >= {min_occ:UInt32}" in sql


def test_el_backbone_observado_aplica_los_filtros_y_vuelve_en_claves_originales():
    from services.maintenance.observacion import Criterios

    filas = [
        ("ip:ait-santos:192.168.1.5", "ip:ait-santos:192.168.1.9", ["network"], 4, 0, 1, 4),
        ("ip:ait-santos:192.168.1.5", "ip:ait-santos:8.8.8.8", ["network"], 40, 0, 1, 40),
        ("usuario:ait-santos:jhall", "host:ait-santos:vpn", ["identity"], 3, 3, 0, 3),
    ]
    backbone, prop = m.backbone_observado(filas, Criterios(min_dias=1))
    assert backbone == {("ip:ait-santos:192.168.1.5", "ip:ait-santos:192.168.1.9")}
    assert prop.resumen["observed"]["filtrados"] == {"externo": 1, "fallida": 1}


def test_se_niega_a_leer_algo_que_no_sea_val(monkeypatch):
    from entrenamiento import splits

    class Manifiesto:
        version = "prueba"

        def datasets_of(self, particion):
            return {"val": ["ait-santos-auth"], "test": ["ait-santos-auth"]}[particion]

    monkeypatch.setattr(splits, "load_manifest", lambda: Manifiesto())
    with pytest.raises(SystemExit, match="nunca test"):
        m.datasets_de_val()


def test_con_el_manifiesto_vigente_santos_es_val():
    datasets = m.datasets_de_val()
    assert datasets and all(d.startswith("ait-santos-") for d in datasets)
