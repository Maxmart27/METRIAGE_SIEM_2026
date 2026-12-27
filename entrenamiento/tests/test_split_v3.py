"""El manifiesto `split-v3` y su generador (`herramientas.manifest_v3`).

El generador arma, desde `split-v2.json`, un manifiesto que pasa las reglas de
`entrenamiento.splits`; el `split-v3.json` del repo retira CSIC y el test de split-v2, y reparte
AIT por testbed.
"""

from __future__ import annotations

import json

import pytest

from entrenamiento import splits
from entrenamiento.herramientas import manifest_v3 as mv3

SPLIT_V2 = splits.DEFAULT_MANIFEST.parent / "split-v2.json"
SPLIT_V3 = splits.DEFAULT_MANIFEST.parent / "split-v3.json"
CSIC = {"csic", "csic-t2", "csic-val"}
TEST2 = {"cse-cic-test2", "ton-iot-test2", "lanl-auth-test2", "lanl-proc-test2", "lanl-flows-test2"}


def _medido_falso() -> dict:
    nuevos = [d for sub in mv3.LANL_TRAIN for d in mv3._lanl(sub)]
    nuevos += mv3._ait("russellmitchell") + mv3._ait("santos")
    return {
        d: {"eventos": 10, "eventos_ataque": 1, "ventanas_5m_con_actividad": 2,
            "nodos_ventana_positivos": 1, "rango_cargado": ["a", "b"]}
        for d in nuevos
    }


def _celdas_falsas() -> dict:
    return {
        "manifiesto": "split-v3@borrador",
        "celdas": {"lanl-val": {"celdas": {"identity": {
            "positivos": 269, "nodos_ventana": 1000, "activos": 50, "elegible": True,
        }}}},
        "elegibles": {"identity": ["lanl-val"]},
    }


def test_el_generador_arma_un_manifiesto_valido(tmp_path) -> None:
    if not SPLIT_V2.is_file():
        pytest.skip("el repo no trae split-v2.json")
    v3 = mv3.construir(SPLIT_V2.read_bytes(), _medido_falso(), _celdas_falsas())
    p = tmp_path / "split-v3.json"
    p.write_text(json.dumps(v3, ensure_ascii=False), encoding="utf-8")
    m = splits.load_manifest(p)
    assert m.version == "split-v3"
    todos = {d for parte in splits.PARTITIONS for d in m.datasets_of(parte)}
    assert not todos & CSIC, "CSIC sale del corpus"
    assert set(m.retired) >= CSIC and set(m.retired) >= TEST2
    assert "perfiles_semanticos" not in v3
    assert v3["hash_anterior"].startswith("split-v2@e1b95b9ddc6c")


def test_test3_no_trae_medicion_y_el_criterio_esta_escrito(tmp_path) -> None:
    if not SPLIT_V2.is_file():
        pytest.skip("el repo no trae split-v2.json")
    v3 = mv3.construir(SPLIT_V2.read_bytes(), _medido_falso(), _celdas_falsas())
    for d in v3["particiones"]["test"]:
        assert isinstance(v3["datasets"][d]["medido"], str), f"{d}: test-3 no se mide acá"
    assert set(v3["criterio_de_adopcion"]["criterio"]) == {"a", "b", "c", "d", "e", "f"}
    assert "0,70" in v3["regla_mascaras"]["regla"] and "0,10" in v3["regla_mascaras"]["regla"]


def test_el_manifiesto_v3_del_repo() -> None:
    """La composición del archivo versionado."""
    if not SPLIT_V3.is_file():
        pytest.skip("el repo todavía no trae split-v3.json")
    m = splits.load_manifest(SPLIT_V3)
    data = json.loads(SPLIT_V3.read_text(encoding="utf-8"))
    tr, va, te = (set(m.datasets_of(p)) for p in splits.PARTITIONS)
    assert set(mv3._ait("russellmitchell")) <= tr
    assert set(mv3._ait("santos")) <= va
    assert set(mv3._ait("fox")) <= te
    for sub in mv3.LANL_TRAIN:
        assert set(mv3._lanl(sub)) <= tr, sub
        assert m.window_groups[f"lanl-{sub}"] == tuple(mv3._lanl(sub))
    for tb in mv3.AIT_TESTBEDS:
        assert m.window_groups[f"ait-{tb}"] == tuple(mv3._ait(tb))
    assert not (tr | va | te) & CSIC
    assert set(m.retired) >= CSIC | TEST2
    assert data["hash_anterior"] == "split-v2@e1b95b9ddc6c"
    # los 45 eventos de red team de LANL que entran a train
    assert sum(
        data["datasets"][f"lanl-auth-{sub}"]["medido"]["eventos_ataque"] for sub in mv3.LANL_TRAIN
    ) == 45
    # la celda elegible de identidad en val es la de LANL
    elegibles = data["criterio_de_adopcion"]["celdas_de_val"]["pilares_elegibles"]
    assert elegibles["identity"] == ["lanl-val"]
