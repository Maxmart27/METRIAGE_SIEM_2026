"""Un test ya leído se retira y no se relee (ADR-22).

Un dataset retirado no vuelve a ningún tramo ni entra a train o val, y un manifiesto no puede
declarar como test datasets leídos bajo otra versión. También fija `--seleccion roc_sujetos`.
"""
from __future__ import annotations

import json

import pytest

from entrenamiento import splits

_V1_TEST = ["lanl-auth-test", "csic-test"]


def _manifiesto(tmp_path, version="split-v2", test=("lanl-auth-test2",), **extra) -> str:
    data = {
        "version": version,
        "ventana_eval": "5m",
        "paso_eval": "5m",
        "particiones": {
            "train": ["unsw", "lanl-auth"],
            "val": ["lanl-auth-val"],
            "test": list(test),
        },
        "retirados": {d: {"motivo": "test de split-v1, leído dos veces"} for d in _V1_TEST},
    }
    data.update(extra)
    path = tmp_path / f"{version}.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


# Retirados
def test_los_retirados_quedan_fuera_de_todo_tramo(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    assert set(m.retired) == set(_V1_TEST)
    assert all(m.partition_of(d) is None for d in _V1_TEST)
    assert m.trace()["retirados"] == sorted(_V1_TEST)


def test_un_retirado_no_puede_volver_a_un_tramo(tmp_path) -> None:
    with pytest.raises(splits.SplitError, match="retirado y figura en «test»"):
        splits.load_manifest(_manifiesto(tmp_path, test=("lanl-auth-test",)))


def test_un_retirado_necesita_motivo(tmp_path) -> None:
    with pytest.raises(splits.SplitError, match="necesita una ficha con «motivo»"):
        splits.load_manifest(_manifiesto(tmp_path, retirados={"csic-test": {}}))


@pytest.mark.parametrize(
    ("train", "val"),
    [(["unsw", "csic-test"], ["lanl-auth-val"]), (["unsw"], ["lanl-auth-test"])],
)
def test_un_retirado_no_entra_al_gradiente_ni_a_la_validacion(tmp_path, train, val) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    with pytest.raises(splits.SplitError, match="RETIRADOS"):
        splits.assert_no_test_leak(m, train, val)


def test_sin_bloque_de_retirados_todo_sigue_igual(tmp_path) -> None:
    from pathlib import Path

    data = json.loads(Path(_manifiesto(tmp_path)).read_text(encoding="utf-8"))
    data.pop("retirados")
    path = tmp_path / "sin.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert splits.load_manifest(path).retired == {}


# Un test leído bajo otra versión no se relee
_LECTURA_V1 = {
    "cuando": "2026-10-03T14:59:00+00:00",
    "manifiesto": "split-v1@d3361043200c",
    "datasets": ["lanl-auth-test", "csic-test"],
}


def test_un_test_nuevo_no_choca_con_las_lecturas_viejas(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    splits.assert_test_not_reused(m, [_LECTURA_V1])


def test_redeclarar_como_test_un_tramo_leido_levanta(tmp_path) -> None:
    path = tmp_path / "v3.json"
    path.write_text(json.dumps({
        "version": "split-v3", "ventana_eval": "5m", "paso_eval": "5m",
        "particiones": {"train": ["unsw"], "val": ["lanl-auth-val"], "test": ["csic-test"]},
    }), encoding="utf-8")
    m = splits.load_manifest(path)
    with pytest.raises(splits.SplitError, match="ya se leyeron como test bajo split-v1.*csic-test"):
        splits.assert_test_not_reused(m, [_LECTURA_V1])


def test_releer_bajo_la_misma_version_se_permite(tmp_path) -> None:
    """Dentro de una versión, el test se puede volver a leer."""
    m = splits.load_manifest(_manifiesto(tmp_path))
    lectura = {"manifiesto": "split-v2@abc", "datasets": ["lanl-auth-test2"]}
    splits.assert_test_not_reused(m, [lectura])


def test_el_log_de_usos_se_lee_linea_por_linea(tmp_path) -> None:
    pytest.importorskip("torch")
    from entrenamiento.evaluate import usos_de_test

    log = tmp_path / "test-usage.jsonl"
    assert usos_de_test(log) == []
    log.write_text(json.dumps(_LECTURA_V1) + "\n\n", encoding="utf-8")
    assert usos_de_test(log) == [_LECTURA_V1]


def test_el_manifiesto_vigente_retira_todo_test_ya_leido() -> None:
    """Contra `test-usage.jsonl`: lo leído como test bajo otra versión está retirado."""
    pytest.importorskip("torch")
    from entrenamiento.evaluate import usos_de_test

    if not splits.DEFAULT_MANIFEST.is_file():
        pytest.skip("el repo todavía no trae el manifiesto vigente")
    m = splits.load_manifest()
    lecturas = usos_de_test()
    splits.assert_test_not_reused(m, lecturas)
    leidos_antes = {
        d for lec in lecturas
        if str(lec.get("manifiesto", "")).split("@", 1)[0] != m.version
        for d in lec.get("datasets") or ()
    }
    assert leidos_antes <= set(m.retired), sorted(leidos_antes - set(m.retired))


# La selección de época
def test_seleccion_por_roc_sobre_sujetos() -> None:
    pytest.importorskip("torch")
    from entrenamiento.train import _clave_de_seleccion

    a = {"f1": 0.0, "pr_auc": 0.007, "roc_auc_sujetos": 0.80}
    b = {"f1": 0.0, "pr_auc": 0.002, "roc_auc_sujetos": 0.86}
    assert _clave_de_seleccion(1, a) > _clave_de_seleccion(1, b), "pr_auc: gana a"
    assert _clave_de_seleccion(1, b, "roc_sujetos") > _clave_de_seleccion(1, a, "roc_sujetos")
    assert _clave_de_seleccion(0, b, "roc_sujetos") < _clave_de_seleccion(1, a, "roc_sujetos"), (
        "la elegibilidad (red chica) sigue primero"
    )
    nan = _clave_de_seleccion(1, {"f1": 0.0, "roc_auc_sujetos": float("nan")}, "roc_sujetos")
    assert nan[1] == -1.0
    with pytest.raises(ValueError, match="--seleccion"):
        _clave_de_seleccion(1, a, "f1")
