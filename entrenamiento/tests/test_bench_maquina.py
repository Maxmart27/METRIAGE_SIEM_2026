"""`herramientas.bench_maquina`: banco de prueba reproducible de una máquina.

La misma semilla da los mismos pesos bit a bit, el hash los distingue y la receta es la del
checkpoint `stgcn-aitc-s11`. Usa sólo ventanas sintéticas chicas.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

torch = pytest.importorskip("torch")

from services.common.graph import REL_CHANNELS, rel_channel_index  # noqa: E402
from services.inference.loader import FEATURE_NAMES, PILLAR_MASKS  # noqa: E402

from entrenamiento.herramientas import bench_maquina as bm  # noqa: E402

CHICO = {"nodos": 40, "ventanas": 2, "pasos": 3, "calentamiento": 1}
RAIZ = Path(__file__).resolve().parents[2]


def test_las_ventanas_son_siempre_las_mismas_y_del_esquema() -> None:
    a = bm.ventanas_sinteticas(50, 2)
    b = bm.ventanas_sinteticas(50, 2)
    assert bm.hash_ventanas(a) == bm.hash_ventanas(b)
    assert bm.hash_ventanas(a[:1]) != bm.hash_ventanas(a[1:])  # dos ventanas distintas

    s = a[0]
    assert s.features.shape == (bm.BUCKETS, 50, len(FEATURE_NAMES))
    assert int(s.labels.sum()) == bm.POSITIVOS
    poblados = {rel_channel_index()[c] for c in bm.CANALES_POBLADOS}
    assert set(s.edge_type.tolist()) == poblados
    assert bool((s.edge_index[0] != s.edge_index[1]).all())  # sin lazos
    for nombre in PILLAR_MASKS.values():
        mascara = s.features[:, :, FEATURE_NAMES.index(nombre)]
        assert set(mascara.unique().tolist()) <= {0.0, 1.0}
        assert bool((mascara == mascara[0]).all())  # constante en la ventana
    assert s.adjacency_by_rel.shape == (len(REL_CHANNELS), 50, 50)


def test_dos_corridas_dan_los_mismos_pesos_y_el_hash_los_separa() -> None:
    a = bm.medir(**CHICO)
    b = bm.medir(**CHICO)
    assert a["hash"] == b["hash"]
    assert [p["perdida"] for p in a["pasos"]] == [p["perdida"] for p in b["pasos"]]
    assert a["hash"]["pesos_finales"] != a["hash"]["pesos_iniciales"]  # entrenó
    assert all(p["nodos"] == CHICO["nodos"] for p in a["pasos"])  # sin submuestreo

    otra = bm.medir(**CHICO, semilla=12)
    assert otra["hash"]["ventanas"] == a["hash"]["ventanas"]
    assert otra["hash"]["pesos_iniciales"] != a["hash"]["pesos_iniciales"]


def test_con_submuestreo_el_paso_usa_menos_nodos() -> None:
    res = bm.medir(**{**CHICO, "pasos": 6}, submuestreo=True)
    assert any(p["nodos"] < CHICO["nodos"] for p in res["pasos"])


def test_el_hash_de_los_pesos_ve_un_bit() -> None:
    sd = bm.modelo_de_la_receta(11, "cpu").state_dict()
    antes = bm.hash_pesos(sd)
    w = sd["head.weight"]
    w.view(-1)[0] = torch.nextafter(w.view(-1)[0], torch.tensor(float("inf")))
    assert bm.hash_pesos(sd) != antes


def test_pesos_compara_tensores_y_no_metadatos(tmp_path: Path) -> None:
    from models.registry import save_checkpoint

    model = bm.modelo_de_la_receta(11, "cpu")
    a, b = tmp_path / "a.pt", tmp_path / "b.pt"
    save_checkpoint(model, a, meta={"version": "a"})
    save_checkpoint(model, b, meta={"version": "otra"})
    res = bm.comparar_pesos([str(a), str(b)])
    assert res["identicos"] and res["max_abs_delta"] == 0.0
    assert res["hash"][str(a)] == res["hash"][str(b)]

    with torch.no_grad():
        model.head.bias.add_(0.25)
    save_checkpoint(model, b, meta={"version": "otra"})
    res = bm.comparar_pesos([str(a), str(b)])
    assert not res["identicos"]
    assert res["max_abs_delta"] == pytest.approx(0.25)
    assert res["max_abs_delta_por_tensor"]["head.bias"] == pytest.approx(0.25)


def test_forzar_avx2_relanza_con_las_tres_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    llamadas = []
    monkeypatch.setattr(bm.subprocess, "call", lambda cmd, env: llamadas.append((cmd, env)) or 0)
    for k in bm.AVX2:
        monkeypatch.delenv(k, raising=False)
    argv = ["medir", "--forzar-avx2", "--pasos", "3"]
    assert bm.main(argv) == 0
    (cmd, env), = llamadas
    assert cmd[1:] == ["-m", bm.MODULO, *argv]
    assert all(env[k] == v for k, v in bm.AVX2.items())

    for k, v in bm.AVX2.items():
        monkeypatch.setenv(k, v)
    assert bm.reejecutar_con_avx2(argv) is None  # ya relanzado: sigue en este proceso


def test_la_cli_escribe_el_informe_y_los_pesos(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out, pt = tmp_path / "bench.json", tmp_path / "bench.pt"
    argv = ["medir", "--nodos", "40", "--ventanas", "2", "--pasos", "3", "--out", str(out),
            "--guardar", str(pt)]
    assert bm.main(argv) == 0
    res = json.loads(out.read_text(encoding="utf-8"))
    assert set(res) == {"maquina", "config", "hash", "tiempo", "pasos"}
    assert len(res["pasos"]) == 3
    assert "hash pesos finales" in capsys.readouterr().out
    # el .pt guardado es el de los pesos finales, con el hash del informe
    assert bm.comparar_pesos([str(pt)])["hash"][str(pt)] == res["hash"]["pesos_finales"]
    assert bm.main(["medir", "--ventanas", "1"]) == 2  # la EMA necesita dos


def test_el_modelo_es_el_de_la_receta() -> None:
    m = bm.modelo_de_la_receta(11, "cpu")
    assert m.in_features == len(FEATURE_NAMES)
    assert m.hidden == bm.RECETA["hidden"]
    assert m.self_weight and m.conv == "gcn" and m.prior is None
    assert m.relations == tuple(REL_CHANNELS)


def test_la_receta_es_la_del_checkpoint_de_control() -> None:
    ruta = RAIZ / "models" / "checkpoints" / "stgcn-aitc-s11.pt"
    if not ruta.exists():
        pytest.skip("sin el checkpoint de control stgcn-aitc-s11")
    args = torch.load(ruta, map_location="cpu")["meta"]["train_args"]
    assert {k: args[k] for k in bm.RECETA} == bm.RECETA
    assert args["window"] == "5m" and args["no_subsample"] is False
