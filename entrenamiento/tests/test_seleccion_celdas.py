"""Selección de época por celda, `pos_weight` por organización y EMA de los pesos.

Protege el orden de la clave de selección (red chica, sin veto, puntaje), que las celdas de val
coincidan con las del manifiesto y que el checkpoint guarde el historial y la ficha de la
selección.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    PILLAR_MASKS,
    PILLAR_NOVELTY,
    feature_index,
)

from entrenamiento import splits  # noqa: E402
from entrenamiento import train as tr  # noqa: E402
from entrenamiento.dataset import PILLAR_BIT, Sample  # noqa: E402

INICIO = datetime(2026, 10, 1, tzinfo=UTC)
COL = feature_index(FEATURE_NAMES)


def _muestra(unidad: str, n_pos: int = 1, n: int = 4, pilar: str = "network", i: int = 0) -> Sample:
    """Ventana de `n` hosts con la máscara de `pilar` prendida; los primeros `n_pos`
    son positivos de ese pilar y traen más novedad (el baseline los ordena arriba)."""
    from models.gates import synthetic_window

    x, _ = synthetic_window(n_nodes=n, n_buckets=3, seed=i)
    x = x.clone()
    for p in PILLAR_MASKS:
        x[:, :, COL[PILLAR_MASKS[p]]] = 0.0
    x[:, :, COL[PILLAR_MASKS[pilar]]] = 1.0
    x[:, :n_pos, COL[PILLAR_NOVELTY[pilar]]] += 6.0
    x[:, :n_pos, COL["novel_edges"]] += 6.0
    ei = torch.tensor([[j for j in range(n - 1)], [j + 1 for j in range(n - 1)]])
    y = torch.tensor([1.0] * n_pos + [0.0] * (n - n_pos))
    return Sample(
        features=x, edge_index=ei, num_nodes=n, labels=y,
        node_ids=[f"host:{unidad}:h{j}" for j in range(n)],
        window_start=INICIO + timedelta(minutes=5 * i),
        edge_type=torch.zeros(n - 1, dtype=torch.long),
        pillar_pos=torch.tensor([PILLAR_BIT[pilar]] * n_pos + [0] * (n - n_pos), dtype=torch.uint8),
        unidad=unidad,
    )


# Organización y pos_weight
@pytest.mark.parametrize(
    ("unidad", "org"),
    [
        ("lanl", "lanl"), ("lanl-t2", "lanl"), ("lanl-t6", "lanl"),
        ("ait-russellmitchell", "ait-russellmitchell"), ("cse-cic", "cse-cic"),
        ("lanl-val", "lanl-val"), ("lanl-test3a", "lanl-test3a"), (None, "?"),
    ],
)
def test_la_organizacion_es_la_unidad_sin_el_sufijo_de_tramo(unidad, org) -> None:
    assert tr.organizacion(unidad) == org


def test_pos_weight_global_es_el_de_siempre_y_por_organizacion_junta_los_tramos() -> None:
    muestras = (
        [_muestra("lanl", n_pos=1, n=10, i=k) for k in range(2)]        # 2 pos, 18 neg
        + [_muestra("lanl-t5", n_pos=0, n=10, i=k) for k in range(3)]   # 0 pos, 30 neg
        + [_muestra("lanl-t2", n_pos=2, n=10, i=0)]                     # 2 pos, 8 neg
        + [_muestra("ait-x", n_pos=2, n=4, i=0)]                        # 2 pos, 2 neg
    )
    pos, tot = 6, 64
    glob = tr.pesos_positivos(muestras, "global")
    assert glob == {"global": (tot - pos) / pos}

    org = tr.pesos_positivos(muestras, "organizacion")
    assert org["lanl"] == 56 / 4, "los tres tramos de LANL suman sus nodos y sus positivos"
    assert org["ait-x"] == 1.0
    assert org["global"] == glob["global"]

    uni = tr.pesos_positivos(muestras, "unidad")
    assert uni["lanl-t5"] == uni["global"], "sin positivos reales: el peso global"
    assert uni["lanl"] == 9.0 and uni["lanl-t2"] == 4.0

    with pytest.raises(ValueError, match="--pos-weight"):
        tr.pesos_positivos(muestras, "pilar")


def test_la_perdida_pesa_solo_los_positivos_y_promedia_sobre_los_nodos() -> None:
    torch.manual_seed(3)
    logits, y = torch.randn(50), (torch.rand(50) < 0.2).float()
    assert 0 < int(y.sum()) < 50
    p = torch.sigmoid(logits)
    a_mano = -(865.0 * y * torch.log(p) + (1 - y) * torch.log(1 - p)).mean()
    assert float(tr.perdida(logits, y, torch.tensor([865.0]))) == pytest.approx(float(a_mano), rel=1e-5)


# EMA
def test_la_ema_con_correccion_de_sesgo_no_arrastra_la_inicializacion() -> None:
    lin = torch.nn.Linear(2, 1)
    with torch.no_grad():
        lin.weight.fill_(1.0)
        lin.bias.fill_(0.0)
    ema = tr.PromedioExponencial(lin, decay=0.9)
    with torch.no_grad():
        lin.weight.fill_(3.0)
    ema.actualizar(lin)
    assert torch.allclose(ema.state_dict(lin)["weight"], torch.full((1, 2), 3.0)), (
        "tras un paso, la EMA es el modelo: el 1.0 inicial no entra"
    )
    with torch.no_grad():
        lin.weight.fill_(5.0)
    ema.actualizar(lin)
    # (d·θ1 + θ2) / (1 + d), la media ponderada de los dos pasos
    assert torch.allclose(ema.state_dict(lin)["weight"], torch.full((1, 2), (0.9 * 3 + 5) / 1.9))
    with pytest.raises(ValueError):
        tr.PromedioExponencial(lin, decay=1.0)


# La clave de la selección por celda
def test_la_clave_por_celda_pone_red_chica_despues_sin_veto_despues_puntaje() -> None:
    def k(red, veto, puntaje):
        return tr._clave_de_seleccion(red, {"puntaje_celdas": puntaje, "veto_celdas": veto}, "celdas")

    assert k(1, 0.0, 0.01) > k(1, 1.0, 0.30), "un veto sólo gana si ninguna lo evita"
    assert k(1, 1.0, 0.30) > k(0, 0.0, 0.50), "la red chica sigue primero"
    assert k(1, 0.0, 0.05) > k(1, 0.0, 0.04)
    assert k(1, 0.0, float("nan")) < k(1, 0.0, -0.5), "un puntaje indefinido no gana"


# Las celdas de val contra el manifiesto
def test_las_celdas_de_val_tienen_que_ser_las_del_manifiesto() -> None:
    from entrenamiento.herramientas.celdas import celdas_del_manifiesto

    m = splits.load_manifest()
    val = m.datasets_of("val")
    esperadas = celdas_del_manifiesto(m)
    tr._verificar_celdas(m, val, None, esperadas)  # coinciden: no levanta

    distintas = {**esperadas, "lanl-val · identity": {**esperadas["lanl-val · identity"], "positivos": 268}}
    with pytest.raises(splits.SplitError, match="lanl-val · identity: positivos 268"):
        tr._verificar_celdas(m, val, None, distintas)
    # con filtro de pilares o val parcial no hay contra qué comparar
    tr._verificar_celdas(m, val, ["network"], distintas)
    tr._verificar_celdas(m, val[:2], None, distintas)
    tr._verificar_celdas(None, val, None, distintas)


# De punta a punta
def _args_de_la_cli(monkeypatch, *argv):
    visto: dict = {}
    real = tr.train
    monkeypatch.setattr(tr, "train", lambda a: visto.setdefault("args", a))
    monkeypatch.setattr("sys.argv", ["train.py", *argv])
    tr.main()
    monkeypatch.setattr(tr, "train", real)
    return visto["args"]


def _corpus_falso(monkeypatch) -> dict:
    """Corpus de juguete sin bases. Devuelve el dict donde queda lo que se guarde."""
    from entrenamiento import dataset as ds

    def _build(neo4j, ch, inicio, fin, **kw):
        (d,) = kw["datasets"]
        if d in ("a", "a-t2"):
            return [_muestra(d, pilar="identity", i=k) for k in range(3)]
        if d == "b":
            return [_muestra(d, pilar="network", i=k) for k in range(3)]
        pilar = "identity" if d == "va" else "network"
        return [_muestra(d, pilar=pilar, i=k) for k in range(12)]

    class _Cierra:
        def close(self) -> None:
            pass

    monkeypatch.setattr("services.common.clients.get_neo4j_driver", lambda: _Cierra())
    monkeypatch.setattr("services.common.clients.get_clickhouse_client", lambda: _Cierra())
    monkeypatch.setattr(ds, "data_time_range", lambda c, d=None, p=None: (INICIO, INICIO + timedelta(hours=1)))
    monkeypatch.setattr(ds, "build_samples", _build)
    guardado: dict = {}
    monkeypatch.setattr(
        "models.registry.save_checkpoint",
        lambda model, out, meta=None: guardado.update(meta=meta, state=model.state_dict()),
    )
    return guardado


def test_una_corrida_por_celda_deja_historial_y_ficha_en_el_checkpoint(monkeypatch, tmp_path) -> None:
    guardado = _corpus_falso(monkeypatch)
    real, pesos_usados = tr.perdida, []
    monkeypatch.setattr(
        tr, "perdida",
        lambda logits, y, pw: pesos_usados.append(float(pw)) or real(logits, y, pw),
    )
    args = _args_de_la_cli(
        monkeypatch, "--no-split-manifest", "--train-datasets", "a-t2,a,b",
        "--val-datasets", "va,vb", "--window", "5m", "--stride", "5m", "--epochs", "2",
        "--hidden", "8", "--no-promote", "--out", str(tmp_path / "x.pt"), "--device", "cpu",
        "--seleccion", "celdas", "--pos-weight", "organizacion", "--ema-epocas", "1",
    )
    tr.train(args)

    meta = guardado["meta"]
    sel = meta["seleccion"]
    assert sel["criterio"] == "celdas" and sel["epoca"] in (1, 2)
    assert isinstance(sel["sin_epoca_elegible"], bool)
    assert sel["pos_weight"]["modo"] == "organizacion"
    assert sel["pos_weight"]["pesos"]["a"] == 18 / 6, "a y a-t2 son una organización"
    assert sel["pos_weight"]["pesos"]["b"] == 9 / 3
    assert set(pesos_usados) == {3.0}, "la pérdida recibe el peso calculado, sin tocar"
    assert sel["ema"]["decay"] == pytest.approx(1 - 1 / 9), "horizonte = una época de 9 pasos"
    assert sel["elegibles"] == {"identity": ["va · identity"], "network": ["vb · network"]}
    assert set(sel["baseline_por_celda"]) == {"va · identity", "vb · network"}

    hist = meta["historial"]
    assert [h["epoca"] for h in hist] == [1, 2]
    for h in hist:
        assert set(h["ventaja_por_celda"]) == {"va · identity", "vb · network"}
        assert set(h["ventaja_por_pilar"]) == {"identity", "network"}
        assert isinstance(h["veto"], bool) and isinstance(h["red_chica"], bool)
    elegida = hist[sel["epoca"] - 1]
    assert meta["metrics"]["puntaje_celdas"] == elegida["puntaje"]
    assert meta["train_args"]["pos_weight"] == "organizacion"
    assert meta["train_args"]["ema_epocas"] == 1.0


def test_la_cli_deja_los_tres_flags_apagados_por_defecto(monkeypatch) -> None:
    args = _args_de_la_cli(monkeypatch)
    assert (args.seleccion, args.pos_weight, args.ema_epocas) == ("pr_auc", "global", 0.0)


# Una corrida sin época elegible
@pytest.mark.parametrize(
    ("red_chica", "extra", "promueve"),
    [(True, [], True), (False, [], False), (False, ["--force-promote"], True)],
)
def test_sin_epoca_elegible_no_se_promueve_salvo_que_se_fuerce(
    monkeypatch, tmp_path, red_chica, extra, promueve
) -> None:
    """Los gates pasan siempre: lo único que puede frenar la promoción es la época."""
    from models.gates import GateResult

    _corpus_falso(monkeypatch)
    registrados: list[str] = []

    async def _register(version, path, metrics, ref):
        registrados.append(version)

    monkeypatch.setattr("models.gates.gate_small_graph_ranking",
                        lambda m: GateResult("red_chica", red_chica, True, ""))
    monkeypatch.setattr("models.gates.run_gates", lambda *a, **k: (True, []))
    monkeypatch.setattr(tr, "_promoted_metrics", lambda: None)
    monkeypatch.setattr(tr, "_register", _register)
    tr.train(_args_de_la_cli(
        monkeypatch, "--no-split-manifest", "--train-datasets", "a,b", "--val-datasets", "va",
        "--window", "5m", "--stride", "5m", "--epochs", "1", "--hidden", "4", "--device", "cpu",
        "--version", "v", "--out", str(tmp_path / "x.pt"), *extra,
    ))
    assert registrados == (["v"] if promueve else [])
