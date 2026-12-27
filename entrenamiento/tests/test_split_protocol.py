"""Protocolo de partición train / val / test (ADR-22).

La separación no depende de quien corre el comando: el manifiesto rechaza tramos mal formados,
`train` se niega a tocar test o a meter val en el gradiente, el split temporal deja un embargo
y el checkpoint guarda la traza.
"""
from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from services.inference.loader import FEATURE_NAMES  # noqa: E402

from entrenamiento import splits  # noqa: E402

INICIO = datetime(2026, 10, 1, 0, 0, tzinfo=UTC)
FIN = INICIO + timedelta(minutes=10)


def _manifiesto(tmp_path, **cambios) -> str:
    data = {
        "version": "split-prueba",
        "ventana_eval": "5m",
        "paso_eval": "5m",
        "particiones": {
            "train": ["unsw", "lanl-auth", "csic"],
            "val": ["lanl-auth-val", "csic-val"],
            "test": ["lanl-auth-test", "csic-test"],
        },
        "datasets": {
            "lanl-auth": {"tramo": "train", "pilar": "identity"},
            "lanl-auth-val": {"tramo": "val", "pilar": "identity"},
            "lanl-auth-test": {"tramo": "test", "pilar": "identity"},
        },
    }
    data.update(cambios)
    path = tmp_path / "split.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


# El manifiesto
def test_carga_un_manifiesto_valido(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    assert m.version == "split-prueba"
    assert m.datasets_of("test") == ["lanl-auth-test", "csic-test"]
    assert m.partition_of("csic-val") == "val"
    assert m.partition_of("no-existe") is None
    assert len(m.sha256) == 64
    traza = m.trace()
    assert traza["sha256"] == m.sha256 and traza["partitions"]["train"][0] == "unsw"


def test_un_dataset_en_dos_tramos_se_rechaza(tmp_path) -> None:
    path = _manifiesto(tmp_path, particiones={
        "train": ["unsw", "csic"], "val": ["csic"], "test": ["csic-test"],
    })
    with pytest.raises(splits.SplitError, match="figura en «train» y en «val»"):
        splits.load_manifest(path)


@pytest.mark.parametrize("vacio", ["val", "test"])
def test_un_tramo_de_medicion_vacio_se_rechaza(tmp_path, vacio) -> None:
    particiones = {"train": ["unsw"], "val": ["a-val"], "test": ["a-test"]}
    particiones[vacio] = []
    with pytest.raises(splits.SplitError, match=f"«{vacio}» está vacío"):
        splits.load_manifest(_manifiesto(tmp_path, particiones=particiones))


def test_faltar_un_tramo_se_rechaza(tmp_path) -> None:
    path = _manifiesto(tmp_path, particiones={"train": ["unsw"], "val": ["a-val"]})
    with pytest.raises(splits.SplitError, match="faltan los tramos test"):
        splits.load_manifest(path)


def test_la_evaluacion_con_ventanas_solapadas_se_rechaza(tmp_path) -> None:
    with pytest.raises(splits.SplitError, match="DISJUNTAS"):
        splits.load_manifest(_manifiesto(tmp_path, paso_eval="1m"))


def test_la_ficha_que_contradice_las_particiones_se_rechaza(tmp_path) -> None:
    path = _manifiesto(
        tmp_path, datasets={"csic-test": {"tramo": "train", "pilar": "appdb"}}
    )
    with pytest.raises(splits.SplitError, match="tramo='train'"):
        splits.load_manifest(path)


def test_un_manifiesto_pedido_que_no_existe_levanta(tmp_path) -> None:
    with pytest.raises(splits.SplitError, match="no existe"):
        splits.maybe_load_manifest(tmp_path / "no-esta.json")


def test_el_manifiesto_vigente_del_repo_es_valido() -> None:
    """El manifiesto versionado vigente pasa sus propias reglas."""
    if not splits.DEFAULT_MANIFEST.is_file():
        pytest.skip("el repo todavía no trae el manifiesto vigente")
    m = splits.load_manifest()
    assert m.window == m.stride
    for d, ficha in m.datasets.items():
        assert ficha.get("tramo") == m.partition_of(d), d


# La guarda contra cruzar tramos
def test_test_en_el_entrenamiento_levanta(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    with pytest.raises(splits.SplitError, match="TEST en el entrenamiento: csic-test"):
        splits.assert_no_test_leak(m, ["unsw", "csic-test"], ["csic-val"])


def test_test_en_la_validacion_levanta(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    with pytest.raises(splits.SplitError, match="TEST en la validación: lanl-auth-test"):
        splits.assert_no_test_leak(m, ["unsw"], ["lanl-auth-test"])


def test_val_en_el_gradiente_levanta(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    with pytest.raises(splits.SplitError, match="VALIDACIÓN en el entrenamiento"):
        splits.assert_no_test_leak(m, ["unsw", "csic-val"], ["lanl-auth-val"])


def test_todos_los_datasets_no_se_acepta_con_manifiesto(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    with pytest.raises(splits.SplitError, match="«todos» incluye val y test"):
        splits.assert_no_test_leak(m, None)


def test_la_corrida_legitima_pasa(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    splits.assert_no_test_leak(m, m.datasets_of("train"), m.datasets_of("val"))


def test_restrict_to_filtra_la_expansion_por_pilar(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    todo = ["csic", "csic-test", "csic-val", "lanl-auth"]
    assert splits.restrict_to(m, "train", todo) == ["csic", "lanl-auth"]
    assert splits.restrict_to(m, "val", todo) == ["csic-val"]
    assert splits.restrict_to(None, "train", todo) == todo


# El cableado en entrenamiento.train
class _Driver:
    def close(self) -> None:
        pass


class _CH:
    def close(self) -> None:
        pass


def _args(**extra) -> argparse.Namespace:
    base = {
        "start": None, "end": None, "window": "5m", "stride": "5m", "device": "cpu",
        "train_datasets": None, "val_datasets": None,
        "train_pillars": None, "val_pillars": None, "val_frac": 0.2,
    }
    base.update(extra)
    return argparse.Namespace(**base)


def _patch_bases(monkeypatch, expansion=None) -> list:
    from entrenamiento import dataset as ds

    llamadas: list = []
    monkeypatch.setattr("services.common.clients.get_neo4j_driver", lambda: _Driver())
    monkeypatch.setattr("services.common.clients.get_clickhouse_client", lambda: _CH())
    monkeypatch.setattr(ds, "data_time_range", lambda c, d=None, p=None: (INICIO, FIN))
    if expansion is not None:
        monkeypatch.setattr(ds, "datasets_for_pillars", lambda c, p: list(expansion))
    monkeypatch.setattr(
        ds, "build_samples",
        lambda neo4j, ch, inicio, fin, **kw: llamadas.append(
            (tuple(kw.get("datasets") or ()), kw.get("stride_seconds"))
        ) or iter(()),
    )
    return llamadas


def test_con_manifiesto_train_y_val_salen_de_los_tramos(monkeypatch, tmp_path) -> None:
    from entrenamiento import train as train_mod

    llamadas = _patch_bases(monkeypatch)
    train_mod.train(_args(split_manifest=_manifiesto(tmp_path)))
    vistos = {d for ds_, _ in llamadas for d in ds_}
    assert vistos == {"unsw", "lanl-auth", "csic", "lanl-auth-val", "csic-val"}
    assert not vistos & {"lanl-auth-test", "csic-test"}, "test no se lee nunca desde train"


def test_la_validacion_usa_ventanas_disjuntas_del_manifiesto(monkeypatch, tmp_path) -> None:
    from entrenamiento import train as train_mod

    llamadas = _patch_bases(monkeypatch)
    train_mod.train(_args(stride="1m", split_manifest=_manifiesto(tmp_path)))
    pasos = {ds_[0]: paso for ds_, paso in llamadas}
    assert pasos["unsw"] == 60, "train conserva su paso (augmentación por solapamiento)"
    assert pasos["csic-val"] == 300 and pasos["lanl-auth-val"] == 300


def test_pedir_test_explicitamente_levanta(monkeypatch, tmp_path) -> None:
    from entrenamiento import train as train_mod

    _patch_bases(monkeypatch)
    with pytest.raises(splits.SplitError, match="TEST"):
        train_mod.train(
            _args(train_datasets="unsw,csic-test", split_manifest=_manifiesto(tmp_path))
        )


def test_la_expansion_por_pilar_no_arrastra_test(monkeypatch, tmp_path) -> None:
    """`--train-pillars appdb` lee de ClickHouse todos los datasets del pilar."""
    from entrenamiento import train as train_mod

    llamadas = _patch_bases(monkeypatch, expansion=["csic", "csic-test", "csic-val"])
    train_mod.train(_args(train_pillars="appdb", split_manifest=_manifiesto(tmp_path)))
    vistos = {d for ds_, _ in llamadas for d in ds_}
    assert "csic-test" not in vistos
    assert "csic" in vistos


def test_ventana_distinta_a_la_del_manifiesto_levanta(monkeypatch, tmp_path) -> None:
    from entrenamiento import train as train_mod

    _patch_bases(monkeypatch)
    with pytest.raises(splits.SplitError, match="ventana de evaluación"):
        train_mod.train(_args(window="10m", split_manifest=_manifiesto(tmp_path)))


def test_sin_atributo_el_entrenamiento_programatico_sigue_en_el_protocolo_viejo(
    monkeypatch,
) -> None:
    from entrenamiento import train as train_mod

    assert train_mod._resolver_manifiesto(_args()) is None


def test_la_cli_toma_el_manifiesto_por_defecto(monkeypatch) -> None:
    from entrenamiento import train as train_mod

    visto: dict = {}
    monkeypatch.setattr(train_mod, "train", lambda args: visto.update(vars(args)))
    monkeypatch.setattr("sys.argv", ["train.py"])
    train_mod.main()
    assert visto["split_manifest"] == "auto"
    monkeypatch.setattr("sys.argv", ["train.py", "--no-split-manifest"])
    train_mod.main()
    assert visto["split_manifest"] is None


# Embargo del split temporal
def _ventana(minuto: int):
    from entrenamiento.dataset import Sample

    return Sample(
        features=torch.zeros((1, 2, len(FEATURE_NAMES))),
        edge_index=torch.zeros((2, 0), dtype=torch.long),
        num_nodes=2, labels=torch.zeros(2), node_ids=["a", "b"],
        window_start=INICIO + timedelta(minutes=minuto),
    )


def test_embargo_descarta_las_ventanas_de_train_que_cruzan_el_corte() -> None:
    """Paso 1 min, ventana 5 min: las cuatro anteriores al corte comparten eventos."""
    from entrenamiento.dataset import temporal_split

    muestras = [_ventana(i) for i in range(20)]
    train, val = temporal_split(muestras, val_frac=0.2, window_seconds=300)
    assert [s.window_start.minute for s in val] == [16, 17, 18, 19]
    assert [s.window_start.minute for s in train] == list(range(12))
    frontera = val[0].window_start
    assert all(s.window_start + timedelta(minutes=5) <= frontera for s in train)


def test_con_paso_igual_a_la_ventana_el_embargo_no_descarta_nada() -> None:
    from entrenamiento.dataset import temporal_split

    muestras = [_ventana(5 * i) for i in range(10)]
    train, val = temporal_split(muestras, val_frac=0.2, window_seconds=300)
    assert len(train) == 8 and len(val) == 2


def test_split_por_grupo_pasa_el_embargo() -> None:
    from entrenamiento.train import _split_por_grupo

    grupo = [_ventana(i) for i in range(20)]
    train, val = _split_por_grupo([grupo], val_frac=0.2, window_seconds=300)
    assert len(val) == 4 and len(train) == 12


def test_build_samples_no_lee_el_backbone_con_feedback(monkeypatch) -> None:
    from services.inference import loader as loader_mod

    from entrenamiento import dataset as ds

    def _prohibido(*a, **k):
        raise AssertionError("el entrenamiento no puede leer MANTIENE_AUTORIZADO")

    leido: list = []
    monkeypatch.setattr(loader_mod, "fetch_backbone", _prohibido)
    monkeypatch.setattr(
        loader_mod, "fetch_training_backbone", lambda d: leido.append(d) or set()
    )
    monkeypatch.setattr(ds, "fetch_activity_ch", lambda *a, **k: [])
    list(ds.build_samples(object(), object(), INICIO, FIN, window_seconds=300,
                          stride_seconds=300, datasets=["unsw"]))
    assert len(leido) == 1


# La traza en el checkpoint
def test_el_checkpoint_guarda_argumentos_y_traza_del_split(monkeypatch, tmp_path) -> None:
    from models.stgcn import STGCN

    from entrenamiento import train as train_mod

    guardado: dict = {}
    monkeypatch.setattr(
        "models.registry.save_checkpoint",
        lambda model, out, meta=None: guardado.update(meta=meta),
    )
    m = splits.load_manifest(_manifiesto(tmp_path))
    args = _args(no_promote=True, version="prueba", out=str(tmp_path / "x.pt"), seed=9,
                 inject_lateral=0.0, split_manifest="auto")
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=4)
    train_mod._persist(model, args, {"f1": 0.0}, (0, 0, 0), [], ["unsw"], ["csic-val"],
                       manifest=m)
    meta = guardado["meta"]
    assert meta["train_args"]["seed"] == 9
    assert meta["train_args"]["inject_lateral"] == 0.0
    assert meta["split"]["sha256"] == m.sha256
    assert meta["split"]["partitions"]["test"] == ["lanl-auth-test", "csic-test"]


# Ventanas conjuntas por organización (ADR-23)
_LANL = ["lanl-auth", "lanl-proc", "lanl-flows"]
_LANL_VAL = ["lanl-auth-val", "lanl-proc-val", "lanl-flows-val"]


def _manifiesto_conjunto(tmp_path, grupos=None, **cambios) -> str:
    grupos = grupos if grupos is not None else {
        "lanl": {"datasets": _LANL, "pilar": "identity"},
        "lanl-val": {"datasets": _LANL_VAL, "pilar": "identity"},
    }
    return _manifiesto(
        tmp_path,
        particiones={
            "train": ["unsw", *_LANL, "csic"],
            "val": [*_LANL_VAL, "csic-val"],
            "test": ["lanl-auth-test", "csic-test"],
        },
        datasets={
            "lanl-auth": {"tramo": "train", "pilar": "identity"},
            "lanl-proc": {"tramo": "train", "pilar": "host"},
            "lanl-flows": {"tramo": "train", "pilar": "network"},
            "csic-val": {"tramo": "val", "pilar": "appdb"},
        },
        ventanas_conjuntas={"grupos": grupos},
        **cambios,
    )


def test_las_fuentes_de_una_organizacion_son_una_unidad(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto_conjunto(tmp_path))
    assert m.window_units(m.datasets_of("train")) == [
        ("unsw", ["unsw"]), ("lanl", _LANL), ("csic", ["csic"]),
    ]
    assert m.window_units(["csic-val", *_LANL_VAL]) == [
        ("csic-val", ["csic-val"]), ("lanl-val", _LANL_VAL),
    ], "cada unidad aparece donde aparece su primer miembro"
    assert m.pillar_of_unit("lanl", _LANL) == "identity", "el pilar de las etiquetas"
    assert m.pillar_of_unit("csic-val", ["csic-val"]) == "appdb"
    assert m.trace()["ventanas_conjuntas"]["lanl"] == _LANL


def test_un_grupo_pedido_a_medias_queda_con_lo_pedido(tmp_path) -> None:
    """`--train-pillars identity` sólo trae `lanl-auth`: no arrastra al resto del grupo."""
    m = splits.load_manifest(_manifiesto_conjunto(tmp_path))
    assert m.window_units(["lanl-auth", "unsw"]) == [
        ("lanl-auth", ["lanl-auth"]), ("unsw", ["unsw"]),
    ]
    assert m.window_units(["lanl-flows", "lanl-auth"]) == [
        ("lanl", ["lanl-auth", "lanl-flows"]),
    ], "dentro del grupo manda el orden del manifiesto"


def test_sin_grupos_cada_dataset_es_su_unidad(tmp_path) -> None:
    m = splits.load_manifest(_manifiesto(tmp_path))
    assert m.window_groups == {}
    assert m.window_units(["unsw", "csic"]) == [("unsw", ["unsw"]), ("csic", ["csic"])]


@pytest.mark.parametrize(
    ("grupos", "mensaje"),
    [
        ({"x": {"datasets": ["lanl-auth", "lanl-auth-val"]}}, "mezcla tramos"),
        ({"x": {"datasets": ["lanl-auth"]}}, "dos o más"),
        ({"unsw": {"datasets": _LANL}}, "se llama igual que un dataset"),
        ({"x": {"datasets": ["lanl-auth", "no-existe"]}}, "no están en ningún tramo"),
        (
            {"x": {"datasets": _LANL}, "y": {"datasets": ["lanl-auth", "unsw"]}},
            "figura en los grupos",
        ),
    ],
)
def test_un_grupo_de_ventana_invalido_se_rechaza(tmp_path, grupos, mensaje) -> None:
    with pytest.raises(splits.SplitError, match=mensaje):
        splits.load_manifest(_manifiesto_conjunto(tmp_path, grupos=grupos))


def test_train_arma_las_fuentes_de_lanl_en_la_misma_ventana(monkeypatch, tmp_path) -> None:
    from entrenamiento import train as train_mod

    llamadas = _patch_bases(monkeypatch)
    train_mod.train(_args(split_manifest=_manifiesto_conjunto(tmp_path)))
    armadas = [ds_ for ds_, _ in llamadas]
    assert tuple(_LANL) in armadas, "train: auth, proc y flows en una sola llamada"
    assert tuple(_LANL_VAL) in armadas, "val: idem"
    assert ("unsw",) in armadas and ("csic-val",) in armadas
    assert not any(len(a) > 1 and "unsw" in a for a in armadas), "NF-* sigue sola"


def test_el_manifiesto_vigente_agrupa_cada_tramo_de_lanl() -> None:
    """Las tres fuentes de cada tramo de LANL y las seis de cada testbed de AIT van juntas, con la
    misma agrupación que mide `mask_leak`."""
    if not splits.DEFAULT_MANIFEST.is_file():
        pytest.skip("el repo todavía no trae el manifiesto vigente")
    from entrenamiento.mask_leak import grupos_de_ventana, grupos_del_manifiesto

    m = splits.load_manifest()
    lanl = [d for p in splits.PARTITIONS for d in m.datasets_of(p) if d.startswith("lanl")]
    ait = [d for p in splits.PARTITIONS for d in m.datasets_of(p) if d.startswith("ait")]
    assert lanl, "el manifiesto vigente trae LANL"
    for nombre, miembros in m.window_groups.items():
        assert len(miembros) == (6 if nombre.startswith("ait") else 3), nombre
        assert len({m.partition_of(d) for d in miembros}) == 1, nombre
    agrupados = {d for miembros in m.window_groups.values() for d in miembros}
    assert agrupados == set(lanl) | set(ait), "toda fuente de LANL y de AIT está en su grupo"
    grupos_lanl = {frozenset(v) for g, v in m.window_groups.items() if g.startswith("lanl")}
    medidos = grupos_de_ventana(lanl, agrupar_lanl=True)
    assert {frozenset(v) for v in medidos.values()} == grupos_lanl, (
        "la agrupación del protocolo es la que midió D4 (entrenamiento.mask_leak --agrupar-lanl)"
    )
    todos = [d for p in splits.PARTITIONS for d in m.datasets_of(p)]
    multi = {frozenset(v) for v in grupos_del_manifiesto(m, todos).values() if len(v) > 1}
    assert multi == {frozenset(v) for v in m.window_groups.values()}, (
        "split-v3: la regla de las máscaras mide con las unidades del manifiesto"
    )


def test_fase0b_prior_mide_el_manifiesto_pedido(monkeypatch, tmp_path) -> None:
    """Sin poder elegirlo, su informe de `split-v2` no se puede reproducir."""
    from entrenamiento.herramientas import fase0b_prior

    class _Corte(Exception):
        pass

    pedidos: list = []

    def _load(path=None):
        pedidos.append(path)
        raise _Corte

    monkeypatch.setattr(splits, "load_manifest", _load)
    for argv in (["x.json"], ["x.json", "--split-manifest", "split-v2.json"]):
        with pytest.raises(_Corte):
            fase0b_prior.main(argv)
    assert pedidos == [None, "split-v2.json"]
