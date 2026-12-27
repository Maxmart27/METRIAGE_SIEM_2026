"""Filtro por pilar y validación *leave-one-pillar-out*.

El pilar filtra dentro de la ventana y el dataset la parte. El filtro tiene que llegar hasta
`fetch_node_features`: si sólo filtrara las aristas, el modelo seguiría leyendo las features
del pilar excluido.
"""
from __future__ import annotations

import argparse
from datetime import UTC, datetime

import pytest

INICIO = datetime(2026, 9, 14, 0, 0, tzinfo=UTC)
FIN = datetime(2026, 9, 14, 0, 5, tzinfo=UTC)


class _FakeCH:
    """Cliente de ClickHouse que sólo recuerda el SQL recibido."""

    def __init__(self, filas: list | None = None) -> None:
        self.consultas: list[str] = []
        self._filas = filas or []

    def query(self, sql, parameters=None):  # noqa: ANN001
        self.consultas.append(sql)
        filas = self._filas

        class _R:
            result_rows = filas

        return _R()

    def close(self) -> None:
        pass

    @property
    def junto(self) -> str:
        return "\n".join(self.consultas)


class _Driver:
    """Driver de Neo4j que sólo sabe cerrarse."""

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


def test_dataset_filter_no_cambio_al_delegar() -> None:
    """El SQL exacto de `dataset_filter`, con las comillas escapadas."""
    from entrenamiento.dataset import dataset_filter

    assert dataset_filter(None) == ""
    assert dataset_filter(["unsw"]) == " AND dataset IN ('unsw')"
    assert dataset_filter(["unsw", "csic"]) == " AND dataset IN ('unsw', 'csic')"
    assert "''" in dataset_filter(["it's"])


def test_pillar_filter_produce_la_clausula() -> None:
    from entrenamiento.dataset import pillar_filter

    assert pillar_filter(None) == ""
    assert pillar_filter([]) == ""
    assert pillar_filter(["network"]) == " AND pillar IN ('network')"
    assert pillar_filter(["identity", "host"]) == " AND pillar IN ('identity', 'host')"


def test_pillar_filter_rechaza_un_pilar_que_no_existe() -> None:
    """Un pilar mal escrito daría cero ventanas y se leería como «faltan datos»."""
    from entrenamiento.dataset import pillar_filter

    with pytest.raises(ValueError, match="netowrk"):
        pillar_filter(["netowrk"])
    with pytest.raises(ValueError, match="network"):  # el error nombra los válidos
        pillar_filter(["inexistente"])


# Los fetchers
def test_fetch_activity_ch_filtra_por_pilar_y_por_dataset() -> None:
    from entrenamiento.dataset import fetch_activity_ch

    ch = _FakeCH()
    fetch_activity_ch(ch, INICIO, FIN, ["lanl-auth"], ["identity"])
    sql = ch.consultas[0]
    assert " AND dataset IN ('lanl-auth')" in sql
    assert " AND pillar IN ('identity')" in sql


def test_fetch_attack_nodes_filtra_por_pilar() -> None:
    """Un nodo positivo por un evento de otro pilar no cuenta como positivo del que se mide."""
    from entrenamiento.dataset import fetch_attack_nodes

    ch = _FakeCH()
    fetch_attack_nodes(ch, INICIO, FIN, None, ["appdb"])
    # las dos ramas del UNION ALL
    assert ch.consultas[0].count(" AND pillar IN ('appdb')") == 2


def test_data_time_range_acepta_pilares_sin_datasets() -> None:
    from entrenamiento.dataset import data_time_range

    ch = _FakeCH([[datetime(2026, 9, 14, tzinfo=UTC), datetime(2026, 9, 14, 6, tzinfo=UTC), 10]])
    assert data_time_range(ch, None, ["identity"]) is not None
    assert " WHERE 1 AND pillar IN ('identity')" in ch.consultas[0]


def test_data_time_range_de_un_conjunto_vacio_es_none() -> None:
    """Sin filas, `min`/`max` de ClickHouse dan `1970-01-01` y no NULL: decide el conteo."""
    from entrenamiento.dataset import data_time_range

    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    assert data_time_range(_FakeCH([[epoch, epoch, 0]]), ["csic-val"], ["network"]) is None


def test_data_time_range_sin_filtros_no_pone_where() -> None:
    from entrenamiento.dataset import data_time_range

    ch = _FakeCH([[datetime(2026, 9, 14, tzinfo=UTC), datetime(2026, 9, 14, 6, tzinfo=UTC), 10]])
    data_time_range(ch)
    assert "WHERE" not in ch.consultas[0]


def test_datasets_for_pillars_expande_y_ordena() -> None:
    from entrenamiento.dataset import datasets_for_pillars

    ch = _FakeCH([["cse-cic"], ["lanl-flows"], ["ton-iot"], ["unsw"]])
    assert datasets_for_pillars(ch, ["network"]) == [
        "cse-cic", "lanl-flows", "ton-iot", "unsw",
    ]
    assert " AND pillar IN ('network')" in ch.consultas[0]


def test_datasets_for_pillars_deja_fuera_el_trafico_vivo() -> None:
    """El `dataset` vacío es la demo y el tráfico vivo: un modelo entrenado con eso aprobaría la
    demo por haberla memorizado."""
    from entrenamiento.dataset import datasets_for_pillars

    ch = _FakeCH([["unsw"]])
    datasets_for_pillars(ch, ["network"])
    assert "dataset != ''" in ch.consultas[0]


def test_build_samples_baja_el_filtro_a_las_features(monkeypatch) -> None:
    """Sin esto, el modelo «sin» un pilar seguiría leyendo sus features."""
    from services.inference import loader as loader_mod

    from entrenamiento import dataset as ds

    recibido: dict = {}

    def _features(
        client, node_ids, inicio, fin, bucket, *, pillars=None, datasets=None,
        ingested_before=None,
    ):
        recibido.update(pillars=pillars, datasets=datasets, ingested_before=ingested_before)
        return {}

    monkeypatch.setattr(loader_mod, "fetch_node_features", _features)
    monkeypatch.setattr(
        ds, "fetch_activity_ch",
        lambda *a, **k: [
            {"src": "a", "dst": "b", "rel": "EJECUTO", "proto": "", "count": 1, "bytes": 0}
        ],
    )
    monkeypatch.setattr(ds, "fetch_attack_pillar_bits", lambda *a, **k: {})
    # el entrenamiento lee sólo el backbone de siembra, no `fetch_backbone`
    monkeypatch.setattr(loader_mod, "fetch_training_backbone", lambda *a, **k: set())

    list(
        ds.build_samples(
            None, _FakeCH(), INICIO, FIN,
            window_seconds=300, stride_seconds=300,
            datasets=["lanl-proc"], pillars=["host"],
        )
    )
    assert recibido == {"pillars": ["host"], "datasets": ["lanl-proc"], "ingested_before": None}, (
        "el entrenamiento no corta por ingesta (eso es sólo de `entrenamiento.mask_ablation`)"
    )


# La decisión de validación cruzada
@pytest.mark.parametrize(
    ("train_ds", "val_ds", "train_p", "val_p", "esperado"),
    [
        (None, None, None, None, False),                            # split temporal
        (["unsw"], ["ton-iot"], None, None, True),                  # leave-one-dataset-out
        (["unsw"], ["unsw"], None, None, False),                    # mismos datasets
        (None, None, ["identity"], ["appdb"], True),                # leave-one-pillar-out
        (None, None, ["network"], ["network"], False),              # mismo pilar
        (["unsw"], None, ["identity", "host"], ["network"], True),  # mismos ds, otro pilar
    ],
)
def test_es_cruzada(train_ds, val_ds, train_p, val_p, esperado) -> None:
    """El último caso (mismos datasets, otro pilar) llega con `val_ds` en None y también es
    cruzada."""
    from entrenamiento.train import _es_cruzada

    assert _es_cruzada(train_ds, val_ds, train_p, val_p) is esperado


# El cableado del CLI y la partición por dataset
def test_los_flags_llegan_al_entrenamiento(monkeypatch) -> None:
    from entrenamiento import train as train_mod

    visto: dict = {}
    monkeypatch.setattr(train_mod, "train", lambda args: visto.update(vars(args)))
    monkeypatch.setattr(
        "sys.argv",
        ["train.py", "--train-pillars", "identity,host,network", "--val-pillars", "appdb"],
    )
    train_mod.main()
    assert visto["train_pillars"] == "identity,host,network"
    assert visto["val_pillars"] == "appdb"
    assert train_mod._split_list(visto["train_pillars"]) == ["identity", "host", "network"]


def test_los_pilares_se_expanden_a_datasets_y_la_ventana_sigue_siendo_una_red(
    monkeypatch,
) -> None:
    """Una ventana es una sola red: un rango fusionado mezclaría dos datasets en la misma
    normalización."""
    from entrenamiento import dataset as ds
    from entrenamiento import train as train_mod

    llamadas: list = []

    monkeypatch.setattr("services.common.clients.get_neo4j_driver", lambda: _Driver())
    monkeypatch.setattr("services.common.clients.get_clickhouse_client", lambda: _FakeCH())
    monkeypatch.setattr(ds, "datasets_for_pillars", lambda c, p: ["lanl-flows", "unsw"])
    monkeypatch.setattr(ds, "data_time_range", lambda c, d=None, p=None: (INICIO, FIN))
    monkeypatch.setattr(
        ds, "build_samples",
        lambda neo4j, ch, inicio, fin, **kw: llamadas.append(
            (kw.get("datasets"), kw.get("pillars"))
        ) or iter(()),
    )

    train_mod.train(_args(train_pillars="network"))

    assert llamadas == [(["lanl-flows"], ["network"]), (["unsw"], ["network"])], (
        "una llamada por dataset, con el pilar como filtro adentro"
    )


def test_una_unidad_sin_eventos_del_pilar_no_aporta_ventanas(monkeypatch) -> None:
    """`csic` no tiene eventos de red: no es un error, la unidad no aporta ventanas."""
    from entrenamiento import dataset as ds
    from entrenamiento import train as train_mod

    llamadas: list = []

    monkeypatch.setattr("services.common.clients.get_neo4j_driver", lambda: _Driver())
    monkeypatch.setattr("services.common.clients.get_clickhouse_client", lambda: _FakeCH())
    monkeypatch.setattr(
        ds, "data_time_range",
        lambda c, d=None, p=None: None if d == ["csic"] else (INICIO, FIN),
    )
    monkeypatch.setattr(
        ds, "build_samples",
        lambda neo4j, ch, inicio, fin, **kw: llamadas.append(kw.get("datasets")) or iter(()),
    )

    train_mod.train(_args(train_datasets="lanl-flows,csic", train_pillars="network"))

    assert llamadas == [["lanl-flows"]], "csic no llega a build_samples"


def test_fetch_attack_nodes_etiqueta_solo_sujetos() -> None:
    """Un objeto no puede ser el activo de una alerta, así que tampoco un positivo del
    entrenamiento: el modelo aprendería que el objeto pedido es el ataque."""
    from entrenamiento.dataset import fetch_attack_nodes

    ch = _FakeCH([
        ["10.20.1.12", 4],
        ["url:demo:/admin/config", 8],
        ["usuario:demo:u.soporte", 1],
        ["proceso:demo:mimikatz.exe", 2],
        ["host:lanl:C123", 1],
        ["objeto_db:demo:clientes", 8],
    ])
    assert fetch_attack_nodes(ch, INICIO, FIN) == {
        "10.20.1.12", "usuario:demo:u.soporte", "host:lanl:C123",
    }


def test_fetch_attack_pillar_bits_pliega_el_pilar_de_cada_evento() -> None:
    """Las celdas (unidad × pilar) necesitan saber en qué pilar fue positivo cada nodo: un bit
    por pilar, en el orden de `graph.PILLARS`, y sin objetos."""
    from entrenamiento.dataset import PILLAR_BIT, fetch_attack_pillar_bits

    assert PILLAR_BIT == {"identity": 1, "host": 2, "network": 4, "appdb": 8}
    ch = _FakeCH([["host:ait:internal_share", 4 | 8], ["url:ait:x/404", 8], ["ip:1.2.3.4", 0]])
    assert fetch_attack_pillar_bits(ch, INICIO, FIN, None, ["network", "appdb"]) == {
        "host:ait:internal_share": 12, "ip:1.2.3.4": 0,
    }
    sql = ch.consultas[0]
    assert sql.count("label = 1") == 2 and "groupBitOr(bit)" in sql and "GROUP BY node" in sql
    assert sql.count("if(pillar = 'appdb', 8, 0)") == 2
    assert sql.count(" AND pillar IN ('network', 'appdb')") == 2
