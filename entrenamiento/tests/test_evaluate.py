"""`entrenamiento.evaluate`: métricas, IC por ventana, celdas y registro de lecturas de test.

Protege que una métrica sin datos dé `nan` y no un número inventado, que los objetos (`url:`,
`proceso:`) no cuenten como sujetos y que el baseline y los checkpoints puntúen las mismas
ventanas.
"""
from __future__ import annotations

import json
import math
from datetime import UTC, datetime

import pytest

torch = pytest.importorskip("torch")
pytest.importorskip("sklearn")

from services.inference.loader import FEATURE_NAMES, feature_index  # noqa: E402

from entrenamiento import evaluate as ev  # noqa: E402
from entrenamiento import splits  # noqa: E402
from entrenamiento.dataset import Sample  # noqa: E402

T0 = datetime(2026, 10, 1, tzinfo=UTC)


def _manifiesto(tmp_path) -> splits.SplitManifest:
    data = {
        "version": "split-prueba", "ventana_eval": "5m", "paso_eval": "5m",
        "particiones": {
            "train": ["a"], "val": ["a-val"], "test": ["red-test", "app-test"],
        },
        "datasets": {
            "red-test": {"tramo": "test", "pilar": "network"},
            "app-test": {"tramo": "test", "pilar": "appdb"},
        },
    }
    path = tmp_path / "m.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return splits.load_manifest(path)


# Métricas
def test_metricas_sobre_valores_conocidos() -> None:
    m = ev.metricas([0.9, 0.85, 0.2, 0.1], [1, 0, 1, 0], threshold=0.8)
    assert (m["tp"], m["fp"], m["fn"]) == (1, 1, 1)
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["f1"] == 0.5
    assert m["prevalencia"] == 0.5 and m["alertas"] == 2
    assert m["roc_auc"] == pytest.approx(0.75)


def test_sin_una_de_las_clases_las_auc_son_nan() -> None:
    m = ev.metricas([0.9, 0.1], [0, 0], threshold=0.8)
    assert math.isnan(m["roc_auc"]) and math.isnan(m["pr_auc"])
    assert m["positivos"] == 0 and m["recall"] == 0.0


# Bootstrap por ventana
def _acumulado() -> ev.Acumulado:
    acc = ev.Acumulado()
    acc.agregar([0.9, 0.2, 0.1], [1, 0, 0])
    acc.agregar([0.7, 0.6, 0.3], [1, 0, 0])
    acc.agregar([0.4, 0.8], [0, 1])
    acc.agregar([0.5, 0.45], [1, 0])
    return acc


def test_bootstrap_es_reproducible_y_acota_la_estimacion() -> None:
    a = ev.bootstrap_ic(_acumulado(), 300, semilla=3)
    b = ev.bootstrap_ic(_acumulado(), 300, semilla=3)
    assert a == b
    lo, hi = a["roc_auc"]
    assert 0.0 <= lo <= hi <= 1.0
    puntual = ev.metricas(*_acumulado().plano(), 0.8)["roc_auc"]
    assert lo <= puntual <= hi


def test_bootstrap_sin_positivos_no_inventa_un_intervalo() -> None:
    acc = ev.Acumulado()
    acc.agregar([0.9, 0.1], [0, 0])
    assert ev.bootstrap_ic(acc, 50, semilla=0) == {"roc_auc": None, "pr_auc": None}


def test_agregar_rechaza_largos_distintos() -> None:
    with pytest.raises(ValueError, match="distinto largo"):
        ev.Acumulado().agregar([0.1, 0.2], [1])


# La evaluación por población y contra el baseline
def _muestra(node_ids, positivos, novel) -> Sample:
    """Ventana de 1 bucket: `novel_edges` por nodo, el resto en 0."""
    x = torch.zeros((1, len(node_ids), len(FEATURE_NAMES)))
    col = feature_index(FEATURE_NAMES)
    for i, v in enumerate(novel):
        x[0, i, col["novel_edges"]] = v
    y = torch.tensor([1.0 if n in positivos else 0.0 for n in node_ids])
    return Sample(
        features=x, edge_index=torch.zeros((2, 0), dtype=torch.long),
        num_nodes=len(node_ids), labels=y, node_ids=list(node_ids), window_start=T0,
    )


def _muestras(miembros: list[str]):
    (d,) = miembros
    if d == "red-test":
        return [
            _muestra(["ip:a", "ip:b", "ip:c"], {"ip:a"}, [6.0, 0.0, 0.0]),
            _muestra(["ip:a", "ip:b", "ip:c"], {"ip:b"}, [0.0, 5.0, 1.0]),
        ]
    # app: el objeto `url:` tiene el score más alto y NO es positivo
    return [_muestra(["ip:cli", "url:x:/admin"], {"ip:cli"}, [3.0, 9.0])]


def test_evaluar_separa_sujetos_de_todos_los_nodos(tmp_path) -> None:
    m = _manifiesto(tmp_path)
    informe = ev.evaluar(
        m, "test", [ev.cargar_evaluador("baseline")],
        repeticiones=0, muestras_por_unidad=_muestras,
    )
    app = informe["unidades"]["app-test"]["resultados"]["baseline"]
    assert app["todos"]["nodos"] == 2 and app["sujetos"]["nodos"] == 1, (
        "el objeto url: no entra a la población de sujetos"
    )
    red = informe["unidades"]["red-test"]["resultados"]["baseline"]["sujetos"]
    assert red["ventanas"] == 2 and red["positivos"] == 2
    assert red["roc_auc"] == pytest.approx(1.0), "el baseline ordena por novedad"
    assert set(informe["por_pilar"]) == {"network", "appdb"}
    glob = informe["global"]["resultados"]["baseline"]["todos"]
    assert glob["nodos"] == 8 and glob["ventanas"] == 3


def test_un_checkpoint_y_el_baseline_puntuan_las_mismas_ventanas(tmp_path) -> None:
    from models.registry import save_checkpoint
    from models.stgcn import INPUT_NORM, STGCN

    torch.manual_seed(0)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=4, input_norm=INPUT_NORM)
    pt = save_checkpoint(model, tmp_path / "m.pt", meta={"version": "prueba"})
    nombre, puntuar, ficha = ev.cargar_evaluador(str(pt))
    assert ficha["sha256"] and ficha["version"] == "prueba"

    informe = ev.evaluar(
        _manifiesto(tmp_path), "test",
        [ev.cargar_evaluador("baseline"), (nombre, puntuar, ficha)],
        repeticiones=0, muestras_por_unidad=_muestras,
    )
    r = informe["global"]["resultados"]
    assert r["baseline"]["todos"]["nodos"] == r[nombre]["todos"]["nodos"] == 8


def _muestra_conjunta(i: int) -> Sample:
    """Una ventana de un grupo de AIT: `share` está en red y en app/DB y es positivo
    sólo de app/DB; `vpn` es positivo de red; `otro` es negativo de los dos."""
    from services.inference.loader import PILLAR_MASKS

    from entrenamiento.dataset import PILLAR_BIT

    nodos = ["host:ait:share", "host:ait:vpn", "host:ait:otro", "url:ait:dns/x"]
    x = torch.zeros((1, 4, len(FEATURE_NAMES)))
    col = feature_index(FEATURE_NAMES)
    for j, pilares in enumerate([("network", "appdb"), ("network",), ("network", "appdb"), ("appdb",)]):
        for p in pilares:
            x[0, j, col[PILLAR_MASKS[p]]] = 1.0
    x[0, :, col["novel_edges"]] = torch.tensor([5.0, 3.0 + i % 2, 1.0, 9.0])
    pos = [PILLAR_BIT["appdb"], PILLAR_BIT["network"], 0, PILLAR_BIT["appdb"]]
    return Sample(
        features=x, edge_index=torch.zeros((2, 0), dtype=torch.long), num_nodes=4,
        labels=torch.tensor([1.0, 1.0, 0.0, 0.0]), node_ids=nodos, window_start=T0,
        pillar_pos=torch.tensor(pos, dtype=torch.uint8),
    )


def test_las_celdas_separan_los_pilares_y_el_criterio_mide_contra_el_baseline(tmp_path) -> None:
    from models.registry import save_checkpoint
    from models.stgcn import INPUT_NORM, STGCN

    torch.manual_seed(0)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=4, input_norm=INPUT_NORM)
    pt = save_checkpoint(model, tmp_path / "m.pt", meta={"version": "prueba"})
    nombre, puntuar, ficha = ev.cargar_evaluador(str(pt))
    informe = ev.evaluar(
        _manifiesto(tmp_path), "test", [ev.cargar_evaluador("baseline"), (nombre, puntuar, ficha)],
        datasets=["red-test"], repeticiones=0,
        muestras_por_unidad=lambda m: [_muestra_conjunta(i) for i in range(12)],
    )
    celdas = informe["celdas"]
    assert set(celdas) == {"red-test · network", "red-test · appdb"}
    red = celdas["red-test · network"]["resultados"]["baseline"]
    app = celdas["red-test · appdb"]["resultados"]["baseline"]
    assert (red["nodos"], red["positivos"]) == (36, 12), "share cuenta en red, como negativo"
    assert (app["nodos"], app["positivos"]) == (24, 12), "el objeto url: no entra"
    assert celdas["red-test · network"]["elegible"] and celdas["red-test · appdb"]["elegible"]
    assert app["roc_auc"] == pytest.approx(1.0), "en app/DB share (5) le gana a otro (1)"
    assert app["activos"] == 2 and app["activo_dias"] == pytest.approx(2 * 12 * 300 / 86400)

    crit = informe["criterio"]
    assert crit["elegibles"] == {"network": ["red-test · network"], "appdb": ["red-test · appdb"]}
    p = crit["evaluadores"][nombre]
    esperado = {
        c: celdas[c]["resultados"][nombre]["roc_auc"] - celdas[c]["resultados"]["baseline"]["roc_auc"]
        for c in celdas
    }
    assert p["ventaja_por_celda"] == pytest.approx(esperado)
    assert p["puntaje"] == pytest.approx(sum(esperado.values()) / 2)
    assert "red-test · appdb" in ev.tabla_celdas(informe) and "puntaje=" in ev.tabla_celdas(informe)


def test_el_crudo_de_las_celdas_reproduce_el_informe_y_sobrevive_al_npz(tmp_path) -> None:
    crudo: dict = {}
    informe = ev.evaluar(
        _manifiesto(tmp_path), "test", [ev.cargar_evaluador("baseline")],
        datasets=["red-test"], repeticiones=0,
        muestras_por_unidad=lambda m: [_muestra_conjunta(i) for i in range(12)],
        crudo=crudo,
    )
    ev.guardar_crudo(crudo, tmp_path / "crudo.npz")
    leido = ev.leer_crudo(tmp_path / "crudo.npz")
    assert set(leido) == set(informe["celdas"])
    for c, b in informe["celdas"].items():
        r = b["resultados"]["baseline"]
        d = leido[c]
        assert len(d["ids"]) == len(d["inicio"]) == len(d["y"]) == r["nodos"]
        assert int(d["y"].sum()) == r["positivos"]
        assert d["exposicion"] == pytest.approx(r["activo_dias"]) and d["activos"] == r["activos"]
        m = ev.metricas(d["scores"]["baseline"], d["y"], informe["umbral"])
        assert m["roc_auc"] == pytest.approx(r["roc_auc"]) and m["fp"] == r["fp"]
    app = leido["red-test · appdb"]
    assert set(app["ids"].tolist()) == {"host:ait:share", "host:ait:otro"}
    assert set(app["inicio"].tolist()) == {int(T0.timestamp())}


def test_sin_pillar_pos_el_informe_no_trae_celdas_a_medias(tmp_path) -> None:
    informe = ev.evaluar(
        _manifiesto(tmp_path), "test", [ev.cargar_evaluador("baseline")],
        repeticiones=0, muestras_por_unidad=_muestras,
    )
    assert informe["celdas"] is None and informe["criterio"] is None
    assert "n/d" in ev.tabla_celdas(informe)


def test_un_dataset_fuera_del_tramo_se_rechaza(tmp_path) -> None:
    with pytest.raises(SystemExit, match="no pertenece"):
        ev.evaluar(
            _manifiesto(tmp_path), "test", [ev.cargar_evaluador("baseline")],
            datasets=["a-val"], muestras_por_unidad=_muestras,
        )


# Cada lectura de test queda anotada
def test_la_lectura_de_test_queda_anotada(tmp_path) -> None:
    informe = ev.evaluar(
        _manifiesto(tmp_path), "test", [ev.cargar_evaluador("baseline")],
        repeticiones=0, muestras_por_unidad=_muestras,
    )
    registro = tmp_path / "uso.jsonl"
    ev.anotar_uso_de_test(informe, registro)
    ev.anotar_uso_de_test(informe, registro)
    lineas = registro.read_text(encoding="utf-8").splitlines()
    assert len(lineas) == 2
    primera = json.loads(lineas[0])
    assert primera["manifiesto"].startswith("split-prueba@")
    assert primera["evaluadores"] == {"baseline": "cold-start"}


def test_la_tabla_resume_todos_los_alcances(tmp_path) -> None:
    informe = ev.evaluar(
        _manifiesto(tmp_path), "test", [ev.cargar_evaluador("baseline")],
        repeticiones=20, muestras_por_unidad=_muestras,
    )
    texto = ev.tabla(informe)
    for alcance in ("red-test", "app-test", "pilar:network", "pilar:appdb", "GLOBAL"):
        assert alcance in texto


def test_las_ventanas_se_puntuan_de_a_una() -> None:
    """Cada ventana se puntúa antes de pedir la siguiente: un tramo entero no entra en memoria."""
    orden: list[str] = []

    def _puntuar(sample):
        orden.append("puntúa")
        return torch.tensor([0.9, 0.1])

    def _gen(d):
        for _ in range(3):
            orden.append("lee")
            yield _muestra(["ip:a", "ip:b"], {"ip:a"}, [1.0, 0.0])

    class _M:
        window = "5m"
        datasets = {}

        def datasets_of(self, p):
            return ["x"]

        def window_units(self, ds_):
            return [(d, [d]) for d in ds_]

        def pillar_of_unit(self, u, ds_):
            return "?"

        def trace(self):
            return {"version": "v", "sha256": "0" * 64}

    informe = ev.evaluar(_M(), "test", [("m", _puntuar, {})],
                         repeticiones=0, muestras_por_unidad=_gen)
    assert orden == ["lee", "puntúa"] * 3
    assert informe["global"]["resultados"]["m"]["todos"]["ventanas"] == 3


def test_ic_de_una_ventana_unica(tmp_path) -> None:
    acc = ev.Acumulado()
    acc.agregar([0.9, 0.1], [1, 0])
    ic = ev.bootstrap_ic(acc, 10, semilla=1)
    assert ic["roc_auc"] == [1.0, 1.0]


def test_un_grupo_conjunto_se_evalua_como_una_unidad(tmp_path) -> None:
    """Las fuentes de LANL de un tramo comparten ventana y se reportan juntas (ADR-23)."""
    data = {
        "version": "split-prueba", "ventana_eval": "5m", "paso_eval": "5m",
        "particiones": {
            "train": ["a"], "val": ["a-val"],
            "test": ["lanl-auth-test", "lanl-flows-test", "red-test"],
        },
        "ventanas_conjuntas": {"grupos": {
            "lanl-test": {"datasets": ["lanl-auth-test", "lanl-flows-test"], "pilar": "identity"},
        }},
        "datasets": {
            "lanl-auth-test": {"tramo": "test", "pilar": "identity"},
            "lanl-flows-test": {"tramo": "test", "pilar": "network"},
            "red-test": {"tramo": "test", "pilar": "network"},
        },
    }
    path = tmp_path / "m.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    pedidas: list[list[str]] = []

    def _por_unidad(miembros):
        pedidas.append(list(miembros))
        return [_muestra(["usuario:lanl:u1", "ip:b"], {"usuario:lanl:u1"}, [4.0, 1.0])]

    informe = ev.evaluar(
        splits.load_manifest(path), "test", [ev.cargar_evaluador("baseline")],
        repeticiones=0, muestras_por_unidad=_por_unidad,
    )
    assert pedidas == [["lanl-auth-test", "lanl-flows-test"], ["red-test"]]
    assert set(informe["unidades"]) == {"lanl-test", "red-test"}
    assert informe["unidades"]["lanl-test"]["datasets"] == ["lanl-auth-test", "lanl-flows-test"]
    assert informe["por_pilar"]["identity"]["unidades"] == ["lanl-test"]
    assert informe["por_pilar"]["network"]["unidades"] == ["red-test"], (
        "los flows de LANL ya no suman negativos al pilar de red por separado"
    )
    assert informe["manifiesto"]["ventanas_conjuntas"]["lanl-test"]
    assert informe["global"]["datasets"] == ["lanl-auth-test", "lanl-flows-test", "red-test"]


def test_un_checkpoint_de_esquema_anterior_se_proyecta_por_nombre(tmp_path) -> None:
    """Un esquema que es subconjunto del vigente se mide eligiendo sus columnas por nombre: da lo
    mismo que puntuar la ventana que ese modelo habría visto."""
    from models.registry import save_checkpoint
    from models.stgcn import INPUT_NORM, STGCN

    viejas = [n for n in FEATURE_NAMES if n not in ("local_clustering", "k_core")]
    torch.manual_seed(0)
    model = STGCN(in_features=len(viejas), hidden=4, input_norm=INPUT_NORM)
    model.feature_names = viejas
    model.feature_schema = {"version": "multipilar_v1", "names": viejas}
    pt = save_checkpoint(model, tmp_path / "viejo.pt", meta={"version": "viejo"})
    _, puntuar, ficha = ev.cargar_evaluador(str(pt))
    assert ficha["proyeccion"] == f"{len(viejas)} de {len(FEATURE_NAMES)} columnas, por nombre"

    muestra = _muestra(["ip:a", "ip:b", "ip:c"], {"ip:a"}, [6.0, 0.0, 1.0])
    muestra.features[..., feature_index(FEATURE_NAMES)["k_core"]] = 0.9  # no la ve
    from models.stgcn import prepare_input

    idx = torch.tensor([FEATURE_NAMES.index(n) for n in viejas])
    with torch.no_grad():
        esperado = torch.sigmoid(model(prepare_input(muestra.features[..., idx], model, viejas),
                                       torch.eye(3)))
    assert torch.allclose(puntuar(muestra), esperado)


def test_un_esquema_que_no_es_subconjunto_sigue_levantando(tmp_path) -> None:
    from models.registry import save_checkpoint
    from models.stgcn import INPUT_NORM, STGCN

    ajenas = ["x_inventada", "y_inventada"]
    model = STGCN(in_features=2, hidden=4, input_norm=INPUT_NORM)
    model.feature_names = ajenas
    model.feature_schema = {"version": "otro", "names": ajenas}
    pt = save_checkpoint(model, tmp_path / "ajeno.pt", meta={"version": "ajeno"})
    _, puntuar, ficha = ev.cargar_evaluador(str(pt))
    assert ficha["proyeccion"] is None
    with pytest.raises(ValueError):
        puntuar(_muestra(["ip:a", "ip:b"], {"ip:a"}, [1.0, 0.0]))


# Alertas por día cada 1000 activos (ADR-17)
def test_alertas_por_dia_cada_1000_activos_de_una_unidad() -> None:
    """Exposición: 4 activos × 2 ventanas de 5 min, en activo-días. Hay 3 nodos-ventana sobre
    0,8."""
    acc = ev.Acumulado()
    acc.agregar([0.9, 0.85, 0.1], [1, 0, 0], ["ip:a", "ip:b", "ip:c"])
    acc.agregar([0.95, 0.2], [0, 0], ["ip:a", "ip:d"])
    acc.cerrar_unidad(300)
    m = ev._resumen(acc, 0.8, 0, 0)
    dias = 2 * 300 / 86400
    assert m["activos"] == 4
    assert m["alertas_dia_1000_activos"] == pytest.approx(3 / dias / (4 / 1000))


def test_al_juntar_unidades_se_suma_la_exposicion() -> None:
    """Dos organizaciones: la tasa conjunta es alertas sobre la suma de sus activo-días."""
    a, b = ev.Acumulado(), ev.Acumulado()
    a.agregar([0.9, 0.1], [0, 0], ["ip:x", "ip:y"])
    a.cerrar_unidad(300)
    b.agregar([0.1, 0.1, 0.1], [0, 0, 0], ["ip:p", "ip:q", "ip:r"])
    b.agregar([0.1], [0], ["ip:p"])
    b.cerrar_unidad(300)
    juntas = ev.Acumulado()
    juntas.extender(a)
    juntas.extender(b)
    m = ev._resumen(juntas, 0.8, 0, 0)
    exposicion = (2 * 1 + 3 * 2) * 300 / 86400
    assert m["alertas_dia_1000_activos"] == pytest.approx(1 / exposicion * 1000)


def test_sin_exposicion_no_se_inventa_la_tasa() -> None:
    acc = ev.Acumulado()
    acc.agregar([0.9], [0])
    assert "alertas_dia_1000_activos" not in ev._resumen(acc, 0.8, 0, 0)
