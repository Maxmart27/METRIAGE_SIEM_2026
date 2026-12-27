"""Los gates sobre el esquema multipilar: las ventanas sintéticas y lo que bloquean.

`entrenamiento/train.py` elige el checkpoint época por época con `gate_small_graph_ranking`:
una fixture con columnas sin escribir haría elegir mirando ruido.

1. Las fixtures escriben todas sus columnas, y levantan si alguna queda sin escribir.
2. `gate_pillar_dropout`: el movimiento lateral con sólo el pilar de red disponible.
3. El signo de las features de pilar y el roundtrip contra el esquema del checkpoint.
4. `gate_pillar_ranking`: la misma pregunta en los otros tres pilares.

Puros: sin bases, sin red, sin entrenamiento.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

torch = pytest.importorskip("torch")

from models.gates import (  # noqa: E402
    gate_checkpoint_roundtrip,
    gate_feature_sign,
    gate_pillar_dropout,
    gate_pillar_ranking,
    gate_small_graph_ranking,
    lateral_movement_window,
    run_gates,
    synthetic_window,
)
from models.stgcn import STGCN  # noqa: E402
from services.common.graph import PILLARS, REL_CHANNELS  # noqa: E402
from services.inference import loader as loader_mod  # noqa: E402
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    PILLAR_BLOCKS,
    PILLAR_EVENTS,
    PILLAR_MASKS,
    PILLAR_NOVELTY,
    feature_index,
)

COL = feature_index()


class _Stub:
    """Modelo lineal que lee las features por nombre e implementa sólo lo que consumen los
    gates: su lógica se prueba sin entrenar nada."""

    def __init__(self, pesos: dict[str, float]) -> None:
        self.input_norm = "window_zscore_v2"
        self.feature_names = list(FEATURE_NAMES)
        self.w = torch.tensor(
            [pesos.get(n, 0.0) for n in FEATURE_NAMES], dtype=torch.float32
        )

    def __call__(self, x, a_hat):  # (T,N,F) → (N,)
        return (x.mean(dim=0) * self.w).sum(dim=1)


#: Modelo alineado al diseño: la novedad sube el riesgo (ADR-2), lo validado lo baja (ADR-4).
_DEL_DISENO = {
    "novel_edges": 2.0,
    "validated_frac": -3.0,
    "p1_failed_logins": 1.0,
    "p2_novel_binaries": 1.0,
}


# --- 1) Las fixtures describen el esquema entero ---
def test_las_fixtures_emiten_el_esquema_vigente() -> None:
    x, _ = synthetic_window()
    y, _, _ = lateral_movement_window()
    assert x.shape[-1] == len(FEATURE_NAMES) == 29
    assert y.shape[-1] == len(FEATURE_NAMES)
    assert torch.isfinite(x).all() and torch.isfinite(y).all()


@pytest.mark.parametrize("fixture", [synthetic_window, lateral_movement_window])
def test_la_fixture_levanta_si_una_columna_queda_sin_escribir(
    fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Una feature nueva que la fixture no escribe rompe nombrando la columna, en vez de
    quedar con el valor del tensor de base."""
    monkeypatch.setattr(loader_mod, "FEATURE_NAMES", [*FEATURE_NAMES, "p5_inventada"])
    with pytest.raises(KeyError) as exc:
        fixture()
    assert "p5_inventada" in str(exc.value)
    assert "sin escribir" in str(exc.value)


@pytest.mark.parametrize("fixture", [synthetic_window, lateral_movement_window])
def test_la_fixture_levanta_si_el_plan_escribe_una_columna_que_no_existe(
    fixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Una entrada del plan que no es columna del esquema levanta: es lo que hace un nombre
    mal escrito."""
    recortado = [n for n in FEATURE_NAMES if n != "degree"]
    monkeypatch.setattr(loader_mod, "FEATURE_NAMES", recortado)
    with pytest.raises(KeyError) as exc:
        fixture()
    assert "degree" in str(exc.value)


@pytest.mark.parametrize("fixture", [synthetic_window, lateral_movement_window])
def test_las_mascaras_de_disponibilidad_son_binarias(fixture) -> None:
    """La máscara del ADR-12 dice si hay sensor: un valor intermedio no significa nada."""
    x = fixture()[0]
    for pilar in PILLARS:
        col = x[:, :, COL[PILLAR_MASKS[pilar]]]
        assert torch.isin(col, torch.tensor([0.0, 1.0])).all(), pilar


@pytest.mark.parametrize("fixture", [synthetic_window, lateral_movement_window])
def test_las_fixtures_son_internamente_consistentes(fixture) -> None:
    """Las columnas derivadas valen lo que calcularía el loader: con una ventana imposible,
    el gate mediría un régimen que el modelo nunca vio."""
    salida = fixture()
    x, adj = salida[0], salida[1]

    suma_eventos = sum(x[:, :, COL[PILLAR_EVENTS[p]]] for p in PILLARS)
    assert torch.allclose(x[:, :, COL["out_flows"]], suma_eventos)

    suma_novedad = sum(x[:, :, COL[PILLAR_NOVELTY[p]]] for p in PILLARS)
    assert torch.allclose(x[:, :, COL["novel_edges"]], suma_novedad)

    assert torch.allclose(
        x[:, :, COL["total_events"]],
        x[:, :, COL["out_flows"]] + x[:, :, COL["in_flows"]],
    )
    # `degree` sin self-loop, igual que `build_window_graph`
    assert torch.allclose(x[0, :, COL["degree"]], adj.sum(dim=1))



# --- 1b) Las dos estructurales del ADR-13 en las fixtures ---
@pytest.mark.parametrize("fixture", [synthetic_window, lateral_movement_window])
def test_las_estructurales_de_la_fixture_salen_de_su_propia_adyacencia(fixture) -> None:
    """`local_clustering` y `k_core` salen de la `adj` que la fixture declara, comparadas
    contra las funciones del loader que corren en la ventana viva."""
    from services.inference.loader import core_numbers, local_clustering, neighbor_sets

    salida = fixture()
    x, adj = salida[0], salida[1]
    ij = (adj > 0).nonzero(as_tuple=False)
    vecinos = neighbor_sets(ij[:, 0].tolist(), ij[:, 1].tolist(), adj.size(0))

    assert x[0, :, COL["local_clustering"]].tolist() == pytest.approx(
        local_clustering(vecinos)
    )
    assert x[0, :, COL["k_core"]].tolist() == pytest.approx(
        [float(k) for k in core_numbers(vecinos)]
    )
    # se difunden constantes sobre los T buckets
    for columna in ("local_clustering", "k_core"):
        col = x[:, :, COL[columna]]
        assert torch.allclose(col, col[0].expand_as(col))


def test_la_estrella_del_atacante_no_le_da_el_clustering_mas_alto() -> None:
    """El barrido lateral sube el grado y baja el clustering: las estructurales no dan un
    segundo atajo para aprobar `gate_small_graph_ranking` leyendo sólo topología, sin la
    novedad del ADR-2."""
    x, _, atacante = lateral_movement_window()

    grado = x[0, :, COL["degree"]]
    assert int(grado.argmax()) == atacante, "el escenario no cambió: barre 9 víctimas"

    clustering = x[0, :, COL["local_clustering"]]
    assert float(clustering[atacante]) < float(clustering.max()), (
        "sus víctimas apenas se hablan entre sí: el hub de una estrella tiene "
        "clustering BAJO, y ésa es la firma estructural del barrido"
    )

    # el k-core de anillo + estrella es uniforme: su z-score es 0 y no distingue a nadie
    kcore = x[0, :, COL["k_core"]]
    assert float(kcore.max()) == float(kcore.min())

def test_el_escenario_del_movimiento_lateral_sobrevive_al_esquema_multipilar() -> None:
    """El escenario: un atacante sigiloso, un señuelo ruidoso y nueve víctimas."""
    n_victims = 9
    x, _, atacante = lateral_movement_window(n_victims=n_victims)
    senuelo = x.shape[1] - 1

    assert float(x[0, atacante, COL["novel_edges"]]) == float(n_victims)
    assert float(x[0, atacante, COL["p3_novel_peers"]]) == float(n_victims)
    assert float(x[0, atacante, COL["validated_frac"]]) == pytest.approx(
        1 / (n_victims + 1)
    )
    # sigiloso: no es el que más volumen mueve
    assert float(x[0, atacante, COL["out_flows"]]) < float(
        x[0, senuelo, COL["out_flows"]]
    )
    # el señuelo es el más ruidoso y no tiene una sola arista novedosa
    assert float(x[0, senuelo, COL["out_flows"]]) == float(
        x[0, :, COL["out_flows"]].max()
    )
    assert float(x[0, senuelo, COL["novel_edges"]]) == 0.0
    # víctimas: extremo de UNA novedosa cada una
    for v in range(atacante + 1, atacante + 1 + n_victims):
        assert float(x[0, v, COL["novel_edges"]]) == 1.0

    # Ninguna columna de los otros tres pilares singulariza al atacante: queda en el medio o
    # empatado. Si no, `gate_small_graph_ranking` sería aprobable leyendo un bloque ajeno a
    # la red.
    for pilar in ("identity", "host", "appdb"):
        for columna in PILLAR_BLOCKS[pilar]:
            valores = x[0, :, COL[columna]]
            propio = float(valores[atacante])
            if float(valores.max()) == float(valores.min()):
                continue  # columna constante: no señala a nadie
            en_el_medio = float(valores.min()) < propio < float(valores.max())
            empatado = int((valores == valores[atacante]).sum()) > 1
            assert en_el_medio or empatado, columna


# --- 2) El régimen de visibilidad parcial ---
def test_el_regimen_de_la_demo_apaga_tres_pilares() -> None:
    """`pillars=("network",)` es el despliegue con sólo NetFlow."""
    x, _, _ = lateral_movement_window(pillars=("network",))

    for pilar in ("identity", "host", "appdb"):
        cols = [COL[c] for c in PILLAR_BLOCKS[pilar]]
        assert float(x[:, :, cols].abs().max()) == 0.0, f"bloque {pilar}"
        assert float(x[:, :, COL[PILLAR_MASKS[pilar]]].max()) == 0.0, f"máscara {pilar}"

    assert float(x[:, :, COL[PILLAR_MASKS["network"]]].min()) == 1.0
    assert float(x[:, :, COL["p3_flow_events"]].max()) > 0.0
    # los agregados cross-pilar se recalculan: sin esos sensores, esos eventos no existen
    assert torch.allclose(
        x[:, :, COL["out_flows"]], x[:, :, COL["p3_flow_events"]]
    )
    assert torch.allclose(
        x[:, :, COL["novel_edges"]], x[:, :, COL["p3_novel_peers"]]
    )


def test_gate_pillar_dropout_pasa_con_un_modelo_del_diseno() -> None:
    """Un modelo que usa la novedad estructural funciona con un solo sensor."""
    r = gate_pillar_dropout(_Stub(_DEL_DISENO))
    assert r.passed, r.detail
    assert r.blocking and r.name == "pilar_dropout"
    assert "network" in r.detail


def test_gate_pillar_dropout_falla_si_el_modelo_depende_de_un_pilar_ausente() -> None:
    """El modelo rankea por volumen de red y descuenta los logins fallidos, que en esta red
    sólo tiene el señuelo. Con los cuatro sensores el descuento lo hunde y el gate de red
    chica aprueba; con sólo NetFlow desaparece y gana el nodo más ruidoso."""
    tramposo = _Stub({"p1_failed_logins": -1.0, "p3_flow_events": 1.0})
    red_chica = gate_small_graph_ranking(tramposo)
    dropout = gate_pillar_dropout(tramposo)

    assert red_chica.passed, red_chica.detail
    assert not dropout.passed, dropout.detail
    assert dropout.blocking
    assert "índice 13" in dropout.detail, "tiene que nombrar al nodo que ganó"


def test_gate_pillar_dropout_exige_margen_estricto() -> None:
    """Un modelo que sólo lee pilares apagados da el mismo logit a todos y `argsort` devuelve
    el índice 0, el del atacante: empatar no es rankear primero."""
    ciego = _Stub({"p1_novel_auth": 5.0})
    r = gate_pillar_dropout(ciego)
    assert not r.passed
    assert "+0.000" in r.detail


def test_gate_red_chica_exige_margen_estricto() -> None:
    """Un modelo que no distingue nodos en la ventana empata: tampoco aprueba acá."""
    r = gate_small_graph_ranking(_Stub({"mask_identity": 5.0}))
    assert not r.passed
    assert "puesto 1/14" in r.detail and "+0.000" in r.detail


@pytest.mark.parametrize("modulo", ["models.gates", "models.registry"])
def test_los_cli_no_ofrecen_strict(modulo: str) -> None:
    """Sin dataset, el gate de validación falla siempre: `strict` no podría aprobar nunca."""
    ayuda = subprocess.run(
        [sys.executable, "-m", modulo, "--help"], capture_output=True, text=True, check=True,
        cwd=Path(__file__).resolve().parents[1],
    )
    assert "strict" not in ayuda.stdout


def test_gate_pillar_dropout_corre_en_run_gates_y_bloquea(tmp_path) -> None:
    from models.registry import save_checkpoint

    torch.manual_seed(3)
    modelo = STGCN(
        in_features=len(FEATURE_NAMES), hidden=8, self_weight=True,
        relations=REL_CHANNELS,
    )
    modelo.eval()
    destino = tmp_path / "multipilar.pt"
    save_checkpoint(modelo, destino)

    _, resultados = run_gates(
        modelo, str(destino), {"f1": 0.9, "roc_auc": 0.9, "pr_auc": 0.9}, (10, 5, 50)
    )
    porta = {r.name: r for r in resultados}
    assert "pilar_dropout" in porta, [r.name for r in resultados]
    assert porta["pilar_dropout"].blocking


# --- 3) Signo extendido y roundtrip contra el esquema del checkpoint ---
def test_gate_signo_cubre_las_features_del_diseno() -> None:
    resultados = gate_feature_sign(_Stub(_DEL_DISENO))
    assert [r.name for r in resultados] == [
        "signo:novel_edges",
        "signo:validated_frac",
        "signo:p1_failed_logins",
        "signo:p2_novel_binaries",
    ]
    assert all(r.passed for r in resultados), [r.render() for r in resultados]
    assert all(r.blocking for r in resultados)


def test_gate_signo_falla_con_failed_logins_invertida() -> None:
    """P1: más autenticaciones fallidas no puede bajar el riesgo."""
    modelo = _Stub({**_DEL_DISENO, "p1_failed_logins": -1.0})
    fallado = [r for r in gate_feature_sign(modelo) if not r.passed]
    assert [r.name for r in fallado] == ["signo:p1_failed_logins"]


def test_gate_signo_falla_con_binarios_nuevos_invertidos() -> None:
    """P2: es la novedad del ADR-2 en otra clase de evidencia, con el mismo signo."""
    modelo = _Stub({**_DEL_DISENO, "p2_novel_binaries": -1.0})
    fallado = [r for r in gate_feature_sign(modelo) if not r.passed]
    assert [r.name for r in fallado] == ["signo:p2_novel_binaries"]


def test_gate_signo_falla_si_el_modelo_ignora_una_feature_de_pilar() -> None:
    """Insensible también es falla: no puede respetar un signo que no usa."""
    modelo = _Stub({k: v for k, v in _DEL_DISENO.items() if k != "p1_failed_logins"})
    fallado = [r for r in gate_feature_sign(modelo) if not r.passed]
    assert [r.name for r in fallado] == ["signo:p1_failed_logins"]
    assert "INSENSIBLE" in fallado[0].detail


def test_roundtrip_compara_contra_el_esquema_del_propio_checkpoint(tmp_path) -> None:
    """Un `.pt` legacy viaja bien aunque no se pueda servir: rechazar un esquema viejo le
    toca a `gate_schema`."""
    from models.registry import save_checkpoint
    from services.inference.loader import LEGACY_FEATURE_NAMES

    torch.manual_seed(4)
    legacy = STGCN(in_features=len(LEGACY_FEATURE_NAMES), hidden=6, self_weight=True)
    legacy.eval()
    destino = tmp_path / "legacy.pt"
    save_checkpoint(legacy, destino)

    r = gate_checkpoint_roundtrip(str(destino), legacy)
    assert r.passed, r.detail
    assert "!= len(FEATURE_NAMES)" not in r.detail


def test_roundtrip_falla_si_el_checkpoint_no_se_describe_a_si_mismo(tmp_path) -> None:
    """`in_features` no coincide con ningún esquema conocido: no hay roundtrip."""
    from models.registry import save_checkpoint

    torch.manual_seed(5)
    raro = STGCN(in_features=9, hidden=6, self_weight=True)  # ni el legacy ni el vigente
    assert raro.feature_names is None, "no se adivina qué significaban sus columnas"
    destino = tmp_path / "raro.pt"
    save_checkpoint(raro, destino)

    r = gate_checkpoint_roundtrip(str(destino), raro)
    assert not r.passed
    assert "no se describe a sí mismo" in r.detail


def test_roundtrip_falla_si_el_esquema_no_viaja(tmp_path) -> None:
    from models.registry import save_checkpoint

    torch.manual_seed(6)
    modelo = STGCN(
        in_features=len(FEATURE_NAMES), hidden=6, self_weight=True,
        relations=REL_CHANNELS,
    )
    destino = tmp_path / "sin-esquema.pt"
    save_checkpoint(modelo, destino)
    # el modelo en memoria declara una columna menos que lo que quedó en disco
    modelo.feature_names = FEATURE_NAMES[:-1]

    r = gate_checkpoint_roundtrip(str(destino), modelo)
    assert not r.passed
    assert "no viajó" in r.detail


def test_roundtrip_no_explota_con_un_esquema_que_la_fixture_no_conoce(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Si el `.pt` declara columnas que ya no existen, el gate lo informa en vez de propagar
    el `KeyError`: un gate que explota no bloquea."""
    from models.registry import save_checkpoint

    torch.manual_seed(7)
    modelo = STGCN(
        in_features=len(FEATURE_NAMES), hidden=6, self_weight=True,
        relations=REL_CHANNELS,
    )
    destino = tmp_path / "renombrada.pt"
    save_checkpoint(modelo, destino)
    ajeno = ["columna_renombrada", *FEATURE_NAMES[1:]]
    modelo.feature_names = ajeno
    monkeypatch.setattr(
        "models.registry.load_checkpoint",
        lambda _p, _m=modelo: _m,
    )

    r = gate_checkpoint_roundtrip(str(destino), modelo)
    assert not r.passed
    assert "no se pudo comparar" in r.detail
    assert "columna_renombrada" in r.detail


# --- 4) El mismo movimiento en las otras clases de evidencia ---
# Un checkpoint puede pasar los gates de red con margen amplio y dar score nulo a un host
# con binarios nuevos: la misma pregunta se hace en los otros tres pilares.
_NO_RED = tuple(p for p in PILLARS if p != "network")


def test_la_fixture_de_red_no_cambio_al_parametrizarse() -> None:
    """`pillar="network"` es el default: el tensor es el mismo."""
    x0, a0, i0 = lateral_movement_window()
    x1, a1, i1 = lateral_movement_window(pillar="network")
    assert torch.equal(x0, x1) and torch.equal(a0, a1) and i0 == i1


@pytest.mark.parametrize("pilar", _NO_RED)
def test_la_fixture_por_pilar_escribe_la_novedad_en_su_columna(pilar) -> None:
    x, adj, atacante = lateral_movement_window(pillar=pilar)
    x0, adj0, _ = lateral_movement_window()
    assert torch.equal(adj, adj0), "misma estrella, misma topología"
    n = x.shape[1]
    novedad = COL[PILLAR_NOVELTY[pilar]]
    assert float(x[0, atacante, novedad]) == 9.0
    victimas = [j for j in range(n) if j != atacante and float(x[0, j, novedad]) == 1.0]
    assert len(victimas) == 9
    assert float(x[:, :, COL["p3_novel_peers"]].sum()) == 0.0, "la red queda sin novedad"
    assert torch.equal(x[:, :, COL["novel_edges"]], x[:, :, novedad]), (
        "novel_edges es la suma de las cuatro novedades"
    )
    for p in PILLARS:
        assert float(x[:, :, COL[PILLAR_MASKS[p]]].min()) == 1.0, "los cuatro sensores prendidos"
    assert float(x[0, n - 1, COL[PILLAR_EVENTS[pilar]]]) == 20.0, (
        "el señuelo es el más ocupado en ese pilar"
    )


def test_gate_pillar_ranking_pasa_con_el_modelo_del_diseno() -> None:
    for pilar in _NO_RED:
        r = gate_pillar_ranking(_Stub(_DEL_DISENO), pilar)
        assert r.passed, r.detail
        assert r.blocking and r.name == f"ranking:{pilar}"


def test_gate_pillar_ranking_caza_al_modelo_que_solo_aprendio_la_red() -> None:
    """Un modelo que sólo lee la novedad de red pasa el gate de red chica y falla los tres
    por pilar."""
    solo_red = _Stub({"p3_novel_peers": 2.0, "in_flows": 1.0})
    assert gate_small_graph_ranking(solo_red).passed
    for pilar in _NO_RED:
        r = gate_pillar_ranking(solo_red, pilar)
        assert not r.passed, (pilar, r.detail)
        assert r.blocking
        assert "índice" in r.detail, "tiene que nombrar al nodo que ganó"


def test_gate_pillar_ranking_exige_margen_estricto() -> None:
    """Con los logits empatados `argsort` devuelve el índice 0, el del atacante."""
    ciego = _Stub({"mask_identity": 5.0})
    r = gate_pillar_ranking(ciego, "host")
    assert not r.passed
    assert "+0.000" in r.detail


def test_gate_pillar_ranking_rechaza_un_pilar_desconocido() -> None:
    with pytest.raises(ValueError, match="netowrk"):
        lateral_movement_window(pillar="netowrk")


def test_gate_pillar_ranking_corre_en_run_gates_y_bloquea(tmp_path) -> None:
    from models.registry import save_checkpoint

    torch.manual_seed(3)
    modelo = STGCN(
        in_features=len(FEATURE_NAMES), hidden=8, self_weight=True,
        relations=REL_CHANNELS,
    )
    modelo.eval()
    destino = tmp_path / "multipilar.pt"
    save_checkpoint(modelo, destino)

    _, resultados = run_gates(
        modelo, str(destino), {"f1": 0.9, "roc_auc": 0.9, "pr_auc": 0.9}, (10, 5, 50)
    )
    porta = {r.name: r for r in resultados}
    for pilar in _NO_RED:
        assert f"ranking:{pilar}" in porta, [r.name for r in resultados]
        assert porta[f"ranking:{pilar}"].blocking
