"""Normalización de entrada, gates de promoción y contrato del checkpoint del STGCN.

Un F1 alto no alcanza para promover un modelo: también tiene que respetar el signo de las
features (ADR-2, ADR-4), no depender de la escala de la red ni del índice del nodo (ADR-13) y
cargar con la misma arquitectura con que se entrenó. Los casos que usan `entrenamiento/` están
en `entrenamiento/tests/test_training.py`.
"""

from __future__ import annotations

import pytest

torch = pytest.importorskip("torch")

from models.gates import (  # noqa: E402
    GateResult,
    feature_direction,
    gate_checkpoint_roundtrip,
    gate_feature_sign,
    gate_no_regression,
    gate_permutacion,
    gate_small_graph_ranking,
    gate_validation_health,
    lateral_movement_window,
    summarize,
    synthetic_window,
)
from models.stgcn import (  # noqa: E402
    INPUT_NORM,
    INPUT_NORM_NONE,
    STGCN,
    Z_CLAMP,
    normalize_features,
    prepare_input,
)
from services.inference.loader import (  # noqa: E402
    FEATURE_NAMES,
    FEATURE_SCALING,
    core_numbers,
    local_clustering,
    neighbor_sets,
)


class _StubModel:
    """Modelo lineal con signos conocidos por feature: prueba los gates sin entrenar nada."""

    def __init__(self, weights: dict[str, float], input_norm: str = INPUT_NORM):
        self.input_norm = input_norm
        self.feature_names = list(FEATURE_NAMES)
        self.w = torch.tensor(
            [weights.get(n, 0.0) for n in FEATURE_NAMES], dtype=torch.float32
        )

    def __call__(self, x, a_hat):  # (T,N,F) → (N,)
        return (x.mean(dim=0) * self.w).sum(dim=1)


# Normalización por ventana
def test_normalize_es_invariante_a_la_escala() -> None:
    """Multiplicar los conteos por 1000 (otra red, otro volumen) da la misma entrada."""
    x, _ = synthetic_window()
    chico = normalize_features(x)
    grande = normalize_features(x * 1000.0)
    # las features `bounded` no se normalizan; se excluyen por política declarada, no por nombre
    idx = [
        k for k, n in enumerate(FEATURE_NAMES) if FEATURE_SCALING[n] != "bounded"
    ]
    assert torch.allclose(chico[:, :, idx], grande[:, :, idx], atol=1e-4)


def test_normalize_deja_intacta_la_feature_acotada() -> None:
    x, _ = synthetic_window()
    out = normalize_features(x)
    k = FEATURE_NAMES.index("validated_frac")
    assert torch.allclose(out[:, :, k], x[:, :, k])


def test_normalize_preserva_la_forma_y_no_muta_la_entrada() -> None:
    x, _ = synthetic_window()
    original = x.clone()
    out = normalize_features(x)
    assert out.shape == x.shape
    assert torch.allclose(x, original), "normalize_features no debe mutar su entrada"


def test_normalize_sin_varianza_no_produce_nan() -> None:
    """Con N=1 o columnas constantes, `std=0` tiene que quedar acotado."""
    x = torch.ones((3, 1, len(FEATURE_NAMES)))
    out = normalize_features(x)
    assert torch.isfinite(out).all()


def test_normalize_tensor_vacio() -> None:
    x = torch.zeros((0, 0, len(FEATURE_NAMES)))
    assert normalize_features(x).shape == x.shape


# Gate de signo
def test_direccion_positiva_cuando_la_feature_suma_riesgo() -> None:
    x, adj = synthetic_window()
    modelo = _StubModel({"novel_edges": +1.0})
    assert feature_direction(modelo, x, adj, "novel_edges", 4.0) > 0


def test_direccion_negativa_cuando_la_feature_resta_riesgo() -> None:
    x, adj = synthetic_window()
    modelo = _StubModel({"validated_frac": -1.0})
    assert feature_direction(modelo, x, adj, "validated_frac", 1.0) < 0


def test_direccion_nan_si_la_feature_no_existe() -> None:
    import math

    x, adj = synthetic_window()
    assert math.isnan(feature_direction(_StubModel({}), x, adj, "no_existe", 1.0))


#: Los cuatro signos que exige `gate_feature_sign`.
_SIGNOS_DEL_DISENO = {
    "novel_edges": +1.0,
    "validated_frac": -1.0,
    "p1_failed_logins": +1.0,
    "p2_novel_binaries": +1.0,
}


def test_gate_signo_pasa_con_un_modelo_alineado_al_diseno() -> None:
    """ADR-2: la novedad sube el riesgo. ADR-4: lo validado lo baja."""
    modelo = _StubModel(_SIGNOS_DEL_DISENO)
    resultados = gate_feature_sign(modelo)
    assert all(r.passed for r in resultados), [r.render() for r in resultados]
    assert summarize(resultados)[0] is True


def test_gate_signo_falla_con_novel_edges_invertida() -> None:
    """Un modelo que aprendió «más novedad = menos anómalo» no se promueve."""
    modelo = _StubModel({**_SIGNOS_DEL_DISENO, "novel_edges": -1.0})
    resultados = gate_feature_sign(modelo)
    fallado = [r for r in resultados if not r.passed]
    assert [r.name for r in fallado] == ["signo:novel_edges"]
    assert summarize(resultados)[0] is False, "un signo invertido debe bloquear la promoción"


def test_gate_signo_falla_con_validated_frac_invertida() -> None:
    modelo = _StubModel({**_SIGNOS_DEL_DISENO, "validated_frac": +1.0})
    fallado = [r for r in gate_feature_sign(modelo) if not r.passed]
    assert [r.name for r in fallado] == ["signo:validated_frac"]


def test_gate_signo_falla_si_el_modelo_ignora_la_feature() -> None:
    """Un modelo insensible a la feature tampoco respeta su signo: es el síntoma de haber
    entrenado con la feature constante."""
    resultados = gate_feature_sign(_StubModel({"out_flows": 1.0}))
    assert all(not r.passed for r in resultados)
    assert "INSENSIBLE" in resultados[0].detail


# Gates informativos
_METRICAS_OK = {"f1": 0.9, "roc_auc": 0.95, "pr_auc": 0.9}


def test_validacion_sana() -> None:
    r = gate_validation_health(_METRICAS_OK, n_val=10, n_pos=5, n_neg=50)
    assert r.passed


def test_validacion_vacia_no_pasa() -> None:
    """Sin ventanas de validación, un F1 de 0 no dice nada del modelo."""
    r = gate_validation_health({"f1": 0.0}, n_val=0, n_pos=0, n_neg=0)
    assert not r.passed
    assert "sin ventanas de validación" in r.detail


def test_validacion_sin_positivos_no_pasa() -> None:
    r = gate_validation_health(_METRICAS_OK, n_val=10, n_pos=0, n_neg=50)
    assert not r.passed and "sin nodos positivos" in r.detail


def test_validacion_con_auc_indefinida_no_pasa() -> None:
    r = gate_validation_health(
        {"f1": 0.9, "roc_auc": float("nan"), "pr_auc": 0.9}, 10, 5, 50
    )
    assert not r.passed and "roc_auc indefinida" in r.detail


def test_validacion_bajo_el_f1_minimo_no_pasa() -> None:
    r = gate_validation_health(_METRICAS_OK, 10, 5, 50, min_f1=0.95)
    assert not r.passed and "< mínimo" in r.detail


def test_regresion_detecta_empeoramiento() -> None:
    assert not gate_no_regression({"f1": 0.7}, {"f1": 0.9}).passed
    assert gate_no_regression({"f1": 0.95}, {"f1": 0.9}).passed
    assert gate_no_regression({"f1": 0.1}, None).passed  # sin referencia, no opina


def test_roundtrip_del_checkpoint(tmp_path) -> None:
    from models.registry import save_checkpoint

    modelo = STGCN(in_features=len(FEATURE_NAMES), hidden=8)
    destino = tmp_path / "stgcn-test.pt"
    save_checkpoint(modelo, destino)

    r = gate_checkpoint_roundtrip(str(destino), modelo)
    assert r.passed, r.detail


def test_el_checkpoint_transporta_el_contrato_de_entrada(tmp_path) -> None:
    """Sin `input_norm` en el `.pt`, la inferencia serviría con otra escala."""
    from models.registry import load_checkpoint, save_checkpoint

    modelo = STGCN(in_features=len(FEATURE_NAMES), hidden=8)
    assert modelo.input_norm == INPUT_NORM
    destino = tmp_path / "stgcn-contrato.pt"
    save_checkpoint(modelo, destino)

    recargado = load_checkpoint(destino)
    assert recargado.input_norm == INPUT_NORM
    assert recargado.feature_names == FEATURE_NAMES


def test_checkpoint_transporta_self_weight(tmp_path) -> None:
    """El camino propio viaja en el `.pt`: se reconstruye con y sin él según lo guardado."""
    from models.registry import load_checkpoint, save_checkpoint

    nuevo = STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    p = tmp_path / "sw.pt"
    save_checkpoint(nuevo, p)
    r = load_checkpoint(p)
    assert r.self_weight is True and r.block1.g.lin_self is not None

    viejo = STGCN(in_features=len(FEATURE_NAMES), hidden=8)
    p2 = tmp_path / "old.pt"
    save_checkpoint(viejo, p2)
    r2 = load_checkpoint(p2)
    assert r2.self_weight is False and r2.block1.g.lin_self is None


def test_checkpoint_viejo_sin_input_norm_se_sirve_crudo(tmp_path) -> None:
    """Un `.pt` sin la clave `input_norm` se carga como `INPUT_NORM_NONE` y recibe X cruda."""
    from models.registry import load_checkpoint
    from models.stgcn import prepare_input

    modelo = STGCN(in_features=len(FEATURE_NAMES), hidden=8)
    destino = tmp_path / "stgcn-anterior-a-la-normalizacion.pt"
    torch.save(
        {
            "state_dict": modelo.state_dict(),
            "in_features": modelo.in_features,
            "hidden": modelo.hidden,
            "meta": {},
        },
        destino,
    )

    viejo = load_checkpoint(destino)
    assert viejo.input_norm == INPUT_NORM_NONE
    x, _ = synthetic_window()
    assert torch.allclose(prepare_input(x, viejo), x)


def test_summarize_solo_bloquea_los_gates_marcados() -> None:
    ok, informe = summarize(
        [
            GateResult("informativo", passed=False, blocking=False, detail="aviso"),
            GateResult("critico", passed=True, blocking=True, detail="ok"),
        ]
    )
    assert ok is True
    assert "BLOQUEADA" not in informe


def test_namespace_evita_fusionar_datasets() -> None:
    """Dos redes con la misma IP privada no pueden ser el mismo nodo."""
    from services.common.schemas import nf_row_to_event

    fila = {"IPV4_SRC_ADDR": "10.0.0.1", "IPV4_DST_ADDR": "10.0.0.2", "PROTOCOL": "6"}
    a = nf_row_to_event(fila, namespace="unsw", dataset="unsw")
    b = nf_row_to_event(fila, namespace="ton-iot", dataset="ton-iot")

    assert a.src_ip == "unsw:10.0.0.1"
    assert a.src_ip != b.src_ip
    assert a.dataset == "unsw" and b.dataset == "ton-iot"


def test_sin_namespace_las_ips_quedan_intactas() -> None:
    """La telemetría viva y la demo no llevan prefijo."""
    from services.common.schemas import nf_row_to_event

    ev = nf_row_to_event({"IPV4_SRC_ADDR": "10.20.1.14", "IPV4_DST_ADDR": "10.20.0.10"})
    assert ev.src_ip == "10.20.1.14" and ev.dataset == ""


# Transferencia a redes chicas: tope del z-score y gate
def _ventana_con_outlier(n: int = 50) -> torch.Tensor:
    """Un nodo domina la columna 0: su |z| sin tope es √(n−1) ≈ 7.

    El índice literal es correcto acá: se prueba la normalización, no una feature. El assert
    evita que el test mida cero si la columna 0 pasara a ser `bounded`.
    """
    assert FEATURE_SCALING[FEATURE_NAMES[0]] == "count", (
        "este test necesita que la columna 0 se normalice (política 'count')"
    )
    x = torch.zeros((1, n, len(FEATURE_NAMES)))
    x[:, :, 0] = 1.0
    x[:, 0, 0] = 1000.0
    return x


def test_normalize_v2_acota_el_zscore() -> None:
    """En una red de 14 nodos el máximo z posible es ≈3,6 y en una grande no tiene cota
    práctica: el tope iguala las dos y permite servir en una red chica."""
    x = _ventana_con_outlier()
    sin_tope = normalize_features(x)
    con_tope = normalize_features(x, clamp=Z_CLAMP)
    assert float(sin_tope[:, :, 0].abs().max()) > Z_CLAMP
    assert float(con_tope[:, :, 0].abs().max()) <= Z_CLAMP + 1e-6


def test_prepare_input_despacha_por_version() -> None:
    """Cada checkpoint se sirve con la norma con que se entrenó: v1 sin tope, v2 con tope y
    `"none"` crudo."""
    x = _ventana_con_outlier()
    v1 = _StubModel({}, input_norm="window_zscore_v1")
    v2 = _StubModel({}, input_norm="window_zscore_v2")
    crudo = _StubModel({}, input_norm=INPUT_NORM_NONE)

    assert torch.allclose(prepare_input(x, v1), normalize_features(x))
    assert torch.allclose(prepare_input(x, v2), normalize_features(x, clamp=Z_CLAMP))
    assert torch.allclose(prepare_input(x, crudo), x)
    assert INPUT_NORM == "window_zscore_v2", "lo nuevo se entrena con v2"


# `input_norm` declarado, no inferido por ausencia
def test_modelo_nuevo_declara_la_normalizacion_actual() -> None:
    """Un STGCN recién construido declara su norma y no recibe X cruda."""
    x = _ventana_con_outlier()
    modelo = STGCN(in_features=len(FEATURE_NAMES), hidden=8)

    assert modelo.input_norm == INPUT_NORM
    servido = prepare_input(x, modelo)
    assert torch.allclose(servido, normalize_features(x, clamp=Z_CLAMP))
    assert not torch.allclose(servido, x), "un modelo nuevo no debe recibir X cruda"


def test_prepare_input_rechaza_una_norma_que_no_sabe_servir() -> None:
    """Una norma desconocida levanta: servir con otra escala puntuaría mal sin ningún error."""
    x = _ventana_con_outlier()

    with pytest.raises(ValueError, match="window_zscore_v3"):
        prepare_input(x, _StubModel({}, input_norm="window_zscore_v3"))

    sin_declarar = _StubModel({})
    del sin_declarar.input_norm
    with pytest.raises(ValueError, match="no declara"):
        prepare_input(x, sin_declarar)


def test_prepare_input_sin_modelo_devuelve_crudo() -> None:
    """`model=None` es el arranque en frío, no un contrato roto."""
    x = _ventana_con_outlier()
    assert torch.allclose(prepare_input(x, None), x)


def test_roundtrip_verde_en_los_dos_regimenes(tmp_path) -> None:
    """El gate compara la norma en memoria con la del `.pt`: no puede fallar por `None` contra
    `"none"`."""
    from models.registry import load_checkpoint, save_checkpoint

    nuevo = STGCN(in_features=len(FEATURE_NAMES), hidden=8)
    p_nuevo = tmp_path / "nuevo.pt"
    save_checkpoint(nuevo, p_nuevo)
    r = gate_checkpoint_roundtrip(str(p_nuevo), nuevo)
    assert r.passed, r.detail

    # el mismo modelo guardado sin la clave `input_norm`
    torch.save(
        {
            "state_dict": nuevo.state_dict(),
            "in_features": nuevo.in_features,
            "hidden": nuevo.hidden,
            "meta": {},
        },
        tmp_path / "viejo.pt",
    )
    viejo = load_checkpoint(tmp_path / "viejo.pt")
    p_reescrito = tmp_path / "viejo-reescrito.pt"
    save_checkpoint(viejo, p_reescrito)
    r2 = gate_checkpoint_roundtrip(str(p_reescrito), viejo)
    assert r2.passed, r2.detail
    assert load_checkpoint(p_reescrito).input_norm == INPUT_NORM_NONE


def test_lateral_movement_window_es_el_regimen_de_la_demo() -> None:
    x, adj, atacante = lateral_movement_window()
    assert x.shape[1] == 14
    k_out = FEATURE_NAMES.index("out_flows")
    k_novel = FEATURE_NAMES.index("novel_edges")
    k_val = FEATURE_NAMES.index("validated_frac")
    assert float(x[0, atacante, k_novel]) == 9.0
    assert float(x[0, atacante, k_val]) < 0.2
    # el atacante es sigiloso: no es el que más volumen mueve
    assert float(x[0, atacante, k_out]) < float(x[0, 13, k_out])
    # las víctimas son extremo de una sola arista novedosa
    assert float(x[0, atacante + 1, k_novel]) == 1.0
    # el resto de la red está validada y sin novedad
    assert float(x[0, 12, k_novel]) == 0.0 and float(x[0, 12, k_val]) == 1.0
    # el señuelo (nodo 13) es el más ruidoso, pero está 100 % validado
    assert float(x[0, 13, k_novel]) == 0.0 and float(x[0, 13, k_val]) == 1.0


def test_gate_red_chica_pasa_si_el_modelo_usa_la_novedad() -> None:
    """Un modelo alineado al diseño (ADR-2, ADR-4) pone primero al atacante."""
    modelo = _StubModel({"novel_edges": +1.0, "validated_frac": -0.5})
    r = gate_small_graph_ranking(modelo)
    assert r.passed, r.detail
    assert r.blocking


def test_gate_red_chica_caza_el_sintoma_historico() -> None:
    """Un modelo que aprendió «ataque = host que recibe» deja último al atacante: el gate debe
    bloquearlo."""
    modelo = _StubModel({"in_bytes_log": +1.0, "out_flows": -1.0})
    r = gate_small_graph_ranking(modelo)
    assert not r.passed
    assert summarize([r])[0] is False, "fallar el gate de red chica debe bloquear"


# Invariancia a la identidad (ADR-13): se prueba en la normalización, en el forward y en las
# features estructurales, que son las tres capas donde puede colarse el orden de los nodos
_PERM_ATOL = 1e-4


def _permutacion(n: int, seed: int = 29):
    return torch.randperm(n, generator=torch.Generator().manual_seed(seed))


def test_normalize_features_es_equivariante_a_la_permutacion() -> None:
    """El z-score se toma entre nodos: media y desvío no dependen del orden."""
    x, _ = synthetic_window(n_nodes=12)
    perm = _permutacion(12)

    base = normalize_features(x, FEATURE_NAMES, clamp=Z_CLAMP)
    permutado = normalize_features(x[:, perm, :], FEATURE_NAMES, clamp=Z_CLAMP)

    assert torch.allclose(permutado, base[:, perm, :], atol=1e-6), (
        "si esto falla, la normalización mira la posición del nodo y todo lo que "
        "viene después hereda la dependencia"
    )


@pytest.mark.parametrize("conv", ["gcn", "gin"])
@pytest.mark.parametrize("relations", [False, True])
def test_invariancia_por_permutacion(relations: bool, conv: str) -> None:
    """Permutar los nodos permuta los scores y no cambia nada más (ADR-13).

    Se corre con la adyacencia unión y con la pila `(R,N,N)`, donde la permutación va sobre los
    dos últimos ejes, y con las dos agregaciones.
    """
    from models.stgcn import prepare_adjacency
    from services.common.graph import REL_CHANNELS

    torch.manual_seed(3)
    modelo = STGCN(
        in_features=len(FEATURE_NAMES),
        hidden=8,
        self_weight=True,
        relations=REL_CHANNELS if relations else None,
        conv=conv,
    )
    modelo.eval()

    x, adj, _ = lateral_movement_window()
    n = x.size(1)
    perm = _permutacion(n)

    if relations:
        # la unión entra en el canal CONECTO; se permuta la pila, no la unión
        pila = torch.zeros((len(REL_CHANNELS), n, n))
        pila[0] = adj
        a_base, a_perm = pila, pila[:, perm][:, :, perm]
    else:
        a_base, a_perm = adj, adj[perm][:, perm]

    with torch.no_grad():
        base = modelo(
            prepare_input(x, modelo, FEATURE_NAMES), prepare_adjacency(modelo, a_base)
        )
        permutado = modelo(
            prepare_input(x[:, perm, :], modelo, FEATURE_NAMES),
            prepare_adjacency(modelo, a_perm),
        )

    assert torch.allclose(permutado, base[perm], atol=_PERM_ATOL), (
        "los scores no siguen a los nodos: el modelo depende de la posición y no "
        "transfiere a otra red (ADR-13)"
    )
    # no pasa por trivial: la permutación reordenó algo
    assert not torch.allclose(permutado, base, atol=_PERM_ATOL)


def test_gate_permutacion_pasa_con_un_stgcn_y_caza_un_modelo_posicional() -> None:
    """Con esta arquitectura la equivariancia es estructural y el gate siempre pasa: el modelo
    posicional comprueba que también sabe fallar."""
    torch.manual_seed(3)
    bueno = STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    bueno.eval()
    r = gate_permutacion(bueno)
    assert r.passed and not r.blocking, "es informativo: nunca bloquea por default"

    class _Posicional:
        """Devuelve el índice del nodo: depende de la posición."""

        input_norm = INPUT_NORM
        feature_names = list(FEATURE_NAMES)

        def __call__(self, x, a_hat):
            return torch.arange(x.size(1), dtype=torch.float32)

    malo = gate_permutacion(_Posicional())
    assert not malo.passed
    assert "POSICIÓN" in malo.detail
    # informativo: aun fallando no bloquea la promoción
    assert summarize([malo])[0] is True
    # con `blocking=True` (`--gates strict`) sí
    assert summarize([gate_permutacion(_Posicional(), blocking=True)])[0] is False


# Las dos features estructurales del ADR-13
def _vecinos(aristas: list[tuple[int, int]], n: int) -> list[set[int]]:
    return neighbor_sets([a for a, _ in aristas], [b for _, b in aristas], n)


# (nombre, aristas, n, clustering esperado, core esperado)
_TOPOLOGIAS = [
    ("triangulo", [(0, 1), (1, 2), (0, 2)], 3, [1.0, 1.0, 1.0], [2, 2, 2]),
    ("estrella5", [(0, i) for i in range(1, 6)], 6, [0.0] * 6, [1] * 6),
    ("K4", [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)], 4, [1.0] * 4, [3] * 4),
    ("camino3", [(0, 1), (1, 2)], 3, [0.0, 0.0, 0.0], [1, 1, 1]),
    ("aislados", [], 3, [0.0, 0.0, 0.0], [0, 0, 0]),
    # el nodo que sostiene la cola baja su clustering a 1/3; la cola queda en el 1-core
    (
        "triangulo_con_cola",
        [(0, 1), (1, 2), (0, 2), (2, 3)],
        4,
        [1.0, 1.0, 1 / 3, 0.0],
        [2, 2, 2, 1],
    ),
]


@pytest.mark.parametrize(
    "nombre,aristas,n,clustering,core", _TOPOLOGIAS, ids=[t[0] for t in _TOPOLOGIAS]
)
def test_estructurales_sobre_topologias_conocidas(nombre, aristas, n, clustering, core) -> None:
    """Valores calculados a mano, no tomados de la propia implementación."""
    vec = _vecinos(aristas, n)
    assert local_clustering(vec) == pytest.approx(clustering)
    assert core_numbers(vec) == core


def test_el_self_loop_no_es_una_arista_para_las_estructurales() -> None:
    """`degree` cuenta el self-loop; clustering y k-core no, que es su convención estándar."""
    con = _vecinos([(0, 1), (1, 2), (0, 2), (0, 0)], 3)
    sin = _vecinos([(0, 1), (1, 2), (0, 2)], 3)
    assert con == sin
    assert 0 not in con[0]


def test_estructurales_son_equivariantes_a_la_permutacion() -> None:
    """Reetiquetar los nodos mueve los valores con ellos: el peeling del k-core recorre por
    (grado, índice), pero su resultado no puede depender de ese orden."""
    g = torch.Generator().manual_seed(5)
    n = 24
    aristas: set[tuple[int, int]] = set()
    while len(aristas) < 60:
        a, b = (int(v) for v in torch.randint(0, n, (2,), generator=g))
        if a != b:
            aristas.add((min(a, b), max(a, b)))
    lista = sorted(aristas)

    perm = _permutacion(n, seed=17).tolist()
    permutadas = [(perm[a], perm[b]) for a, b in lista]

    base = _vecinos(lista, n)
    otro = _vecinos(permutadas, n)
    base_c, base_k = local_clustering(base), core_numbers(base)
    perm_c, perm_k = local_clustering(otro), core_numbers(otro)

    for v in range(n):
        assert perm_c[perm[v]] == pytest.approx(base_c[v])
        assert perm_k[perm[v]] == base_k[v]
    # el grafo permutado no conserva el etiquetado: si no, el test sería vacío
    assert perm_c != base_c or perm_k != base_k


# `conv="gin"` (ADR-13): opción que existe y no usa el modelo entregado. Se comprueba que la
# agregación sea una suma, que viaje en el checkpoint y que conserve la equivariancia
def _gin(hidden: int = 8, relations=None, seed: int = 3) -> STGCN:
    torch.manual_seed(seed)
    m = STGCN(
        in_features=len(FEATURE_NAMES),
        hidden=hidden,
        self_weight=True,
        relations=relations,
        conv="gin",
    )
    m.eval()
    return m


def _gcn(hidden: int = 8, relations=None, seed: int = 3) -> STGCN:
    torch.manual_seed(seed)
    m = STGCN(
        in_features=len(FEATURE_NAMES),
        hidden=hidden,
        self_weight=True,
        relations=relations,
    )
    m.eval()
    return m


def _estrella(n_vecinos: int, n_total: int = 8) -> torch.Tensor:
    """Adyacencia con el nodo 0 conectado a `n_vecinos` pares, y nada más."""
    adj = torch.zeros((n_total, n_total))
    for v in range(1, n_vecinos + 1):
        adj[0, v] = adj[v, 0] = 1.0
    return adj


def _regular(grado: int, n: int = 6) -> torch.Tensor:
    """Adyacencia `grado`-regular sobre `n` nodos: el anillo y sus cuerdas."""
    adj = torch.zeros((n, n))
    for salto in range(1, grado // 2 + 1):
        for i in range(n):
            j = (i + salto) % n
            adj[i, j] = adj[j, i] = 1.0
    if grado % 2:  # grado impar: suma las diagonales opuestas
        for i in range(n // 2):
            adj[i, i + n // 2] = adj[i + n // 2, i] = 1.0
    assert bool((adj.sum(dim=1) == grado).all()), "la fixture no es regular"
    return adj


def test_gin_distingue_dos_grafos_regulares_y_gcn_no() -> None:
    """La suma distingue un 2-regular de un 4-regular; el promedio no (Xu et al., ICLR 2019).

    En un grafo `d`-regular con features idénticas, `D^(-1/2)(A+I)D^(-1/2)` promedia y da `x`
    para cualquier `d`. No sirve una estrella: ahí la normalización simétrica crece como √d.
    """
    from models.stgcn import prepare_adjacency

    h = torch.ones((2, 6, 8))  # mismas features en todos los nodos
    poco, mucho = _regular(2), _regular(4)

    dif = {}
    for nombre, modelo in (("gin", _gin()), ("gcn", _gcn())):
        conv = modelo.block1.g
        with torch.no_grad():
            a = conv(h, prepare_adjacency(modelo, poco))[:, 0]
            b = conv(h, prepare_adjacency(modelo, mucho))[:, 0]
        dif[nombre] = float((a - b).abs().max())

    assert dif["gcn"] < 1e-5, (
        f"`gcn` distinguió dos grafos regulares ({dif['gcn']:.2e}): si esto pasa, "
        "la normalización simétrica dejó de promediar y el ADR-13 habría que "
        "rediscutirlo, no implementarlo"
    )
    assert dif["gin"] > 0.1, (
        f"`gin` no distinguió un 2-regular de un 4-regular ({dif['gin']:.4f}): la "
        "suma no es una suma, y toda la tarea es eso"
    )


def test_gin_es_la_formula_a_mano() -> None:
    """`out == mlp((1+ε)·x + Σ_r softplus(w_r)·A_r·x)`, calculado aparte.

    Fija que `(1+ε)·x` entre dentro del MLP: sumado afuera, sería el `gcn` con camino propio.
    """
    from models.stgcn import prepare_adjacency
    from services.common.graph import REL_CHANNELS

    torch.manual_seed(11)
    n, t, hidden = 5, 3, 6
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    for i, j in ((0, 1), (1, 2), (2, 3), (3, 4)):
        pila[0, i, j] = pila[0, j, i] = 1.0

    modelo = _gin(hidden=hidden, relations=REL_CHANNELS)
    conv = modelo.block1.g
    h = torch.rand((t, n, hidden))
    a_hat = prepare_adjacency(modelo, pila)

    with torch.no_grad():
        salida = conv(h, a_hat)
        w0 = torch.nn.functional.softplus(conv.rel_weight[0])
        agg = w0 * torch.einsum("nm,tmf->tnf", a_hat[0], h)
        manual = conv.mlp((1.0 + conv.eps) * h + agg)
    assert torch.allclose(salida, manual, atol=1e-6)


def test_prepare_adjacency_no_normaliza_para_gin() -> None:
    """Con `gin` la adyacencia llega cruda y sin self-loops; con `gcn`, normalizada.

    Sumar sobre la normalizada sería otra vez un promedio, y el camino propio de GIN ya es el
    `(1+ε)·x_v`.
    """
    from models.stgcn import prepare_adjacency
    from services.common.graph import REL_CHANNELS

    adj = _estrella(3)
    grados = adj.sum(dim=1)

    for relations in (None, REL_CHANNELS):
        cruda = prepare_adjacency(_gin(relations=relations), adj)
        plana = cruda if cruda.dim() == 2 else cruda.sum(dim=0)
        assert torch.equal(plana, adj), "la adyacencia de `gin` no llegó cruda"
        assert torch.allclose(plana.sum(dim=1), grados)
        assert float(plana.diagonal().abs().sum()) == 0.0, "self-loops en `gin`"

        norm = prepare_adjacency(_gcn(relations=relations), adj)
        plano = norm if norm.dim() == 2 else norm.sum(dim=0)
        assert not torch.allclose(plano.sum(dim=1), grados), (
            "la adyacencia de `gcn` dejó de normalizarse por grado"
        )


def test_gin_ignora_el_grado_explicito_del_xai() -> None:
    """El XAI pasa `degree=` para que la normalización sea exacta sobre un subgrafo K-hop. Con
    la suma no hay nada que ponderar, así que se ignora."""
    from models.stgcn import prepare_adjacency

    adj = _estrella(3)
    falso = torch.full((adj.size(0),), 99.0)
    assert torch.equal(
        prepare_adjacency(_gin(), adj),
        prepare_adjacency(_gin(), adj, degree=falso),
    )
    # con `gcn` sí cambia: el test no pasa por trivial
    assert not torch.allclose(
        prepare_adjacency(_gcn(), adj),
        prepare_adjacency(_gcn(), adj, degree=falso),
    )


def test_checkpoint_transporta_conv(tmp_path) -> None:
    """`conv` viaja en el `.pt`; sin la clave se asume `gcn`."""
    from models.gates import gate_checkpoint_roundtrip
    from models.registry import load_checkpoint, save_checkpoint
    from services.common.graph import REL_CHANNELS

    modelo = _gin(relations=REL_CHANNELS)
    destino = tmp_path / "gin.pt"
    save_checkpoint(modelo, destino)

    vuelto = load_checkpoint(destino)
    assert vuelto.conv == "gin"
    assert vuelto.block1.g.mlp is not None and vuelto.block1.g.lin is None
    assert vuelto.block1.g.eps is not None
    assert gate_checkpoint_roundtrip(str(destino), modelo).passed

    # un `.pt` sin la clave `conv` es `gcn`
    ckpt = torch.load(destino, map_location="cpu")
    assert ckpt["conv"] == "gin", "el checkpoint no persistió la agregación"
    viejo = _gcn()
    p2 = tmp_path / "gcn.pt"
    save_checkpoint(viejo, p2)
    crudo = torch.load(p2, map_location="cpu")
    del crudo["conv"]
    torch.save(crudo, p2)
    assert load_checkpoint(p2).conv == "gcn"


def test_el_roundtrip_caza_un_conv_que_no_viaja(tmp_path) -> None:
    """El `.pt` dice `gcn` y el modelo en memoria `gin`: el gate debe rechazarlo."""
    from models.gates import gate_checkpoint_roundtrip
    from models.registry import save_checkpoint

    modelo = _gcn()
    destino = tmp_path / "mentiroso.pt"
    save_checkpoint(modelo, destino)

    modelo.conv = "gin"  # el modelo en memoria declara otra cosa que el .pt
    resultado = gate_checkpoint_roundtrip(str(destino), modelo)
    assert not resultado.passed and "conv no viajó" in resultado.detail


def test_conv_desconocido_levanta() -> None:
    """Un nombre mal escrito no puede caer a `gcn` en silencio."""
    with pytest.raises(ValueError, match="conv='gnn'"):
        STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True, conv="gnn")


def test_gin_exige_camino_propio() -> None:
    """En GIN, `(1+ε)·x_v` es el camino propio: declararlo apagado sería mentir sobre la
    arquitectura."""
    with pytest.raises(ValueError, match="camino propio"):
        STGCN(
            in_features=len(FEATURE_NAMES), hidden=8, self_weight=False, conv="gin"
        )


def test_w_r_sigue_midiendo_evidencia_con_gin() -> None:
    """Un canal de arista vacío no recibe gradiente: `w_r` mide cuánto pesa cada clase de
    evidencia (ADR-11)."""
    from models.stgcn import prepare_adjacency, prepare_input
    from services.common.graph import REL_CHANNELS, rel_channel_index

    n = 6
    pila = torch.zeros((len(REL_CHANNELS), n, n))
    k = rel_channel_index()["AUTENTICO_EN"]
    pila[k, 0, 1] = pila[k, 1, 0] = 1.0

    modelo = _gin(relations=REL_CHANNELS, seed=13)
    modelo.train()
    x = prepare_input(torch.rand((2, n, len(FEATURE_NAMES))), modelo)
    modelo(x, prepare_adjacency(modelo, pila)).sum().backward()

    g = modelo.block1.g.rel_weight.grad
    assert float(g[k]) != 0.0, "el canal poblado no recibió gradiente"
    otros = [float(g[i]) for i in range(len(REL_CHANNELS)) if i != k]
    assert all(v == 0.0 for v in otros), (
        f"un canal vacío recibió gradiente con `gin` ({otros}): `w_r` dejaría de "
        "significar «cuánto pesa esta clase de evidencia»"
    )


def test_los_gates_corren_sobre_un_modelo_gin() -> None:
    """Los gates dan un veredicto, no una excepción, con la agregación `gin`. No se exige que un
    modelo sin entrenar los pase."""
    from models.gates import gate_pillar_dropout
    from services.common.graph import REL_CHANNELS

    modelo = _gin(relations=REL_CHANNELS)
    for r in gate_feature_sign(modelo):
        assert r.name.startswith("signo:") and isinstance(r.passed, bool)
    for gate in (gate_small_graph_ranking, gate_pillar_dropout, gate_permutacion):
        assert isinstance(gate(modelo).passed, bool)
