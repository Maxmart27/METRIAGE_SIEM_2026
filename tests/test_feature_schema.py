"""El contrato del vector de features: orden, completitud y largo.

1. El orden de `FEATURE_NAMES` no cambia nada observable. Se invierte, se permutan igual los
   canales de entrada del modelo (operación que preserva la función) y tienen que dar lo
   mismo el baseline, el score, la atribución y los gates bloqueantes. Un acceso posicional
   no falla: puntúa desde la columna equivocada.
2. Toda feature declara su política de escalado: un `count` por defecto colapsa a 0 una
   máscara constante entre nodos (ADR-12).
3. El esquema describe el tensor exactamente: si no, pasarían columnas crudas a un modelo
   entrenado con z-scores.

Puros: sin bases, sin red, sin entrenamiento.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

torch = pytest.importorskip("torch")

from models.gates import (  # noqa: E402
    gate_feature_sign,
    gate_small_graph_ranking,
    lateral_movement_window,
    synthetic_window,
)
from models.stgcn import STGCN, normalize_features, prepare_input  # noqa: E402
from services.inference import loader as loader_mod  # noqa: E402
from services.inference.loader import (  # noqa: E402
    FEATURE_IDX,
    FEATURE_NAMES,
    FEATURE_SCALING,
    build_window_graph,
    feature_index,
)
from services.inference.scoring import _heuristic_scores, score_window  # noqa: E402
from services.xai_nlg.explain import explain_alert  # noqa: E402

#: Orden alternativo: la inversa mueve todas las columnas (`F` es impar: menos la central).
ORDEN_INVERTIDO: list[str] = list(reversed(FEATURE_NAMES))


# --- Utilidades ---
def _reordenar(monkeypatch: pytest.MonkeyPatch, names: list[str]) -> None:
    """Simula haber reordenado `FEATURE_NAMES` en el fuente.

    Funciona porque los consumidores lo resuelven al llamarlos: import perezoso (`gates`,
    `stgcn`) o global del módulo (`loader`).
    """
    monkeypatch.setattr(loader_mod, "FEATURE_NAMES", names)
    monkeypatch.setattr(loader_mod, "FEATURE_IDX", feature_index(names))


def _modelo(seed: int = 5) -> STGCN:
    torch.manual_seed(seed)
    model = STGCN(in_features=len(FEATURE_NAMES), hidden=8, self_weight=True)
    model.input_norm = "window_zscore_v2"
    model.eval()
    return model


def _permutar_entrada(model: STGCN, viejo: list[str], nuevo: list[str]) -> STGCN:
    """Copia del modelo que calcula la misma función sobre el orden `nuevo`.

    La primera capa que toca las features es el `Conv1d` `block1.t1.conv`, con peso
    `(hidden, F, k)`: permutar sus canales de entrada compensa el reorden de las columnas.
    """
    import copy

    perm = torch.tensor([viejo.index(n) for n in nuevo])
    clon = copy.deepcopy(model)
    conv = clon.block1.t1.conv
    with torch.no_grad():
        conv.weight.copy_(conv.weight[:, perm, :].clone())
    # El modelo declara en qué orden espera las columnas: sin actualizarlo, `prepare_input`
    # rechazaría la ventana reordenada por esquema incompatible.
    clon.feature_names = list(nuevo)
    clon.feature_schema = {"version": "permutado-para-el-test", "names": list(nuevo)}
    clon.eval()
    return clon


def _ventana(names: list[str]):
    """Ventana chica con una arista validada y una novedosa, con `names` de esquema."""
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(minutes=5)
    backbone = {("10.0.0.1", "10.0.0.2")}
    activity = [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 3, "bytes": 100},
        {"src": "10.0.0.1", "dst": "10.0.0.9", "proto": "TCP", "count": 1, "bytes": 50},
        {"src": "10.0.0.2", "dst": "10.0.0.9", "proto": "UDP", "count": 7, "bytes": 900},
    ]
    feats = {
        ("10.0.0.1", 0): {
            "out_flows": 4.0, "in_flows": 1.0, "out_bytes": 150.0,
            "in_bytes": 20.0, "distinct_peers": 2.0,
        },
        ("10.0.0.2", 1): {
            "out_flows": 7.0, "in_flows": 3.0, "out_bytes": 900.0,
            "in_bytes": 100.0, "distinct_peers": 1.0,
        },
        ("10.0.0.9", 2): {
            "out_flows": 0.0, "in_flows": 8.0, "out_bytes": 0.0,
            "in_bytes": 950.0, "distinct_peers": 2.0,
        },
    }
    wg = build_window_graph(backbone, activity, feats, start, end, 60)
    assert wg.feature_names == names, "la ventana tiene que declarar el esquema vigente"
    return wg


def _columna(wg, nombre: str) -> torch.Tensor:
    return wg.features[:, :, feature_index(wg.feature_names)[nombre]]


# --- 1) El loader escribe cada valor en la columna de su nombre ---
def test_loader_escribe_por_nombre(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mismo contenido bajo los dos órdenes, columna a columna."""
    normal = _ventana(FEATURE_NAMES)
    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    invertida = _ventana(ORDEN_INVERTIDO)

    assert normal.node_ids == invertida.node_ids
    for nombre in FEATURE_NAMES:
        assert torch.allclose(_columna(normal, nombre), _columna(invertida, nombre)), (
            f"la feature '{nombre}' quedó en otra columna al reordenar"
        )


# --- 2) Baseline heurístico, score con modelo y atribución ---
def test_baseline_heuristico_invariante_al_orden(monkeypatch: pytest.MonkeyPatch) -> None:
    """`_heuristic_scores` lee `novel_edges` / `validated_frac` / flujos por nombre."""
    esperado = _heuristic_scores(_ventana(FEATURE_NAMES))
    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    obtenido = _heuristic_scores(_ventana(ORDEN_INVERTIDO))
    assert torch.allclose(esperado, obtenido, atol=1e-6)


def test_score_con_modelo_invariante_al_orden(monkeypatch: pytest.MonkeyPatch) -> None:
    """El camino de producción: `score_window` → `prepare_input` → STGCN.

    Cubre además que la política de escalado se aplica por nombre: `validated_frac` es
    `bounded` y no se z-scorea, esté en la columna que esté.
    """
    model = _modelo()
    esperado = score_window(_ventana(FEATURE_NAMES), model)

    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    permutado = _permutar_entrada(model, FEATURE_NAMES, ORDEN_INVERTIDO)
    obtenido = score_window(_ventana(ORDEN_INVERTIDO), permutado)

    assert torch.allclose(esperado, obtenido, atol=1e-5)


def test_atribucion_invariante_al_orden(monkeypatch: pytest.MonkeyPatch) -> None:
    """La barra que el frontend rotula `novel_edges` viene de `novel_edges`, en la
    atribución de arranque en frío, en GNNExplainer y en Integrated Gradients."""
    model = _modelo()
    nodo = "10.0.0.1"
    frio = explain_alert(_ventana(FEATURE_NAMES), nodo, model=None)
    caliente = explain_alert(_ventana(FEATURE_NAMES), nodo, model, steps=20)

    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    permutado = _permutar_entrada(model, FEATURE_NAMES, ORDEN_INVERTIDO)
    frio_r = explain_alert(_ventana(ORDEN_INVERTIDO), nodo, model=None)
    caliente_r = explain_alert(_ventana(ORDEN_INVERTIDO), nodo, permutado, steps=20)

    assert frio_r.score == pytest.approx(frio.score, abs=1e-6)
    for nombre in FEATURE_NAMES:
        assert frio_r.mask_importance[nombre] == pytest.approx(
            frio.mask_importance[nombre], abs=1e-4
        ), f"atribución de cold-start distinta para '{nombre}'"
        assert caliente_r.mask_importance[nombre] == pytest.approx(
            caliente.mask_importance[nombre], abs=1e-3
        ), f"máscara de GNNExplainer distinta para '{nombre}'"
        # la referencia de Integrated Gradients también pisa columnas por nombre
        assert caliente_r.feature_attribution[nombre] == pytest.approx(
            caliente.feature_attribution[nombre], abs=1e-6
        ), f"atribución de Integrated Gradients distinta para '{nombre}'"
    assert caliente_r.score == pytest.approx(caliente.score, abs=1e-5)
    assert caliente_r.logit == pytest.approx(caliente.logit, abs=1e-6)
    assert caliente_r.baseline_logit == pytest.approx(caliente.baseline_logit, abs=1e-6)


# --- 3) Los dos gates bloqueantes ---
def test_fixtures_de_los_gates_por_nombre(monkeypatch: pytest.MonkeyPatch) -> None:
    """El escenario de cada fixture sobrevive al reorden: si se llenaran por posición, los
    gates correrían sobre un escenario distinto del que describen."""
    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    col = feature_index(ORDEN_INVERTIDO)

    x, _ = synthetic_window()
    assert float(x[:, :, col["novel_edges"]].max()) == 0.0, "base sin novedad"
    assert torch.allclose(
        x[:, :, col["validated_frac"]], torch.tensor(0.5)
    ), "validated_frac a media escala (margen para perturbar dentro de [0,1])"
    assert float(x[:, :, col["out_bytes_log"]].max()) <= 12.0

    n_victims = 9
    x, _, attacker = lateral_movement_window(n_victims=n_victims)
    decoy = x.shape[1] - 1
    # atacante: sigiloso en volumen, delatado por novedad + pares + falta de validación
    assert float(x[0, attacker, col["novel_edges"]]) == float(n_victims)
    assert float(x[0, attacker, col["distinct_peers"]]) == float(n_victims + 1)
    assert float(x[0, attacker, col["validated_frac"]]) == pytest.approx(1 / (n_victims + 1))
    # señuelo: el más ruidoso de la red, todo validado
    assert float(x[0, decoy, col["out_flows"]]) == float(x[0, :, col["out_flows"]].max())
    assert float(x[0, decoy, col["validated_frac"]]) == 1.0
    assert float(x[0, decoy, col["novel_edges"]]) == 0.0
    # víctimas: extremo de UNA novedosa (el gate exige distinguir origen de receptor)
    for v in range(attacker + 1, attacker + 1 + n_victims):
        assert float(x[0, v, col["novel_edges"]]) == 1.0


class _ModeloDelDiseno:
    """Modelo lineal que lee por nombre las features del ADR-2/ADR-4.

    Implementa sólo lo que consumen los gates. Los pesos llevan el signo que el diseño exige:
    así el veredicto es positivo (comparar dos `False` no probaría nada) y el atacante
    rankea primero por novedad y abanico de pares, no por volumen.
    """

    def __init__(self, names: list[str]) -> None:
        self.input_norm = "window_zscore_v2"
        self.feature_names = list(names)
        pesos = {
            "novel_edges": 2.0,
            "validated_frac": -3.0,
            "distinct_peers": 0.5,
            # también los mira `gate_feature_sign`: con peso 0 daría INSENSIBLE
            "p1_failed_logins": 1.0,
            "p2_novel_binaries": 1.0,
        }
        self.w = torch.tensor([pesos.get(n, 0.0) for n in names], dtype=torch.float32)

    def __call__(self, x, a_hat):  # (T,N,F) → (N,)
        return (x.mean(dim=0) * self.w).sum(dim=1)


def test_gates_bloqueantes_invariantes_al_orden(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mismo veredicto y mismos números en los dos gates que bloquean la promoción.

    Las fixtures sortean el ruido por columna, en un orden que no depende de
    `FEATURE_NAMES`. El stub expresa el diseño; el STGCN denso se cubre abajo.
    """
    signo = gate_feature_sign(_ModeloDelDiseno(FEATURE_NAMES))
    red_chica = gate_small_graph_ranking(_ModeloDelDiseno(FEATURE_NAMES))
    assert all(r.passed for r in signo), "el stub respeta ADR-2/ADR-4 por construcción"
    assert red_chica.passed, "el atacante tiene que rankear primero"

    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    signo_r = gate_feature_sign(_ModeloDelDiseno(ORDEN_INVERTIDO))
    red_chica_r = gate_small_graph_ranking(_ModeloDelDiseno(ORDEN_INVERTIDO))

    assert [r.name for r in signo_r] == [r.name for r in signo]
    for antes, despues in zip(signo, signo_r, strict=True):
        assert despues.passed == antes.passed, f"{antes.name}: cambió el veredicto"
        assert despues.detail == antes.detail, f"{antes.name}: cambiaron los números"

    assert red_chica_r.passed == red_chica.passed
    assert red_chica_r.detail == red_chica.detail


def test_gates_bloqueantes_con_stgcn_denso(monkeypatch: pytest.MonkeyPatch) -> None:
    """Con un STGCN permutado, que lee todas las columnas, el veredicto de los dos gates no
    cambia."""
    model = _modelo()
    signo = gate_feature_sign(model)
    red_chica = gate_small_graph_ranking(model)

    _reordenar(monkeypatch, ORDEN_INVERTIDO)
    permutado = _permutar_entrada(model, FEATURE_NAMES, ORDEN_INVERTIDO)
    signo_r = gate_feature_sign(permutado)
    red_chica_r = gate_small_graph_ranking(permutado)

    assert [(r.name, r.passed) for r in signo_r] == [(r.name, r.passed) for r in signo]
    assert red_chica_r.passed == red_chica.passed


# --- 4) El contrato en sí ---
def test_feature_idx_coincide_con_feature_names() -> None:
    assert list(FEATURE_IDX) == FEATURE_NAMES
    assert list(FEATURE_IDX.values()) == list(range(len(FEATURE_NAMES)))
    assert feature_index() == FEATURE_IDX
    assert feature_index(ORDEN_INVERTIDO)["out_flows"] == len(FEATURE_NAMES) - 1


def test_ningun_acceso_posicional_semantico_en_el_repo() -> None:
    """Barrido por AST de `x[…, <literal>]` sobre un tensor de features en `services/`,
    `models/` y `tests/`. Es por AST para no marcar los ejemplos citados en docstrings.

    `tests/test_training.py` queda exento: usa la columna 0 como trazador genérico, no como
    una feature con nombre.
    """
    import ast
    from pathlib import Path

    raiz = Path(__file__).resolve().parents[1]
    tensores = {"x", "x2", "features", "feats", "out", "col"}
    exentos = {raiz / "tests" / "test_training.py", Path(__file__).resolve()}

    def es_posicional(nodo: ast.Subscript) -> bool:
        """`<tensor>[…, <int literal>]`: índice de feature escrito a mano."""
        base = nodo.value
        nombre = base.id if isinstance(base, ast.Name) else getattr(base, "attr", "")
        if nombre not in tensores:
            return False
        if not isinstance(nodo.slice, ast.Tuple) or len(nodo.slice.elts) < 2:
            return False
        ultimo = nodo.slice.elts[-1]
        return isinstance(ultimo, ast.Constant) and isinstance(ultimo.value, int)

    ofensas: list[str] = []
    for carpeta in ("services", "models", "tests"):
        for archivo in sorted((raiz / carpeta).rglob("*.py")):
            if archivo.resolve() in exentos:
                continue
            arbol = ast.parse(archivo.read_text(encoding="utf-8"), filename=str(archivo))
            for nodo in ast.walk(arbol):
                if isinstance(nodo, ast.Subscript) and es_posicional(nodo):
                    ofensas.append(
                        f"{archivo.relative_to(raiz)}:{nodo.lineno}: "
                        f"{ast.unparse(nodo)}"
                    )

    assert not ofensas, (
        "acceso posicional a features (usá feature_index/FEATURE_IDX):\n"
        + "\n".join(ofensas)
    )


# --- 5) Toda feature declara su política de escalado ---
#: Feature huérfana de los tests de abajo. Imita una máscara de disponibilidad de pilar
#: (ADR-12): binaria y casi siempre constante entre los nodos de la ventana.
MASCARA = "mascara_p2"


def test_toda_feature_declara_politica_de_escalado() -> None:
    """Los dos conjuntos coinciden, y las políticas son las tres conocidas."""
    faltan = sorted(set(FEATURE_NAMES) - set(FEATURE_SCALING))
    sobran = sorted(set(FEATURE_SCALING) - set(FEATURE_NAMES))
    assert not faltan, f"features del contrato sin política de escalado: {faltan}"
    assert not sobran, f"políticas declaradas para features fuera del contrato: {sobran}"
    assert set(FEATURE_SCALING.values()) <= {"count", "log", "bounded"}


def test_feature_sin_politica_rompe_al_construir_la_ventana(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """El esquema incompleto rompe al construir la ventana, no durante el entrenamiento."""
    esquema = [*FEATURE_NAMES, MASCARA]
    _reordenar(monkeypatch, esquema)
    with pytest.raises(KeyError, match=MASCARA):
        _ventana(esquema)


def test_normalize_features_no_asume_count() -> None:
    """El borde del modelo tampoco inventa una política.

    El tensor lleva la columna de más a propósito: si no, saltaría antes el desajuste de
    largo.
    """
    esquema = [*FEATURE_NAMES, MASCARA]
    x = torch.rand((2, 4, len(esquema)))
    with pytest.raises(KeyError, match=MASCARA):
        normalize_features(x, esquema)


def test_el_default_habria_colapsado_la_mascara(monkeypatch: pytest.MonkeyPatch) -> None:
    """Por qué no hay política por defecto: una máscara constante entre nodos llega intacta
    como `bounded` y sale exactamente 0 como `count`, y el ADR-12 queda apagado sin error."""
    esquema = [*FEATURE_NAMES, MASCARA]
    k = len(esquema) - 1
    x = torch.rand((2, 5, len(esquema)))
    x[:, :, k] = 1.0

    monkeypatch.setitem(loader_mod.FEATURE_SCALING, MASCARA, "bounded")
    intacta = normalize_features(x, esquema)
    assert torch.allclose(intacta[:, :, k], x[:, :, k]), "una máscara `bounded` no se toca"

    monkeypatch.setitem(loader_mod.FEATURE_SCALING, MASCARA, "count")
    colapsada = normalize_features(x, esquema)
    assert float(colapsada[:, :, k].abs().max()) == 0.0, (
        "el z-score de una columna constante es 0: así desaparecía la máscara"
    )


# --- 6) El esquema describe el tensor exactamente ---
#: Los dos largos que se cruzan en los tests de abajo.
ANCHO = len(FEATURE_NAMES)


def test_esquema_mas_corto_que_el_tensor_levanta() -> None:
    """Las columnas sobrantes llegarían crudas a un modelo de z-scores: no fallaría,
    puntuaría mal."""
    x = torch.rand((2, 4, ANCHO + 1))
    with pytest.raises(ValueError) as exc:
        normalize_features(x, FEATURE_NAMES)

    mensaje = str(exc.value)
    assert str(ANCHO) in mensaje and str(ANCHO + 1) in mensaje, (
        f"el mensaje tiene que nombrar los dos largos: {mensaje}"
    )


def test_esquema_mas_largo_que_el_tensor_levanta() -> None:
    """Le pasa a un consumidor que arma tensores más angostos que el esquema declarado."""
    esquema = [*FEATURE_NAMES, MASCARA]
    x = torch.rand((2, 4, ANCHO))
    with pytest.raises(ValueError) as exc:
        normalize_features(x, esquema)

    mensaje = str(exc.value)
    assert str(ANCHO) in mensaje and str(len(esquema)) in mensaje


def test_el_desajuste_levanta_tambien_con_tensor_vacio() -> None:
    """La validación va antes del corte por `numel() == 0`: un esquema desalineado es un
    error de contrato también con 0 nodos."""
    with pytest.raises(ValueError):
        normalize_features(torch.zeros((0, 0, ANCHO + 1)), FEATURE_NAMES)

    # el alineado sigue pasando: la guarda distingue vacío de desalineado
    vacio = torch.zeros((0, 0, ANCHO))
    assert normalize_features(vacio, FEATURE_NAMES).shape == vacio.shape


def test_esquema_vacio_levanta_y_no_cae_al_default() -> None:
    """Una lista vacía es un esquema declarado (y roto), no una ausencia: no cae al contrato
    global."""
    x = torch.rand((2, 4, ANCHO))
    with pytest.raises(ValueError) as exc:
        normalize_features(x, [])

    mensaje = str(exc.value)
    assert "0 nombres" in mensaje, (
        f"el mensaje tiene que decir que llegaron 0 nombres: {mensaje}"
    )


def test_prepare_input_propaga_el_desajuste() -> None:
    """`score_window` y `explain_alert` pasan `window.feature_names` a `prepare_input`: el
    desajuste aparece ahí, y no como un error de forma del `Conv1d`."""
    modelo = _ModeloDelDiseno(FEATURE_NAMES)  # input_norm = "window_zscore_v2"
    with pytest.raises(ValueError, match="desajuste de esquema"):
        prepare_input(torch.rand((2, 4, ANCHO + 1)), modelo, FEATURE_NAMES)


def test_el_esquema_alineado_no_se_ve_afectado() -> None:
    """El caso correcto sigue normalizando."""
    x, _ = synthetic_window()
    out = normalize_features(x, FEATURE_NAMES)

    assert out.shape == x.shape
    k = FEATURE_IDX["out_flows"]
    assert not torch.allclose(out[:, :, k], x[:, :, k]), (
        "una columna 'count' tiene que salir normalizada, no intacta"
    )
