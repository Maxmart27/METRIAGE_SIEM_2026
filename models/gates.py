"""Gates de sanidad que corren antes de promover un checkpoint del STGCN.

Un F1 alto no alcanza: un modelo puede aprender una feature con el signo invertido sin que
la métrica agregada lo muestre. En modo `default` bloquean nueve resultados: el signo de
cuatro features, el ranking en red chica, la visibilidad parcial y el ranking en los otros
tres pilares. El esquema de features se evalúa antes y corta si el checkpoint no se puede
servir. Los demás informan, y bloquean con `strict`, que sólo ofrece el entrenamiento.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover

    from models.stgcn import STGCN

log = get_logger("models.gates")


@dataclass
class GateResult:
    """Resultado de un gate. Con `blocking=False` sólo informa."""

    name: str
    passed: bool
    blocking: bool
    detail: str

    @property
    def blocks(self) -> bool:
        return self.blocking and not self.passed

    def render(self) -> str:
        icono = "OK  " if self.passed else ("FALLA" if self.blocking else "aviso")
        return f"[{icono}] {self.name}: {self.detail}"


# Ventanas sintéticas (deterministas). Escriben todas las columnas del esquema por nombre:
# una columna sin escribir dejaría al gate midiendo un valor que nadie eligió.
def _stack(plan: dict, names: list[str], fixture: str):
    """Apila el plan `{nombre: (T,N)}` en `(T,N,F)` siguiendo el orden de `names`.

    `names` puede ser un subconjunto del esquema vigente; el plan tiene que cubrirlo.

    Raises:
        KeyError: nombra las columnas sin escribir y las entradas que no son columnas.
    """
    import torch
    from services.inference.loader import FEATURE_NAMES

    faltan = [n for n in names if n not in plan]
    ajenas = [n for n in plan if n not in FEATURE_NAMES]
    if faltan or ajenas:
        raise KeyError(
            f"la fixture {fixture!r} (models/gates.py) no describe el esquema de "
            f"features: columnas sin escribir={faltan} · entradas del plan que no "
            f"son columnas de FEATURE_NAMES={ajenas}. Una columna sin escribir "
            "deja al gate midiendo un valor que nadie eligió — con el esquema "
            "multipilar, ruido uniforme donde van las máscaras del ADR-12."
        )
    return torch.stack([plan[n] for n in names], dim=-1)


def _estructurales(plan: dict, adj, shape) -> None:
    """Escribe `degree`, `local_clustering` y `k_core` desde la adyacencia de la fixture.

    Usa las funciones del loader, para que la ventana sintética no diverja de la viva.
    """
    import torch
    from services.inference.loader import core_numbers, local_clustering, neighbor_sets

    n_buckets, n_nodes = shape
    ij = (adj > 0).nonzero(as_tuple=False)
    vecinos = neighbor_sets(ij[:, 0].tolist(), ij[:, 1].tolist(), n_nodes)

    def difundir(valores) -> torch.Tensor:
        return torch.tensor(valores, dtype=torch.float32).expand(n_buckets, n_nodes).clone()

    plan["degree"] = adj.sum(dim=1).expand(n_buckets, n_nodes).clone()
    plan["local_clustering"] = difundir(local_clustering(vecinos))
    plan["k_core"] = difundir([float(k) for k in core_numbers(vecinos)])


def _visibilidad(plan: dict, disponibles, shape) -> None:
    """Deja el plan en el régimen «sólo estos pilares tienen sensor» (ADR-12).

    Apaga el bloque y la máscara de los pilares ausentes, y recalcula las columnas de
    `comunes` que se derivan de los bloques (`out_flows`, `novel_edges`, `total_events`): sin
    el sensor, esos eventos tampoco se cuentan. Las demás no tienen desglose por pilar y
    quedan intactas.
    """
    import torch
    from services.common.graph import PILLARS
    from services.inference.loader import (
        PILLAR_BLOCKS,
        PILLAR_EVENTS,
        PILLAR_MASKS,
        PILLAR_NOVELTY,
    )

    ceros = torch.zeros(shape)
    for pilar in PILLARS:
        visible = pilar in disponibles
        if not visible:
            for columna in PILLAR_BLOCKS[pilar]:
                plan[columna] = ceros.clone()
        plan[PILLAR_MASKS[pilar]] = torch.full(shape, 1.0 if visible else 0.0)

    plan["out_flows"] = sum(
        (plan[PILLAR_EVENTS[p]] for p in PILLARS), start=torch.zeros(shape)
    )
    plan["novel_edges"] = sum(
        (plan[PILLAR_NOVELTY[p]] for p in PILLARS), start=torch.zeros(shape)
    )
    plan["total_events"] = plan["out_flows"] + plan["in_flows"]


def synthetic_window(
    n_nodes: int = 8,
    n_buckets: int = 5,
    seed: int = 7,
    pillars=None,
    feature_names: list[str] | None = None,
):
    """Ventana sintética `(X (T,N,F), A (N,N))` con actividad moderada y sin novedad.

    La adyacencia es un anillo con cuerdas, para que el `GraphConv` propague algo.

    Args:
        pillars: pilares con sensor. `None` = los cuatro.
        feature_names: esquema de las columnas a emitir. `None` = el vigente.
    """
    import torch
    from services.common.graph import PILLARS
    from services.inference.loader import FEATURE_NAMES

    g = torch.Generator().manual_seed(seed)
    names = list(feature_names) if feature_names is not None else list(FEATURE_NAMES)
    disponibles = tuple(PILLARS) if pillars is None else tuple(pillars)
    shape = (n_buckets, n_nodes)

    def cuenta(lo: int, hi: int):
        return torch.randint(lo, hi, shape, generator=g).float()

    def escala(factor: float):
        return torch.rand(shape, generator=g) * factor

    adj = torch.zeros((n_nodes, n_nodes))
    for i in range(n_nodes):
        j = (i + 1) % n_nodes
        adj[i, j] = adj[j, i] = 1.0
        k = (i + 3) % n_nodes
        adj[i, k] = adj[k, i] = 1.0

    plan: dict = {}
    # bloques por pilar: conteos, distintos y novedad
    plan["p1_auth_events"] = cuenta(0, 5)
    plan["p1_auth_targets"] = torch.minimum(plan["p1_auth_events"], cuenta(0, 4))
    plan["p1_failed_logins"] = torch.minimum(plan["p1_auth_events"], cuenta(0, 3))
    plan["p2_exec_events"] = cuenta(0, 7)
    plan["p2_distinct_binaries"] = torch.minimum(plan["p2_exec_events"], cuenta(1, 5))
    plan["p3_flow_events"] = cuenta(0, 21)
    plan["p3_distinct_ports"] = cuenta(1, 6)
    plan["p4_req_events"] = cuenta(0, 9)
    plan["p4_distinct_objects"] = torch.minimum(plan["p4_req_events"], cuenta(1, 6))
    plan["p4_payload_log"] = escala(8.0)
    # sin novedad estructural en ningún pilar
    for columna in ("p1_novel_auth", "p2_novel_binaries", "p3_novel_peers",
                    "p4_novel_objects"):
        plan[columna] = torch.zeros(shape)

    # comunes
    plan["in_flows"] = escala(20.0)
    plan["out_bytes_log"] = escala(12.0)
    plan["in_bytes_log"] = escala(12.0)
    plan["distinct_peers"] = cuenta(1, 6)
    # `degree`, `local_clustering` y `k_core` salen de la adyacencia de arriba
    _estructurales(plan, adj, shape)
    # A media escala: deja margen para perturbar hacia arriba sin salirse de [0,1].
    plan["validated_frac"] = torch.full(shape, 0.5)

    # `out_flows`, `novel_edges`, `total_events` y las cuatro máscaras salen de acá
    _visibilidad(plan, disponibles, shape)
    return _stack(plan, names, "synthetic_window"), adj


def lateral_movement_window(
    n_nodes: int = 14,
    n_buckets: int = 5,
    seed: int = 11,
    n_victims: int = 9,
    pillars=None,
    feature_names: list[str] | None = None,
    pillar: str = "network",
):
    """Red chica con un movimiento lateral sigiloso (determinista).

    El atacante (nodo 0) barre `n_victims` pares casi sin mover volumen: lo delatan la
    novedad estructural (ADR-2), el abanico de pares y la falta de validación (ADR-4). El
    señuelo (último nodo) es el más ruidoso y está todo validado, para que no alcance con
    aprender «volumen = riesgo». Cada víctima es extremo de una sola arista novedosa.

    Los demás pilares llevan actividad benigna y ninguna de sus columnas alcanza para señalar
    al atacante.

    Args:
        pillars: pilares con sensor. `None` = los cuatro.
        feature_names: esquema de las columnas a emitir. `None` = el vigente.
        pillar: pilar en cuyas columnas de novedad y de conteo se escribe el movimiento. La
            adyacencia no lleva tipos de arista en ningún caso.

    Returns:
        `(features (T,N,F), adjacency (N,N), attacker_idx)`.
    """
    import torch
    from services.common.graph import PILLARS
    from services.inference.loader import FEATURE_NAMES, PILLAR_EVENTS, PILLAR_NOVELTY

    if pillar not in PILLARS:
        raise ValueError(f"pilar desconocido {pillar!r}; los válidos son {PILLARS}")
    g = torch.Generator().manual_seed(seed)
    names = list(feature_names) if feature_names is not None else list(FEATURE_NAMES)
    disponibles = tuple(PILLARS) if pillars is None else tuple(pillars)
    shape = (n_buckets, n_nodes)
    attacker = 0
    decoy = n_nodes - 1
    victims = [attacker + 1 + i for i in range(n_victims)]

    def ruido(factor: float, base: float):
        return torch.rand(shape, generator=g) * factor + base

    # Ocupación benigna fuera del pilar de red; el señuelo es el más ocupado. El `+2` deja al
    # atacante en la franja media: en un extremo, una sola columna de P1/P2/P4 alcanzaría para
    # rankearlo primero y el gate de red chica perdería exigencia.
    ocupacion = ((torch.arange(n_nodes, dtype=torch.float32) + 2.0) % 4.0)
    ocupacion[decoy] = 6.0
    ocupacion = ocupacion.expand(n_buckets, n_nodes).clone()

    plan: dict = {}
    # P1 / P2 / P4: actividad benigna, sin novedad
    plan["p1_auth_events"] = ocupacion + 1.0
    plan["p1_auth_targets"] = ocupacion
    plan["p1_failed_logins"] = (ocupacion - 2.0).clamp(min=0.0)
    plan["p2_exec_events"] = ocupacion * 2.0 + 1.0
    plan["p2_distinct_binaries"] = ocupacion + 1.0
    plan["p4_req_events"] = ocupacion * 3.0
    plan["p4_distinct_objects"] = torch.minimum(plan["p4_req_events"], ocupacion + 1.0)
    plan["p4_payload_log"] = ocupacion
    for columna in ("p1_novel_auth", "p2_novel_binaries", "p4_novel_objects"):
        plan[columna] = torch.zeros(shape)

    # P3: actividad de red benigna. El orden de los sorteos fija el tensor resultante.
    plan["p3_flow_events"] = ruido(6.0, 2.0)
    plan["p3_distinct_ports"] = torch.randint(1, 4, shape, generator=g).float()
    plan["p3_novel_peers"] = torch.zeros(shape)

    # El pilar donde ocurre el movimiento: volumen casi normal y mucha novedad.
    eventos, novedad = PILLAR_EVENTS[pillar], PILLAR_NOVELTY[pillar]
    plan[eventos][:, attacker] += n_victims * 0.4               # sondas suaves
    plan[novedad][:, attacker] = float(n_victims)               # aristas novedosas (ADR-2)
    for v in victims:
        plan[novedad][:, v] = 1.0                               # extremo de una novedosa
    # señuelo: el más ruidoso de la red en ese pilar, sin ninguna novedosa
    plan[eventos][:, decoy] = 20.0

    # comunes
    plan["in_flows"] = ruido(6.0, 2.0)
    plan["out_bytes_log"] = ruido(3.0, 7.0)
    plan["in_bytes_log"] = ruido(3.0, 7.0)
    plan["distinct_peers"] = torch.randint(1, 4, shape, generator=g).float()
    plan["validated_frac"] = torch.ones(shape)                 # topología validada
    plan["distinct_peers"][:, attacker] = float(n_victims + 1)  # abanico de pares
    plan["validated_frac"][:, attacker] = 1.0 / (n_victims + 1)  # casi nada validado
    for v in victims:
        plan["in_flows"][:, v] += 0.5                          # reciben sondas suaves
        plan["validated_frac"][:, v] = 0.75
    plan["in_flows"][:, decoy] = 20.0
    plan["out_bytes_log"][:, decoy] = 11.0
    plan["in_bytes_log"][:, decoy] = 11.0
    plan["distinct_peers"][:, decoy] = 6.0
    plan["validated_frac"][:, decoy] = 1.0

    # Adyacencia: anillo validado más la estrella del atacante a sus víctimas.
    adj = torch.zeros((n_nodes, n_nodes))
    for i in range(n_nodes):
        j = (i + 1) % n_nodes
        adj[i, j] = adj[j, i] = 1.0
    for v in victims:
        adj[attacker, v] = adj[v, attacker] = 1.0
    # El atacante es el de mayor grado y sus víctimas apenas se conectan entre sí: es el rol
    # estructural de un barrido.
    _estructurales(plan, adj, shape)

    # `out_flows`, `novel_edges`, `total_events` y las cuatro máscaras salen de acá
    _visibilidad(plan, disponibles, shape)
    return _stack(plan, names, "lateral_movement_window"), adj, attacker


# Gate bloqueante: signo de las features del diseño
# Por debajo de este |Δ logit| el modelo se considera insensible a la feature.
_MIN_SENSIBILIDAD = 1e-3


def _scores(
    model: STGCN, x, adj, logits: bool = False, feature_names: list[str] | None = None
):
    """Salida del modelo sobre una ventana: scores, o logits si `logits=True`.

    El análisis de signo y de ranking usa logits porque la sigmoide satura. `feature_names`
    es el esquema de las columnas de `x`; `None` = el vigente.
    """
    import torch

    from models.stgcn import prepare_adjacency, prepare_input

    with torch.no_grad():
        out = model(
            prepare_input(x, model, feature_names), prepare_adjacency(model, adj)
        )
    return out if logits else torch.sigmoid(out)


def feature_direction(
    model: STGCN, x, adj, feature: str, delta: float, subset_frac: float = 0.5,
    feature_names: list[str] | None = None,
) -> float:
    """Cuánto se mueve el logit de los nodos perturbados al subir `feature`.

    Perturba sólo un subconjunto: con z-score por ventana, sumar una constante a todos los
    nodos se cancela. Las features `bounded` se recortan a [0,1] para no medir extrapolación.

    Returns:
        `Δ(perturbados) − Δ(control)` en logits: positivo si la feature aumenta el riesgo,
        ≈ 0 si el modelo la ignora, NaN si no está en el esquema.
    """
    import torch
    from services.inference.loader import FEATURE_NAMES, FEATURE_SCALING

    # Dos esquemas distintos: el del modelo dice si la feature está en su contrato; el de la
    # ventana, en qué columna de `x` vive.
    declared = getattr(model, "feature_names", None)
    if declared is not None and feature not in declared:
        return float("nan")
    # `is None` y no `or`: una lista vacía es un esquema roto, no una ausencia.
    names = feature_names if feature_names is not None else FEATURE_NAMES
    if feature not in names:
        return float("nan")
    k = names.index(feature)

    n = x.shape[1]
    n_pert = max(1, int(n * subset_frac))
    idx = torch.arange(n)
    pert, ctrl = idx[:n_pert], idx[n_pert:]

    base = _scores(model, x, adj, logits=True, feature_names=names)
    x2 = x.clone()
    perturbado = x2[:, pert, k] + delta
    if FEATURE_SCALING.get(feature) == "bounded":
        perturbado = perturbado.clamp(0.0, 1.0)
    x2[:, pert, k] = perturbado
    after = _scores(model, x2, adj, logits=True, feature_names=names)

    d_pert = float((after[pert] - base[pert]).mean())
    d_ctrl = float((after[ctrl] - base[ctrl]).mean()) if len(ctrl) else 0.0
    return d_pert - d_ctrl


def gate_schema(model: STGCN, blocking: bool = True) -> GateResult | None:
    """`None` si el modelo se puede servir con el esquema vigente; si no, el fallo (ADR-12).

    Devuelve un resultado en vez de propagar el `ValueError`, para que la promoción informe
    por qué se bloquea.
    """
    from models.stgcn import assert_feature_schema

    try:
        assert_feature_schema(model)
    except ValueError as exc:
        # una sola línea en el informe; el detalle completo va al log
        log.warning("%s", exc)
        declarado = getattr(model, "feature_names", None) or []
        esquema = getattr(model, "feature_schema", None) or {}
        from services.inference.loader import FEATURE_NAMES

        return GateResult(
            "esquema", False, blocking,
            f"el checkpoint declara el esquema {esquema.get('version', 'sin declarar')!r} "
            f"({len(declarado)} features) y el vigente es "
            f"{len(FEATURE_NAMES)} ({', '.join(FEATURE_NAMES[:3])}…): no se puede "
            f"servir ni promover (ADR-12). Reentrenalo con el esquema vigente.",
        )
    return None


def gate_feature_sign(
    model: STGCN, samples: list[Any] | None = None, blocking: bool = True,
) -> list[GateResult]:
    """El modelo tiene que respetar el sentido de las features del diseño.

    - `novel_edges` ↑ sube el score: conexión nunca vista (ADR-2).
    - `validated_frac` ↑ lo baja: validado por un humano (ADR-4).
    - `p1_failed_logins` ↑ lo sube: autenticaciones fallidas.
    - `p2_novel_binaries` ↑ lo sube: el ADR-2 aplicado al pilar de host.

    Ser insensible a la feature también falla. Se promedia sobre una ventana sintética y, si
    se pasan `samples`, hasta cinco muestras reales de validación.
    """
    fallo_esquema = gate_schema(model, blocking)
    if fallo_esquema is not None:
        # el veredicto es el del esquema, una vez y no por feature
        return [fallo_esquema]

    windows = [synthetic_window()]
    for s in (samples or [])[:5]:
        if s.features.shape[1] >= 2:  # hacen falta ≥2 nodos para tener control
            windows.append((s.features, s.adjacency))

    plan: list[tuple[str, float, float]] = [
        ("novel_edges", 4.0, +1.0),
        # +0.5 desde la base 0.5 de `synthetic_window` llega justo al tope del dominio
        ("validated_frac", 0.5, -1.0),
        ("p1_failed_logins", 4.0, +1.0),
        ("p2_novel_binaries", 4.0, +1.0),
    ]

    results: list[GateResult] = []
    for feature, delta, esperado in plan:
        deltas = [feature_direction(model, x, a, feature, delta) for x, a in windows]
        deltas = [d for d in deltas if not math.isnan(d)]
        if not deltas:
            results.append(
                GateResult(
                    f"signo:{feature}", False, blocking,
                    "no se pudo evaluar (feature ausente del contrato del modelo)",
                )
            )
            continue
        medio = sum(deltas) / len(deltas)
        sentido = "subir" if esperado > 0 else "bajar"

        if abs(medio) < _MIN_SENSIBILIDAD:
            # suele significar que la feature fue constante en el entrenamiento
            results.append(
                GateResult(
                    f"signo:{feature}", False, blocking,
                    f"debe {sentido} el riesgo, pero el modelo es INSENSIBLE a la feature "
                    f"(Δ logit medio {medio:+.5f} < {_MIN_SENSIBILIDAD}). "
                    f"Suele indicar que fue constante durante el entrenamiento "
                    f"(¿fuga de backbone?)",
                )
            )
            continue

        ok = (medio * esperado) > 0
        obtenido = "sube" if medio > 0 else "baja"
        results.append(
            GateResult(
                f"signo:{feature}", ok, blocking,
                f"debe {sentido} el riesgo; el modelo lo {obtenido} "
                f"(Δ logit medio {medio:+.4f} sobre {len(deltas)} ventana(s))",
            )
        )
    return results


# Gate bloqueante: ranking en red chica
def gate_small_graph_ranking(model: STGCN, blocking: bool = True) -> GateResult:
    """Un movimiento lateral en una red chica debe rankear primero.

    El modelo se entrena con redes de cientos de hosts y se sirve en redes de decenas de
    activos. Sobre `lateral_movement_window` (14 nodos), el atacante debe tener el logit
    máximo, por encima de sus víctimas y del señuelo. Un empate no aprueba.
    """
    import torch

    fallo_esquema = gate_schema(model, blocking)
    if fallo_esquema is not None:
        return fallo_esquema

    x, adj, attacker = lateral_movement_window()
    logits = _scores(model, x, adj, logits=True)
    orden = torch.argsort(logits, descending=True)
    rank = int((orden == attacker).nonzero()[0, 0]) + 1
    margen = float(logits[attacker] - torch.max(
        torch.cat([logits[:attacker], logits[attacker + 1:]])
    ))
    score = float(torch.sigmoid(logits[attacker]))
    ok = rank == 1 and margen > 0.0
    detalle = (
        f"atacante sintético en puesto {rank}/{len(logits)} "
        f"(margen de logit {margen:+.3f}, score {score:.3f})"
    )
    if not ok:
        detalle += (
            f" — el nodo con más riesgo es el índice {int(orden[0])}; un modelo "
            "que no señala el movimiento lateral en una red chica no sirve en "
            "un entorno empresarial real"
        )
    return GateResult("red_chica", ok, blocking, detalle)


# Gate bloqueante: visibilidad parcial por pilar (ADR-12)
def gate_pillar_dropout(
    model: STGCN, pillar: str = "network", blocking: bool = True
) -> GateResult:
    """Con un solo pilar disponible (por defecto, red), el atacante sigue rankeando primero.

    Un despliegue rara vez tiene los cuatro sensores, y el F1 agregado no muestra si el modelo
    depende de todos. Verifica lo que enseña el `pillar dropout` del entrenamiento.

    Exige margen estrictamente positivo: con los logits empatados, `argsort` puede devolver
    el índice 0, que es el del atacante.
    """
    import torch

    fallo_esquema = gate_schema(model, blocking)
    if fallo_esquema is not None:
        return fallo_esquema

    x, adj, attacker = lateral_movement_window(pillars=(pillar,))
    logits = _scores(model, x, adj, logits=True)
    orden = torch.argsort(logits, descending=True)
    rank = int((orden == attacker).nonzero()[0, 0]) + 1
    margen = float(logits[attacker] - torch.max(
        torch.cat([logits[:attacker], logits[attacker + 1:]])
    ))
    ok = rank == 1 and margen > 0.0
    detalle = (
        f"con sólo el pilar '{pillar}' disponible, el atacante sintético queda "
        f"en puesto {rank}/{len(logits)} (margen de logit {margen:+.3f})"
    )
    if not ok:
        detalle += (
            f" — el nodo con más riesgo es el índice {int(orden[0])}. El modelo "
            "depende de bloques de features que el despliegue no tiene: con la "
            "máscara del ADR-12 en 0 las columnas del pilar valen 0 *porque no "
            "se ven*, y ahí es donde corre la demo"
        )
    return GateResult("pilar_dropout", ok, blocking, detalle)


# Gate bloqueante: el mismo movimiento en las otras clases de evidencia
def gate_pillar_ranking(model: STGCN, pillar: str, blocking: bool = True) -> GateResult:
    """El mismo movimiento con la novedad en otro pilar también rankea primero.

    Detecta al modelo que aprendió la novedad sólo en algunos pilares. Cambia las columnas de
    features; la adyacencia es la misma y no lleva la clase de arista del pilar. Exige puesto
    1 y margen positivo, igual que `gate_pillar_dropout`.
    """
    import torch

    fallo_esquema = gate_schema(model, blocking)
    if fallo_esquema is not None:
        return fallo_esquema

    x, adj, attacker = lateral_movement_window(pillar=pillar)
    logits = _scores(model, x, adj, logits=True)
    orden = torch.argsort(logits, descending=True)
    rank = int((orden == attacker).nonzero()[0, 0]) + 1
    margen = float(logits[attacker] - torch.max(
        torch.cat([logits[:attacker], logits[attacker + 1:]])
    ))
    ok = rank == 1 and margen > 0.0
    detalle = (
        f"con la novedad en el pilar {pillar!r}, el atacante sintético queda en "
        f"puesto {rank}/{len(logits)} (margen de logit {margen:+.3f})"
    )
    if not ok:
        detalle += (
            f" — el nodo con más riesgo es el índice {int(orden[0])}. El modelo aprendió "
            "la novedad estructural sólo en algunos pilares: sobre la ventana "
            "multipilar de la demo rankea por debajo del baseline de cold-start"
        )
    return GateResult(f"ranking:{pillar}", ok, blocking, detalle)


# Gates informativos
def gate_permutacion(
    model: STGCN, blocking: bool = False, tol: float = 1e-4
) -> GateResult:
    """Permutar los nodos tiene que permutar los scores, y nada más (ADR-13).

    La equivariancia es una propiedad de la arquitectura: ningún parámetro se indexa por
    posición. El gate avisa si un cambio futuro (atención, embedding posicional) la rompe,
    algo que las métricas no mostrarían.

    `tol` es absoluta sobre logits y cubre la diferencia de coma flotante por reordenar las
    sumas.
    """
    import torch

    fallo_esquema = gate_schema(model, blocking)
    if fallo_esquema is not None:
        return fallo_esquema

    x, adj, _ = lateral_movement_window()
    g = torch.Generator().manual_seed(29)
    perm = torch.randperm(x.size(1), generator=g)

    base = _scores(model, x, adj, logits=True)
    permutado = _scores(model, x[:, perm, :], adj[perm][:, perm], logits=True)
    delta = float((permutado - base[perm]).abs().max())

    ok = delta <= tol
    detalle = (
        f"permutar {x.size(1)} nodos mueve los logits en {delta:.2e} "
        f"(tolerancia {tol:.0e})"
    )
    if not ok:
        detalle += (
            " — el modelo depende de la POSICIÓN del nodo, no de sus features. "
            "Un modelo así memoriza la topología del entrenamiento y no "
            "transfiere a otra red (ADR-13)"
        )
    return GateResult("permutacion", ok, blocking, detalle)



def gate_validation_health(
    metrics: dict[str, float], n_val: int, n_pos: int, n_neg: int,
    min_f1: float = 0.5, blocking: bool = False,
) -> GateResult:
    """La validación tiene que poder refutar al modelo.

    Falla si está vacía, si le falta una de las dos clases, si una métrica es indefinida o si
    el F1 no llega a `min_f1`.
    """
    problemas = []
    if n_val == 0:
        problemas.append("sin ventanas de validación")
    if n_pos == 0:
        problemas.append("sin nodos positivos en validación")
    if n_neg == 0:
        problemas.append("sin nodos negativos en validación")
    for k in ("roc_auc", "pr_auc"):
        v = metrics.get(k)
        if v is None or (isinstance(v, float) and not math.isfinite(v)):
            problemas.append(f"{k} indefinida")
    f1 = float(metrics.get("f1", 0.0) or 0.0)
    if f1 < min_f1:
        problemas.append(f"F1 {f1:.3f} < mínimo {min_f1:.3f}")

    if problemas:
        return GateResult("validacion", False, blocking, "; ".join(problemas))
    return GateResult(
        "validacion", True, blocking,
        f"{n_val} ventanas, {n_pos} positivos / {n_neg} negativos, F1 {f1:.3f}",
    )


def gate_checkpoint_roundtrip(
    path: str, model: STGCN, blocking: bool = False
) -> GateResult:
    """El `.pt` recién escrito tiene que reproducir el modelo en memoria. Lee el archivo."""
    import torch

    from models.registry import load_checkpoint
    from models.stgcn import CONV_GCN, INPUT_NORM_NONE, served_feature_names

    try:
        recargado = load_checkpoint(path)
    except Exception as exc:  # noqa: BLE001
        return GateResult("roundtrip", False, blocking, f"no se pudo recargar: {exc}")

    # Se compara contra el esquema que declara este checkpoint, no contra el vigente: si se
    # puede servir lo decide `gate_schema`.
    esperado = served_feature_names(model)
    vuelto = served_feature_names(recargado)
    if vuelto != esperado:
        return GateResult(
            "roundtrip", False, blocking,
            f"el esquema de features no viajó: se guardaron {len(esperado)} "
            f"columnas y volvieron {len(vuelto)}",
        )
    if recargado.in_features != len(vuelto):
        return GateResult(
            "roundtrip", False, blocking,
            f"el checkpoint declara {len(vuelto)} columnas y su "
            f"in_features={recargado.in_features}: no se describe a sí mismo",
        )
    if recargado.in_features != model.in_features:
        return GateResult(
            "roundtrip", False, blocking,
            f"in_features={recargado.in_features} != el del modelo guardado "
            f"({model.in_features})",
        )
    # el mismo default en los dos lados, para que una clave ausente no dé un fallo espurio
    a_norm = getattr(model, "input_norm", INPUT_NORM_NONE)
    b_norm = getattr(recargado, "input_norm", INPUT_NORM_NONE)
    if a_norm != b_norm:
        return GateResult(
            "roundtrip", False, blocking,
            f"input_norm no viajó: se guardó {a_norm!r} y volvió {b_norm!r}",
        )
    # La agregación espacial, con el mismo criterio.
    a_conv = getattr(model, "conv", CONV_GCN)
    b_conv = getattr(recargado, "conv", CONV_GCN)
    if a_conv != b_conv:
        return GateResult(
            "roundtrip", False, blocking,
            f"conv no viajó: se guardó {a_conv!r} y volvió {b_conv!r}",
        )

    # Ventana con el esquema del propio checkpoint. Si trae una columna que este código no
    # conoce, se informa como fallo en vez de levantar.
    try:
        x, adj = synthetic_window(feature_names=vuelto)
        a = _scores(model, x, adj, feature_names=vuelto)
        b = _scores(recargado, x, adj, feature_names=vuelto)
    except (KeyError, ValueError, RuntimeError) as exc:
        return GateResult(
            "roundtrip", False, blocking,
            f"no se pudo comparar la salida con el esquema que declara el "
            f"checkpoint ({len(vuelto)} columnas): {exc}",
        )
    max_dif = float(torch.max(torch.abs(a - b)))
    ok = max_dif < 1e-5
    return GateResult(
        "roundtrip", ok, blocking,
        f"máxima diferencia de score tras recargar: {max_dif:.2e}",
    )


def gate_no_regression(
    metrics: dict[str, float], promoted_metrics: dict[str, Any] | None,
    blocking: bool = False,
) -> GateResult:
    """El F1 no puede ser menor que el del modelo promovido."""
    if not promoted_metrics:
        return GateResult("regresion", True, blocking, "no hay modelo promovido con el que comparar")
    anterior = promoted_metrics.get("f1")
    if anterior is None:
        return GateResult("regresion", True, blocking, "el modelo promovido no registró F1")
    nuevo = float(metrics.get("f1", 0.0) or 0.0)
    ok = nuevo >= float(anterior)
    return GateResult(
        "regresion", ok, blocking,
        f"F1 nuevo {nuevo:.3f} vs promovido {float(anterior):.3f}",
    )


# Orquestación
def summarize(results: list[GateResult]) -> tuple[bool, str]:
    """`(se_puede_promover, informe)`. Sólo impiden promover los gates bloqueantes."""
    lineas = [r.render() for r in results]
    bloqueantes = [r for r in results if r.blocks]
    if bloqueantes:
        lineas.append(
            "PROMOCIÓN BLOQUEADA por: " + ", ".join(r.name for r in bloqueantes)
            + " — el checkpoint queda en disco, sin promover. "
            "--force-promote lo saltea bajo tu responsabilidad."
        )
    return (not bloqueantes), "\n".join(lineas)


def run_gates(
    model: STGCN,
    checkpoint_path: str,
    metrics: dict[str, float],
    val_stats: tuple[int, int, int],
    promoted_metrics: dict[str, Any] | None = None,
    samples: list[Any] | None = None,
    mode: str = "default",
    min_f1: float = 0.5,
) -> tuple[bool, list[GateResult]]:
    """Corre todos los gates y devuelve `(se_puede_promover, resultados)`.

    `mode`: en `default` bloquean signo, red chica, visibilidad parcial y ranking por pilar;
    en `strict`, todos; `off` no corre ninguno.

    Args:
        val_stats: `(ventanas, nodos positivos, nodos negativos)` de validación.
    """
    if mode == "off":
        log.warning("gates desactivados (--gates off)")
        return True, []

    from services.common.graph import PILLARS

    estricto = mode == "strict"
    n_val, n_pos, n_neg = val_stats

    results: list[GateResult] = []
    # Si el checkpoint no se puede servir, los demás gates no agregan información.
    fallo_esquema = gate_schema(model, blocking=True)
    if fallo_esquema is not None:
        results.append(fallo_esquema)
        results.append(gate_checkpoint_roundtrip(checkpoint_path, model, blocking=estricto))
        ok, informe = summarize(results)
        for linea in informe.splitlines():
            log.warning("%s", linea)
        return ok, results

    results.extend(gate_feature_sign(model, samples, blocking=True))
    results.append(gate_small_graph_ranking(model, blocking=True))
    results.append(gate_pillar_dropout(model, blocking=True))
    # la misma pregunta que el de red chica, en las otras tres clases de evidencia
    for pilar in PILLARS:
        if pilar != "network":
            results.append(gate_pillar_ranking(model, pilar, blocking=True))
    # de acá en adelante, informativos salvo en `strict`
    results.append(gate_permutacion(model, blocking=estricto))
    results.append(
        gate_validation_health(metrics, n_val, n_pos, n_neg, min_f1, blocking=estricto)
    )
    results.append(gate_checkpoint_roundtrip(checkpoint_path, model, blocking=estricto))
    results.append(gate_no_regression(metrics, promoted_metrics, blocking=estricto))

    ok, informe = summarize(results)
    for linea in informe.splitlines():
        (log.info if ok else log.warning)("%s", linea)
    return ok, results


def main(argv: list[str] | None = None) -> int:
    """`python -m models.gates --checkpoint X.pt`: los gates de un `.pt`, sin registrarlo.

    Sale con 0 si pasa y con 2 si falla algún bloqueante.
    """
    import argparse

    import torch

    from models.registry import load_checkpoint

    p = argparse.ArgumentParser(description="Gates de promoción de un checkpoint, sin registrarlo")
    p.add_argument("--checkpoint", required=True)
    args = p.parse_args(argv)

    model = load_checkpoint(args.checkpoint)
    meta = (torch.load(args.checkpoint, map_location="cpu").get("meta") or {})
    ok, resultados = run_gates(
        model, args.checkpoint, dict(meta.get("metrics") or {}), val_stats=(0, 0, 0),
        promoted_metrics=None, samples=None,
    )
    bloqueantes = [r for r in resultados if r.blocking]
    print(f"bloqueantes: {sum(r.passed for r in bloqueantes)}/{len(bloqueantes)} · "
          f"{'PASA' if ok else 'BLOQUEADO'}")
    return 0 if ok else 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
