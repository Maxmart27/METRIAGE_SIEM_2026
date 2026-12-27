"""Arma el grafo de una ventana desde Neo4j y ClickHouse, como tensores para el STGCN.

- Adyacencia (A): `backbone ∪ actividad` entre los nodos activos de la ventana, con las
  cinco clases de arista del ADR-11. Incluye los pares que no están en el backbone: esa
  es la señal de novedad (ADR-2).
- Features (X): agregados por nodo y bucket desde `siem.events`, más las señales del
  grafo. `novel_edges` y `validated_frac` le llevan al modelo el tipo de arista (ADR-4).

`torch` se importa dentro del ensamblado para que las funciones puras se puedan usar y
testear sin él.
"""

from __future__ import annotations

from collections.abc import Container, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from services.common.config import settings
from services.common.graph import (
    ACTIVITY_REL_PATTERN,
    BACKBONE_CHANNEL,
    BACKBONE_REL_PATTERN,
    CONFIRMED_REL,
    DEFAULT_REL,
    PILLARS,
    REL_CHANNELS,
    SEED_REL,
    SEED_SOURCE_PREFIX,
    SUPER_LABEL,
    pillar_of_rel,
    rel_channel_index,
    rel_for_pillar,
)
from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    import torch
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver

log = get_logger("inference.loader")

# Esquema de features por bloque de pilar (ADR-12)
#: Esquema original de siete features. Abre `FEATURE_NAMES` en este orden y permite
#: reconocer los checkpoints que lo declaran para rechazarlos con un motivo claro.
LEGACY_FEATURE_NAMES: list[str] = [
    "out_flows",
    "in_flows",
    "out_bytes_log",
    "in_bytes_log",
    "distinct_peers",
    "novel_edges",       # aristas novedosas incidentes al nodo (ADR-2/ADR-4)
    "validated_frac",    # fracción de aristas incidentes que están en el backbone
]

#: Identificador del esquema: 29 columnas en seis bloques (comunes, uno por pilar y las
#: máscaras). Viaja en el checkpoint (`feature_schema = {version, names}`) y un `.pt` de
#: otro esquema se rechaza al servir (ADR-12).
FEATURE_SCHEMA_VERSION = "multipilar_v4"

#: Versión con la que se etiqueta a un checkpoint que declara las siete originales sin
#: declarar versión.
LEGACY_SCHEMA_VERSION = "network_v1"

# Bloques: `X = [comunes | P1 | P2 | P3 | P4 | máscara]` (ADR-12).
#
# `comunes` es cross-pilar a propósito: `out_flows` cuenta los eventos de los cuatro
# pilares y `p3_flow_events` sólo los de red. Esa redundancia evita que el `pillar
# dropout` de un pilar borre toda la evidencia del nodo. Por lo mismo, las tres
# estructurales se calculan sobre la adyacencia unión.
#
# La criticidad y el rol del activo no son features: se editan sin historial, y el
# entrenamiento leería el valor de hoy sobre ventanas del pasado (ADR-12).
_COMUNES: tuple[str, ...] = (
    *LEGACY_FEATURE_NAMES,
    "degree",            # grado en la adyacencia de la ventana (ADR-13)
    "total_events",      # eventos del nodo como origen y como destino, todos los pilares
    "local_clustering",  # coeficiente de clustering local en [0,1] (ADR-13)
    "k_core",            # número de core del nodo (ADR-13)
)

#: P1 — identidad. «Este usuario nunca se había autenticado en este host».
_P1: tuple[str, ...] = (
    "p1_auth_events",      # autenticaciones originadas por el nodo
    "p1_auth_targets",     # destinos distintos alcanzados
    "p1_failed_logins",    # de ésas, cuántas fallaron (`events.outcome`)
    "p1_novel_auth",       # aristas [:AUTENTICO_EN] novedosas incidentes
)

#: P2 — host. «Este host nunca había ejecutado este binario».
_P2: tuple[str, ...] = (
    "p2_exec_events",
    "p2_distinct_binaries",
    "p2_novel_binaries",   # aristas [:EJECUTO] novedosas incidentes
)

#: P3 — red. Las de volumen están en `comunes`; acá, sólo lo propio del pilar.
_P3: tuple[str, ...] = (
    "p3_flow_events",
    "p3_distinct_ports",
    "p3_novel_peers",      # aristas [:CONECTO] novedosas incidentes
)

#: P4 — aplicación y base de datos. «Este cliente nunca había pedido este endpoint».
_P4: tuple[str, ...] = (
    "p4_req_events",
    "p4_distinct_objects",
    "p4_payload_log",      # log1p de los bytes de petición
    "p4_novel_objects",    # aristas [:PIDIO]/[:CONSULTO] novedosas incidentes
)

#: Bloque de features de cada pilar. El `pillar dropout` (`entrenamiento/train.py`)
#: anula el bloque entero más su máscara.
PILLAR_BLOCKS: dict[str, tuple[str, ...]] = {
    "identity": _P1,
    "host": _P2,
    "network": _P3,
    "appdb": _P4,
}

#: Máscara de disponibilidad (ADR-12). Sin ella, un 0 en `p1_failed_logins` significa a
#: la vez «no hubo logins fallidos» y «no hay sensor de identidad en este nodo».
PILLAR_MASKS: dict[str, str] = {p: f"mask_{p}" for p in PILLARS}

#: Orden fijo del vector de features (contrato del modelo). Se compone de los bloques
#: para que cada columna pertenezca exactamente a uno.
FEATURE_NAMES: list[str] = [
    *_COMUNES,
    *_P1,
    *_P2,
    *_P3,
    *_P4,
    *(PILLAR_MASKS[p] for p in PILLARS),
]

#: Bloques con nombre. `comunes` y `mascara` no son de un pilar.
FEATURE_BLOCKS: dict[str, tuple[str, ...]] = {
    "comunes": _COMUNES,
    **PILLAR_BLOCKS,
    "mascara": tuple(PILLAR_MASKS[p] for p in PILLARS),
}

#: Columna de novedad estructural de cada pilar: la pregunta del ADR-2 contra cuatro
#: clases de evidencia. La suma de las cuatro es `novel_edges`.
PILLAR_NOVELTY: dict[str, str] = {
    "identity": "p1_novel_auth",
    "host": "p2_novel_binaries",
    "network": "p3_novel_peers",
    "appdb": "p4_novel_objects",
}

#: Columna de conteo de eventos de cada pilar.
PILLAR_EVENTS: dict[str, str] = {
    "identity": "p1_auth_events",
    "host": "p2_exec_events",
    "network": "p3_flow_events",
    "appdb": "p4_req_events",
}

#: `(columna del tensor, clave de la celda de agregados, ¿log1p?)`.
_CELL_SPEC: tuple[tuple[str, str, bool], ...] = (
    ("out_flows", "out_flows", False),
    ("in_flows", "in_flows", False),
    ("out_bytes_log", "out_bytes", True),
    ("in_bytes_log", "in_bytes", True),
    ("distinct_peers", "distinct_peers", False),
    ("p1_auth_events", "p1_auth_events", False),
    ("p1_auth_targets", "p1_auth_targets", False),
    ("p1_failed_logins", "p1_failed_logins", False),
    ("p2_exec_events", "p2_exec_events", False),
    ("p2_distinct_binaries", "p2_distinct_binaries", False),
    ("p3_flow_events", "p3_flow_events", False),
    ("p3_distinct_ports", "p3_distinct_ports", False),
    ("p4_req_events", "p4_req_events", False),
    ("p4_distinct_objects", "p4_distinct_objects", False),
    ("p4_payload_log", "p4_payload_bytes", True),
)

#: Señales de ventana (no de bucket): se difunden sobre los T buckets.
_WINDOW_FEATURES: tuple[str, ...] = (
    "novel_edges",
    "validated_frac",
    "degree",
    "total_events",
    "local_clustering",
    "k_core",
)


def assert_every_feature_written() -> None:
    """Verifica que cada columna de `FEATURE_NAMES` tenga exactamente un productor.

    Sin esta guarda, una columna que nadie escribe queda en 0 constante: el modelo la
    lee como «no pasó» y nada falla.
    """
    productores: dict[str, list[str]] = {}
    for fuente, nombres in (
        ("clickhouse", [c for c, _, _ in _CELL_SPEC]),
        ("ventana", list(_WINDOW_FEATURES)),
        ("novedad-por-pilar", list(PILLAR_NOVELTY.values())),
        ("mascara", list(PILLAR_MASKS.values())),
    ):
        for n in nombres:
            productores.setdefault(n, []).append(fuente)

    sin_productor = [n for n in FEATURE_NAMES if n not in productores]
    duplicadas = {n: f for n, f in productores.items() if len(f) > 1}
    ajenas = [n for n in productores if n not in FEATURE_NAMES]
    if sin_productor or duplicadas or ajenas:
        raise KeyError(
            "el esquema de features y sus productores no coinciden "
            "(services/inference/loader.py): "
            f"sin productor={sin_productor} · escritas dos veces={duplicadas} · "
            f"productores de columnas que no están en FEATURE_NAMES={ajenas}"
        )


assert_every_feature_written()

# Política de escalado por feature, que consume `models.stgcn.normalize_features`. El
# tensor de este módulo es crudo; la normalización se aplica en el borde del modelo.
#   "count"   → conteo sin acotar: relativo a la media, log1p y z-score entre nodos
#   "log"     → ya viene en log1p: sólo z-score entre nodos
#   "bounded" → ya está en [0,1]: no se toca (el z-score anula una columna constante)
#: Features que salen de este módulo ya en `log1p` (bytes: colas de varios órdenes de
#: magnitud).
_LOG_FEATURES: frozenset[str] = frozenset(
    {"out_bytes_log", "in_bytes_log", "p4_payload_log"}
)

#: Features ya en [0,1]. `k_core` no está: es un entero sin cota y se escala como `degree`.
_BOUNDED_FEATURES: frozenset[str] = frozenset(
    {"validated_frac", "local_clustering", *PILLAR_MASKS.values()}
)

#: Se deriva de `FEATURE_NAMES`: toda feature que no sea excepción se escala como `count`.
FEATURE_SCALING: dict[str, str] = {
    n: ("log" if n in _LOG_FEATURES else "bounded" if n in _BOUNDED_FEATURES else "count")
    for n in FEATURE_NAMES
}


def feature_index(names: list[str] | None = None) -> dict[str, int]:
    """Mapa `nombre de feature → columna` del tensor `(T, N, F)`.

    Nunca indexar `features` por posición literal: con otro esquema apunta a otra columna
    y no falla.

    Args:
        names: esquema a resolver. Quien tiene un `WindowGraph` pasa
            `window.feature_names`; sin argumento, el contrato vigente.
    """
    return {n: i for i, n in enumerate(names if names is not None else FEATURE_NAMES)}


#: Índices del contrato vigente.
FEATURE_IDX: dict[str, int] = feature_index(FEATURE_NAMES)


def _sin_politica(name: str) -> str:
    """Mensaje de feature sin política, común a las dos guardas de abajo."""
    return (
        f"la feature '{name}' no tiene política de escalado en FEATURE_SCALING "
        f"(services/inference/loader.py): declarale 'count' | 'log' | 'bounded'. "
        f"Sin política se le aplicaba log1p + z-score por default, que colapsa a 0 "
        f"toda columna constante entre nodos —el caso de las máscaras del ADR-12—. "
        f"Declaradas: {sorted(FEATURE_SCALING)}"
    )


def scaling_policy(name: str) -> str:
    """Política de escalado de `name`. Sin default.

    Tratar como `count` a una máscara binaria la anularía: suele ser constante entre los
    nodos de la ventana y su z-score es 0.

    Raises:
        KeyError: si `name` no tiene política declarada.
    """
    try:
        return FEATURE_SCALING[name]
    except KeyError:
        raise KeyError(_sin_politica(name)) from None


def assert_scaling_declared(names: list[str] | None = None) -> None:
    """Verifica que todas las features de `names` declaren su política de escalado.

    Corre al importar el módulo y al construir cada ventana, para fallar antes de
    entrenar o servir. Una política de más no es un error.
    """
    faltan = [
        n for n in (names if names is not None else FEATURE_NAMES) if n not in FEATURE_SCALING
    ]
    if not faltan:
        return
    # nombra la primera y lista el resto
    extra = f" Faltan también: {faltan[1:]}." if len(faltan) > 1 else ""
    raise KeyError(_sin_politica(faltan[0]) + extra)


assert_scaling_declared()


@dataclass
class WindowGraph:
    """Grafo de una ventana temporal, listo para el STGCN (tensores torch)."""

    node_ids: list[str]
    adjacency: torch.Tensor        # (N, N) float32, unión de todas las clases de arista
    features: torch.Tensor         # (T, N, F) float32, crudas
    feature_names: list[str]
    edges: list[dict]                # aristas de actividad, con los flags `novel` y `confirmed`
    window_start: datetime
    window_end: datetime
    bucket_seconds: int
    node_index: dict[str, int] = field(default_factory=dict)
    # Pares [:CONFIRMADO_MALICIOSO]. No entran a X ni a A: los consume la política de
    # feedback después del score (`scoring.apply_feedback_policy`).
    confirmed_pairs: set[tuple[str, str]] = field(default_factory=set)
    # Adyacencia por clase de relación, `(R, N, N)` binaria y simétrica, en el orden de
    # `rel_channels`. `None` = ventana sin tipos de arista; lo resuelve
    # `stgcn.prepare_adjacency`.
    adjacency_by_rel: torch.Tensor | None = None
    rel_channels: tuple[str, ...] = REL_CHANNELS

    @property
    def num_nodes(self) -> int:
        return len(self.node_ids)

    @property
    def num_buckets(self) -> int:
        return int(self.features.shape[0])


# Funciones puras (testeables sin torch)
def _undirected(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


#: Alias público, para comparar pares contra el backbone igual que la inferencia.
undirected_pair = _undirected


def classify_novelty(
    backbone_pairs: Container[tuple[str, str]], activity_pairs: list[tuple[str, str]]
) -> list[bool]:
    """`True` si el par de actividad NO está en el backbone (arista novedosa).

    Comparación **no dirigida**: una conexión validada A→B cubre B→A.
    `backbone_pairs` puede ser un `set` de pares normalizados o un
    `BackboneIndex` (los dos responden a `in`).
    """
    return [_undirected(s, d) not in backbone_pairs for s, d in activity_pairs]


def build_node_index(node_ids: list[str]) -> dict[str, int]:
    """Mapa `node_id → índice` (posición en los tensores)."""
    return {nid: i for i, nid in enumerate(node_ids)}


# Estructura del grafo de la ventana (ADR-13). Las tres funciones operan sobre listas de
# adyacencia: el clustering por matriz densa (`diag(A³)`) es O(N³) y sobre listas depende
# de la cantidad de aristas.


def neighbor_sets(
    rows: list[int], cols: list[int], n: int
) -> list[set[int]]:
    """Vecinos de cada nodo en el grafo simple no dirigido de la ventana.

    `rows`/`cols` son los pares COO con los que se arma `adjacency`. Se descartan los
    duplicados (un par puede estar en varios canales) y los self-loops, que `degree` sí
    cuenta pero no son aristas para el clustering ni para el k-core.
    """
    vecinos: list[set[int]] = [set() for _ in range(n)]
    for i, j in zip(rows, cols, strict=True):
        if i == j:
            continue
        vecinos[i].add(j)
        vecinos[j].add(i)
    return vecinos


def local_clustering(neighbors: list[set[int]]) -> list[float]:
    """Coeficiente de clustering local por nodo, en [0, 1].

    `C_v = 2·T_v / (d_v·(d_v−1))`, con `T_v` = aristas entre los vecinos de `v`; 0 si
    `d_v < 2`. Distingue al nodo que conversa dentro de un grupo que ya se conoce del que
    abre aristas hacia nodos que no se hablan entre sí, la forma de un barrido lateral.
    """
    out = [0.0] * len(neighbors)
    for v, vec in enumerate(neighbors):
        d = len(vec)
        if d < 2:
            continue
        enlaces = 0
        for u in vec:
            vec_u = neighbors[u]
            # w ∈ N(u) ∩ N(v) con w > u: cada par de vecinos unidos se cuenta una vez.
            # Se recorre el conjunto chico para acotar el costo.
            chico, grande = (vec_u, vec) if len(vec_u) <= d else (vec, vec_u)
            for w in chico:
                if w > u and w != v and w in grande:
                    enlaces += 1
        out[v] = (2.0 * enlaces) / (d * (d - 1))
    return out


def core_numbers(neighbors: list[set[int]]) -> list[int]:
    """Número de core de cada nodo (el mayor `k` cuyo `k`-core lo contiene).

    Algoritmo de Batagelj–Zaveršnik, `O(E)`. El resultado no depende del orden de
    iteración. El grado dice con cuántos habla el nodo; el core, si esos vecinos forman
    un grupo mutuamente denso.
    """
    n = len(neighbors)
    if n == 0:
        return []
    grado = [len(v) for v in neighbors]
    max_d = max(grado)
    # bin sort: `conteo[d]` pasa a ser dónde arranca el tramo de los nodos de grado d
    conteo = [0] * (max_d + 2)
    for d in grado:
        conteo[d] += 1
    arranque = 0
    for d in range(max_d + 1):
        conteo[d], arranque = arranque, arranque + conteo[d]
    orden = [0] * n            # nodos ordenados por grado
    posicion = [0] * n         # dónde está cada nodo dentro de `orden`
    cursor = list(conteo)
    for v, d in enumerate(grado):
        posicion[v] = cursor[d]
        orden[cursor[d]] = v
        cursor[d] += 1

    core = grado[:]
    for idx_v in range(n):
        v = orden[idx_v]
        for u in neighbors[v]:
            if core[u] <= core[v]:
                continue
            # u pierde un grado: se intercambia con el primero de su tramo
            du, pu = core[u], posicion[u]
            pw = conteo[du]
            w = orden[pw]
            if u != w:
                posicion[u], posicion[w] = pw, pu
                orden[pu], orden[pw] = w, u
            conteo[du] += 1
            core[u] -= 1
    return core


class BackboneIndex:
    """Backbone indexado por nodo: `pairs_within(nodes)` cuesta O(Σ grado), no O(|B|).

    Lo usa el entrenamiento, que lee el backbone entero una vez y arma muchas ventanas; el
    camino vivo ya lo pide a Neo4j acotado a sus nodos. Los pares se guardan en las dos
    direcciones: `(a, b) in index` equivale a `(b, a) in index`.
    """

    __slots__ = ("_peers", "_size")

    def __init__(self, pairs: Iterable[tuple[str, str]]) -> None:
        peers: dict[str, set[str]] = {}
        size = 0
        for a, b in pairs:
            a, b = _undirected(a, b)
            vecinos = peers.setdefault(a, set())
            if b in vecinos:
                continue
            vecinos.add(b)
            peers.setdefault(b, set()).add(a)
            size += 1
        self._peers = peers
        self._size = size

    def __len__(self) -> int:
        return self._size

    def __contains__(self, pair: object) -> bool:
        if not isinstance(pair, tuple) or len(pair) != 2:
            return False
        a, b = pair
        return b in self._peers.get(a, ())

    def peers(self, node: str) -> frozenset[str]:
        """Vecinos de `node` en el backbone (vacío si no está)."""
        return frozenset(self._peers.get(node, ()))

    def pairs_within(self, nodes: Iterable[str]) -> set[tuple[str, str]]:
        """Pares con ambos extremos en `nodes`, normalizados."""
        wanted = set(nodes)
        out: set[tuple[str, str]] = set()
        for a in wanted:
            for b in self._peers.get(a, ()):
                if b in wanted:
                    out.add(_undirected(a, b))
        return out


# Lecturas de Neo4j y ClickHouse
def _pair_query(
    rels: str, node_ids: Iterable[str] | None, incident: bool
) -> tuple[str, dict]:
    """`(cypher, params)` para leer pares no dirigidos de una clase de arista.

    Sin `node_ids` lee el grafo entero (sólo para entrenar). Con `node_ids` arranca por el
    índice `activo_id_unique` y cuesta O(Σ grado) de esos nodos. `incident=False` exige
    ambos extremos en la lista; `incident=True`, al menos uno.
    """
    if node_ids is None:
        return (
            f"MATCH (a)-[:{rels}]-(b) WHERE a.id < b.id RETURN a.id AS src, b.id AS dst",
            {},
        )
    nodes = sorted(set(node_ids))
    # Con ambos extremos en la lista cada par aparece dos veces y `a.id < b.id` deja una.
    # En modo incidente el extremo ajeno puede ir primero: se deduplica en Python.
    where = "a.id <> b.id" if incident else "b.id IN $nodes AND a.id < b.id"
    cypher = (
        "UNWIND $nodes AS nid "
        f"MATCH (a:{SUPER_LABEL} {{id: nid}})-[:{rels}]-(b) "
        f"WHERE {where} "
        "RETURN a.id AS src, b.id AS dst"
    )
    return cypher, {"nodes": nodes}


def _fetch_pairs(
    driver: Driver, rels: str, node_ids: Iterable[str] | None, incident: bool
) -> set[tuple[str, str]]:
    if node_ids is not None:
        node_ids = list(node_ids)
        if not node_ids:
            return set()  # sin nodos no hay pares posibles: no se consulta
    cypher, params = _pair_query(rels, node_ids, incident)
    pairs: set[tuple[str, str]] = set()
    with driver.session() as session:
        for rec in session.run(cypher, **params):
            pairs.add(_undirected(rec["src"], rec["dst"]))
    return pairs


def fetch_backbone(
    driver: Driver,
    node_ids: Iterable[str] | None = None,
    *,
    incident: bool = False,
) -> set[tuple[str, str]]:
    """Pares validados del backbone (no dirigidos).

    Con `node_ids`, sólo los pares entre esos nodos (o los que tocan a uno, con
    `incident=True`). Sin `node_ids`, el backbone entero.
    """
    return _fetch_pairs(driver, BACKBONE_REL_PATTERN, node_ids, incident)


def training_backbone_query() -> tuple[str, dict]:
    """`(cypher, params)` del backbone que puede leer el entrenamiento.

    Sólo `[:VALIDADO]` con `r.source` de siembra (`graph.SEED_SOURCE_PREFIX`), anterior a
    los tramos de train, val y test. Excluye `[:MANTIENE_AUTORIZADO]`: el feedback pudo
    decidirse mirando ese mismo tráfico y sería una fuga.
    """
    return (
        f"MATCH (a)-[r:{SEED_REL}]-(b) "
        "WHERE a.id < b.id AND r.source STARTS WITH $prefix "
        "RETURN a.id AS src, b.id AS dst",
        {"prefix": SEED_SOURCE_PREFIX},
    )


def fetch_training_backbone(driver: Driver) -> set[tuple[str, str]]:
    """El backbone de siembra completo, para `entrenamiento.dataset.build_samples`.

    `fetch_backbone` no sirve para entrenar: incluye las graduaciones por feedback (ver
    `training_backbone_query`).
    """
    cypher, params = training_backbone_query()
    pairs: set[tuple[str, str]] = set()
    with driver.session() as session:
        for rec in session.run(cypher, **params):
            pairs.add(_undirected(rec["src"], rec["dst"]))
    return pairs


def fetch_confirmed(
    driver: Driver,
    node_ids: Iterable[str] | None = None,
    *,
    incident: bool = False,
) -> set[tuple[str, str]]:
    """Pares `[:CONFIRMADO_MALICIOSO]` (no dirigidos), con la misma cota que `fetch_backbone`.

    No son backbone: no atenúan la novedad. `scoring.apply_feedback_policy` los cita en el
    motivo de una escalada, pero por sí solos no escalan.
    """
    return _fetch_pairs(driver, CONFIRMED_REL, node_ids, incident)


def fetch_activity(driver: Driver, window_start: datetime) -> list[dict]:
    """Aristas de actividad de las cinco clases (ADR-11) con `last_seen >= window_start`.

    `count` y `bytes` son los acumulados de la arista, no los de la ventana. `rel` define
    el canal de la adyacencia por clase de relación.
    """
    cypher = f"""
    MATCH (a)-[r:{ACTIVITY_REL_PATTERN}]->(b)
    WHERE r.last_seen >= datetime($start)
    RETURN a.id AS src, b.id AS dst, type(r) AS rel, r.proto AS proto,
           coalesce(r.count, 1) AS count, coalesce(r.bytes, 0) AS bytes,
           coalesce(properties(r)['ports'], []) AS ports
    """
    # `properties(r)['ports']` y no `r.ports`: si ninguna arista tiene puertos, `r.ports`
    # hace que Neo4j emita un aviso en cada consulta.
    start_iso = window_start.astimezone(UTC).isoformat()
    edges: list[dict] = []
    with driver.session() as session:
        for rec in session.run(cypher, start=start_iso):
            edges.append(
                {
                    "src": rec["src"],
                    "dst": rec["dst"],
                    "rel": rec["rel"] or DEFAULT_REL,
                    "proto": rec["proto"] or "",
                    "count": int(rec["count"]),
                    "bytes": int(rec["bytes"]),
                    # puertos destino, para MITRE y el NLG; no son una feature del modelo
                    "ports": [int(p) for p in rec.get("ports") or []],
                }
            )
    return edges


def in_filter(column: str, values: list[str] | None) -> str:
    """`" AND <column> IN ('a','b')"`; cadena vacía si no hay valores que filtrar.

    Duplica la comilla simple, que es el escape que acepta ClickHouse.
    """
    if not values:
        return ""
    escapados = ", ".join("'" + v.replace("'", "''") + "'" for v in values)
    return f" AND {column} IN ({escapados})"


def ingest_filter(ingested_before: datetime | None) -> str:
    """`" AND ingest_time < …"`: la ventana tal como estaba en un instante.

    Separa eventos que se superponen en `event_time` por cuándo entraron. Lo usa
    `entrenamiento.mask_ablation`; vacío con `None`, que es el caso del camino vivo.
    """
    if ingested_before is None:
        return ""
    s = ingested_before.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    return f" AND ingest_time < toDateTime64('{s}', 3, 'UTC')"


def pillar_filter(pillars: list[str] | None) -> str:
    """Fragmento SQL que restringe la consulta a los pilares pedidos.

    Permite entrenar sobre unos pilares y validar sobre otro. Levanta `ValueError` si un
    nombre no existe: un typo daría cero ventanas y parecería falta de datos.
    """
    if not pillars:
        return ""
    if desconocidos := [p for p in pillars if p not in PILLARS]:
        raise ValueError(
            f"pilar(es) desconocido(s): {', '.join(desconocidos)}. "
            f"Los válidos son: {', '.join(PILLARS)}"
        )
    return in_filter("pillar", pillars)


def fetch_activity_ch(
    client: CHClient, start: datetime, end: datetime, datasets: list[str] | None = None,
    pillars: list[str] | None = None, ingested_before: datetime | None = None,
) -> list[dict]:
    """Aristas de actividad de la ventana derivadas de `siem.events`.

    La comparten el entrenamiento y la reevaluación de un período de observación, que mira
    ventanas cuya actividad ya expiró en Neo4j. La clase de arista se deriva del pilar
    (`graph.rel_for_pillar`): un par visto por dos pilares produce una arista por clase,
    igual que `fetch_activity`.
    """
    start_s = start.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    end_s = end.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    ds = in_filter("dataset", datasets) + pillar_filter(pillars) + ingest_filter(ingested_before)
    sql = f"""
    SELECT src_ip AS src, dst_ip AS dst, pillar AS pillar, any(proto) AS proto,
           count() AS cnt, sum(in_bytes + out_bytes) AS bytes
    FROM siem.events
    WHERE event_time >= toDateTime('{start_s}') AND event_time < toDateTime('{end_s}')
      AND src_ip != '' AND dst_ip != ''{ds}
    GROUP BY src, dst, pillar
    """
    edges: list[dict] = []
    for src, dst, pillar, proto, cnt, byts in client.query(sql).result_rows:
        edges.append(
            {
                "src": src,
                "dst": dst,
                "rel": rel_for_pillar(pillar or "network", dst),
                "proto": proto or "",
                "count": int(cnt),
                "bytes": int(byts),
            }
        )
    return edges


#: Tope de nodos por consulta en `fetch_node_features`: la lista viaja como un campo del
#: formulario HTTP y ClickHouse lo limita (`http_max_field_value_size`).
NODES_PER_QUERY = 1000


def fetch_node_features(
    client: CHClient,
    node_ids: list[str],
    window_start: datetime,
    window_end: datetime,
    bucket_seconds: int,
    *,
    pillars: list[str] | None = None,
    datasets: list[str] | None = None,
    ingested_before: datetime | None = None,
) -> dict[tuple[str, int], dict[str, float]]:
    """Agregados por `(node_id, bucket_idx)` desde `siem.events`.

    Cada celda tiene las claves de `_empty_cell`: volumen cross-pilar, agregados por pilar
    y las marcas `seen_<pilar>` de la máscara (ADR-12). `bucket_idx` es relativo al inicio
    de la ventana. Las señales del grafo las agrega `build_window_graph`.

    `pillars`, `datasets` e `ingested_before` filtran los eventos. Tienen que coincidir con
    los filtros de las aristas; si no, las features contarían eventos ajenos a la muestra.
    """
    if not node_ids:
        return {}

    start_s = window_start.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    end_s = window_end.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    # vacío en el camino vivo
    filtros = (
        in_filter("pillar", pillars) + in_filter("dataset", datasets)
        + ingest_filter(ingested_before)
    )

    # Métricas salientes (nodo = src). Las cross-pilar no se agrupan por pilar porque los
    # únicos de la unión no son la suma de los únicos por grupo; lo de cada pilar sale de
    # los combinadores `-If` en la misma pasada.
    out_sql = f"""
    SELECT src_ip AS node,
           toUInt32(intDiv(toUInt32(event_time) - toUInt32(toDateTime('{start_s}')), {bucket_seconds})) AS bkt,
           count() AS flows, sum(out_bytes) AS bytes, uniqExact(dst_ip) AS peers,
           countIf(pillar = 'identity') AS p1_events,
           uniqExactIf(dst_ip, pillar = 'identity') AS p1_targets,
           countIf(pillar = 'identity' AND outcome = 'failure') AS p1_failed,
           countIf(pillar = 'host') AS p2_events,
           uniqExactIf(dst_ip, pillar = 'host') AS p2_binaries,
           countIf(pillar = 'network') AS p3_events,
           uniqExactIf(dst_port, pillar = 'network') AS p3_ports,
           countIf(pillar = 'appdb') AS p4_events,
           uniqExactIf(dst_ip, pillar = 'appdb') AS p4_objects,
           sumIf(out_bytes, pillar = 'appdb') AS p4_payload
    FROM siem.events
    WHERE event_time >= toDateTime('{start_s}') AND event_time < toDateTime('{end_s}')
      AND src_ip IN {{nodes:Array(String)}}{filtros}
    GROUP BY node, bkt
    """
    # Métricas entrantes (nodo = dst): sólo volumen y visibilidad por pilar. Los demás
    # agregados por pilar describen lo que el nodo hizo, y acá es el receptor.
    in_sql = f"""
    SELECT dst_ip AS node,
           toUInt32(intDiv(toUInt32(event_time) - toUInt32(toDateTime('{start_s}')), {bucket_seconds})) AS bkt,
           count() AS flows, sum(in_bytes) AS bytes,
           countIf(pillar = 'identity') AS p1_events,
           countIf(pillar = 'host') AS p2_events,
           countIf(pillar = 'network') AS p3_events,
           countIf(pillar = 'appdb') AS p4_events
    FROM siem.events
    WHERE event_time >= toDateTime('{start_s}') AND event_time < toDateTime('{end_s}')
      AND dst_ip IN {{nodes:Array(String)}}{filtros}
    GROUP BY node, bkt
    """

    def _filas(sql: str):
        # Las dos consultas agrupan por nodo: partir la lista de nodos no cambia nada.
        for i in range(0, len(node_ids), NODES_PER_QUERY):
            tanda = {"nodes": node_ids[i : i + NODES_PER_QUERY]}
            yield from client.query(sql, parameters=tanda).result_rows

    agg: dict[tuple[str, int], dict[str, float]] = {}
    for row in _filas(out_sql):
        (
            node, bkt, flows, byts, peers,
            p1_events, p1_targets, p1_failed,
            p2_events, p2_binaries,
            p3_events, p3_ports,
            p4_events, p4_objects, p4_payload,
        ) = row
        cell = agg.setdefault((node, int(bkt)), _empty_cell())
        cell["out_flows"] = float(flows)
        cell["out_bytes"] = float(byts)
        cell["distinct_peers"] = float(peers)
        cell["p1_auth_events"] = float(p1_events)
        cell["p1_auth_targets"] = float(p1_targets)
        cell["p1_failed_logins"] = float(p1_failed)
        cell["p2_exec_events"] = float(p2_events)
        cell["p2_distinct_binaries"] = float(p2_binaries)
        cell["p3_flow_events"] = float(p3_events)
        cell["p3_distinct_ports"] = float(p3_ports)
        cell["p4_req_events"] = float(p4_events)
        cell["p4_distinct_objects"] = float(p4_objects)
        cell["p4_payload_bytes"] = float(p4_payload)
        _marcar_pilares(cell, p1_events, p2_events, p3_events, p4_events)
    for row in _filas(in_sql):
        node, bkt, flows, byts, p1_events, p2_events, p3_events, p4_events = row
        cell = agg.setdefault((node, int(bkt)), _empty_cell())
        cell["in_flows"] = float(flows)
        cell["in_bytes"] = float(byts)
        _marcar_pilares(cell, p1_events, p2_events, p3_events, p4_events)
    return agg


def _marcar_pilares(cell: dict[str, float], *conteos: int | float) -> None:
    """Prende `seen_<pilar>` para cada pilar con al menos un evento en la celda."""
    for pilar, n in zip(PILLARS, conteos, strict=True):
        if n:
            cell[f"seen_{pilar}"] = 1.0


#: Claves de la celda que no son columnas del tensor: entran en `log1p` (`*_bytes`) o
#: resumidas en la máscara (`seen_*`).
_CELL_EXTRA_KEYS: tuple[str, ...] = (
    "out_bytes",
    "in_bytes",
    "p4_payload_bytes",
    *(f"seen_{p}" for p in PILLARS),
)

#: Columnas que `fetch_node_features` escribe directo, sin transformar.
_CELL_DIRECT_KEYS: tuple[str, ...] = (
    "out_flows",
    "in_flows",
    "distinct_peers",
    "p1_auth_events",
    "p1_auth_targets",
    "p1_failed_logins",
    "p2_exec_events",
    "p2_distinct_binaries",
    "p3_flow_events",
    "p3_distinct_ports",
    "p4_req_events",
    "p4_distinct_objects",
)


def _empty_cell() -> dict[str, float]:
    """Celda de agregados con todas sus claves en 0."""
    return dict.fromkeys((*_CELL_DIRECT_KEYS, *_CELL_EXTRA_KEYS), 0.0)


#: Claves válidas de una celda. `build_window_graph` rechaza las demás: un typo dejaría
#: una columna en 0 sin ningún error.
_CELL_KEYS: frozenset[str] = frozenset((*_CELL_DIRECT_KEYS, *_CELL_EXTRA_KEYS))


def assert_cell_keys_declared() -> None:
    """Verifica que `_CELL_SPEC` y `_empty_cell` describan la misma celda.

    Una clave leída y no declarada dejaría su columna en 0 constante. Las declaradas que
    no lee ninguna columna tienen que ser las `seen_<pilar>` de la máscara.
    """
    sin_declarar = [k for _, k, _ in _CELL_SPEC if k not in _CELL_KEYS]
    leidas = {k for _, k, _ in _CELL_SPEC}
    consumidas_por_la_mascara = {f"seen_{p}" for p in PILLARS}
    huerfanas = sorted(_CELL_KEYS - leidas - consumidas_por_la_mascara)
    if sin_declarar or huerfanas:
        raise KeyError(
            "las claves de la celda de agregados y las columnas del tensor no "
            "coinciden (services/inference/loader.py): claves que `_CELL_SPEC` "
            f"lee y `_empty_cell` no declara={sin_declarar} (quedarían en 0 "
            f"constante, sin error) · claves declaradas que nadie consume="
            f"{huerfanas} (ni columna ni máscara)"
        )


assert_cell_keys_declared()


# Ensamblado del grafo de ventana (tensores torch)
def build_window_graph(
    backbone_pairs: set[tuple[str, str]] | BackboneIndex,
    activity_edges: list[dict],
    node_features: dict[tuple[str, int], dict[str, float]],
    window_start: datetime,
    window_end: datetime,
    bucket_seconds: int,
    confirmed_pairs: set[tuple[str, str]] | None = None,
) -> WindowGraph:
    """Ensambla A, X y los metadatos de las aristas de una ventana.

    N = extremos de la actividad de la ventana. La adyacencia suma a la actividad las
    aristas del backbone entre esos nodos.

    `confirmed_pairs` sólo anota el flag `confirmed` de las aristas y viaja en el
    resultado. No altera X ni A: es un veredicto humano y lo aplica una regla auditable
    después del score (`scoring.apply_feedback_policy`).
    """
    import math

    import torch

    confirmed_pairs = confirmed_pairs or set()

    # 1) Nodos activos y su índice
    active: set[str] = set()
    for e in activity_edges:
        active.add(e["src"])
        active.add(e["dst"])
    node_ids = sorted(active)
    idx = build_node_index(node_ids)
    n = len(node_ids)

    # 2) Novedad por arista de actividad
    pairs = [(e["src"], e["dst"]) for e in activity_edges]
    novelty = classify_novelty(backbone_pairs, pairs)

    # 3) Adyacencia. Se acumulan los índices y se asigna una sola vez: escribir el tensor
    # celda a celda desde Python es mucho más lento.
    rows: list[int] = []
    cols: list[int] = []
    chans: list[int] = []
    edges_meta: list[dict] = []
    novel_count = [0.0] * n
    validated_count = [0.0] * n
    # Novedad y visibilidad por pilar. Se cuentan los dos extremos, igual que `novel_edges`.
    novel_por_pilar: dict[str, list[float]] = {p: [0.0] * n for p in PILLARS}
    visto_por_pilar: dict[str, list[float]] = {p: [0.0] * n for p in PILLARS}
    canal = rel_channel_index(REL_CHANNELS)
    for e, is_novel in zip(activity_edges, novelty, strict=True):
        i, j = idx[e["src"]], idx[e["dst"]]
        # Una arista sin tipo se trata como de red.
        rel = e.get("rel") or DEFAULT_REL
        pilar = pillar_of_rel(rel)
        rows.append(i)
        cols.append(j)
        chans.append(canal.get(rel, canal[DEFAULT_REL]))
        edges_meta.append(
            {
                **e,
                "rel": rel,
                "novel": bool(is_novel),
                "confirmed": _undirected(e["src"], e["dst"]) in confirmed_pairs,
            }
        )
        visto_por_pilar[pilar][i] = 1.0
        visto_por_pilar[pilar][j] = 1.0
        if is_novel:
            novel_count[i] += 1.0
            novel_count[j] += 1.0
            novel_por_pilar[pilar][i] += 1.0
            novel_por_pilar[pilar][j] += 1.0
        else:
            validated_count[i] += 1.0
            validated_count[j] += 1.0
    # Un `BackboneIndex` responde por nodo; un `set` se recorre entero.
    within = (
        backbone_pairs.pairs_within(node_ids)
        if isinstance(backbone_pairs, BackboneIndex)
        else backbone_pairs
    )
    for a, b in within:
        if a in idx and b in idx:
            rows.append(idx[a])
            cols.append(idx[b])
            # Canal propio del backbone: la arista validada como clase de evidencia (ADR-4).
            chans.append(canal[BACKBONE_CHANNEL])
    adj = torch.zeros((n, n), dtype=torch.float32)
    adj_rel = torch.zeros((len(REL_CHANNELS), n, n), dtype=torch.float32)
    if rows:
        r_idx = torch.tensor(rows, dtype=torch.long)
        c_idx = torch.tensor(cols, dtype=torch.long)
        ch_idx = torch.tensor(chans, dtype=torch.long)
        adj[r_idx, c_idx] = 1.0
        adj[c_idx, r_idx] = 1.0
        adj_rel[ch_idx, r_idx, c_idx] = 1.0
        adj_rel[ch_idx, c_idx, r_idx] = 1.0

    # 4) Features por nodo y bucket
    n_buckets = max(
        1, math.ceil((window_end - window_start).total_seconds() / bucket_seconds)
    )
    f_dim = len(FEATURE_NAMES)
    x = torch.zeros((n_buckets, n, f_dim), dtype=torch.float32)
    col = feature_index()
    # una feature sin política de escalado rompe acá, no dentro del entrenamiento
    assert_scaling_declared(FEATURE_NAMES)

    # Las celdas se juntan en una matriz (M, K) y se escriben con una sola asignación
    # indexada. `_CELL_SPEC` da las columnas por nombre.
    cell_b: list[int] = []
    cell_n: list[int] = []
    cell_vals: list[tuple[float, ...]] = []
    # Visibilidad según ClickHouse, acumulada por nodo porque la máscara es de ventana.
    visto_ch_por_pilar: dict[str, list[float]] = {p: [0.0] * n for p in PILLARS}
    for (node, bkt), cell in node_features.items():
        if node not in idx or bkt < 0 or bkt >= n_buckets:
            continue
        desconocidas = set(cell) - _CELL_KEYS
        if desconocidas:
            # Un typo en el nombre de una clave dejaría su columna en 0 sin fallar.
            raise KeyError(
                f"claves desconocidas en la celda de agregados de {node!r} "
                f"bucket {bkt}: {sorted(desconocidas)}. Las declara `_empty_cell` "
                f"(services/inference/loader.py): {sorted(_CELL_KEYS)}"
            )
        cell_b.append(bkt)
        cell_n.append(idx[node])
        # una clave ausente vale 0; una desconocida ya levantó arriba
        cell_vals.append(
            tuple(
                math.log1p(cell.get(k, 0.0)) if es_log else cell.get(k, 0.0)
                for _, k, es_log in _CELL_SPEC
            )
        )
        for pilar in PILLARS:
            if cell.get(f"seen_{pilar}", 0.0):
                visto_ch_por_pilar[pilar][idx[node]] = 1.0
    if cell_vals:
        cell_cols = torch.tensor(
            [col[nombre] for nombre, _, _ in _CELL_SPEC], dtype=torch.long
        )
        b_idx = torch.tensor(cell_b, dtype=torch.long).unsqueeze(1)
        n_idx = torch.tensor(cell_n, dtype=torch.long).unsqueeze(1)
        x[b_idx, n_idx, cell_cols.unsqueeze(0)] = torch.tensor(cell_vals, dtype=torch.float32)

    # Señales de ventana, difundidas sobre los T buckets.
    if n:
        novel_t = torch.tensor(novel_count, dtype=torch.float32)
        validated_t = torch.tensor(validated_count, dtype=torch.float32)
        total_t = novel_t + validated_t
        frac_t = torch.where(
            total_t > 0, validated_t / total_t.clamp(min=1.0), torch.zeros_like(total_t)
        )
        x[:, :, col["novel_edges"]] = novel_t
        x[:, :, col["validated_frac"]] = frac_t
        # grado en la adyacencia de la ventana, sin el self-loop de la normalización
        x[:, :, col["degree"]] = adj.sum(dim=1)
        # Se calculan sobre las mismas listas COO que armaron `adj`: describen el grafo
        # por el que propaga el modelo.
        vecinos = neighbor_sets(rows, cols, n)
        x[:, :, col["local_clustering"]] = torch.tensor(
            local_clustering(vecinos), dtype=torch.float32
        )
        x[:, :, col["k_core"]] = torch.tensor(
            core_numbers(vecinos), dtype=torch.float32
        )
        # el nodo como origen y como destino
        x[:, :, col["total_events"]] = (
            x[:, :, col["out_flows"]] + x[:, :, col["in_flows"]]
        )
        for pilar in PILLARS:
            x[:, :, col[PILLAR_NOVELTY[pilar]]] = torch.tensor(
                novel_por_pilar[pilar], dtype=torch.float32
            )
            # Máscara de disponibilidad (ADR-12): el nodo tuvo evidencia de este pilar en
            # la ventana, por una arista de actividad o por un evento en ClickHouse. Se
            # acepta cualquiera de las dos porque el grafo y ClickHouse pueden desfasarse.
            visto = torch.tensor(
                [
                    1.0 if (a or b) else 0.0
                    for a, b in zip(
                        visto_ch_por_pilar[pilar], visto_por_pilar[pilar], strict=True
                    )
                ],
                dtype=torch.float32,
            )
            x[:, :, col[PILLAR_MASKS[pilar]]] = visto

    log.info(
        "ventana [%s, %s): nodos=%d aristas=%d novedosas=%d buckets=%d pilares=%s",
        window_start.isoformat(timespec="seconds"),
        window_end.isoformat(timespec="seconds"),
        n,
        len(edges_meta),
        int(sum(novelty)),
        n_buckets,
        # pilares con al menos una arista en la ventana
        ",".join(p for p in PILLARS if any(visto_por_pilar[p])) or "-",
    )
    return WindowGraph(
        node_ids=node_ids,
        adjacency=adj,
        features=x,
        feature_names=FEATURE_NAMES,
        edges=edges_meta,
        window_start=window_start,
        window_end=window_end,
        bucket_seconds=bucket_seconds,
        node_index=idx,
        confirmed_pairs=confirmed_pairs,
        adjacency_by_rel=adj_rel,
        rel_channels=REL_CHANNELS,
    )


def load_window(
    neo4j: Driver,
    clickhouse: CHClient,
    window_start: datetime,
    window_end: datetime,
    bucket_seconds: int | None = None,
) -> WindowGraph:
    """La ventana viva: actividad y backbone desde Neo4j, features desde ClickHouse."""
    bucket_seconds = bucket_seconds or settings.time_bucket_seconds
    # La actividad define los nodos; el backbone y los confirmados se piden sólo para ellos.
    activity = fetch_activity(neo4j, window_start)
    node_ids = sorted({e["src"] for e in activity} | {e["dst"] for e in activity})
    backbone = fetch_backbone(neo4j, node_ids)
    confirmed = fetch_confirmed(neo4j, node_ids)
    feats = fetch_node_features(clickhouse, node_ids, window_start, window_end, bucket_seconds)
    return build_window_graph(
        backbone, activity, feats, window_start, window_end, bucket_seconds, confirmed
    )


#: Procedencia de la telemetría viva en `siem.events` (`Event.dataset` vacío).
DATASET_VIVO: tuple[str, ...] = ("",)


def load_window_ch(
    neo4j: Driver,
    clickhouse: CHClient,
    window_start: datetime,
    window_end: datetime,
    bucket_seconds: int | None = None,
) -> WindowGraph:
    """Una ventana viva pasada, reconstruida desde ClickHouse.

    La usan la reevaluación de un período de observación y la explicación de una alerta con
    demora: en Neo4j esa actividad ya expiró o se mezcla con la posterior. El backbone y los
    confirmados son los de ahora. Las aristas no traen `ports`.
    """
    bucket_seconds = bucket_seconds or settings.time_bucket_seconds
    vivo = list(DATASET_VIVO)
    activity = fetch_activity_ch(clickhouse, window_start, window_end, datasets=vivo)
    node_ids = sorted({e["src"] for e in activity} | {e["dst"] for e in activity})
    backbone = fetch_backbone(neo4j, node_ids)
    confirmed = fetch_confirmed(neo4j, node_ids)
    feats = fetch_node_features(
        clickhouse, node_ids, window_start, window_end, bucket_seconds, datasets=vivo
    )
    return build_window_graph(
        backbone, activity, feats, window_start, window_end, bucket_seconds, confirmed
    )


def default_window(now: datetime | None = None) -> tuple[datetime, datetime]:
    """Ventana viva `[now - INFERENCE_WINDOW, now)`."""
    now = now or datetime.now(UTC)
    return now - timedelta(seconds=settings.inference_window_seconds), now
