"""Puntúa los nodos de una ventana y da de alta las alertas en PostgreSQL.

Dos motores: el STGCN promovido (`models/stgcn.py`) o, si no hay uno servible, un baseline
determinista de arranque en frío dominado por la novedad estructural (ADR-2) y atenuado
por la fracción validada (ADR-4).

La severidad base es score × criticidad del activo (`assign_severity`). Antes de persistir,
`apply_feedback_policy` aplica las reglas deterministas de feedback: escala a los activos
confirmados como amenaza y suprime a los declarados benignos sin novedad estructural. No
hay aprendizaje.
"""

from __future__ import annotations

import math
import pickle
import unicodedata
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from services.common.auto_close import (
    FEEDBACK_FP_SIN_NOVEDAD,
    SEVERIDAD_AUTO_RESUELTA,
    auto_close_rule,
)
from services.common.config import settings
from services.common.escalacion import minutos_de, plazos_sla
from services.common.graph import (
    DEFAULT_REL,
    SUPER_LABEL,
    dominant_rel,
    is_subject,
    lectura_de,
    nombre_visible,
)
from services.common.logging import get_logger
from services.common.periodo import Alcance

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    import torch
    from models.stgcn import STGCN
    from neo4j import Driver

    from .loader import WindowGraph

log = get_logger("inference.scoring")


# Modelo
#: Qué motor puntuó la ventana: el STGCN o el baseline de arranque en frío.
ENGINE_STGCN = "stgcn"
ENGINE_BASELINE = "baseline"

#: Quién escribe la fila de `inference_engine_status`.
DEFAULT_REPORTER = "inference.runner"


@dataclass(frozen=True)
class EstadoDelMotor:
    """Qué sirvió el motor en esta pasada y, si rechazó el checkpoint, por qué.

    Un `.pt` puede estar `promoted` en `model_registry` y no servirse, por ilegible o por su
    esquema de features (ADR-12). `GET /settings` muestra este estado observado; no lo recalcula.

    Attributes:
        engine: `ENGINE_STGCN` o `ENGINE_BASELINE`.
        served: si se está sirviendo un checkpoint.
        checkpoint: ruta del `.pt` considerado; `None` si no había. Puede no ser el
            promovido: `STGCN_CHECKPOINT` tiene prioridad.
        reason: motivo completo del rechazo o de la ausencia; `None` si se sirve.
        schema_version, schema_columns: lo que el checkpoint declara de sí mismo.
        window_schema_version, window_columns: el esquema vigente del loader.
    """

    engine: str
    served: bool
    checkpoint: str | None
    reason: str | None
    schema_version: str | None
    schema_columns: int | None
    window_schema_version: str
    window_columns: int


def load_model() -> STGCN | None:
    """El STGCN a servir, o `None` para usar el baseline de arranque en frío.

    Prioridad: `STGCN_CHECKPOINT` explícito y después el promovido en `model_registry`. El
    registro se consulta en cada llamada, así que una promoción se toma sin reiniciar; el
    `.pt` se relee sólo si cambia. Un checkpoint ilegible o con otro esquema de features no
    se sirve (ADR-12). El motivo lo da `load_model_status`.
    """
    return load_model_status()[0]


def load_model_status() -> tuple[STGCN | None, EstadoDelMotor]:
    """`(modelo_a_servir, estado)`: la decisión y su motivo, en una sola pasada.

    Cuatro desenlaces: no hay checkpoint (`checkpoint=None`), hay uno que no se puede cargar,
    hay uno con otro esquema de features (`reason` nombra las dos listas de columnas) o se
    sirve (`served=True`).
    """
    import os

    from services.inference.loader import FEATURE_NAMES, FEATURE_SCHEMA_VERSION

    vigente = {
        "window_schema_version": FEATURE_SCHEMA_VERSION,
        "window_columns": len(FEATURE_NAMES),
    }

    path = settings.stgcn_checkpoint
    if not (path and os.path.isfile(path)):
        # si el explícito no existe en disco, se sigue con el registro
        promovido, sin_registro = None, None
        try:
            promovido = _promoted_checkpoint_path()
        except Exception as exc:  # noqa: BLE001 — sin PostgreSQL alcanzable → cold-start
            log.warning(
                "no se pudo leer model_registry: %s: %s", type(exc).__name__, exc
            )
            sin_registro = type(exc).__name__
        path = promovido if (promovido and os.path.isfile(promovido)) else None
        if path is None:
            log.info("sin checkpoint STGCN: usando baseline de cold-start")
            return None, EstadoDelMotor(
                engine=ENGINE_BASELINE,
                served=False,
                checkpoint=None,
                reason=_motivo_sin_checkpoint(
                    settings.stgcn_checkpoint, promovido, sin_registro
                ),
                schema_version=None,
                schema_columns=None,
                **vigente,
            )

    try:
        model = _cached_checkpoint(path)
    except _CHECKPOINT_ILEGIBLE as exc:
        log.error(
            "checkpoint %s ILEGIBLE (%s: %s). Se sirve el baseline de cold-start.",
            path, type(exc).__name__, exc,
        )
        return None, EstadoDelMotor(
            engine=ENGINE_BASELINE,
            served=False,
            checkpoint=path,
            reason=(
                f"el checkpoint {path} existe pero no se pudo cargar "
                f"({type(exc).__name__}: {str(exc)[:200]}). Se sirve el baseline "
                "determinista de cold-start."
            ),
            schema_version=None,
            schema_columns=None,
            **vigente,
        )
    esquema = getattr(model, "feature_schema", None) or {}
    declarado = getattr(model, "feature_names", None)
    declara = {
        "schema_version": esquema.get("version"),
        # sin nombres de columnas, `in_features` es lo único que el checkpoint declara
        "schema_columns": len(declarado) if declarado else getattr(model, "in_features", None),
    }
    return _servible(model, path, declara, vigente)


#: Lo que levanta `load_checkpoint` con un `.pt` truncado, corrupto o de otra arquitectura.
#: Los demás errores (una dependencia que falta, por ejemplo) se propagan.
_CHECKPOINT_ILEGIBLE = (
    pickle.UnpicklingError, OSError, EOFError, RuntimeError, LookupError, TypeError,
    ValueError, AttributeError,
)


def _motivo_sin_checkpoint(
    explicito: str | None, promovido: str | None, sin_registro: str | None = None
) -> str:
    faltantes = []
    if explicito:
        faltantes.append(f"STGCN_CHECKPOINT={explicito} no es un archivo")
    if promovido:
        faltantes.append(f"el promovido en model_registry ({promovido}) no está en disco")
    if sin_registro:
        faltantes.append(f"no se pudo leer model_registry ({sin_registro})")
    detalle = "; ".join(faltantes) if faltantes else "no hay ninguno promovido en model_registry"
    return (
        f"no hay checkpoint que servir: {detalle}. Se sirve el baseline determinista "
        "de cold-start (novedad estructural ADR-2, atenuada por fracción validada ADR-4)."
    )


def _servible(
    model: STGCN, path: str, declara: dict[str, Any], vigente: dict[str, Any]
) -> tuple[STGCN | None, EstadoDelMotor]:
    from models.stgcn import assert_feature_schema

    try:
        assert_feature_schema(model)
    except ValueError as exc:
        log.error(
            "checkpoint %s NO servible: %s\nSe sirve el baseline de cold-start. "
            "Reentrenalo con el esquema vigente.",
            path, exc,
        )
        return None, EstadoDelMotor(
            engine=ENGINE_BASELINE,
            served=False,
            checkpoint=path,
            reason=str(exc),
            **declara,
            **vigente,
        )
    return model, EstadoDelMotor(
        engine=ENGINE_STGCN,
        served=True,
        checkpoint=path,
        reason=None,
        **declara,
        **vigente,
    )


# {"path": str, "mtime": float, "model": STGCN}: un solo checkpoint servido por proceso
_MODEL_CACHE: dict[str, Any] = {}


def _cached_checkpoint(path: str) -> STGCN:
    """`load_checkpoint(path)` una vez por `(ruta, mtime)`; después, el mismo objeto."""
    import os

    from models.registry import load_checkpoint

    mtime = os.path.getmtime(path)
    if _MODEL_CACHE.get("path") == path and _MODEL_CACHE.get("mtime") == mtime:
        return _MODEL_CACHE["model"]
    log.info("cargando checkpoint STGCN: %s", path)
    model = load_checkpoint(path)
    _MODEL_CACHE.clear()
    _MODEL_CACHE.update(path=path, mtime=mtime, model=model)
    return model


def _run_coroutine_sync(factory: Any) -> Any:
    import asyncio

    try:
        asyncio.get_running_loop()
    except RuntimeError:  # no hay loop corriendo → seguro usar asyncio.run
        return asyncio.run(factory())

    import concurrent.futures  # hay un loop activo → correr en otro hilo

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(lambda: asyncio.run(factory())).result()


def _promoted_checkpoint_path() -> str | None:
    """Ruta del checkpoint promovido en `model_registry`; `None` si no hay ninguno."""

    async def _fetch() -> str | None:
        from models.registry import get_promoted

        from services.common.clients import connect_postgres

        conn = await connect_postgres()
        try:
            row = await get_promoted(conn)
            return row["path"] if row else None
        finally:
            await conn.close()

    return _run_coroutine_sync(_fetch)


#: Una sola fila (`id = 1`): es estado, no historial.
_ENGINE_STATUS_UPSERT = """
    INSERT INTO inference_engine_status (
        id, engine, served, checkpoint, reason, schema_version, schema_columns,
        window_schema_version, window_columns, reporter, updated_at
    ) VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, now())
    ON CONFLICT (id) DO UPDATE SET
        engine                = EXCLUDED.engine,
        served                = EXCLUDED.served,
        checkpoint            = EXCLUDED.checkpoint,
        reason                = EXCLUDED.reason,
        schema_version        = EXCLUDED.schema_version,
        schema_columns        = EXCLUDED.schema_columns,
        window_schema_version = EXCLUDED.window_schema_version,
        window_columns        = EXCLUDED.window_columns,
        reporter              = EXCLUDED.reporter,
        updated_at            = now()
"""


async def publish_engine_status(
    conn: asyncpg.Connection, estado: EstadoDelMotor, reporter: str = DEFAULT_REPORTER
) -> None:
    """Publica en PostgreSQL lo que el motor sirvió, para que `GET /settings` lo lea.

    La SOC API no tiene torch ni los checkpoints, y recalcular la decisión sería predecirla.
    El dato puede tener hasta `INFERENCE_INTERVAL_SEC` de atraso.
    """
    await conn.execute(
        _ENGINE_STATUS_UPSERT,
        estado.engine,
        estado.served,
        estado.checkpoint,
        estado.reason,
        estado.schema_version,
        estado.schema_columns,
        estado.window_schema_version,
        estado.window_columns,
        reporter,
    )


def score_window(window: WindowGraph, model: STGCN | None) -> torch.Tensor:
    """Devuelve un score de anomalía por nodo en [0, 1] (tensor de forma (N,))."""
    import torch

    if window.num_nodes == 0:
        return torch.zeros(0)

    if model is not None:
        from models.stgcn import prepare_adjacency, prepare_input

        # Los dos `prepare_*` aplican la escala y las clases de arista que declara el
        # checkpoint; `prepare_input` rechaza un esquema de features distinto.
        a_hat = prepare_adjacency(
            model,
            window.adjacency if window.adjacency_by_rel is None else window.adjacency_by_rel,
        )
        x = prepare_input(window.features, model, window.feature_names)
        return model.anomaly_score(x, a_hat)

    return _heuristic_scores(window)


def _heuristic_scores(window: WindowGraph) -> torch.Tensor:
    """Baseline de arranque en frío sobre una ventana (ver `heuristic_scores`)."""
    return heuristic_scores(window.features, window.feature_names)


def heuristic_scores(features: torch.Tensor, feature_names) -> torch.Tensor:
    """Baseline determinista de arranque en frío sobre un tensor crudo `(T, N, F)`.

    `sigmoid(1,5·novedad + 0,5·relu(z de actividad) − fracción validada)` por nodo: domina
    la novedad (ADR-2) y la validación humana atenúa (ADR-4). También lo usa
    `entrenamiento.evaluate` como línea base.
    """
    import torch

    from .loader import feature_index

    x = features  # (T, N, F)
    # por nombre y con el esquema de la ventana, nunca por posición
    col = feature_index(feature_names)
    novel = x[:, :, col["novel_edges"]].mean(dim=0)
    val_frac = x[:, :, col["validated_frac"]].mean(dim=0)
    activity = (
        x[:, :, col["out_flows"]].mean(dim=0) + x[:, :, col["in_flows"]].mean(dim=0)
    )

    std = activity.std()
    z = (activity - activity.mean()) / (std + 1e-6) if std > 0 else torch.zeros_like(activity)
    raw = 1.5 * novel + 0.5 * torch.relu(z) - 1.0 * val_frac
    return torch.sigmoid(raw)


# Severidad base: score × criticidad del activo
# Matriz de riesgo: probabilidad (el score) × impacto (la criticidad de negocio, de la
# ficha o del grafo). El score se lee en logit porque la sigmoide satura cerca de 1. La
# cantidad de conexiones novedosas no es un eje: ya está dentro del score.

#: Cortes en logit: `moderada` hasta 4,0 (score ≈ 0,982), `fuerte` hasta 6,0 (≈ 0,9975) y
#: `extrema` desde ahí.
_LOGIT_FUERTE: float = 4.0
_LOGIT_EXTREMA: float = 6.0

#: La que se asume si ni la ficha ni el grafo definen una criticidad reconocible.
CRITICIDAD_POR_DEFECTO: str = "media"

_MATRIZ_SEVERIDAD: dict[tuple[str, str], str] = {
    ("moderada", "baja"): "low",
    ("moderada", "media"): "medium",
    ("moderada", "alta"): "high",
    ("fuerte", "baja"): "medium",
    ("fuerte", "media"): "high",
    ("fuerte", "alta"): "critical",
    ("extrema", "baja"): "high",
    ("extrema", "media"): "critical",
    ("extrema", "alta"): "critical",
}

#: La ficha es texto libre: se aceptan estos sinónimos y lo demás cuenta como sin definir.
_SINONIMOS_CRITICIDAD: dict[str, str] = {
    "alta": "alta",
    "high": "alta",
    "critica": "alta",
    "critical": "alta",
    "media": "media",
    "medium": "media",
    "moderada": "media",
    "baja": "baja",
    "low": "baja",
}


def normalizar_criticidad(valor: object) -> str | None:
    """`alta`, `media` o `baja`; `None` si no está definida o no se reconoce."""
    if not isinstance(valor, str):
        return None
    clave = unicodedata.normalize("NFKD", valor.strip().lower())
    clave = "".join(c for c in clave if not unicodedata.combining(c))
    return _SINONIMOS_CRITICIDAD.get(clave)


def _banda_de_score(score: float) -> str:
    """El eje de probabilidad de la matriz, leído en logit."""
    p = min(max(float(score), 1e-9), 1.0 - 1e-9)
    logit = math.log(p / (1.0 - p))
    if logit >= _LOGIT_EXTREMA:
        return "extrema"
    if logit >= _LOGIT_FUERTE:
        return "fuerte"
    return "moderada"


def _severity(score: float, criticidad: str | None = None) -> str:
    """Severidad base: banda del score × criticidad del activo (`media` si no se conoce)."""
    crit = normalizar_criticidad(criticidad) or CRITICIDAD_POR_DEFECTO
    return _MATRIZ_SEVERIDAD[(_banda_de_score(score), crit)]


def assign_severity(
    alerts: list[dict[str, Any]],
    grafo: Mapping[str, object] | None = None,
    ficha: Mapping[str, object] | None = None,
) -> list[dict[str, Any]]:
    """Fija la severidad base de cada alerta con la criticidad de su activo.

    La ficha (`asset_metadata`) pisa a la del grafo si su valor se reconoce. Va antes de
    `apply_feedback_policy`, que escala sobre esta base. Anota en `criticality` la usada
    (`None` si se asumió la de por defecto). Muta y devuelve la misma lista.
    """
    grafo = grafo or {}
    ficha = ficha or {}
    for a in alerts:
        node = a["node_id"]
        crit = normalizar_criticidad(ficha.get(node)) or normalizar_criticidad(grafo.get(node))
        a["criticality"] = crit
        a["severity"] = _severity(a["score"], crit)
    return alerts


def fetch_graph_criticality(driver: Driver, node_ids: Iterable[str]) -> dict[str, object]:
    """Criticidad que guarda el nodo del grafo, por activo."""
    ids = sorted(set(node_ids))
    if not ids:
        return {}
    cypher = (
        f"UNWIND $ids AS nid MATCH (a:{SUPER_LABEL} {{id: nid}}) "
        "RETURN a.id AS id, a.criticality AS criticality"
    )
    with driver.session() as session:
        return {rec["id"]: rec["criticality"] for rec in session.run(cypher, ids=ids)}


async def fetch_asset_criticality(
    conn: asyncpg.Connection, node_ids: Iterable[str]
) -> dict[str, object]:
    """Criticidad de la ficha del activo (`asset_metadata`), por activo."""
    ids = sorted(set(node_ids))
    if not ids:
        return {}
    rows = await conn.fetch(
        "SELECT asset_id, criticality FROM asset_metadata WHERE asset_id = ANY($1::text[])",
        ids,
    )
    return {r["asset_id"]: r["criticality"] for r in rows}


# Selección de alertas


def _peer(node_id: str, edge: dict) -> str:
    return edge["dst"] if edge["src"] == node_id else edge["src"]


def _de_la_clase(novel_edges: list[dict], rel: str) -> list[dict]:
    return [e for e in novel_edges if (e.get("rel") or DEFAULT_REL) == rel]


def _incident_title(node_id: str, novel_edges: list[dict]) -> str:
    """`«Movimiento lateral — WS-CONTA-014 → WS-CORP-010 (+8)»`.

    El par citado es de la clase de arista dominante. La flecha dice si el activo es el
    origen (→) o el destino (←).
    """
    if not novel_edges:
        return f"Actividad anómala en {nombre_visible(node_id)}"
    rel = dominant_rel(novel_edges)
    de_la_clase = _de_la_clase(novel_edges, rel)
    # el par de menor nombre, para no depender del orden en que responde Neo4j
    primera = min(de_la_clase, key=lambda e: nombre_visible(_peer(node_id, e)))
    flecha = "→" if primera["src"] == node_id else "←"
    resto = len({_peer(node_id, e) for e in de_la_clase}) - 1
    return (
        f"{lectura_de(rel).titulo} — {nombre_visible(node_id)} {flecha} "
        f"{nombre_visible(_peer(node_id, primera))}" + (f" (+{resto})" if resto > 0 else "")
    )


def _incident_description(node_id: str, novel_edges: list[dict]) -> str:
    """La evidencia con los ids completos, la clase dominante primero."""
    if not novel_edges:
        return f"Patrón temporal de actividad anómalo detectado en el activo {node_id}."
    rel = dominant_rel(novel_edges)
    lectura = lectura_de(rel)
    de_la_clase = _de_la_clase(novel_edges, rel)
    peers = ", ".join(dict.fromkeys(_peer(node_id, e) for e in de_la_clase))
    texto = (
        f"El activo {node_id} estableció {len(de_la_clase)} {lectura.sustantivo} "
        f"estructuralmente novedosa(s) hacia/desde {peers}, no presentes en la "
        f"topología validada ({lectura.hipotesis})."
    )
    otras = [e for e in novel_edges if (e.get("rel") or DEFAULT_REL) != rel]
    if otras:
        clases = ", ".join(sorted({e.get("rel") or DEFAULT_REL for e in otras}))
        pares = ", ".join(dict.fromkeys(_peer(node_id, e) for e in otras))
        texto += (
            f" Además, {len(otras)} arista(s) novedosa(s) de otra clase ({clases}) "
            f"hacia/desde {pares}."
        )
    return texto


def select_alerts(
    window: WindowGraph, scores: torch.Tensor, threshold: float | None = None
) -> list[dict[str, Any]]:
    """Sujetos con `score ≥ threshold`, cada uno con el contexto de su incidente."""
    from services.inference.mitre import map_mitre

    threshold = threshold if threshold is not None else settings.alert_threshold
    alerts: list[dict[str, Any]] = []
    objetos_omitidos: list[str] = []
    for i, node_id in enumerate(window.node_ids):
        s = float(scores[i])
        if s < threshold:
            continue
        # Un objeto (binario, URL, tabla) sobre el umbral es evidencia de la anomalía del
        # sujeto que lo tocó, no un incidente propio (ADR-11).
        if not is_subject(node_id):
            objetos_omitidos.append(node_id)
            continue
        # `rel` dice de qué pilar es la evidencia; `ports` le permite a `map_mitre` elegir
        # la subtécnica de T1021.
        novel_edges = [
            {
                "src": e["src"],
                "dst": e["dst"],
                "rel": e.get("rel") or DEFAULT_REL,
                "proto": e["proto"],
                "bytes": e["bytes"],
                **({"ports": list(e["ports"])} if e.get("ports") else {}),
            }
            for e in window.edges
            if e["novel"] and node_id in (e["src"], e["dst"])
        ]
        incident_edges = [e for e in window.edges if node_id in (e["src"], e["dst"])]
        peers = sorted({_peer(node_id, e) for e in incident_edges})
        peers_de_red = {_peer(node_id, e) for e in _de_la_clase(incident_edges, DEFAULT_REL)}
        alerts.append(
            {
                "node_id": node_id,
                "score": s,
                # provisional: `assign_severity` la fija con la criticidad del activo
                "severity": _severity(s),
                "title": _incident_title(node_id, novel_edges),
                "description": _incident_description(node_id, novel_edges),
                "mitre": map_mitre(novel_edges, len(peers_de_red)),
                "novel_edges": novel_edges,
                "peers": peers,   # lo consume apply_feedback_policy
            }
        )
    if objetos_omitidos:
        log.info(
            "%d objeto(s) sobre el umbral sin alerta propia (son evidencia, no sujetos): %s",
            len(objetos_omitidos),
            ", ".join(objetos_omitidos[:8]) + (" …" if len(objetos_omitidos) > 8 else ""),
        )
    alerts.sort(key=lambda a: a["score"], reverse=True)
    return alerts


def filter_small_window(
    window: WindowGraph, alerts: list[dict[str, Any]], min_nodes: int | None = None
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """En ventanas chicas, exige novedad estructural para alertar.

    Devuelve `(las_que_quedan, las_descartadas)`. Con pocos nodos, un z-score entre nodos no
    es interpretable, y el STGCN se entrena con subgrafos de 10 nodos o más. La novedad
    estructural no depende de esa estadística y sigue alertando.
    """
    limite = min_nodes if min_nodes is not None else settings.inference_min_nodes
    if window.num_nodes >= limite:
        return alerts, []
    quedan = [a for a in alerts if a["novel_edges"]]
    return quedan, [a for a in alerts if not a["novel_edges"]]


# Política de feedback: reglas deterministas aplicadas sobre el score del modelo. El
# veredicto del analista cambia el grafo, nunca los pesos del STGCN.

_SEVERITY_ORDER: list[str] = ["low", "medium", "high", "critical"]


def _escalate(severity: str) -> str:
    """Sube un escalón de severidad (con techo en `critical`)."""
    if severity not in _SEVERITY_ORDER:
        return severity
    i = _SEVERITY_ORDER.index(severity)
    return _SEVERITY_ORDER[min(i + 1, len(_SEVERITY_ORDER) - 1)]


def _pair(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


def apply_feedback_policy(
    alerts: list[dict[str, Any]],
    prior_verdicts: dict[str, dict[str, int]],
    confirmed_pairs: set[tuple[str, str]] | None = None,
) -> list[dict[str, Any]]:
    """Anota cada alerta con la consecuencia del feedback previo del analista.

    Reglas deterministas, no aprendizaje. En este orden:

    1. Escalada: un veredicto `true_positive` vigente sobre una alerta del propio activo sube
       un escalón de severidad y excluye la supresión. Compartir un par con un activo
       confirmado no escala: subiría a cada víctima del barrido.
    2. Supresión: el activo fue declarado benigno (`false_positive`) y no tiene ninguna
       arista novedosa en esta ventana. Con una conexión nueva, la alerta vuelve a
       dispararse.

    Muta y devuelve la misma lista; las suprimidas también se persisten, para auditarlas.

    Args:
        prior_verdicts: `node_id → {veredicto: id de la alerta que lo originó}`.
        confirmed_pairs: pares `[:CONFIRMADO_MALICIOSO]`; sólo se citan en el motivo.
    """
    confirmed_pairs = confirmed_pairs or set()
    for a in alerts:
        node = a["node_id"]
        verdicts = prior_verdicts.get(node, {})
        a.setdefault("suppressed", False)
        a.setdefault("suppressed_reason", None)
        a.setdefault("severity_reason", None)
        a.setdefault("prior_alert_id", None)

        tp_id = verdicts.get("true_positive")

        # sólo escala el sujeto confirmado; sus pares confirmados son contexto
        if tp_id is not None:
            confirmed_peers = [
                p for p in a.get("peers", []) if _pair(node, p) in confirmed_pairs
            ]
            base = a["severity"]
            a["severity"] = _escalate(base)
            a["prior_alert_id"] = tp_id
            motivo = f"un analista confirmó a {node} como amenaza real (INC-{tp_id})"
            extra = (
                f" Conexiones confirmadas maliciosas: {', '.join(confirmed_peers)}."
                if confirmed_peers
                else ""
            )
            cambio = (
                f"Severidad elevada de {base} a {a['severity']}"
                if a["severity"] != base
                else f"Severidad {base} sostenida (ya está en el máximo)"
            )
            a["severity_reason"] = f"{cambio}: {motivo}.{extra}"
            continue

        fp_id = verdicts.get("false_positive")
        if fp_id is not None and not a["novel_edges"]:
            a["suppressed"] = True
            a["prior_alert_id"] = fp_id
            a["suppressed_reason"] = (
                f"Cerrada por regla determinista de supresión ({FEEDBACK_FP_SIN_NOVEDAD}): un analista "
                f"resolvió {node} como falso positivo (INC-{fp_id}) y el activo no estableció "
                f"ninguna conexión estructuralmente novedosa en esta ventana."
            )
    return alerts


async def fetch_prior_verdicts(
    conn: asyncpg.Connection, node_ids: list[str]
) -> dict[str, dict[str, int]]:
    """Veredictos humanos vigentes por activo: `node_id → {veredicto: alert_id}`.

    Excluye los automáticos, los revertidos y los de alertas suprimidas. De cada veredicto
    queda el más reciente.
    """
    import json

    if not node_ids:
        return {}
    rows = await conn.fetch(
        """
        SELECT a.id, a.target_nodes, r.verdict::text AS verdict
        FROM alert_resolutions r
        JOIN alerts a ON a.id = r.alert_id
        WHERE r.auto = FALSE
          AND r.reverted_at IS NULL
          AND NOT a.suppressed
          AND a.target_nodes ?| $1::text[]
        ORDER BY r.resolved_at ASC
        """,
        node_ids,
    )
    out: dict[str, dict[str, int]] = {}
    wanted = set(node_ids)
    for r in rows:
        raw = r["target_nodes"]
        nodes = raw if isinstance(raw, list) else json.loads(raw or "[]")
        for n in nodes:
            if n in wanted:
                out.setdefault(n, {})[r["verdict"]] = r["id"]
    return out


# Deduplicación
# Absorbe la alerta viva del activo o la principal viva de una fusión que lo contiene (sus
# `target_nodes` son la unión del grupo). La propia del activo tiene prioridad.
_FIND_DUPLICATE_SQL = """
SELECT a.id, a.score, a.severity, a.occurrences,
       a.auto_close_rule, a.auto_resolution_proposed,
       a.dedup_key, a.merge_base IS NOT NULL AS es_principal
FROM alerts a
JOIN alert_statuses s ON s.name = a.status
WHERE (a.dedup_key = $1 OR (a.merge_base IS NOT NULL AND a.target_nodes ? $1))
  AND NOT s.is_terminal      -- una alerta ya cerrada NO absorbe: es reincidencia
  AND NOT a.suppressed       -- ni una suprimida por el bucle de feedback
  AND a.created_at >= now() - make_interval(secs => $2)
ORDER BY (a.dedup_key = $1) DESC, a.created_at DESC
LIMIT 1
"""

# Actualiza la alerta viva en vez de crear otra. No toca `status` ni `assigned_to` (el
# trabajo del analista), ni los motivos del feedback, ni `auto_close_rule` (que sólo retira
# `_WITHDRAW_PROPOSAL_SQL`).
#
# La severidad nunca baja: cambia sólo si suben el score y la severidad de la ventana.
_ABSORB_SQL = """
UPDATE alerts SET
    occurrences  = occurrences + 1,
    last_seen_at = now(),
    window_start = $2,
    window_end   = $3,
    score        = GREATEST(score, $4),
    severity     = CASE
        WHEN $4 > score
             AND array_position(ARRAY['low', 'medium', 'high', 'critical'], $5::text)
               > array_position(ARRAY['low', 'medium', 'high', 'critical'], severity)
        THEN $5
        ELSE severity
    END,
    target_edges = $6::jsonb,
    mitre        = $7::jsonb,
    title        = $8,
    description  = $9,
    -- si la severidad sube, el plazo de atención se recalcula desde la
    -- creación con la severidad nueva. Del lado derecho del SET, `score`,
    -- `severity` y `sla_deadline` son los valores de ANTES del UPDATE.
    sla_deadline = CASE
        WHEN $4 > score AND $10::int IS NOT NULL
             AND sla_deadline IS NOT NULL AND NOT sla_breached
             AND array_position(ARRAY['low', 'medium', 'high', 'critical'], $5::text)
               > array_position(ARRAY['low', 'medium', 'high', 'critical'], severity)
        THEN created_at + make_interval(mins => $10::int)
        ELSE sla_deadline
    END
WHERE id = $1
RETURNING occurrences
"""


# Una suprimida absorbe sólo en otra suprimida del mismo activo, cerrada por el mismo
# veredicto y que ningún analista revisó. Sin esto habría una por corrida. Devuelve las
# mismas columnas que `_FIND_DUPLICATE_SQL`.
_FIND_SUPPRESSED_DUPLICATE_SQL = """
SELECT a.id, a.score, a.severity, a.occurrences,
       a.auto_close_rule, a.auto_resolution_proposed,
       a.dedup_key, FALSE AS es_principal
FROM alerts a
WHERE a.dedup_key = $1
  AND a.suppressed
  AND a.prior_alert_id = $2
  AND a.merged_into_id IS NULL
  AND a.created_at >= now() - make_interval(secs => $3)
  AND NOT EXISTS (
      SELECT 1 FROM alert_resolutions r
      WHERE r.alert_id = a.id AND r.reverted_at IS NULL AND (NOT r.auto OR r.reviewed)
  )
ORDER BY a.created_at DESC
LIMIT 1
"""


async def _find_live_alert(
    conn: asyncpg.Connection, dedup_key: str, cooldown_sec: int
) -> asyncpg.Record | None:
    """Devuelve la alerta viva del mismo activo dentro del enfriamiento, si hay."""
    return await conn.fetchrow(_FIND_DUPLICATE_SQL, dedup_key, cooldown_sec)


async def _find_suppressed_alert(
    conn: asyncpg.Connection, dedup_key: str, prior_alert_id: int | None, cooldown_sec: int
) -> asyncpg.Record | None:
    """La suprimida del mismo activo que cerró el mismo veredicto, si sigue sin revisar."""
    return await conn.fetchrow(
        _FIND_SUPPRESSED_DUPLICATE_SQL, dedup_key, prior_alert_id, cooldown_sec
    )


# Reobservación dentro de un incidente fusionado. Las columnas de la principal son la unión
# del grupo, así que no se pisan con la ventana: se actualiza la evidencia del activo
# reobservado (la `merge_base` si es el de la principal; si no, la fila de la absorbida) y
# la principal se recalcula (`fusion.reconsolidar`).
_ABSORBED_OF_NODE_SQL = """
SELECT id FROM alerts
WHERE merged_into_id = $1 AND dedup_key = $2
ORDER BY created_at DESC
LIMIT 1
"""

# El score, la ventana y el título de la principal siguen siendo los de su activo.
_ABSORB_OWN_MERGED_SQL = """
UPDATE alerts SET
    merge_base   = $7::jsonb,
    occurrences  = occurrences + 1,
    last_seen_at = now(),
    window_start = $2,
    window_end   = $3,
    score        = GREATEST(score, $4),
    title        = $5,
    description  = $6
WHERE id = $1
RETURNING occurrences
"""

_TOUCH_MERGED_SQL = """
UPDATE alerts SET
    last_seen_at = now(),
    occurrences  = occurrences + 1
WHERE id = $1
RETURNING occurrences
"""


async def _absorb_into_merged(
    conn: asyncpg.Connection, principal_id: int, alert: dict[str, Any], window: WindowGraph
) -> tuple[int, int | None] | None:
    """Absorbe la reobservación en un incidente fusionado.

    Devuelve `(occurrences de la principal, absorbida actualizada o None)`. Devuelve `None`
    si el grupo se desagrupó entre la búsqueda y acá: la alerta se crea como nueva.
    """
    import json

    from services.common import fusion

    node = alert["node_id"]
    async with conn.transaction():
        absorbed = await conn.fetchval(_ABSORBED_OF_NODE_SQL, principal_id, node)
        rows = await fusion.bloquear(conn, [principal_id] + ([absorbed] if absorbed else []))
        principal = rows.get(principal_id)
        if principal is None or not principal["es_principal"]:
            return None
        if principal["dedup_key"] == node:
            base = fusion.base_reobservada(
                fusion.cargar(principal["merge_base"], {}), alert, float(principal["score"])
            )
            occurrences = await conn.fetchval(
                _ABSORB_OWN_MERGED_SQL,
                principal_id,
                window.window_start,
                window.window_end,
                alert["score"],
                alert["title"],
                alert["description"],
                json.dumps(base),
            )
            absorbed = None
        else:
            if absorbed is None or rows[absorbed]["merged_into_id"] != principal_id:
                return None
            # una alerta fusionada no tiene plazo de atención propio (`$10` NULL)
            await conn.fetchval(
                _ABSORB_SQL,
                absorbed,
                window.window_start,
                window.window_end,
                alert["score"],
                alert["severity"],
                json.dumps(alert["novel_edges"]),
                json.dumps(alert["mitre"]),
                alert["title"],
                alert["description"],
                None,
            )
            occurrences = await conn.fetchval(_TOUCH_MERGED_SQL, principal_id)
        await fusion.reconsolidar(conn, principal_id)
    return int(occurrences), absorbed


# La severidad de una alerta viva puede subir hasta que `severidad_auto_resuelta` deje de
# aplicar. Se compara la severidad resultante de la fila (después de `_ABSORB_SQL`), y no se
# toca una propuesta que un analista ya revisó.
_WITHDRAW_PROPOSAL_SQL = """
UPDATE alerts a SET
    auto_resolution_proposed = FALSE,
    auto_close_rule          = NULL
WHERE a.id = $1
  AND a.auto_close_rule = $2
  AND a.auto_resolution_proposed
  AND a.severity <> ALL($3::text[])
  AND NOT EXISTS (
      SELECT 1 FROM alert_resolutions r
      WHERE r.alert_id = a.id AND r.auto AND r.reviewed
  )
RETURNING a.severity
"""

# La resolución automática que escribió esa propuesta al nacer la alerta.
_DELETE_PROPOSAL_SQL = """
DELETE FROM alert_resolutions
WHERE alert_id = $1 AND auto AND NOT reviewed AND verdict = 'inconclusive'
RETURNING notes
"""


async def _withdraw_severity_proposal(
    conn: asyncpg.Connection,
    alert_id: int,
    node_id: str,
    previous_severity: str,
    score: float,
    auto_resolve_severities: set[str],
) -> bool:
    """Retira la propuesta de cierre por severidad si la regla dejó de aplicar.

    Devuelve si la retiró. Las tres escrituras van en una transacción para no dejar huérfana
    la resolución automática; la huella queda en `audit_log`.
    """
    import json

    configured = sorted(auto_resolve_severities)
    async with conn.transaction():
        severity = await conn.fetchval(
            _WITHDRAW_PROPOSAL_SQL, alert_id, SEVERIDAD_AUTO_RESUELTA, configured
        )
        if severity is None:
            return False
        deleted = await conn.fetch(_DELETE_PROPOSAL_SQL, alert_id)
        await conn.execute(
            "INSERT INTO audit_log (actor, action, target, payload) VALUES ($1,$2,$3,$4::jsonb)",
            "inference",
            "alert.auto_close_withdrawn",
            str(alert_id),
            json.dumps(
                {
                    "node": node_id,
                    "rule": SEVERIDAD_AUTO_RESUELTA,
                    "previous_severity": previous_severity,
                    "severity": severity,
                    "score": score,
                    "auto_resolve_severities": configured,
                    "resolution_note": deleted[0]["notes"] if deleted else None,
                    "deleted_resolutions": len(deleted),
                }
            ),
        )
    return True


# Período de observación (ADR-29)
# Con un período abierto, la alerta de un sujeto de su alcance se guarda retenida (estado
# terminal `retained`), una por activo y por día en la zona de `soc_settings`, con el score
# máximo y las ocurrencias. No entra a la bandeja, al SLA, a los KPIs ni al XAI. Guarda la
# última ventana, que es la que se reevalúa al aprobar (`runner.reevaluar_pendientes`).
_PERIODOS_ABIERTOS_SQL = """
SELECT p.id, p.scope_cidrs, p.scope_assets, s.timezone
FROM observation_periods p CROSS JOIN soc_settings s
WHERE p.status = 'open' AND s.id = 1
ORDER BY p.id
"""

_RETENER_SQL = """
INSERT INTO alerts
    (window_start, window_end, score, severity, status, title, description,
     environment, mitre, target_nodes, target_edges, model_id,
     dedup_key, occurrences, last_seen_at, observation_period_id, retained_day)
VALUES ($1, $2, $3, $4, 'retained', $5, $6, $7, $8::jsonb, $9::jsonb, $10::jsonb, $11,
        $12, 1, now(), $13, (now() AT TIME ZONE $14)::date)
ON CONFLICT (observation_period_id, dedup_key, retained_day) WHERE status = 'retained'
DO UPDATE SET
    occurrences  = alerts.occurrences + 1,
    last_seen_at = now(),
    window_start = EXCLUDED.window_start,
    window_end   = EXCLUDED.window_end,
    severity     = CASE WHEN EXCLUDED.score > alerts.score
                        THEN EXCLUDED.severity ELSE alerts.severity END,
    score        = GREATEST(alerts.score, EXCLUDED.score),
    target_edges = EXCLUDED.target_edges,
    mitre        = EXCLUDED.mitre,
    title        = EXCLUDED.title,
    description  = EXCLUDED.description
RETURNING id, occurrences, (xmax = 0) AS nueva
"""


@dataclass(frozen=True)
class PeriodoAbierto:
    id: int
    alcance: Alcance
    zona: str


async def periodos_abiertos(conn: asyncpg.Connection) -> list[PeriodoAbierto]:
    """Los períodos abiertos, con la zona horaria que define el «día»."""
    return [
        PeriodoAbierto(
            id=int(r["id"]),
            alcance=Alcance.de(r["scope_cidrs"] or (), r["scope_assets"] or ()),
            zona=r["timezone"],
        )
        for r in await conn.fetch(_PERIODOS_ABIERTOS_SQL)
    ]


def periodo_que_retiene(nodo: str, periodos: Iterable[PeriodoAbierto]) -> PeriodoAbierto | None:
    """El período cuyo alcance contiene al sujeto, o `None`.

    Dos períodos vivos no comparten activos (ADR-29); si una carrera dejara dos, gana el
    más viejo.
    """
    return next((p for p in periodos if p.alcance.contiene(nodo)), None)


async def _retener(
    conn: asyncpg.Connection,
    a: dict[str, Any],
    window: WindowGraph,
    periodo: PeriodoAbierto,
    environment: str,
    model_id: int | None,
) -> int:
    """Guarda (o acumula) la retenida del activo para hoy. Devuelve su id."""
    import json

    row = await conn.fetchrow(
        _RETENER_SQL,
        window.window_start,
        window.window_end,
        a["score"],
        a["severity"],
        a["title"],
        a["description"],
        environment,
        json.dumps(a["mitre"]),
        json.dumps([a["node_id"]]),
        json.dumps(a["novel_edges"]),
        model_id,
        a["node_id"],
        periodo.id,
        periodo.zona,
    )
    if row["nueva"]:
        await conn.execute(
            "INSERT INTO audit_log (actor, action, target, payload) VALUES ($1,$2,$3,$4::jsonb)",
            "inference",
            "alert.retained",
            str(row["id"]),
            json.dumps(
                {"node": a["node_id"], "score": a["score"], "severity": a["severity"],
                 "observation_period_id": periodo.id}
            ),
        )
    return int(row["id"])


def _model_id_servido(promoted: Mapping[str, Any] | None, motor: EstadoDelMotor | None) -> int | None:
    """El id del promovido si es el checkpoint que puntuó; `None` si puntuó otro o el baseline."""
    import os

    if not promoted or motor is None or not motor.served or not motor.checkpoint:
        return None
    mismo = os.path.realpath(promoted["path"]) == os.path.realpath(motor.checkpoint)
    return promoted["id"] if mismo else None


async def persist_alerts(
    conn: asyncpg.Connection,
    window: WindowGraph,
    alerts: list[dict[str, Any]],
    motor: EstadoDelMotor | None = None,
) -> list[int]:
    """Persiste las alertas seleccionadas. Devuelve los ids creados o actualizados.

    Las alertas llegan con la severidad base fijada (`assign_severity`). En orden:

    1. Aplica la política de feedback. Las suprimidas se insertan ya resueltas, fuera de la
       bandeja pero auditadas.
    2. Retiene las de un período de observación abierto, que no se devuelven.
    3. Deduplica: si el activo tiene una alerta viva dentro de `ALERT_DEDUP_WINDOW_SEC`, la
       actualiza en vez de crear otra. Si pertenece a un incidente fusionado, la absorbe la
       principal del grupo.
    4. Crea las demás, con su plazo de atención (`sla_deadline`) y la regla de cierre que
       actuó: `feedback_fp_sin_novedad` cierra; `severidad_auto_resuelta` sólo propone.

    Cada alerta va en su propia transacción: la fila, su asiento en `audit_log` y su
    resolución automática entran juntos o no entra ninguno. Una falla corta la pasada.

    `motor` es el estado del motor que puntuó la ventana: define `alerts.model_id`, que queda
    en NULL si no se sabe o si no fue el modelo promovido.
    """
    import json

    from models.registry import get_promoted

    promoted = await get_promoted(conn)
    model_id = _model_id_servido(promoted, motor)

    # configuración del SOC
    cfg = await conn.fetchrow(
        "SELECT auto_resolve_severities, default_environment, sla_minutes_by_severity "
        "FROM soc_settings WHERE id = 1"
    )
    auto_sevs = set(cfg["auto_resolve_severities"]) if cfg else set()
    environment = (cfg["default_environment"] if cfg else None) or settings.default_environment
    plazos = plazos_sla(cfg["sla_minutes_by_severity"] if cfg else None)

    # veredictos humanos previos sobre estos activos
    prior = await fetch_prior_verdicts(conn, [a["node_id"] for a in alerts])
    alerts = apply_feedback_policy(alerts, prior, window.confirmed_pairs)

    # lo que está en el alcance de un período de observación se retiene y no sigue
    periodos = await periodos_abiertos(conn)
    if periodos:
        normales: list[dict[str, Any]] = []
        retenidas: list[int] = []
        for a in alerts:
            periodo = periodo_que_retiene(a["node_id"], periodos)
            if periodo is None:
                normales.append(a)
            else:
                # la retenida y su asiento de auditoría, juntos o ninguno
                async with conn.transaction():
                    retenidas.append(
                        await _retener(conn, a, window, periodo, environment, model_id)
                    )
        if retenidas:
            log.info("alertas retenidas por un período de observación: %s", retenidas)
        alerts = normales

    cooldown = settings.alert_dedup_window_sec

    ids: list[int] = []
    reobserved: list[int] = []
    withdrawn: list[int] = []
    for a in alerts:
        # Todo o nada por alerta. Las transacciones de `_absorb_into_merged` y
        # `_withdraw_severity_proposal` quedan como savepoints de ésta.
        async with conn.transaction():
            suppressed = bool(a.get("suppressed"))
            # Sólo se escribe en el alta: una reobservación no le pone una regla a la viva.
            rule = auto_close_rule(a, auto_sevs)

            # Cada una absorbe en las de su clase: una abierta en la viva y una suprimida en
            # la suprimida que cerró el mismo veredicto.
            if suppressed:
                live = await _find_suppressed_alert(
                    conn, a["node_id"], a.get("prior_alert_id"), cooldown
                )
            else:
                live = await _find_live_alert(conn, a["node_id"], cooldown)
            absorbed: int | None = None
            occurrences: int | None = None
            if live is not None and live["es_principal"]:
                # un activo de un incidente fusionado lo absorbe la principal
                merged = await _absorb_into_merged(conn, live["id"], a, window)
                if merged is None:
                    live = None  # se desagrupó: alerta nueva
                else:
                    occurrences, absorbed = merged
            elif live is not None:
                occurrences = await conn.fetchval(
                    _ABSORB_SQL,
                    live["id"],
                    window.window_start,
                    window.window_end,
                    a["score"],
                    a["severity"],
                    json.dumps(a["novel_edges"]),
                    json.dumps(a["mitre"]),
                    a["title"],
                    a["description"],
                    # una suprimida no tiene plazo de atención que recalcular
                    None if suppressed else minutos_de(plazos, a["severity"]),
                )
            if live is not None:
                payload = {
                    "node": a["node_id"],
                    "score": a["score"],
                    "previous_score": float(live["score"]),
                    "severity": a["severity"],
                    "occurrences": occurrences,
                }
                if live["es_principal"]:
                    payload["absorbed_alert"] = absorbed
                if suppressed:
                    payload["suppressed"] = True
                    payload["prior_alert_id"] = a.get("prior_alert_id")
                await conn.execute(
                    "INSERT INTO audit_log (actor, action, target, payload)"
                    " VALUES ($1,$2,$3,$4::jsonb)",
                    "inference",
                    "alert.reobserved",
                    str(live["id"]),
                    json.dumps(payload),
                )
                # retirar la propuesta de cierre por severidad que ya no aplica
                if (
                    live["auto_close_rule"] == SEVERIDAD_AUTO_RESUELTA
                    and live["auto_resolution_proposed"]
                    and await _withdraw_severity_proposal(
                        conn,
                        live["id"],
                        a["node_id"],
                        live["severity"],
                        a["score"],
                        auto_sevs,
                    )
                ):
                    withdrawn.append(live["id"])
                ids.append(live["id"])
                reobserved.append(live["id"])
                continue

            row = await conn.fetchrow(
                """
                INSERT INTO alerts
                    (window_start, window_end, score, severity, status, title, description,
                     environment, mitre, target_nodes, target_edges, model_id,
                     suppressed, suppressed_reason, severity_reason, prior_alert_id,
                     dedup_key, occurrences, last_seen_at, auto_close_rule, sla_deadline)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::jsonb, $10::jsonb, $11::jsonb, $12,
                        $13, $14, $15, $16, $17, 1, now(), $18,
                        now() + make_interval(mins => $19::int))
                RETURNING id
                """,
                window.window_start,
                window.window_end,
                a["score"],
                a["severity"],
                "resolved" if suppressed else "open",
                a["title"],
                a["description"],
                environment,
                json.dumps(a["mitre"]),
                json.dumps([a["node_id"]]),
                json.dumps(a["novel_edges"]),
                model_id,
                suppressed,
                a.get("suppressed_reason"),
                a.get("severity_reason"),
                a.get("prior_alert_id"),
                a["node_id"],
                rule,
                # una suprimida nace cerrada y sin plazo (`make_interval` de NULL es NULL)
                None if suppressed else minutos_de(plazos, a["severity"]),
            )
            aid = row["id"]
            ids.append(aid)
            await conn.execute(
                "INSERT INTO audit_log (actor, action, target, payload) VALUES ($1,$2,$3,$4::jsonb)",
                "inference",
                "alert.suppressed" if suppressed else "alert.created",
                str(aid),
                json.dumps(
                    {
                        "node": a["node_id"],
                        "score": a["score"],
                        "severity": a["severity"],
                        # la usada en la severidad base (None = la de por defecto)
                        "criticality": a.get("criticality"),
                        "prior_alert_id": a.get("prior_alert_id"),
                        "reason": a.get("suppressed_reason") or a.get("severity_reason"),
                        "auto_close_rule": rule,
                    }
                ),
            )

            if rule == FEEDBACK_FP_SIN_NOVEDAD:
                # la cierra el veredicto previo del analista, no el score
                await conn.execute(
                    """
                    INSERT INTO alert_resolutions
                        (alert_id, analyst_id, verdict, notes, graduated_edges, auto, reviewed)
                    VALUES ($1, NULL, 'false_positive'::alert_verdict, $2, '[]'::jsonb, TRUE, FALSE)
                    """,
                    aid,
                    a["suppressed_reason"],
                )
                await conn.execute(
                    "UPDATE alerts SET auto_resolution_proposed = TRUE WHERE id = $1", aid
                )
            elif rule == SEVERIDAD_AUTO_RESUELTA:
                # propone el cierre y deja la alerta abierta para que la revise un analista
                await conn.execute(
                    """
                    INSERT INTO alert_resolutions
                        (alert_id, analyst_id, verdict, notes, graduated_edges, auto, reviewed)
                    VALUES ($1, NULL, 'inconclusive'::alert_verdict, $2, '[]'::jsonb, TRUE, FALSE)
                    """,
                    aid,
                    f"Cierre propuesto por regla ({SEVERIDAD_AUTO_RESUELTA}): la severidad "
                    f"{a['severity']} está configurada para auto-resolución; requiere revisión "
                    "del analista.",
                )
                await conn.execute(
                    "UPDATE alerts SET auto_resolution_proposed = TRUE WHERE id = $1", aid
                )

    if ids:
        vistas = set(reobserved)
        creadas = [
            i
            for i, a in zip(ids, alerts, strict=True)
            if not a.get("suppressed") and i not in vistas
        ]
        evitadas = [
            i for i, a in zip(ids, alerts, strict=True) if a.get("suppressed") and i not in vistas
        ]
        if creadas:
            log.info("alertas creadas: %s", creadas)
        if reobserved:
            log.info("alertas reobservadas (deduplicadas): %s", reobserved)
        if withdrawn:
            log.info("propuestas de cierre por severidad retiradas: %s", withdrawn)
        if evitadas:
            log.info("alertas suprimidas por feedback previo: %s", evitadas)
    return ids
