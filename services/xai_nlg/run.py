"""Servicio XAI + NLG: explica en segundo plano las alertas que no tienen explicación.

Reconstruye la ventana de cada alerta con el loader de la inferencia, corre GNNExplainer e
Integrated Gradients, redacta la justificación (`nlg.py`) y la guarda en `explanations`.
Una base caída corta la pasada entera, que se reintenta; una falla propia de una alerta no
frena a las demás y, a las `XAI_MAX_INTENTOS`, se guarda como «no disponible» (ADR-32).

    python -m services.xai_nlg.run --once   # una pasada
    python -m services.xai_nlg.run --loop   # poll cada XAI_POLL_INTERVAL_SEC
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from datetime import UTC, datetime, timedelta

from services.common.config import settings
from services.common.fallas import es_transitoria
from services.common.graph import SUPER_LABEL
from services.common.latido import Latido
from services.common.logging import get_logger
from services.xai_nlg.explain import ATTRIBUTION_UNAVAILABLE, Explanation, explain_alert
from services.xai_nlg.nlg import render_explanation, render_explicacion_no_disponible

log = get_logger("xai-nlg")

#: Fallas de cada alerta pendiente (`alert_id → n`). En memoria a propósito: un reinicio le
#: da otra oportunidad a cada una.
_FALLAS: dict[int, int] = {}


def _asset_context(neo4j, node_id: str) -> dict:
    """Contexto empresarial del activo según el grafo; vacío si el nodo no existe.

    La etiqueta en el `MATCH` permite usar el índice de `id`.
    """
    cypher = (
        f"MATCH (a:{SUPER_LABEL} {{id: $id}}) "
        "RETURN labels(a) AS labels, a.role AS role, a.criticality AS criticality, "
        "a.owner AS owner LIMIT 1"
    )
    with neo4j.session() as session:
        rec = session.run(cypher, id=node_id).single()
    if not rec:
        return {}
    return {
        "labels": ",".join(rec["labels"] or []),
        "role": rec["role"],
        "criticality": rec["criticality"],
        "owner": rec["owner"],
    }


async def _ficha_del_activo(conn, node_id: str) -> dict:
    """Los campos con valor de la ficha del SOC (`asset_metadata`), que pisan a los del grafo.

    Para el rol y el dueño, el valor del directorio va antes que el del analista.
    """
    row = await conn.fetchrow(
        "SELECT role, criticality, owner, ad_role, ad_owner FROM asset_metadata "
        "WHERE asset_id = $1",
        node_id,
    )
    if not row:
        return {}
    valores = {
        "role": row["ad_role"] or row["role"],
        "criticality": row["criticality"],
        "owner": row["ad_owner"] or row["owner"],
    }
    return {k: v for k, v in valores.items() if v}


# Huella de lo que se explica: severidad, motivos del feedback y pares de la evidencia con su
# clase. Excluye el score y la ventana, que cambian en cada reobservación.
_HUELLA_SQL = """
md5(concat_ws('|', c.severity, c.severity_reason, c.suppressed_reason,
    (SELECT string_agg(par, ',' ORDER BY par)
       FROM (SELECT concat_ws('>', x->>'src', x->>'dst', x->>'rel') AS par
               FROM jsonb_array_elements(c.target_edges) x) pares)))
"""


async def _fetch_pending(conn, limit: int) -> list[dict]:
    """Alertas sin explicación, y alertas vivas cuya evidencia cambió después de la última.

    La deduplicación (`scoring._ABSORB_SQL`) reescribe la evidencia de una alerta viva o
    suprimida. Si la huella cambió, se agrega una explicación nueva; las anteriores se
    conservan porque son evidencia sellada.
    """
    # La huella se calcula sólo sobre las candidatas: sin explicación, o reobservadas después.
    rows = await conn.fetch(
        f"""
        SELECT * FROM (
            SELECT c.id, c.window_start, c.window_end, c.score, c.severity, c.target_nodes,
                   c.severity_reason, c.suppressed_reason, c.auto_close_rule, c.created_at,
                   c.explicada, c.huella_explicada, {_HUELLA_SQL} AS huella
            FROM (
                SELECT a.*, e.id AS explicada, e.subgraph->>'alert_ref' AS huella_explicada
                FROM alerts a
                JOIN alert_statuses s ON s.name = a.status
                LEFT JOIN LATERAL (
                    SELECT id, subgraph, generated_at FROM explanations
                    WHERE alert_id = a.id ORDER BY generated_at DESC, id DESC LIMIT 1
                ) e ON true
                -- una retenida por un período de observación no se explica:
                -- se reevalúa al aprobar, y la que pasa a la bandeja es una
                -- alerta nueva que sí se explica
                WHERE a.status <> 'retained'
                  AND (e.id IS NULL
                       OR (a.last_seen_at > e.generated_at
                           AND (a.suppressed OR NOT s.is_terminal)))
            ) c
        ) d
        WHERE d.explicada IS NULL OR d.huella_explicada IS DISTINCT FROM d.huella
        ORDER BY (d.explicada IS NULL) DESC, d.created_at DESC
        LIMIT $1
        """,
        limit,
    )
    return [dict(r) for r in rows]


def _cargar_ventana(neo4j, clickhouse, inicio: datetime, fin: datetime):
    """La ventana de la alerta, desde el grafo vivo si es reciente y desde ClickHouse si no.

    El grafo vivo no guarda la actividad por ventana: pasado un tiempo suma la posterior a la
    alerta, y a los `ACTIVITY_TTL_DAYS` pierde la suya.
    """
    from services.inference.loader import load_window, load_window_ch

    reciente = datetime.now(UTC) - fin <= timedelta(seconds=settings.inference_window_seconds)
    return (load_window if reciente else load_window_ch)(neo4j, clickhouse, inicio, fin)


async def process_pending(limit: int | None = None, latido: Latido | None = None) -> int:
    """Explica hasta `limit` alertas pendientes. Devuelve cuántas guardó, incluidas las «no
    disponible».

    La ventana se reconstruye una vez por `(window_start, window_end)`, no por alerta: es la
    parte cara y las alertas de una misma pasada de inferencia la comparten.
    """
    from services.common.clients import connect_postgres, get_clickhouse_client, get_neo4j_driver
    from services.inference.scoring import load_model

    limit = limit or settings.xai_pending_limit
    conn = await connect_postgres()
    neo4j = get_neo4j_driver()
    clickhouse = get_clickhouse_client()
    model = load_model()
    done = 0
    ventanas: dict[tuple, object] = {}
    try:
        pending = await _fetch_pending(conn, limit)
        vigentes = {a["id"] for a in pending}
        for alert_id in [a for a in _FALLAS if a not in vigentes]:
            del _FALLAS[alert_id]
        for alert in pending:
            if latido is not None:
                latido.marcar()
            target_nodes = _json_list(alert["target_nodes"])
            if not target_nodes:
                continue
            node_id = target_nodes[0]
            try:
                await _explicar(conn, neo4j, clickhouse, model, ventanas, alert, node_id)
            except Exception as exc:  # noqa: BLE001 — se clasifica acá
                if es_transitoria(exc):
                    raise  # una base no responde: la pasada entera se reintenta
                fallas = _FALLAS[alert["id"]] = _FALLAS.get(alert["id"], 0) + 1
                if fallas < settings.xai_max_intentos:
                    log.warning(
                        "no se pudo explicar la alerta %d (falla %d de %d): %s: %s",
                        alert["id"], fallas, settings.xai_max_intentos,
                        type(exc).__name__, exc,
                    )
                    continue
                await _persistir_no_disponible(conn, alert, node_id, fallas, exc)
                del _FALLAS[alert["id"]]
            done += 1
        if done:
            log.info(
                "explicaciones generadas: %d (ventanas reconstruidas: %d)", done, len(ventanas)
            )
        return done
    finally:
        await conn.close()
        neo4j.close()
        clickhouse.close()


async def _explicar(conn, neo4j, clickhouse, model, ventanas, alert, node_id) -> None:
    """Explica una alerta y guarda la explicación."""
    clave = (alert["window_start"], alert["window_end"])
    window = ventanas.get(clave)
    if window is None:
        window = _cargar_ventana(neo4j, clickhouse, *clave)
        ventanas[clave] = window
    expl = explain_alert(window, node_id, model)
    ctx = {**_asset_context(neo4j, node_id), **await _ficha_del_activo(conn, node_id)}
    text = render_explanation(
        node_id=node_id,
        severity=alert["severity"] or "medium",
        score=float(alert["score"]),
        method=expl.method,
        subgraph_edges=expl.subgraph_edges,
        top_peers=expl.top_peers,
        asset_ctx=ctx,
        severity_reason=alert["severity_reason"],
        suppressed_reason=alert["suppressed_reason"],
        # NULL si no actuó ninguna regla
        auto_close_rule=alert.get("auto_close_rule"),
        feature_attribution=expl.feature_attribution,
        attribution_method=expl.attribution_method,
        logit=expl.logit,
        baseline_logit=expl.baseline_logit,
        motivo=expl.attribution_params.get("motivo"),
    )
    await _persist_explanation(
        conn, alert["id"], expl, text,
        huella=alert.get("huella"), owner=ctx.get("owner"),
    )


async def _persistir_no_disponible(conn, alert, node_id: str, fallas: int, exc: Exception) -> None:
    """Guarda que la explicación falta y por qué, tras `fallas` intentos.

    Lleva la huella de la evidencia: si la alerta se reobserva con otra, se reintenta.
    """
    motivo = f"{type(exc).__name__}: {exc}"[:300]
    expl = Explanation(
        node_id=node_id,
        method=ATTRIBUTION_UNAVAILABLE,
        score=0.0,
        mask_importance={},
        attribution_params={"motivo": motivo, "fallas": fallas},
    )
    text = render_explicacion_no_disponible(
        node_id=node_id,
        severity=alert["severity"] or "medium",
        score=float(alert["score"]),
        fallas=fallas,
    )
    await _persist_explanation(conn, alert["id"], expl, text, huella=alert.get("huella"))
    log.error(
        "alerta %d: la explicación falló %d veces (%s); queda guardada como no disponible",
        alert["id"], fallas, motivo,
    )


async def _persist_explanation(
    conn, alert_id: int, expl, text: str, *, huella: str | None = None,
    owner: str | None = None,
) -> None:
    """Guarda los dos bloques del XAI y con qué se produjeron (ADR-15).

    - `subgraph` y `features`: GNNExplainer. `features` es la magnitud de la máscara, sin
      signo.
    - `feature_attribution`, `method`, `params` y `model_version`: Integrated Gradients, con
      signo, y lo necesario para reproducirla.
    - `subgraph.alert_ref`: la huella de la evidencia explicada (`_HUELLA_SQL`).
    - `subgraph.owner`: el dueño que cita el texto, para que la API pueda ocultarlo.

    `allow_nan=False` hace fallar un NaN acá y no como JSONB inválido en PostgreSQL.
    """
    params = {
        **expl.attribution_params,
        "logit": expl.logit,
        "baseline_logit": expl.baseline_logit,
        "target_share": expl.target_share,
    }
    await conn.execute(
        """
        INSERT INTO explanations (alert_id, subgraph, features, nlg_text,
                                  method, params, model_version, feature_attribution)
        VALUES ($1, $2::jsonb, $3::jsonb, $4, $5, $6::jsonb, $7, $8::jsonb)
        """,
        alert_id,
        json.dumps({"edges": expl.subgraph_edges, "top_peers": expl.top_peers,
                    "method": expl.method, "alert_ref": huella, "owner": owner}),
        json.dumps(expl.mask_importance, allow_nan=False),
        text,
        expl.attribution_method,
        json.dumps(params, allow_nan=False),
        expl.model_version,
        json.dumps(expl.feature_attribution, allow_nan=False),
    )


def _json_list(value) -> list:
    if isinstance(value, list):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return []


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM Cognitivo — XAI + NLG determinista")
    parser.add_argument("--once", action="store_true", help="procesa pendientes y sale")
    parser.add_argument("--loop", action="store_true", help="poll continuo")
    args = parser.parse_args()

    if args.loop:
        log.info("xai-nlg en loop cada %ds", settings.xai_poll_interval_sec)
        # el healthcheck del compose mira la antigüedad de este archivo
        latido = Latido(settings.latido_archivo)
        while True:
            latido.marcar()
            try:
                asyncio.run(process_pending(latido=latido))
            except Exception as exc:  # noqa: BLE001
                log.error("error generando explicaciones: %s", exc)
            latido.marcar()
            time.sleep(settings.xai_poll_interval_sec)
    else:
        n = asyncio.run(process_pending())
        log.info("xai-nlg terminado: %d explicaciones", n)


if __name__ == "__main__":
    main()
