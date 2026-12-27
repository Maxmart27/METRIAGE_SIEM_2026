"""Bucle de inferencia: puntúa la ventana viva y da de alta las alertas en PostgreSQL.

Corre cada `INFERENCE_INTERVAL_SEC` (60 s) sobre una ventana de `INFERENCE_WINDOW`
(5 min). La explicación la genera aparte el servicio `xai-nlg`.

Uso:
    python -m services.inference.runner --once        # una ventana y sale
    python -m services.inference.runner --loop        # cada INFERENCE_INTERVAL_SEC
    python -m services.inference.runner --once --window-min 15   # ventana ad-hoc
"""

from __future__ import annotations

import argparse
import asyncio
import time
from datetime import UTC, datetime, timedelta

from services.common.config import non_overlapping_inference_windows, settings
from services.common.latido import Latido
from services.common.logging import get_logger

log = get_logger("inference.runner")


def run_once(window_min: int | None = None) -> int:
    """Corre una ventana de inferencia. Devuelve el nº de alertas creadas."""
    from services.common.clients import get_clickhouse_client, get_neo4j_driver

    from .loader import default_window, load_window
    from .scoring import (
        fetch_graph_criticality,
        filter_small_window,
        load_model_status,
        score_window,
        select_alerts,
    )

    if window_min is not None:
        end = datetime.now(UTC)
        start = end - timedelta(minutes=window_min)
    else:
        start, end = default_window()

    # El estado del motor se publica antes de mirar la ventana: una ventana sin
    # actividad retorna temprano y dejaría vieja la fila que informa `GET /settings`.
    model, estado = load_model_status()
    _publicar_estado(estado)

    neo4j = get_neo4j_driver()
    clickhouse = get_clickhouse_client()
    try:
        # Primero las reevaluaciones que encoló la aprobación de un período de
        # observación. Una falla acá no cuesta la ventana viva.
        try:
            asyncio.run(reevaluar_pendientes(model, neo4j, clickhouse, estado))
        except Exception as exc:  # noqa: BLE001
            log.error("no se pudo reevaluar un período de observación: %s", exc)
        window = load_window(neo4j, clickhouse, start, end)
        if window.num_nodes == 0:
            log.info("ventana sin actividad; nada que puntuar")
            return 0
        scores = score_window(window, model)
        alerts = select_alerts(window, scores)
        alerts, descartadas = filter_small_window(window, alerts)
        if descartadas:
            log.info(
                "ventana de %d nodo(s) (< %d): descartadas %d alerta(s) sin novedad "
                "estructural (%s) — el score de volumen no es interpretable en una "
                "ventana tan chica; la novedad estructural sí alerta",
                window.num_nodes,
                settings.inference_min_nodes,
                len(descartadas),
                ", ".join(a["node_id"] for a in descartadas),
            )
        if not alerts:
            log.info("sin nodos por encima del umbral (%.2f)", settings.alert_threshold)
            return 0
        # Criticidad según el grafo; la de la ficha (PostgreSQL) la pisa en `_persist`.
        criticidad_grafo = fetch_graph_criticality(neo4j, [a["node_id"] for a in alerts])
        n = asyncio.run(_persist(window, alerts, criticidad_grafo, estado))
        return n
    finally:
        neo4j.close()
        clickhouse.close()


def _publicar_estado(estado) -> None:
    """Publica qué motor se está usando, para que `GET /settings` lo informe.

    Best-effort: una falla de PostgreSQL acá no puede costar la ventana. Sin fila
    fresca, la pantalla dice que no hay observación del motor.
    """
    from services.common.clients import connect_postgres

    from .scoring import publish_engine_status

    async def _escribir() -> None:
        conn = await connect_postgres()
        try:
            await publish_engine_status(conn, estado)
        finally:
            await conn.close()

    try:
        asyncio.run(_escribir())
    except Exception as exc:  # noqa: BLE001 — ver docstring
        log.warning("no se pudo publicar el estado del motor: %s", exc)


# Reevaluación de las retenidas al aprobar un período de observación (ADR-29).
# La SOC API no tiene el modelo: siembra el lote y deja el período con
# `reeval_status = 'pending'`; la pasada siguiente lo toma.
_REEVAL_PENDIENTES_SQL = """
SELECT id FROM observation_periods
WHERE reeval_status = 'pending'
ORDER BY reeval_requested_at, id
LIMIT 5
"""

# La última ventana de cada activo con retenidas (`scoring._RETENER_SQL` la
# actualiza en cada ocurrencia).
_ULTIMAS_VENTANAS_SQL = """
SELECT DISTINCT ON (dedup_key) dedup_key, window_start, window_end
FROM alerts
WHERE observation_period_id = $1 AND status = 'retained'
ORDER BY dedup_key, window_end DESC, id DESC
"""

_DEDUP_DE_SQL = """
SELECT id, dedup_key, target_nodes FROM alerts WHERE id = ANY($1::bigint[])
"""

_PROMOVER_SQL = """
UPDATE alerts SET promoted_alert_id = $3
WHERE observation_period_id = $1 AND dedup_key = $2 AND status = 'retained'
"""

_REEVAL_HECHA_SQL = """
UPDATE observation_periods
SET reeval_status = 'done', reeval_done_at = now(), reeval_result = $2::jsonb,
    reeval_error = NULL
WHERE id = $1
"""

_REEVAL_FALLIDA_SQL = """
UPDATE observation_periods
SET reeval_status = 'failed', reeval_done_at = now(), reeval_error = $2
WHERE id = $1
"""


def agrupar_por_ventana(filas) -> dict[tuple[datetime, datetime], set[str]]:
    """`{(inicio, fin): {activos}}`: una reconstrucción por ventana, no por activo."""
    grupos: dict[tuple[datetime, datetime], set[str]] = {}
    for f in filas:
        grupos.setdefault((f["window_start"], f["window_end"]), set()).add(f["dedup_key"])
    return grupos


async def reevaluar_periodo(
    conn, periodo_id: int, model, neo4j, clickhouse, estado=None
) -> dict:
    """Reevalúa las retenidas de un período con el backbone ya sembrado.

    La última ventana de cada activo se reconstruye desde ClickHouse y se puntúa con
    el motor servido. Las alertas que siguen sobre el umbral pasan por el camino
    normal (`persist_alerts`) y sus retenidas quedan enlazadas a ellas
    (`promoted_alert_id`). Las demás quedan como histórico, incluidas las que cierra la regla
    de supresión. `estado` es el del motor que puntúa (`load_model_status`).
    """
    import json

    from .loader import load_window_ch
    from .scoring import (
        assign_severity,
        fetch_asset_criticality,
        fetch_graph_criticality,
        filter_small_window,
        persist_alerts,
        score_window,
        select_alerts,
    )

    filas = await conn.fetch(_ULTIMAS_VENTANAS_SQL, periodo_id)
    a_bandeja: dict[str, int] = {}
    for (inicio, fin), activos in sorted(agrupar_por_ventana(filas).items()):
        window = load_window_ch(neo4j, clickhouse, inicio, fin)
        if window.num_nodes == 0:
            continue
        alerts = select_alerts(window, score_window(window, model))
        alerts, _ = filter_small_window(window, alerts)
        alerts = [a for a in alerts if a["node_id"] in activos]
        if not alerts:
            continue
        nodos = [a["node_id"] for a in alerts]
        assign_severity(
            alerts,
            grafo=fetch_graph_criticality(neo4j, nodos),
            ficha=await fetch_asset_criticality(conn, nodos),
        )
        ids = await persist_alerts(conn, window, alerts, estado)
        # `persist_alerts` anota `suppressed`: una suprimida nace cerrada
        visibles = {a["node_id"] for a in alerts if not a.get("suppressed")}
        for fila in await conn.fetch(_DEDUP_DE_SQL, ids):
            crudos = fila["target_nodes"]
            nodos_fila = crudos if isinstance(crudos, list) else json.loads(crudos or "[]")
            # La principal de un incidente fusionado responde por todos sus activos; la
            # alerta propia de un activo tiene prioridad sobre ella.
            for nodo in visibles.intersection(nodos_fila):
                if nodo == fila["dedup_key"] or nodo not in a_bandeja:
                    a_bandeja[nodo] = int(fila["id"])
    for nodo, alert_id in a_bandeja.items():
        await conn.execute(_PROMOVER_SQL, periodo_id, nodo, alert_id)
    resultado = {
        "activos": len(filas),
        "a_bandeja": len(a_bandeja),
        "historico": len(filas) - len(a_bandeja),
        "alertas": sorted(set(a_bandeja.values())),
    }
    await conn.execute(_REEVAL_HECHA_SQL, periodo_id, json.dumps(resultado))
    await conn.execute(
        "INSERT INTO audit_log (actor, action, target, payload) VALUES ($1,$2,$3,$4::jsonb)",
        "inference",
        "backbone.period_reevaluated",
        str(periodo_id),
        json.dumps(resultado),
    )
    return resultado


async def reevaluar_pendientes(model, neo4j, clickhouse, estado=None) -> list[int]:
    """Reevalúa los períodos encolados. Devuelve los ids reevaluados."""
    from services.common.clients import connect_postgres

    conn = await connect_postgres()
    hechos: list[int] = []
    try:
        for fila in await conn.fetch(_REEVAL_PENDIENTES_SQL):
            pid = int(fila["id"])
            try:
                resultado = await reevaluar_periodo(
                    conn, pid, model, neo4j, clickhouse, estado
                )
            except Exception as exc:  # noqa: BLE001 — queda registrado y no se reintenta solo
                log.error("reevaluación del período %d fallida: %s", pid, exc)
                await conn.execute(_REEVAL_FALLIDA_SQL, pid, str(exc)[:500])
                continue
            log.info(
                "período %d reevaluado: %d activo(s), %d a la bandeja, %d como histórico",
                pid, resultado["activos"], resultado["a_bandeja"], resultado["historico"],
            )
            hechos.append(pid)
    finally:
        await conn.close()
    return hechos


async def _persist(window, alerts, criticidad_grafo, estado) -> int:
    from services.common.clients import connect_postgres

    from .scoring import assign_severity, fetch_asset_criticality, persist_alerts

    conn = await connect_postgres()
    try:
        # La severidad base se fija antes de la política de feedback, que
        # `persist_alerts` aplica sobre ella.
        ficha = await fetch_asset_criticality(conn, [a["node_id"] for a in alerts])
        assign_severity(alerts, grafo=criticidad_grafo, ficha=ficha)
        ids = await persist_alerts(conn, window, alerts, estado)
        return len(ids)
    finally:
        await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM Cognitivo — batch de inferencia STGCN")
    parser.add_argument("--once", action="store_true", help="corre una ventana y sale")
    parser.add_argument("--loop", action="store_true", help="corre cada INFERENCE_INTERVAL_SEC")
    parser.add_argument("--window-min", type=int, default=None, help="ventana ad-hoc en minutos")
    args = parser.parse_args()

    if args.loop:
        log.info("inferencia en loop cada %ds", settings.inference_interval_sec)
        # Sólo en `--loop`: con `--once` no hay cadencia que revisar.
        if cadencia := non_overlapping_inference_windows():
            intervalo, ventana = cadencia
            log.warning(
                "INFERENCE_INTERVAL_SEC=%ds >= la ventana de %ds: las ventanas quedan "
                "DISJUNTAS. Cada tramo de tráfico se puntúa una sola vez y entero, con "
                "la línea de base mezclada con el incidente, y la deduplicación puede "
                "absorber una detección real en una alerta previa. Si no es deliberado, "
                "bajalo (default 60). Ver services/common/config.py",
                intervalo,
                ventana,
            )
        # El healthcheck del compose mira la antigüedad de este archivo. Se marca
        # antes y después de cada pasada porque una puede ser larga.
        latido = Latido(settings.latido_archivo)
        while True:
            latido.marcar()
            try:
                run_once(args.window_min)
            except Exception as exc:  # noqa: BLE001 — no morir por una ventana
                log.error("error en la ventana de inferencia: %s", exc)
            latido.marcar()
            time.sleep(settings.inference_interval_sec)
    else:
        n = run_once(args.window_min)
        log.info("inferencia terminada: %d alertas", n)


if __name__ == "__main__":
    main()
