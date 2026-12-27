"""Router del dashboard operacional: KPIs, tendencia y rendimiento por analista.

`days` acota las métricas a los últimos N días; sin él, cubren toda la historia. Cada
métrica se fecha por su propio hecho: un incidente por su creación, el MTTR por el primer
veredicto humano, una escalación por `escalated_at`. Lo abierto, lo crítico activo, las
propuestas sin revisar y la carga son siempre el estado de ahora.

RBAC: `dashboard:read` (rol `lead`).
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, Query

from services.common.auto_close import CLOSING_RULES, SEVERIDAD_AUTO_RESUELTA
from services.soc_api.deps import Periodo, get_pg
from services.soc_api.privacy import Masker, efectivo
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/dashboard", tags=["dashboard"])

# Las absorbidas y las retenidas (ADR-29) tienen un estado terminal, pero no se cerraron: a
# la absorbida la cuenta su principal y la retenida nunca llegó a la bandeja. Contarlas
# inflaría `closed_total` y bajaría el % de cierre por regla.
_OPEN = "a.status NOT IN (SELECT name FROM alert_statuses WHERE is_terminal)"
_CLOSED = (
    "a.status IN (SELECT name FROM alert_statuses WHERE is_terminal) "
    "AND a.merged_into_id IS NULL AND a.status <> 'retained'"
)


def desde(columna: str, param: int, days: int | None, nexo: str = "AND") -> str:
    """`AND <columna> dentro del período`, o nada si no hay período.

    Los días viajan como parámetro (`$param`), nunca interpolados en el SQL.
    """
    if days is None:
        return ""
    return f" {nexo} {columna} >= now() - make_interval(days => ${param}::int)"


def con_periodo(days: int | None, *args) -> tuple:
    """Los argumentos de una consulta, con `days` al final si hay período."""
    return (*args, days) if days is not None else args


# Los mismos incidentes que muestra el listado (`GET /alerts`) sin filtros.
EN_BANDEJA = "a.merged_into_id IS NULL AND NOT a.suppressed AND a.status <> 'retained'"

# Cerradas por una regla y sin revisión humana posterior.
_RULE_CLOSED_SQL = f"""
SELECT count(*) FROM alerts a
WHERE {_CLOSED}
  AND a.auto_close_rule = ANY($1::text[])
  AND NOT EXISTS (
      SELECT 1 FROM alert_resolutions r WHERE r.alert_id = a.id AND NOT r.auto
  )
"""

# Propuestas de la regla de severidad que todavía esperan al analista.
_RULE_PENDING_SQL = f"""
SELECT count(*) FROM alerts a
WHERE {_OPEN} AND a.auto_close_rule = $1 AND a.auto_resolution_proposed
"""

# MTTR = tiempo hasta la primera resolución humana vigente de cada alerta. Las automáticas
# no entran: nacen junto con la alerta y bajarían el promedio sin que nadie la atendiera.
_MTTR_SQL = """
WITH primer_veredicto AS (
    SELECT alert_id, min(resolved_at) AS resolved_at
    FROM alert_resolutions
    WHERE NOT auto AND reverted_at IS NULL
    GROUP BY alert_id
)
SELECT count(*) AS alertas,
       COALESCE(EXTRACT(EPOCH FROM avg(p.resolved_at - a.created_at)) / 60.0, 0) AS minutos
FROM primer_veredicto p JOIN alerts a ON a.id = p.alert_id
"""


async def resumen(conn: asyncpg.Connection, days: int | None = None) -> dict:
    """KPIs del período. Los usan `GET /dashboard/summary` y el reporte ejecutivo."""
    open_count = await conn.fetchval(f"SELECT count(*) FROM alerts a WHERE {_OPEN}")
    crit_active = await conn.fetchval(
        f"SELECT count(*) FROM alerts a WHERE severity = 'critical' AND {_OPEN}"
    )
    total = await conn.fetchval(
        f"SELECT count(*) FROM alerts a WHERE {EN_BANDEJA}" + desde("a.created_at", 1, days),
        *con_periodo(days),
    )
    mttr = await conn.fetchrow(
        _MTTR_SQL + desde("p.resolved_at", 1, days, nexo="WHERE"), *con_periodo(days)
    )
    mttr_min = mttr["minutos"] if mttr else 0
    mttr_alerts = mttr["alertas"] if mttr else 0
    # Automatización: qué % de las alertas cerradas cerró la regla de supresión.
    closed_total = int(
        await conn.fetchval(
            f"SELECT count(*) FROM alerts a WHERE {_CLOSED}" + desde("a.created_at", 1, days),
            *con_periodo(days),
        )
        or 0
    )
    rule_closed = int(
        await conn.fetchval(
            _RULE_CLOSED_SQL + desde("a.created_at", 2, days),
            *con_periodo(days, sorted(CLOSING_RULES)),
        )
        or 0
    )
    rule_pct = round(100.0 * rule_closed / closed_total, 1) if closed_total else 0.0
    rule_pending = int(await conn.fetchval(_RULE_PENDING_SQL, SEVERIDAD_AUTO_RESUELTA) or 0)

    # Feedback: alertas que no llegaron a la bandeja porque un analista ya declaró benigno
    # ese activo (`scoring.apply_feedback_policy`).
    suppressed = await conn.fetchval(
        "SELECT count(*) FROM alerts WHERE suppressed" + desde("created_at", 1, days),
        *con_periodo(days),
    ) or 0
    # Aristas escritas en el grafo por veredictos humanos vigentes.
    graduated = await conn.fetchval(
        "SELECT COALESCE(sum(jsonb_array_length(graduated_edges)), 0) "
        "FROM alert_resolutions WHERE auto = FALSE AND reverted_at IS NULL"
        + desde("resolved_at", 1, days),
        *con_periodo(days),
    ) or 0
    confirmed = await conn.fetchval(
        "SELECT COALESCE(sum(jsonb_array_length(confirmed_edges)), 0) "
        "FROM alert_resolutions WHERE auto = FALSE AND reverted_at IS NULL"
        + desde("resolved_at", 1, days),
        *con_periodo(days),
    ) or 0
    # SLA: un total y no por analista, porque el plazo sólo vence sobre una alerta sin
    # asignar (`services/maintenance/sla.py`).
    sla_breached = await conn.fetchval(
        "SELECT count(*) FROM alerts a WHERE a.sla_breached" + desde("a.created_at", 1, days),
        *con_periodo(days),
    ) or 0

    return {
        "period_days": days,
        "open": int(open_count or 0),
        "critical_active": int(crit_active or 0),
        "total": int(total or 0),
        "mttr_min": round(float(mttr_min or 0), 1),
        "mttr_alerts": int(mttr_alerts or 0),
        "rule_closed_pct": rule_pct,
        "rule_closed": rule_closed,
        "closed_total": closed_total,
        "rule_proposals_pending": rule_pending,
        "suppressed_by_feedback": int(suppressed),
        "graduated_edges": int(graduated),
        "confirmed_edges": int(confirmed),
        "sla_breached": int(sla_breached),
    }


@router.get("/summary")
async def summary(
    days: Periodo = None,
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("dashboard:read")),
) -> dict:
    """KPIs del dashboard y de Reportes. Con `days`, los de los últimos N días."""
    return await resumen(conn, days)


@router.get("/trend")
async def trend(
    days: int = Query(default=14, ge=1, le=90),
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("dashboard:read")),
) -> dict:
    """Serie diaria de incidentes por severidad de los últimos `days` días.

    Cuenta los mismos incidentes que `total` en `/dashboard/summary`: los de la bandeja.
    """
    rows = await conn.fetch(
        f"""
        SELECT to_char(date_trunc('day', a.created_at), 'YYYY-MM-DD') AS day,
               a.severity, count(*) AS n
        FROM alerts a
        WHERE a.created_at >= now() - ($1::text || ' days')::interval
          AND {EN_BANDEJA}
        GROUP BY day, a.severity ORDER BY day
        """,
        str(days),
    )
    by_day: dict[str, dict] = {}
    for r in rows:
        d = by_day.setdefault(
            r["day"], {"day": r["day"], "critical": 0, "high": 0, "medium": 0, "low": 0}
        )
        if r["severity"] in d:
            d[r["severity"]] = int(r["n"])
    return {"days": days, "series": list(by_day.values())}


# Una fila por persona con casos abiertos, veredictos o escalaciones.
#
#   open / crit          carga de ahora, fuera del período;
#   resolved / mttr      alertas cuyo primer veredicto humano vigente firmó. Una propuesta
#                        aprobada la firma quien la analizó;
#   esc_out              las que escaló;
#   esc_in / esc_in_sla  las que le escalaron como líder y, de ésas, las que llegaron por
#                        SLA vencido (`escalated_by` NULL).
_RENDIMIENTO_SQL = """
WITH primer_veredicto AS (
    SELECT DISTINCT ON (r.alert_id) r.alert_id, r.analyst_id, r.resolved_at
    FROM alert_resolutions r
    WHERE NOT r.auto AND r.reverted_at IS NULL
    ORDER BY r.alert_id, r.resolved_at, r.id
),
resueltas AS (
    SELECT p.analyst_id AS uid, count(*) AS n,
           EXTRACT(EPOCH FROM avg(p.resolved_at - a.created_at)) / 60.0 AS mttr
    FROM primer_veredicto p JOIN alerts a ON a.id = p.alert_id
    WHERE p.analyst_id IS NOT NULL{resueltas}
    GROUP BY p.analyst_id
),
carga AS (
    SELECT a.assigned_to AS uid, count(*) AS abiertas,
           count(*) FILTER (WHERE a.severity = 'critical') AS criticas
    FROM alerts a
    WHERE a.assigned_to IS NOT NULL AND {abiertas}
    GROUP BY a.assigned_to
),
escaladas AS (
    SELECT a.escalated_by AS uid, count(*) AS n
    FROM alerts a
    WHERE a.escalated_by IS NOT NULL{escaladas}
    GROUP BY a.escalated_by
),
recibidas AS (
    SELECT a.escalated_to AS uid, count(*) AS n,
           count(*) FILTER (WHERE a.escalated_by IS NULL) AS por_sla
    FROM alerts a
    WHERE a.escalated_to IS NOT NULL{recibidas}
    GROUP BY a.escalated_to
)
SELECT u.id, u.full_name, u.initials, t.name AS team,
       COALESCE(c.abiertas, 0) AS open, COALESCE(c.criticas, 0) AS crit,
       COALESCE(r.n, 0) AS resolved, r.mttr,
       COALESCE(e.n, 0) AS esc_out, COALESCE(i.n, 0) AS esc_in,
       COALESCE(i.por_sla, 0) AS esc_in_sla
FROM users u
LEFT JOIN teams t ON t.id = u.team_id
LEFT JOIN carga c ON c.uid = u.id
LEFT JOIN resueltas r ON r.uid = u.id
LEFT JOIN escaladas e ON e.uid = u.id
LEFT JOIN recibidas i ON i.uid = u.id
WHERE c.uid IS NOT NULL OR r.uid IS NOT NULL OR e.uid IS NOT NULL OR i.uid IS NOT NULL
ORDER BY crit DESC, open DESC, resolved DESC, u.id
"""


async def rendimiento(
    conn: asyncpg.Connection, masker: Masker, days: int | None = None
) -> list[dict]:
    """Carga y rendimiento por analista. El nombre sale según el nivel de `personal_soc`."""
    rows = await conn.fetch(
        _RENDIMIENTO_SQL.format(
            resueltas=desde("p.resolved_at", 1, days),
            abiertas=_OPEN,
            escaladas=desde("a.escalated_at", 1, days),
            recibidas=desde("a.escalated_at", 1, days),
        ),
        *con_periodo(days),
    )
    return [
        {
            "id": r["id"],
            "name": masker.persona_soc(r["full_name"], r["initials"]),
            "initials": r["initials"],
            "team": r["team"],
            "open": int(r["open"]),
            "critical": int(r["crit"]),
            "resolved_count": int(r["resolved"]),
            # sin veredictos no hay promedio: `None`, no «0 min»
            "mttr_min": round(float(r["mttr"]), 1) if r["mttr"] is not None else None,
            "escalations_out": int(r["esc_out"]),
            "escalations_in": int(r["esc_in"]),
            "escalations_in_sla": int(r["esc_in_sla"]),
        }
        for r in rows
    ]


@router.get("/workload")
async def workload(
    days: Periodo = None,
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("dashboard:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Carga y rendimiento por analista.

    `open` y `critical` son la carga de ahora; `resolved_count`, `mttr_min` y las escalaciones,
    las del período (`days`) o de toda la historia.
    """
    return {"period_days": days, "analysts": await rendimiento(conn, efectivo(masker), days)}
