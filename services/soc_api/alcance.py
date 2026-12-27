"""Alcance de un usuario: qué alertas, activos y ventanas puede ver (ADR-27).

Un usuario restringido (personal de un tercero, o cualquiera con `access_scopes`
asignados) ve sólo las alertas de su alcance, los activos que aparecen en ellas y la
telemetría de esos activos en la ventana de esas alertas. Lo que queda fuera responde
404 y no 403, para no confirmar que existe (OWASP API1:2023). Un tercero sin alcance
no ve nada; el personal interno sin alcance no tiene restricción.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

#: Margen alrededor de las ventanas de las alertas para la búsqueda de telemetría.
MARGEN_TELEMETRIA = timedelta(hours=1)

#: Predicado sobre una alerta `a`: cae en algún alcance del usuario `{uid}`.
#: `starts_with` y no `LIKE`, para que `%` y `_` no actúen como comodines.
_EN_ALGUN_ALCANCE = """
EXISTS (
    SELECT 1
    FROM user_scopes us
    JOIN access_scopes s ON s.id = us.scope_id
    WHERE us.user_id = {uid}
      AND (cardinality(s.environments) = 0 OR a.environment = ANY(s.environments))
      AND (s.min_severity IS NULL
           OR array_position(ARRAY['low','medium','high','critical']::text[], a.severity)
              >= array_position(ARRAY['low','medium','high','critical']::text[], s.min_severity))
      AND (cardinality(s.asset_prefixes) = 0 OR EXISTS (
            SELECT 1
            FROM jsonb_array_elements_text(a.target_nodes) AS n(id),
                 unnest(s.asset_prefixes) AS p(prefijo)
            WHERE starts_with(n.id, p.prefijo)))
)"""


def predicado(param_restringido: int, param_usuario: int) -> str:
    """`AND (NOT $r OR <en algún alcance de $u>)` para el WHERE de alertas (alias `a`)."""
    return (
        f"\n      AND (NOT ${param_restringido}::bool OR "
        + _EN_ALGUN_ALCANCE.format(uid=f"${param_usuario}::int")
        + ")"
    )


def restringido(user: Any) -> bool:
    """Si el usuario tiene el alcance acotado. Sin usuario (tests), no."""
    return bool(getattr(user, "restringido", False))


def parametros(user: Any) -> tuple[bool, int]:
    """Los dos parámetros del predicado: `(restringido, id del usuario)`."""
    return restringido(user), int(getattr(user, "id", 0) or 0)


async def alerta_en_alcance(conn: asyncpg.Connection, user: Any, alert_id: int) -> bool:
    if not restringido(user):
        return True
    return bool(
        await conn.fetchval(
            "SELECT 1 FROM alerts a WHERE a.id = $1 AND "
            + _EN_ALGUN_ALCANCE.format(uid="$2::int"),
            alert_id,
            user.id,
        )
    )


_ALERTAS_DEL_NODO = """
FROM alerts a
WHERE (a.target_nodes ? $1
       OR a.target_edges @> jsonb_build_array(jsonb_build_object('src', $1::text))
       OR a.target_edges @> jsonb_build_array(jsonb_build_object('dst', $1::text)))
  AND """


async def nodo_en_alcance(conn: asyncpg.Connection, user: Any, nodo: str) -> bool:
    """¿El activo aparece en alguna alerta del alcance del usuario?"""
    if not restringido(user):
        return True
    return bool(
        await conn.fetchval(
            "SELECT 1 " + _ALERTAS_DEL_NODO + _EN_ALGUN_ALCANCE.format(uid="$2::int") + " LIMIT 1",
            nodo,
            user.id,
        )
    )


async def ventana_de_nodos(
    conn: asyncpg.Connection, user: Any, nodos: tuple[str, ...]
) -> tuple[datetime, datetime] | None:
    """Rango de telemetría visible de esos activos; `None` si alguno está fuera de alcance.

    Es la unión de las ventanas de sus alertas, con `MARGEN_TELEMETRIA` a cada lado.
    """
    inicio: datetime | None = None
    fin: datetime | None = None
    for nodo in nodos:
        fila = await conn.fetchrow(
            "SELECT min(a.window_start) AS ini, max(a.window_end) AS fin "
            + _ALERTAS_DEL_NODO
            + _EN_ALGUN_ALCANCE.format(uid="$2::int"),
            nodo,
            user.id,
        )
        if fila is None or fila["ini"] is None:
            return None  # un activo fuera de alcance invalida la búsqueda entera
        inicio = fila["ini"] if inicio is None else min(inicio, fila["ini"])
        fin = fila["fin"] if fin is None else max(fin, fila["fin"])
    if inicio is None or fin is None:
        return None
    return inicio - MARGEN_TELEMETRIA, fin + MARGEN_TELEMETRIA
