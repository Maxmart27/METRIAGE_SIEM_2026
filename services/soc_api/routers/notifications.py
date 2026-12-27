"""Router de notificaciones: los avisos de la campana de la barra superior.

Avisa de una escalación al líder (`escalation`) o de un SLA vencido (`sla_breach`), sin canales
externos. Los escribe `services.common.escalacion`; acá se leen y se marcan como leídos.

La fila no guarda texto: el título y los nombres se arman al leer, según el rol. Cada usuario
ve sólo sus avisos, y sólo los de alertas de su alcance. RBAC: `alerts:read`.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Query

from services.soc_api import alcance
from services.soc_api.deps import get_pg
from services.soc_api.privacy import Masker, efectivo, registrar_alias
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/notifications", tags=["notifications"])

_FROM = """
FROM notifications n
JOIN alerts a ON a.id = n.alert_id
WHERE n.user_id = $1"""

_LISTADO_SQL = (
    """
SELECT n.id, n.kind, n.alert_id, n.created_at, n.read_at, n.actor_id,
       a.title, a.severity, a.status, a.target_nodes, a.target_edges,
       u.full_name AS actor_name, u.initials AS actor_initials
FROM notifications n
JOIN alerts a ON a.id = n.alert_id
LEFT JOIN users u ON u.id = n.actor_id
WHERE n.user_id = $1
  AND ($2::bool OR n.read_at IS NULL)"""
    + alcance.predicado(3, 4)
    + """
ORDER BY n.created_at DESC, n.id DESC
LIMIT $5
"""
)

_SIN_LEER_SQL = "SELECT count(*)" + _FROM + " AND n.read_at IS NULL" + alcance.predicado(2, 3)


def _json(valor: Any, default: Any) -> Any:
    if valor is None:
        return default
    if isinstance(valor, (list, dict)):
        return valor
    try:
        return json.loads(valor)
    except (TypeError, ValueError):
        return default


def _identidades(r: Any) -> list[str]:
    """Las identidades que puede citar el título de la alerta."""
    nodos = list(_json(r["target_nodes"], []))
    for e in _json(r["target_edges"], []):
        nodos += [e.get("src"), e.get("dst")]
    return [n for n in nodos if n]


def _aviso(r: Any, masker: Masker) -> dict:
    return {
        "id": r["id"],
        "kind": r["kind"],
        "alert_id": r["alert_id"],
        "created_at": r["created_at"].isoformat(),
        "read_at": r["read_at"].isoformat() if r["read_at"] else None,
        "title": masker.texto(r["title"], _identidades(r)),
        "severity": r["severity"],
        "status": r["status"],
        # None = el sistema
        "actor": masker.persona_soc(r["actor_name"], r["actor_initials"])
        if r["actor_id"] is not None
        else None,
    }


@router.get("")
async def list_notifications(
    include_read: bool = Query(default=True, description="incluye las ya leídas"),
    limit: int = Query(default=20, ge=1, le=100),
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Los avisos del usuario, del más nuevo al más viejo, y cuántos siguen sin leer."""
    masker = efectivo(masker)
    rows = await conn.fetch(
        _LISTADO_SQL, user.id, include_read, *alcance.parametros(user), limit
    )
    sin_leer = await conn.fetchval(_SIN_LEER_SQL, user.id, *alcance.parametros(user))
    items = [_aviso(r, masker) for r in rows]
    await registrar_alias(conn, masker)
    return {"unread": int(sin_leer or 0), "items": items}


@router.post("/{notification_id}/read")
async def mark_read(
    notification_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    """Marca un aviso propio como leído. Uno ajeno responde 404."""
    existe = await conn.fetchval(
        "SELECT 1 FROM notifications WHERE id = $1 AND user_id = $2", notification_id, user.id
    )
    if not existe:
        raise HTTPException(status_code=404, detail="notificación no encontrada")
    await conn.execute(
        "UPDATE notifications SET read_at = now() "
        "WHERE id = $1 AND user_id = $2 AND read_at IS NULL",
        notification_id,
        user.id,
    )
    return {"status": "ok", "id": notification_id}


@router.post("/read-all")
async def mark_all_read(
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    """Marca como leídos todos los avisos propios."""
    marcadas = await conn.fetchval(
        "WITH m AS (UPDATE notifications SET read_at = now() "
        "WHERE user_id = $1 AND read_at IS NULL RETURNING 1) SELECT count(*) FROM m",
        user.id,
    )
    return {"status": "ok", "marked": int(marcadas or 0)}
