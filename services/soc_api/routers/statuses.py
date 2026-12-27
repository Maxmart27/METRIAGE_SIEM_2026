"""Router de estados de alerta: el SOC los crea, edita y borra sin migraciones.

RBAC: lectura `alerts:read`; escritura `admin:all`.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from services.common.auditoria import registrar
from services.soc_api.deps import get_pg
from services.soc_api.rbac import CurrentUser, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/statuses", tags=["statuses"])

#: Estados del sistema que no se editan desde acá: `merged` (absorbida por una fusión) y
#: `retained` (período de observación, ADR-29). Los dos tienen que ser terminales.
_RESERVADOS = frozenset({"merged", "retained"})

#: Estados que el código usa por nombre, con el `is_terminal` que tienen que conservar. Se
#: puede cambiar cómo se muestran, pero no borrarlos.
_FIJOS = {"open": False, "resolved": True}


def _no_reservado(name: str) -> None:
    if name in _RESERVADOS:
        raise HTTPException(
            status_code=409, detail=f"«{name}» es un estado del sistema: no se edita ni se borra"
        )


class StatusIn(BaseModel):
    name: str
    display: str
    ordinal: int = 0
    is_terminal: bool = False


@router.get("")
async def list_statuses(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    rows = await conn.fetch(
        "SELECT name, display, ordinal, is_terminal FROM alert_statuses ORDER BY ordinal"
    )
    return {"items": [dict(r) for r in rows]}


@router.post("")
async def upsert_status(
    body: StatusIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    # Se audita porque `is_terminal` decide qué cuenta como cerrado en el dashboard.
    _no_reservado(body.name)
    if _FIJOS.get(body.name, body.is_terminal) != body.is_terminal:
        raise HTTPException(
            status_code=409,
            detail=f"«{body.name}» es un estado del sistema: no cambia si es terminal o no",
        )
    await conn.execute(
        """
        INSERT INTO alert_statuses (name, display, ordinal, is_terminal)
        VALUES ($1, $2, $3, $4)
        ON CONFLICT (name) DO UPDATE
            SET display = EXCLUDED.display, ordinal = EXCLUDED.ordinal,
                is_terminal = EXCLUDED.is_terminal
        """,
        body.name, body.display, body.ordinal, body.is_terminal,
    )
    await registrar(conn, user.username, "status.upserted", body.name, body.model_dump())
    return {"status": "ok", "name": body.name}


@router.delete("/{name}")
async def delete_status(
    name: str,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    _no_reservado(name)
    if name in _FIJOS:
        raise HTTPException(
            status_code=409, detail=f"«{name}» es un estado del sistema: no se borra"
        )
    in_use = await conn.fetchval("SELECT 1 FROM alerts WHERE status = $1 LIMIT 1", name)
    if in_use:
        raise HTTPException(status_code=409, detail="estado en uso por alertas; no se puede borrar")
    await conn.execute("DELETE FROM alert_statuses WHERE name = $1", name)
    await registrar(conn, user.username, "status.deleted", name, {})
    return {"status": "ok", "deleted": name}
