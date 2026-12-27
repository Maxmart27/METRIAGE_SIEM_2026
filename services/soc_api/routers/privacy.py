"""Router de privacidad: qué datos personales ve cada rol y revelado con motivo (ADR-25).

La matriz rol × categoría → nivel pide `privacy:admin`; revelar una identidad, `pii:reveal`.
El enmascaramiento en sí está en `services/soc_api/privacy.py`.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from services.common.auditoria import registrar
from services.common.config import settings
from services.soc_api import alcance
from services.soc_api.deps import get_pg
from services.soc_api.privacy import (
    CATEGORIAS,
    NIVELES_POR_CATEGORIA,
    categoria_de,
    resolver,
)
from services.soc_api.rbac import CurrentUser, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/privacy", tags=["privacy"])


# Política
@router.get("/policy")
async def get_policy(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("privacy:admin")),
) -> dict:
    """La matriz vigente. Una categoría sin fila vale `completo`; el administrador ve todo."""
    roles = await conn.fetch("SELECT id, name FROM roles ORDER BY name")
    filas = await conn.fetch(
        "SELECT r.name AS role, pp.category, pp.level, pp.updated_by, pp.updated_at "
        "FROM privacy_policy pp JOIN roles r ON r.id = pp.role_id"
    )
    por_rol: dict[str, dict] = {r["name"]: {c: "completo" for c in CATEGORIAS} for r in roles}
    for f in filas:
        por_rol.setdefault(f["role"], {c: "completo" for c in CATEGORIAS})[f["category"]] = f["level"]
    return {
        "categorias": [
            {"nombre": c, "niveles": list(NIVELES_POR_CATEGORIA[c])} for c in CATEGORIAS
        ],
        "roles": [{"rol": rol, "niveles": niveles} for rol, niveles in sorted(por_rol.items())],
    }


class CambioDePolitica(BaseModel):
    role: str = Field(min_length=1, max_length=64)
    category: str
    level: str


class PoliticaIn(BaseModel):
    cambios: list[CambioDePolitica] = Field(min_length=1, max_length=200)


@router.put("/policy")
async def update_policy(
    body: PoliticaIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("privacy:admin")),
) -> dict:
    """Cambia niveles de la matriz. Un nivel que la categoría no admite responde 422.

    Queda en `audit_log` con el valor anterior y el nuevo.
    """
    for c in body.cambios:
        if c.category not in NIVELES_POR_CATEGORIA:
            raise HTTPException(422, f"categoría desconocida: {c.category}")
        if c.level not in NIVELES_POR_CATEGORIA[c.category]:
            raise HTTPException(
                422,
                f"{c.category} admite {', '.join(NIVELES_POR_CATEGORIA[c.category])}, "
                f"no {c.level}",
            )
    roles = {
        r["name"]: r["id"]
        for r in await conn.fetch(
            "SELECT id, name FROM roles WHERE name = ANY($1::text[])",
            sorted({c.role for c in body.cambios}),
        )
    }
    if faltan := sorted({c.role for c in body.cambios} - set(roles)):
        raise HTTPException(422, f"rol inexistente: {', '.join(faltan)}")

    antes = {
        (f["role"], f["category"]): f["level"]
        for f in await conn.fetch(
            "SELECT r.name AS role, pp.category, pp.level FROM privacy_policy pp "
            "JOIN roles r ON r.id = pp.role_id"
        )
    }
    async with conn.transaction():
        for c in body.cambios:
            await conn.execute(
                """
                INSERT INTO privacy_policy (role_id, category, level, updated_by)
                VALUES ($1, $2, $3, $4)
                ON CONFLICT (role_id, category) DO UPDATE
                    SET level = EXCLUDED.level, updated_by = EXCLUDED.updated_by,
                        updated_at = now()
                """,
                roles[c.role],
                c.category,
                c.level,
                user.username,
            )
        await registrar(
            conn,
            user.username,
            "privacy.policy_updated",
            "privacy_policy",
            {
                "cambios": [
                    {
                        "role": c.role,
                        "category": c.category,
                        "antes": antes.get((c.role, c.category), "completo"),
                        "despues": c.level,
                    }
                    for c in body.cambios
                ]
            },
        )
    return {"status": "ok", "cambios": len(body.cambios)}


# Revelar con motivo
class RevelarIn(BaseModel):
    alert_id: int
    alias: str = Field(min_length=3, max_length=200)
    #: Obligatorio: justifica el acceso a un dato personal.
    reason: str = Field(min_length=1, max_length=500)


async def _identidades_de_la_alerta(conn: asyncpg.Connection, alert_id: int) -> set[str]:
    """Las identidades que muestra la alerta: activos, evidencia y subgrafo de la explicación."""
    fila = await conn.fetchrow(
        "SELECT target_nodes, target_edges FROM alerts WHERE id = $1", alert_id
    )
    if fila is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "alerta no encontrada")

    def _lista(valor):
        return json.loads(valor) if isinstance(valor, str) else (valor or [])

    ids = set(_lista(fila["target_nodes"]))
    for e in _lista(fila["target_edges"]):
        ids |= {e.get("src"), e.get("dst")}
    sub = await conn.fetchval(
        "SELECT subgraph FROM explanations WHERE alert_id = $1 ORDER BY generated_at DESC LIMIT 1",
        alert_id,
    )
    sub = json.loads(sub) if isinstance(sub, str) else (sub or {})
    for e in sub.get("edges") or []:
        ids |= {e.get("src"), e.get("dst")}
    ids |= set(sub.get("top_peers") or [])
    return {i for i in ids if i}


@router.post("/reveal")
async def reveal(
    body: RevelarIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("pii:reveal")),
) -> dict:
    """Revela una identidad de una alerta durante `PRIVACY_REVEAL_MIN` minutos.

    Sólo identidades que esa alerta muestra; fuera del alcance del usuario, 404. Mientras dura, el usuario la ve en claro en todas
    las pantallas. Queda en `privacy_reveals` y en `audit_log`.
    """
    motivo = body.reason.strip()
    if not motivo:
        raise HTTPException(422, "falta el motivo: sin motivo no se revela")
    if not await alcance.alerta_en_alcance(conn, user, body.alert_id):
        raise HTTPException(404, "alerta no encontrada")
    real = await resolver(conn, body.alias.strip())
    if real == body.alias.strip():
        raise HTTPException(404, "seudónimo desconocido")
    if real not in await _identidades_de_la_alerta(conn, body.alert_id):
        raise HTTPException(
            403, "esa identidad no aparece en la alerta: se revela en el contexto de un incidente"
        )
    infra = {
        r["asset_id"]
        for r in await conn.fetch("SELECT asset_id FROM asset_metadata WHERE infraestructura")
    }
    categoria = categoria_de(real, frozenset(infra))
    hasta = datetime.now(UTC) + timedelta(minutes=settings.privacy_reveal_min)
    await conn.execute(
        """
        INSERT INTO privacy_reveals (user_id, alert_id, entity_id, alias, category, reason, expires_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
        """,
        user.id,
        body.alert_id,
        real,
        body.alias.strip(),
        categoria,
        motivo,
        hasta,
    )
    await registrar(
        conn,
        user.username,
        "pii.reveal",
        str(body.alert_id),
        {"alias": body.alias.strip(), "categoria": categoria, "motivo": motivo,
         "hasta": hasta.isoformat()},
    )
    return {"alias": body.alias.strip(), "valor": real, "categoria": categoria,
            "expires_at": hasta.isoformat()}


@router.get("/reveals")
async def list_reveals(
    days: int = Query(default=30, ge=1, le=365),
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("privacy:admin")),
) -> dict:
    """Quién reveló qué identidad, de qué alerta, cuándo y por qué."""
    filas = await conn.fetch(
        """
        SELECT pr.id, u.username, u.full_name, pr.alert_id, pr.entity_id, pr.alias,
               pr.category, pr.reason, pr.created_at, pr.expires_at
        FROM privacy_reveals pr JOIN users u ON u.id = pr.user_id
        WHERE pr.created_at >= now() - make_interval(days => $1)
        ORDER BY pr.created_at DESC
        """,
        days,
    )
    return {
        "items": [
            {**dict(f), "created_at": f["created_at"].isoformat(),
             "expires_at": f["expires_at"].isoformat()}
            for f in filas
        ]
    }
