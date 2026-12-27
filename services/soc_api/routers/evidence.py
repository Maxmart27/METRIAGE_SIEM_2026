"""Router de evidencia: preservación legal con doble aprobación y paquete pericial (ADR-26).

Pedir una preservación usa `evidence:hold`; decidirla, liberarla o bajar su paquete,
`evidence:approve`. La decide otra persona que quien la pidió, lo que también impone un CHECK
de la base. Un usuario con alcance sólo puede pedirla, sobre lo suyo. Todo queda en `audit_log`
(`hold.*`). Procedimiento: docs/custodia.md §5 y §6.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import Response
from pydantic import AwareDatetime, BaseModel, Field, field_validator

from services.common.auditoria import registrar
from services.common.paquete import armar_zip
from services.soc_api import alcance
from services.soc_api.deps import get_clickhouse, get_pg
from services.soc_api.preservacion import copiar_a_boveda, nodos_y_ventana, reunir_paquete
from services.soc_api.rbac import CurrentUser, require_any_permission, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/evidence", tags=["evidence"])


async def _sin_alcance(request: Request, conn: asyncpg.Connection, user: CurrentUser) -> CurrentUser:
    """403 a un usuario con alcance: una preservación puede cubrir toda la organización."""
    if alcance.restringido(user):
        await registrar(
            conn, user.username, "authz.denied", request.url.path,
            {"reason": "con alcance", "method": request.method}, resultado="denied",
        )
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "las preservaciones son de toda la organización: un usuario con alcance no las ve "
            "ni las decide",
        )
    return user


async def lector(
    request: Request,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_any_permission("evidence:hold", "evidence:approve")),
) -> CurrentUser:
    return await _sin_alcance(request, conn, user)


async def aprobador(
    request: Request,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("evidence:approve")),
) -> CurrentUser:
    return await _sin_alcance(request, conn, user)


class HoldIn(BaseModel):
    case_ref: str = Field(min_length=2, max_length=200)
    reason: str = Field(min_length=10, max_length=2000)
    alert_ids: list[int] = Field(default_factory=list, max_length=200)
    nodes: list[str] = Field(default_factory=list, max_length=200)
    desde: AwareDatetime | None = None
    hasta: AwareDatetime | None = None

    @field_validator("case_ref", "reason")
    @classmethod
    def _limpio(cls, v: str) -> str:
        return v.strip()


class DecisionIn(BaseModel):
    reason: str | None = Field(default=None, max_length=2000)


_SELECT = """
SELECT h.id, h.case_ref, h.reason, h.alert_ids, h.nodes, h.desde, h.hasta, h.state,
       h.requested_by, h.requested_at, h.decided_by, h.decided_at, h.decision_reason,
       h.copied_events, h.released_by, h.released_at, h.release_reason,
       r.username AS requested_by_name, d.username AS decided_by_name,
       l.username AS released_by_name
FROM legal_holds h
JOIN users r ON r.id = h.requested_by
LEFT JOIN users d ON d.id = h.decided_by
LEFT JOIN users l ON l.id = h.released_by
"""


def _fila(r: Any) -> dict[str, Any]:
    out = dict(r)
    out["alert_ids"] = [int(a) for a in out["alert_ids"] or []]
    out["nodes"] = list(out["nodes"] or [])
    return out


async def _hold(conn: asyncpg.Connection, hold_id: int, *, bloquear: bool = False) -> dict:
    fila = await conn.fetchrow(
        _SELECT + " WHERE h.id = $1" + (" FOR UPDATE OF h" if bloquear else ""), hold_id
    )
    if fila is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "preservación no encontrada")
    return _fila(fila)


def _motivo(body: DecisionIn | None, que: str) -> str:
    motivo = ((body.reason if body else None) or "").strip()
    if not motivo:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, f"falta el motivo para {que}: queda en la auditoría"
        )
    return motivo


def _clickhouse(ch: Any) -> Any:
    if ch is None:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "ClickHouse no está disponible: la bóveda vive ahí",
        )
    return ch


# Estado
@router.get("/status")
async def evidence_status(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(
        require_any_permission("evidence:hold", "evidence:approve", "audit:read")
    ),
) -> dict:
    """El último sello de época y cuántas preservaciones hay en cada estado."""
    ultimo = await conn.fetchrow(
        "SELECT seq, sealed_at, hasta, key_id, batches, audit_seq, tsa_token IS NOT NULL AS tsa "
        "FROM evidence_seals ORDER BY seq DESC LIMIT 1"
    )
    por_estado = {
        r["state"]: r["n"]
        for r in await conn.fetch("SELECT state, count(*) AS n FROM legal_holds GROUP BY state")
    }
    return {
        "ultimo_sello": dict(ultimo) if ultimo else None,
        "sellos": await conn.fetchval("SELECT count(*) FROM evidence_seals"),
        "preservaciones": por_estado,
        "generado": datetime.now(UTC).isoformat(),
    }


# Preservaciones
@router.get("/holds")
async def list_holds(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(lector),
) -> dict:
    filas = await conn.fetch(_SELECT + " ORDER BY h.id DESC LIMIT 200")
    return {"items": [_fila(f) for f in filas]}


@router.post("/holds", status_code=status.HTTP_201_CREATED)
async def request_hold(
    body: HoldIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("evidence:hold")),
) -> dict:
    """Pide una preservación de alertas y/o activos. No copia nada hasta que otra persona la apruebe.

    Sin rango, toma el de las alertas con una hora de margen. Un usuario con alcance sólo puede
    preservar lo de su alcance (404 si no).
    """
    if not body.alert_ids and not body.nodes:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "hay que preservar alguna alerta o algún activo"
        )
    for aid in body.alert_ids:
        if not await alcance.alerta_en_alcance(conn, user, aid):
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"alerta no encontrada: {aid}")
    for nodo in body.nodes:
        if not await alcance.nodo_en_alcance(conn, user, nodo):
            raise HTTPException(status.HTTP_404_NOT_FOUND, f"activo no encontrado: {nodo}")
    try:
        nodos, desde, hasta, faltan = await nodos_y_ventana(
            conn, body.alert_ids, body.nodes, body.desde, body.hasta
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from exc
    if faltan:
        raise HTTPException(
            status.HTTP_404_NOT_FOUND, f"alerta no encontrada: {', '.join(map(str, faltan))}"
        )
    if hasta <= desde:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "el rango termina antes de empezar")
    async with conn.transaction():
        hold_id = await conn.fetchval(
            """
            INSERT INTO legal_holds (case_ref, reason, alert_ids, nodes, desde, hasta, requested_by)
            VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id
            """,
            body.case_ref,
            body.reason,
            sorted(set(body.alert_ids)),
            nodos,
            desde,
            hasta,
            user.id,
        )
        await registrar(
            conn,
            user.username,
            "hold.requested",
            str(hold_id),
            {
                "case_ref": body.case_ref,
                "alert_ids": sorted(set(body.alert_ids)),
                "nodes": nodos,
                "desde": desde,
                "hasta": hasta,
            },
        )
    return await _hold(conn, hold_id)


def _cuatro_ojos(hold: dict, user: CurrentUser, que: str) -> None:
    if hold["state"] != "pending":
        raise HTTPException(status.HTTP_409_CONFLICT, f"la preservación ya está {hold['state']}")
    if hold["requested_by"] == user.id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, f"cuatro ojos: {que} la decide alguien distinto de quien la pidió"
        )
    if user.party_id is not None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "decidir una preservación es de personal interno")


@router.post("/holds/{hold_id}/approve")
async def approve_hold(
    hold_id: int,
    body: DecisionIn | None = None,
    conn: asyncpg.Connection = Depends(get_pg),
    clickhouse=Depends(get_clickhouse),
    user: CurrentUser = Depends(aprobador),
) -> dict:
    """Aprueba la preservación y copia a la bóveda los eventos, sus lotes y sus pruebas.

    Si la copia falla, la preservación sigue pendiente (502).
    """
    ch = _clickhouse(clickhouse)
    motivo = ((body.reason if body else None) or "").strip() or None
    async with conn.transaction():
        hold = await _hold(conn, hold_id, bloquear=True)
        _cuatro_ojos(hold, user, "una preservación")
        try:
            copia = await asyncio.to_thread(
                copiar_a_boveda, ch, hold_id, hold["nodes"], hold["desde"], hold["hasta"]
            )
        except Exception as exc:  # noqa: BLE001 - el driver levanta de todo
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY,
                f"no se pudo copiar a la bóveda: la preservación sigue pendiente ({exc})",
            ) from exc
        await conn.execute(
            """
            UPDATE legal_holds
               SET state = 'active', decided_by = $2, decided_at = now(),
                   decision_reason = $3, copied_events = $4
             WHERE id = $1
            """,
            hold_id,
            user.id,
            motivo,
            copia["eventos"],
        )
        await registrar(conn, user.username, "hold.approved", str(hold_id), {"copia": copia})
    return {**(await _hold(conn, hold_id)), "copia": copia}


@router.post("/holds/{hold_id}/reject")
async def reject_hold(
    hold_id: int,
    body: DecisionIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(aprobador),
) -> dict:
    motivo = _motivo(body, "rechazarla")
    async with conn.transaction():
        hold = await _hold(conn, hold_id, bloquear=True)
        _cuatro_ojos(hold, user, "una preservación")
        await conn.execute(
            "UPDATE legal_holds SET state = 'rejected', decided_by = $2, decided_at = now(), "
            "decision_reason = $3 WHERE id = $1",
            hold_id,
            user.id,
            motivo,
        )
        await registrar(conn, user.username, "hold.rejected", str(hold_id), {"motivo": motivo})
    return await _hold(conn, hold_id)


@router.post("/holds/{hold_id}/release")
async def release_hold(
    hold_id: int,
    body: DecisionIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(aprobador),
) -> dict:
    """Libera una preservación activa. La bóveda no se borra (docs/custodia.md §5)."""
    motivo = _motivo(body, "liberarla")
    async with conn.transaction():
        hold = await _hold(conn, hold_id, bloquear=True)
        if hold["state"] != "active":
            raise HTTPException(status.HTTP_409_CONFLICT, f"la preservación está {hold['state']}")
        await conn.execute(
            "UPDATE legal_holds SET state = 'released', released_by = $2, released_at = now(), "
            "release_reason = $3 WHERE id = $1",
            hold_id,
            user.id,
            motivo,
        )
        await registrar(conn, user.username, "hold.released", str(hold_id), {"motivo": motivo})
    return await _hold(conn, hold_id)


@router.get("/holds/{hold_id}/package")
async def hold_package(
    hold_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    clickhouse=Depends(get_clickhouse),
    user: CurrentUser = Depends(aprobador),
) -> Response:
    """Paquete pericial (ZIP) de una preservación aprobada, con su verificador autónomo."""

    ch = _clickhouse(clickhouse)
    hold = await _hold(conn, hold_id)
    if hold["state"] not in ("active", "released"):
        raise HTTPException(
            status.HTTP_409_CONFLICT, "sólo una preservación aprobada tiene paquete"
        )
    archivos = await reunir_paquete(conn, ch, hold)
    zip_bytes, manifiesto = armar_zip(
        f"preservacion-{hold_id}",
        archivos,
        hold_id=hold_id,
        case_ref=hold["case_ref"],
        generado_por=user.username,
    )
    await registrar(
        conn,
        user.username,
        "hold.package_exported",
        str(hold_id),
        {"manifiesto_sha256": manifiesto, "archivos": len(archivos), "bytes": len(zip_bytes)},
    )
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={
            "Content-Disposition": f"attachment; filename=preservacion-{hold_id}.zip",
            "X-Manifiesto-SHA256": manifiesto,
        },
    )
