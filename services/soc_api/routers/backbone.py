"""Router del backbone de un despliegue nuevo (ADR-29): Configuración → Backbone.

Períodos de observación, propuestas, aprobación, lotes sembrados con su reversión, alertas
retenidas y estado del directorio. La lógica está en `services.soc_api.siembra`.

RBAC: leer pide `backbone:read` y cambiar algo, `admin:all`. En los dos casos, sin alcance:
la sección es de toda la organización.
"""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field

from services.common.auditoria import registrar
from services.common.config import settings
from services.common.escalacion import MAX_MOTIVO
from services.common.periodo import normalizar_cidrs
from services.soc_api import alcance, siembra
from services.soc_api.deps import get_neo4j, get_pg
from services.soc_api.privacy import Masker, efectivo, registrar_alias, resolver
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    from neo4j import Driver

router = APIRouter(prefix="/backbone", tags=["backbone"])

#: Tope del plazo de un período de observación, en días.
MAX_DIAS = 90
MAX_HORAS_DIRECTORIO = 720


async def _sin_alcance(request: Request, conn, user: CurrentUser) -> CurrentUser:
    if alcance.restringido(user):
        await registrar(
            conn, user.username, "authz.denied", request.url.path,
            {"reason": "con alcance", "method": request.method}, resultado="denied",
        )
        raise HTTPException(
            status_code=403,
            detail="la sección de backbone es de toda la organización: un usuario con "
            "alcance no la ve",
        )
    return user


async def lector(
    request: Request,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("backbone:read")),
) -> CurrentUser:
    return await _sin_alcance(request, conn, user)


async def admin(
    request: Request,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("admin:all")),
) -> CurrentUser:
    return await _sin_alcance(request, conn, user)


def _iso(valor) -> str | None:
    return valor.isoformat() if valor else None


def _json(valor: Any, default: Any) -> Any:
    if valor is None:
        return default
    return json.loads(valor) if isinstance(valor, str) else valor


# Estado
_VIVOS_SQL = """
SELECT p.id, p.status, p.scope_cidrs, p.scope_assets, p.opened_at, p.ends_at, p.closed_at,
       p.reeval_status
FROM observation_periods p
WHERE p.status IN ('open', 'in_review') OR p.reeval_status = 'pending'
ORDER BY p.id
"""

_CONTEOS_SQL = """
SELECT
  (SELECT count(*) FROM backbone_proposals WHERE status = 'pending') AS propuestas,
  (SELECT count(*) FROM observation_periods WHERE reeval_status = 'pending') AS reevaluaciones
"""

_ULTIMA_SYNC_SQL = """
SELECT id, started_at, finished_at, ok, error, tls, users, computers, cards, pairs, new_pairs
FROM directory_syncs ORDER BY id DESC LIMIT 1
"""

_CONFIG_SQL = """
SELECT observation_days, observation_min_days, observation_min_occurrences, internal_ranges,
       directory_sync_hours, timezone
FROM soc_settings WHERE id = 1
"""


def _periodo_breve(p, masker: Masker) -> dict:
    return {
        "id": p["id"],
        "status": p["status"],
        "global": not (p["scope_cidrs"] or p["scope_assets"]),
        "cidrs": list(p["scope_cidrs"] or []),
        "assets": masker.entidades(list(p["scope_assets"] or [])),
        "opened_at": _iso(p["opened_at"]),
        "ends_at": _iso(p["ends_at"]),
        "closed_at": _iso(p["closed_at"]),
        "reeval_status": p["reeval_status"],
    }


def _sync(fila) -> dict | None:
    if fila is None:
        return None
    return {
        "id": fila["id"], "started_at": _iso(fila["started_at"]),
        "finished_at": _iso(fila["finished_at"]), "ok": fila["ok"], "error": fila["error"],
        "tls": fila["tls"], "users": fila["users"], "computers": fila["computers"],
        "cards": fila["cards"], "pairs": fila["pairs"], "new_pairs": fila["new_pairs"],
    }


@router.get("/status")
async def estado(
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j: Driver = Depends(get_neo4j),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    """Backbone vivo, períodos, pendientes y directorio: lo que muestra la franja global."""
    masker = efectivo(masker)
    vivos = [_periodo_breve(p, masker) for p in await conn.fetch(_VIVOS_SQL)]
    conteos = await conn.fetchrow(_CONTEOS_SQL)
    sync = await conn.fetchrow(_ULTIMA_SYNC_SQL)
    await registrar_alias(conn, masker)
    return {
        "live_backbone_empty": await asyncio.to_thread(siembra.backbone_vivo_vacio, neo4j),
        "periods": vivos,
        "pending_proposals": int(conteos["propuestas"] or 0),
        "pending_reevaluations": int(conteos["reevaluaciones"] or 0),
        "directory": {
            "enabled": bool(settings.ldap_url),
            "tls_disabled": bool(settings.ldap_url) and settings.ldap_permitir_sin_tls
            and not settings.ldap_starttls and not settings.ldap_url.lower().startswith("ldaps"),
            "last_sync": _sync(sync),
        },
    }


# Configuración
class ConfigIn(BaseModel):
    observation_days: int = Field(ge=1, le=MAX_DIAS)
    observation_min_days: int = Field(ge=1, le=MAX_DIAS)
    observation_min_occurrences: int = Field(ge=1, le=100_000)
    internal_ranges: list[str] = Field(default_factory=list, max_length=200)
    directory_sync_hours: int = Field(ge=1, le=MAX_HORAS_DIRECTORIO)
    timezone: str = Field(min_length=1, max_length=64)


def _config(fila) -> dict:
    return {
        "observation_days": fila["observation_days"],
        "observation_min_days": fila["observation_min_days"],
        "observation_min_occurrences": fila["observation_min_occurrences"],
        "internal_ranges": list(fila["internal_ranges"] or []),
        "directory_sync_hours": fila["directory_sync_hours"],
        "timezone": fila["timezone"],
    }


@router.get("/settings")
async def leer_config(
    conn: asyncpg.Connection = Depends(get_pg), _u: CurrentUser = Depends(lector)
) -> dict:
    return _config(await conn.fetchrow(_CONFIG_SQL))


_GUARDAR_CONFIG_SQL = """
UPDATE soc_settings SET observation_days = $1, observation_min_days = $2,
       observation_min_occurrences = $3, internal_ranges = $4::text[],
       directory_sync_hours = $5, timezone = $6, updated_at = now()
WHERE id = 1
"""

_ZONA_SQL = "SELECT EXISTS (SELECT 1 FROM pg_timezone_names WHERE name = $1)"


@router.put("/settings")
async def guardar_config(
    body: ConfigIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(admin),
) -> dict:
    """Guarda plazo, mínimos de repetición, rangos propios, intervalo del directorio y zona."""
    if body.observation_min_days > body.observation_days:
        raise HTTPException(
            status_code=422,
            detail="el mínimo de días distintos no puede superar el plazo del período",
        )
    try:
        rangos = normalizar_cidrs(body.internal_ranges)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if not await conn.fetchval(_ZONA_SQL, body.timezone):
        raise HTTPException(status_code=422, detail=f"zona horaria desconocida: {body.timezone}")
    antes = _config(await conn.fetchrow(_CONFIG_SQL))
    await conn.execute(
        _GUARDAR_CONFIG_SQL, body.observation_days, body.observation_min_days,
        body.observation_min_occurrences, rangos, body.directory_sync_hours, body.timezone,
    )
    despues = _config(await conn.fetchrow(_CONFIG_SQL))
    await registrar(
        conn, user.username, "settings.updated", "soc_settings",
        {"section": "backbone", "before": antes, "after": despues},
    )
    return despues


# Períodos
_PERIODOS_SQL = """
SELECT p.id, p.status, p.scope_cidrs, p.scope_assets, p.opened_at, p.ends_at, p.closed_at,
       p.cancelled_at, p.cancel_reason, p.reeval_status, p.reeval_done_at, p.reeval_result,
       p.reeval_error,
       uo.username AS opened_by, uc.username AS cancelled_by,
       (SELECT count(*) FROM alerts a
         WHERE a.observation_period_id = p.id AND a.status = 'retained') AS retenidas
FROM observation_periods p
LEFT JOIN users uo ON uo.id = p.opened_by
LEFT JOIN users uc ON uc.id = p.cancelled_by
ORDER BY p.id DESC
LIMIT $1
"""


@router.get("/periods")
async def periodos(
    limit: int = Query(default=50, ge=1, le=500),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    masker = efectivo(masker)
    items = []
    for p in await conn.fetch(_PERIODOS_SQL, limit):
        d = _periodo_breve(p, masker)
        d.update(
            cancelled_at=_iso(p["cancelled_at"]),
            cancel_reason=masker.nota(p["cancel_reason"]),
            opened_by=masker.persona_soc(p["opened_by"]),
            cancelled_by=masker.persona_soc(p["cancelled_by"]),
            reeval_done_at=_iso(p["reeval_done_at"]),
            reeval_result=_json(p["reeval_result"], None),
            reeval_error=p["reeval_error"],
            retained=int(p["retenidas"] or 0),
        )
        items.append(d)
    await registrar_alias(conn, masker)
    return {"items": items}


class PeriodoIn(BaseModel):
    cidrs: list[str] = Field(default_factory=list, max_length=200)
    assets: list[str] = Field(default_factory=list, max_length=5_000)


@router.post("/periods", status_code=201)
async def abrir(
    body: PeriodoIn,
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    user: CurrentUser = Depends(admin),
) -> dict:
    """Abre un período de observación. Sin rangos ni activos, es global."""
    masker = efectivo(masker)
    activos = body.assets
    if not masker.ve_todo:
        activos = [await resolver(conn, a.strip()) for a in activos]
    out = await siembra.abrir_periodo(conn, user, body.cidrs, activos)
    siembra.olvidar_cache()
    return out


class CancelarIn(BaseModel):
    reason: str | None = Field(default=None, max_length=MAX_MOTIVO)


@router.post("/periods/{periodo_id}/cancel")
async def cancelar(
    periodo_id: int,
    body: CancelarIn | None = None,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(admin),
) -> dict:
    """Cancela un período vivo; el motivo es opcional."""
    motivo = ((body.reason if body else None) or "").strip() or None
    out = await siembra.cancelar_periodo(conn, user, periodo_id, motivo)
    siembra.olvidar_cache()
    return out


# Propuestas
_PROPUESTA_BASE = """
SELECT p.id, p.origin, p.period_id, p.status, p.created_at, p.updated_at, p.summary,
       p.approved_at, u.username AS approved_by,
       (SELECT count(*) FROM backbone_proposal_pairs pp WHERE pp.proposal_id = p.id) AS pares,
       (SELECT b.id FROM seed_batches b WHERE b.proposal_id = p.id) AS batch_id
FROM backbone_proposals p
LEFT JOIN users u ON u.id = p.approved_by
"""

_PROPUESTAS_SQL = _PROPUESTA_BASE + """
WHERE ($1::text IS NULL OR p.status = $1)
ORDER BY p.id DESC
LIMIT $2
"""

_PROPUESTA_SQL = _PROPUESTA_BASE + "WHERE p.id = $1"


def _propuesta(p, masker: Masker) -> dict:
    return {
        "id": p["id"], "origin": p["origin"], "period_id": p["period_id"],
        "status": p["status"], "created_at": _iso(p["created_at"]),
        "updated_at": _iso(p["updated_at"]), "summary": _json(p["summary"], {}),
        "approved_at": _iso(p["approved_at"]),
        "approved_by": masker.persona_soc(p["approved_by"]),
        "pairs": int(p["pares"] or 0), "batch_id": p["batch_id"],
    }


@router.get("/proposals")
async def propuestas(
    status: str | None = Query(default=None, pattern="^(pending|approved|discarded)$"),
    limit: int = Query(default=50, ge=1, le=500),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    masker = efectivo(masker)
    return {"items": [_propuesta(p, masker) for p in await conn.fetch(_PROPUESTAS_SQL, status, limit)]}


_PARES_PROPUESTA_SQL = """
SELECT a, b, src, dst, origins, rels, days, occurrences, excluded
FROM backbone_proposal_pairs
WHERE proposal_id = $1 AND ($2::text IS NULL OR a = $2 OR b = $2)
ORDER BY a, b
LIMIT $3 OFFSET $4
"""

_TOTAL_PARES_SQL = """
SELECT count(*) FROM backbone_proposal_pairs
WHERE proposal_id = $1 AND ($2::text IS NULL OR a = $2 OR b = $2)
"""


@router.get("/proposals/{proposal_id}")
async def propuesta(
    proposal_id: int,
    asset: str | None = Query(default=None, max_length=2_048),
    limit: int = Query(default=200, ge=1, le=2_000),
    offset: int = Query(default=0, ge=0),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    """Una propuesta con sus pares, filtrable por activo."""
    masker = efectivo(masker)
    p = await conn.fetchrow(_PROPUESTA_SQL, proposal_id)
    if p is None:
        raise HTTPException(status_code=404, detail="propuesta no encontrada")
    if asset and not masker.ve_todo:
        asset = await resolver(conn, asset.strip())
    pares = await conn.fetch(_PARES_PROPUESTA_SQL, proposal_id, asset, limit, offset)
    total = await conn.fetchval(_TOTAL_PARES_SQL, proposal_id, asset)
    out = _propuesta(p, masker)
    out["items"] = [
        {
            "a": masker.entidad(r["a"]), "b": masker.entidad(r["b"]),
            "src": masker.entidad(r["src"]), "dst": masker.entidad(r["dst"]),
            "origins": list(r["origins"] or []), "rels": list(r["rels"] or []),
            "days": r["days"], "occurrences": r["occurrences"], "excluded": r["excluded"],
        }
        for r in pares
    ]
    out["total"] = int(total or 0)
    await registrar_alias(conn, masker)
    return out


class AprobarIn(BaseModel):
    exclude_pairs: list[tuple[str, str]] = Field(default_factory=list, max_length=100_000)
    exclude_assets: list[str] = Field(default_factory=list, max_length=10_000)
    exclude_origins: list[str] = Field(default_factory=list, max_length=2)


@router.post("/proposals/{proposal_id}/approve")
async def aprobar(
    proposal_id: int,
    body: AprobarIn | None = None,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j: Driver = Depends(get_neo4j),
    masker: Masker = Depends(masker_del_usuario),
    user: CurrentUser = Depends(admin),
) -> dict:
    """Aprueba una propuesta: siembra `[:VALIDADO]` y encola la reevaluación del período.

    Sin exclusiones entra todo lo propuesto. Se puede excluir por par, por activo (todos sus
    pares) y por origen (`observed` o `directory`).
    """
    body = body or AprobarIn()
    masker = efectivo(masker)
    if desconocidos := set(body.exclude_origins) - set(siembra.ORIGENES):
        raise HTTPException(
            status_code=422,
            detail=f"origen desconocido: {sorted(desconocidos)} (válidos: {list(siembra.ORIGENES)})",
        )

    async def real(v: str) -> str:
        return v.strip() if masker.ve_todo else await resolver(conn, v.strip())

    excluir = siembra.Exclusiones(
        pares={siembra._par(await real(a), await real(b)) for a, b in body.exclude_pairs},
        activos={await real(a) for a in body.exclude_assets},
        origenes=set(body.exclude_origins),
    )
    out = await siembra.aprobar(conn, neo4j, user, proposal_id, excluir)
    siembra.olvidar_cache()
    return out


# Lotes
_LOTE_BASE = """
SELECT b.id, b.proposal_id, b.approved_at, b.pairs, b.excluded, b.reverted_at,
       b.revert_reason, p.origin, p.period_id,
       ua.username AS approved_by, ur.username AS reverted_by,
       (SELECT count(*) FROM seed_batch_pairs bp
         WHERE bp.batch_id = b.id AND bp.reverted_at IS NULL) AS vigentes
FROM seed_batches b
JOIN backbone_proposals p ON p.id = b.proposal_id
LEFT JOIN users ua ON ua.id = b.approved_by
LEFT JOIN users ur ON ur.id = b.reverted_by
"""

_LOTES_SQL = _LOTE_BASE + "ORDER BY b.id DESC\nLIMIT $1"

_LOTE_SQL = _LOTE_BASE + "WHERE b.id = $1"


def _lote(b, masker: Masker) -> dict:
    return {
        "id": b["id"], "proposal_id": b["proposal_id"], "origin": b["origin"],
        "period_id": b["period_id"], "approved_at": _iso(b["approved_at"]),
        "approved_by": masker.persona_soc(b["approved_by"]), "pairs": b["pairs"],
        "active_pairs": int(b["vigentes"] or 0), "excluded": _json(b["excluded"], {}),
        "reverted_at": _iso(b["reverted_at"]),
        "reverted_by": masker.persona_soc(b["reverted_by"]),
        "revert_reason": masker.nota(b["revert_reason"]),
        "source": siembra.seed_t38_source(b["id"]),
    }


@router.get("/batches")
async def lotes(
    limit: int = Query(default=50, ge=1, le=500),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    masker = efectivo(masker)
    return {"items": [_lote(b, masker) for b in await conn.fetch(_LOTES_SQL, limit)]}


_PARES_LOTE_SQL = """
SELECT a, b, src, dst, origins, reverted_at, revert_reason
FROM seed_batch_pairs WHERE batch_id = $1
ORDER BY a, b
LIMIT $2 OFFSET $3
"""


@router.get("/batches/{batch_id}")
async def lote(
    batch_id: int,
    limit: int = Query(default=200, ge=1, le=2_000),
    offset: int = Query(default=0, ge=0),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    masker = efectivo(masker)
    fila = await conn.fetchrow(_LOTE_SQL, batch_id)
    if fila is None:
        raise HTTPException(status_code=404, detail="lote no encontrado")
    out = _lote(fila, masker)
    out["items"] = [
        {
            "a": masker.entidad(r["a"]), "b": masker.entidad(r["b"]),
            "src": masker.entidad(r["src"]), "dst": masker.entidad(r["dst"]),
            "origins": list(r["origins"] or []), "reverted_at": _iso(r["reverted_at"]),
            "revert_reason": masker.nota(r["revert_reason"]),
        }
        for r in await conn.fetch(_PARES_LOTE_SQL, batch_id, limit, offset)
    ]
    await registrar_alias(conn, masker)
    return out


class RevertirIn(BaseModel):
    reason: str | None = Field(default=None, max_length=MAX_MOTIVO)


class RevertirParIn(RevertirIn):
    a: str = Field(min_length=1, max_length=2_048)
    b: str = Field(min_length=1, max_length=2_048)


@router.post("/batches/{batch_id}/revert")
async def revertir_lote(
    batch_id: int,
    body: RevertirIn | None = None,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j: Driver = Depends(get_neo4j),
    user: CurrentUser = Depends(admin),
) -> dict:
    """Revierte el lote entero. El motivo es obligatorio."""
    out = await siembra.revertir(conn, neo4j, user, batch_id, body.reason if body else None)
    siembra.olvidar_cache()
    return out


@router.post("/batches/{batch_id}/pairs/revert")
async def revertir_par(
    batch_id: int,
    body: RevertirParIn,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j: Driver = Depends(get_neo4j),
    masker: Masker = Depends(masker_del_usuario),
    user: CurrentUser = Depends(admin),
) -> dict:
    """Revierte un par del lote. El motivo es obligatorio."""
    masker = efectivo(masker)
    a, b = body.a.strip(), body.b.strip()
    if not masker.ve_todo:
        a, b = await resolver(conn, a), await resolver(conn, b)
    out = await siembra.revertir(conn, neo4j, user, batch_id, body.reason, par=(a, b))
    siembra.olvidar_cache()
    return out


# Retenidas y directorio
_RETENIDAS_SQL = """
SELECT a.id, a.observation_period_id, a.retained_day, a.dedup_key, a.score, a.severity,
       a.occurrences, a.title, a.window_start, a.window_end, a.last_seen_at,
       a.promoted_alert_id, a.target_edges
FROM alerts a
WHERE a.status = 'retained' AND ($1::bigint IS NULL OR a.observation_period_id = $1)
ORDER BY a.retained_day DESC, a.score DESC, a.id DESC
LIMIT $2 OFFSET $3
"""

_TOTAL_RETENIDAS_SQL = """
SELECT count(*) FROM alerts a
WHERE a.status = 'retained' AND ($1::bigint IS NULL OR a.observation_period_id = $1)
"""


@router.get("/retained")
async def retenidas(
    period_id: int | None = None,
    limit: int = Query(default=100, ge=1, le=1_000),
    offset: int = Query(default=0, ge=0),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
    _u: CurrentUser = Depends(lector),
) -> dict:
    """Las alertas retenidas: una por activo y por día, con su score máximo."""
    masker = efectivo(masker)
    items = []
    for r in await conn.fetch(_RETENIDAS_SQL, period_id, limit, offset):
        nodo = r["dedup_key"]
        aristas = _json(r["target_edges"], [])
        conocidas = [nodo, *(n for e in aristas for n in (e.get("src"), e.get("dst")) if n)]
        items.append({
            "id": r["id"], "period_id": r["observation_period_id"],
            "day": r["retained_day"].isoformat() if r["retained_day"] else None,
            "asset": masker.entidad(nodo), "score": float(r["score"]),
            "severity": r["severity"], "occurrences": r["occurrences"],
            "title": masker.texto(r["title"], conocidas),
            "window_start": _iso(r["window_start"]), "window_end": _iso(r["window_end"]),
            "last_seen_at": _iso(r["last_seen_at"]),
            "promoted_alert_id": r["promoted_alert_id"],
            "novel_edges": len(aristas),
        })
    total = await conn.fetchval(_TOTAL_RETENIDAS_SQL, period_id)
    await registrar_alias(conn, masker)
    return {"items": items, "total": int(total or 0)}


_SYNCS_SQL = """
SELECT id, started_at, finished_at, ok, error, tls, users, computers, cards, pairs, new_pairs
FROM directory_syncs ORDER BY id DESC LIMIT $1
"""


@router.get("/directory")
async def directorio(
    limit: int = Query(default=20, ge=1, le=200),
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(lector),
) -> dict:
    """Las últimas sincronizaciones del directorio: cuándo, si fallaron y si fueron sin TLS."""
    return {
        "enabled": bool(settings.ldap_url),
        "items": [_sync(f) for f in await conn.fetch(_SYNCS_SQL, limit)],
    }
