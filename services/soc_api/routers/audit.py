"""Router de auditoría: leer `audit_log` y verificar su cadena.

Leer y verificar también quedan auditados (PCI DSS 10.2.1.3). Quien no ve al personal en
claro (`personal_soc` por debajo de `parcial`) recibe un seudónimo estable por persona, sin
origen (IP y agente) y con los campos del payload que no llevan datos personales.

RBAC: `audit:read`.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from services.common import audit_chain, custodia
from services.common.auditoria import registrar
from services.soc_api.deps import get_pg
from services.soc_api.privacy import OCULTO, Masker, efectivo, registrar_alias, seudonimo
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/audit", tags=["audit"])

MAX_LIMIT = 500
MAX_OFFSET = 10_000

#: Campos del payload sin datos personales; lo demás sale como `OCULTO` para quien no ve
#: todo en claro. Es una lista blanca, también dentro de `antes`/`despues`: un campo nuevo
#: nace oculto.
CAMPOS_SEGUROS = frozenset(
    {
        "access_expires_at", "active", "alcances_retirados", "alert_status", "antes",
        "categoria", "country", "days", "despues", "dpa_ref", "dpa_valid_from",
        "dpa_valid_to", "enmascarado", "end", "environments", "etapa", "filas",
        "gates_bypassed", "hasta", "is_active", "max_failures", "method", "min_severity",
        "must_change_password", "outcome", "party_id", "permission", "pillar", "por",
        "proposal_id", "reemplaza_anterior", "remember", "reopened", "require_change",
        "resolution_id", "retry_after_s", "roles", "sesiones_revocadas",
        # la huella de un PDF exportado, que el auditor compara con su copia
        "sha256",
        "sin_restriccion", "start", "superseded_proposals", "team_id", "total",
        "unsuppressed_alerts", "until", "verdict",
    }
)
#: Acciones cuyo payload es configuración, nunca un dato personal: se ve entero.
_PAYLOAD_DE_CONFIGURACION = ("settings.", "privacy.policy_updated", "model.", "status.", "graph.")

#: Prefijos de acción cuyo objetivo es una persona (una cuenta del sistema).
_OBJETIVO_PERSONA = ("auth.", "user.")
#: …cuyo objetivo es un activo del grafo.
_OBJETIVO_ACTIVO = ("asset.",)
#: …cuyo objetivo es un par de activos (`a-b`): no se puede enmascarar por partes.
_OBJETIVO_PAR = ("edge.",)
#: …cuyo objetivo es una ruta de la API, que puede llevar un activo adentro.
_OBJETIVO_RUTA = ("authz.",)


def ve_al_personal(masker: Masker) -> bool:
    return masker.nivel("personal_soc") in ("completo", "parcial")


def persona(masker: Masker, nombre: str | None) -> str | None:
    """Un integrante del SOC: su nombre o, si el rol no lo ve, un seudónimo estable.

    El prefijo `usuario:soc:` lo separa de los seudónimos de usuarios de la telemetría.
    """
    if not nombre or ve_al_personal(masker):
        return nombre
    return seudonimo(f"usuario:soc:{nombre}", "usuario", masker.clave)


def objetivo(masker: Masker, accion: str, valor: str | None) -> str | None:
    if not valor or masker.ve_todo:
        return valor
    if accion.startswith(_OBJETIVO_PERSONA):
        return persona(masker, valor)
    if accion.startswith(_OBJETIVO_ACTIVO):
        return masker.entidad(valor)
    if accion.startswith(_OBJETIVO_PAR):
        return OCULTO
    if accion.startswith(_OBJETIVO_RUTA):
        partes = valor.split("/")
        return "/".join(partes[:3]) + ("/…" if len(partes) > 3 else "")
    return valor


def _campo(clave: str, valor: Any) -> Any:
    if clave not in CAMPOS_SEGUROS:
        return OCULTO
    if isinstance(valor, dict):
        return {k: _campo(k, v) for k, v in valor.items()}
    return valor


def payload(masker: Masker, accion: str, datos: dict[str, Any]) -> dict[str, Any]:
    if masker.ve_todo or accion.startswith(_PAYLOAD_DE_CONFIGURACION):
        return datos
    return {k: _campo(k, v) for k, v in datos.items()}


def fila_visible(masker: Masker, fila: dict[str, Any]) -> dict[str, Any]:
    """Una fila de `audit_log` tal como la puede ver el usuario."""
    out = dict(fila)
    out["actor"] = persona(masker, fila.get("actor"))
    out["target"] = objetivo(masker, fila.get("action") or "", fila.get("target"))
    out["payload"] = payload(masker, fila.get("action") or "", fila.get("payload") or {})
    if not ve_al_personal(masker):
        out["source_ip"] = out["forwarded_for"] = out["user_agent"] = None
    return out


_WHERE = """
WHERE ($1::text IS NULL OR starts_with(action, $1))
  AND ($2::text IS NULL OR actor = $2)
  AND ($3::text IS NULL OR outcome = $3)
  AND ($4::timestamptz IS NULL OR ts >= $4)
  AND ($5::timestamptz IS NULL OR ts <= $5)
"""


def _cargar(valor) -> dict[str, Any]:
    if isinstance(valor, dict):
        return valor
    try:
        return json.loads(valor) if valor else {}
    except (TypeError, ValueError):
        return {}


@router.get("")
async def read_audit(
    action: str | None = Query(
        default=None, max_length=64, description="prefijo de la acción: auth., user., alert.feedback…"
    ),
    actor: str | None = Query(default=None, max_length=64, description="cuenta exacta"),
    outcome: Literal["success", "failure", "denied"] | None = Query(default=None),
    since: datetime | None = Query(default=None),
    until: datetime | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("audit:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Filas de `audit_log`, de la más nueva a la más vieja, con su eslabón de la cadena.

    Filtrar por `actor` responde 422 a quien ve al personal seudonimizado: revelaría quién es.
    """
    masker = efectivo(masker)
    if actor and not ve_al_personal(masker):
        raise HTTPException(
            status_code=422,
            detail="tu rol ve al personal seudonimizado: filtrar por persona revelaría quién es",
        )
    filtros = (action, actor, outcome, since, until)
    filas = await conn.fetch(
        """
        SELECT id, ts, actor, action, target, payload, source_ip, forwarded_for,
               user_agent, outcome, chain_seq, prev_hash, row_hash
        FROM audit_log
        """
        + _WHERE
        + """
        ORDER BY id DESC
        LIMIT $6 OFFSET $7
        """,
        *filtros,
        limit,
        offset,
    )
    total = await conn.fetchval("SELECT count(*) FROM audit_log " + _WHERE, *filtros)
    items = []
    for f in filas:
        d = {**dict(f), "payload": _cargar(f["payload"]), "ts": f["ts"].isoformat()}
        items.append(fila_visible(masker, d))
    if not masker.ve_todo:
        await registrar_alias(conn, masker)
    await registrar(
        conn,
        user.username,
        "audit.read",
        "audit_log",
        {
            "action": action,
            "actor": actor,
            "outcome": outcome,
            "since": since,
            "until": until,
            "offset": offset,
            "filas": len(items),
        },
    )
    return {
        "count": len(items),
        "total": int(total or 0),
        "limit": limit,
        "offset": offset,
        "items": items,
    }


@router.get("/verify")
async def verify_chain(
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("audit:read")),
) -> dict:
    """Recorre la cadena entera y recalcula las decisiones (alertas, explicaciones, resoluciones).

    Devuelve si está íntegra, los eslabones verificados, el último hash y, si algo no cierra,
    dónde. Los lotes y los sellos se verifican con `python -m services.common.custodia`
    contra las claves del acta (docs/custodia.md §4).
    """
    out = await verificacion(conn)
    await registrar(
        conn,
        user.username,
        "audit.verified",
        "audit_log",
        {"integra": out["integra"], "eslabones": out["eslabones"],
         "problemas": len(out["problemas"])},
        resultado="success" if out["integra"] else "failure",
    )
    return out


async def verificacion(conn: asyncpg.Connection) -> dict:
    """Verifica la cadena y las decisiones. La comparten `GET /audit/verify` y el reporte ejecutivo."""
    res = await audit_chain.verificar(conn)
    decisiones = await custodia.verificar_decisiones(conn)
    problemas = list(res.problemas) + [
        p for h in decisiones.values() for p in h.problemas
    ]
    return {
        "integra": res.integra and all(h.ok for h in decisiones.values()),
        "filas_genesis": res.filas_genesis,
        "eslabones": res.eslabones,
        "ultimo_hash": res.ultimo_hash,
        "decisiones": {t: h.revisados for t, h in decisiones.items()},
        "problemas": problemas,
        "verified_at": datetime.now(UTC).isoformat(),
    }
