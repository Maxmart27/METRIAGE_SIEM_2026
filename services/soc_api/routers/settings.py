"""Router de configuración del SOC: automatización, retención del grafo, SLA y motor en uso.

`model` es el checkpoint promovido en `model_registry` y `engine`, lo que la inferencia sirve de
verdad: pueden diferir, porque un checkpoint promovido con otro esquema de features se rechaza
(ADR-12). El motor publica su estado en `inference_engine_status` y acá sólo se lee.

RBAC: lectura `alerts:read`; escritura `admin:all`, salvo los plazos de SLA (`settings:sla`).
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from services.common.auditoria import registrar
from services.common.config import settings as app_settings
from services.common.escalacion import plazos_sla
from services.soc_api.deps import get_pg
from services.soc_api.rbac import CurrentUser, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/settings", tags=["settings"])


class SocSettingsIn(BaseModel):
    auto_resolve_severities: list[Literal["low", "medium", "high", "critical"]] | None = None
    default_environment: str | None = None
    # Retención del grafo (ADR-8). Los mínimos replican el CHECK de `soc_settings` para
    # responder 422 en vez de un error de la base.
    node_inactivity_days: int | None = Field(default=None, ge=1)
    malicious_inactivity_days: int | None = Field(default=None, ge=1)
    activity_ttl_days: int | None = Field(default=None, ge=1)
    maintenance_interval_min: int | None = Field(default=None, ge=5)


_RETENTION_FIELDS = (
    "node_inactivity_days",
    "malicious_inactivity_days",
    "activity_ttl_days",
    "maintenance_interval_min",
)


# Columnas del estado del motor. Tienen que coincidir con las que escribe
# `services/inference/scoring.publish_engine_status`.
_ENGINE_FIELDS = (
    "engine",
    "served",
    "checkpoint",
    "reason",
    "schema_version",
    "schema_columns",
    "window_schema_version",
    "window_columns",
    "reporter",
    "updated_at",
)


def _sin_observacion(nota: str) -> dict:
    """Respuesta cuando el motor no reportó: `served` es `None` («no se sabe»), no `False`."""
    vacio = {c: None for c in _ENGINE_FIELDS}
    vacio.pop("updated_at")
    vacio.pop("engine")
    return {
        **vacio,
        "serving": None,
        "matches_promoted": None,
        "observed_at": None,
        "age_sec": None,
        "stale": True,
        "note": nota,
    }


def _misma_ruta(a: str | None, b: str | None) -> bool | None:
    """¿El checkpoint que sirve el motor es el promovido? `None` si falta alguno.

    Pueden diferir: `STGCN_CHECKPOINT` tiene prioridad sobre `model_registry`.
    """
    if not a or not b:
        return None
    return a.replace("\\", "/").removeprefix("./") == b.replace("\\", "/").removeprefix("./")


async def _estado_del_motor(conn: asyncpg.Connection, promovido: str | None) -> dict:
    """Lo que el motor de inferencia publicó en su última pasada.

    Es una observación con hasta `INFERENCE_INTERVAL_SEC` de atraso; `stale` avisa si envejeció.
    """
    try:
        row = await conn.fetchrow(
            "SELECT " + ", ".join(_ENGINE_FIELDS) + " FROM inference_engine_status WHERE id = 1"
        )
    except Exception as exc:  # noqa: BLE001
        # Si falta la tabla (migraciones sin aplicar), sólo este bloque queda sin dato.
        return _sin_observacion(
            f"no se pudo leer inference_engine_status ({type(exc).__name__}). "
            "Si el volumen es anterior a la migración 0010: "
            "docker compose up -d postgres-init"
        )

    if row is None:
        return _sin_observacion(
            "el servicio de inferencia todavía no reportó qué está sirviendo. "
            "Corre en bucle cada INFERENCE_INTERVAL_SEC: si esto no cambia, "
            "docker compose logs --tail 40 inference"
        )

    edad = (datetime.now(UTC) - row["updated_at"]).total_seconds()
    # Tres intervalos de tolerancia, con piso de 180 s: una pasada perdida no es un motor caído.
    limite = max(3 * app_settings.inference_interval_sec, 180)
    return {
        "serving": row["engine"],
        **{c: row[c] for c in _ENGINE_FIELDS if c not in ("engine", "updated_at")},
        "matches_promoted": _misma_ruta(row["checkpoint"], promovido),
        "observed_at": row["updated_at"].isoformat(),
        "age_sec": int(edad),
        "stale": edad > limite,
        "note": None,
    }


@router.get("")
async def get_settings(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    """Configuración del SOC, umbral de alerta, ventana, modelo promovido y motor en uso.

    `engine.served = null` significa que el motor no reportó, no que el modelo no se sirva.
    """
    row = await conn.fetchrow(
        "SELECT auto_resolve_severities, default_environment, updated_at, "
        "sla_minutes_by_severity, sla_auto_escalate, "
        + ", ".join(_RETENTION_FIELDS)
        + " FROM soc_settings WHERE id = 1"
    )

    # Checkpoint promovido. Sin ninguno, la inferencia usa el detector de arranque en frío.
    model = await conn.fetchrow(
        "SELECT name, version, path, metrics, training_data_ref, created_at "
        "FROM model_registry WHERE promoted ORDER BY created_at DESC LIMIT 1"
    )
    engine = await _estado_del_motor(conn, model["path"] if model else None)

    return {
        "auto_resolve_severities": list(row["auto_resolve_severities"]) if row else [],
        "default_environment": row["default_environment"] if row else None,
        "updated_at": row["updated_at"].isoformat() if row else None,
        **{f: (row[f] if row else None) for f in _RETENTION_FIELDS},
        "sla_minutes_by_severity": plazos_sla(row["sla_minutes_by_severity"] if row else None),
        "sla_auto_escalate": bool(row["sla_auto_escalate"]) if row else True,
        "alert_threshold": app_settings.alert_threshold,
        "inference_window": app_settings.inference_window,
        "inference_interval_sec": app_settings.inference_interval_sec,
        "model": (
            {
                "name": model["name"],
                "version": model["version"],
                "path": model["path"],
                "metrics": model["metrics"],
                "training_data_ref": model["training_data_ref"],
                "promoted_at": model["created_at"].isoformat(),
            }
            if model
            else None
        ),
        "engine": engine,
    }


@router.put("")
async def update_settings(
    body: SocSettingsIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Cambia la configuración del SOC y deja en `audit_log` el valor anterior y el nuevo."""
    cambios = body.model_dump(exclude_none=True)
    antes = (
        await conn.fetchrow(
            "SELECT " + ", ".join(cambios) + " FROM soc_settings WHERE id = 1"
        )
        if cambios
        else None
    )
    if body.auto_resolve_severities is not None:
        await conn.execute(
            "UPDATE soc_settings SET auto_resolve_severities = $1, updated_at = now() WHERE id = 1",
            body.auto_resolve_severities,
        )
    if body.default_environment is not None:
        await conn.execute(
            "UPDATE soc_settings SET default_environment = $1, updated_at = now() WHERE id = 1",
            body.default_environment,
        )

    # El mantenimiento relee `soc_settings` en cada pasada: rige sin reiniciar nada.
    retencion = {
        f: getattr(body, f) for f in _RETENTION_FIELDS if getattr(body, f) is not None
    }
    if retencion:
        columnas = ", ".join(f"{c} = ${i}" for i, c in enumerate(retencion, start=1))
        await conn.execute(
            f"UPDATE soc_settings SET {columnas}, updated_at = now() WHERE id = 1",
            *retencion.values(),
        )
    if cambios:
        await registrar(
            conn,
            user.username,
            "settings.updated",
            "soc_settings",
            {
                "antes": dict(antes) if antes else None,
                "despues": cambios,
            },
        )
    return {"status": "ok", "retention": retencion}


class SlaMinutes(BaseModel):
    """Minutos de atención por severidad (mínimo 1, como el CHECK de la base)."""

    critical: int = Field(ge=1)
    high: int = Field(ge=1)
    medium: int = Field(ge=1)
    low: int = Field(ge=1)


class SlaSettingsIn(BaseModel):
    sla_minutes_by_severity: SlaMinutes | None = None
    sla_auto_escalate: bool | None = None


@router.put("/sla")
async def update_sla(
    body: SlaSettingsIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("settings:sla")),
) -> dict:
    """Plazos de SLA por severidad y escalación automática.

    Tiene ruta propia para que `settings:sla` (rol `lead`) no dé acceso al resto de la
    configuración. Rige desde la próxima alerta y la próxima pasada de `graph-maintenance`; los
    plazos ya fijados no se mueven.
    """
    cambios: dict = {}
    if body.sla_minutes_by_severity is not None:
        cambios["sla_minutes_by_severity"] = body.sla_minutes_by_severity.model_dump()
    if body.sla_auto_escalate is not None:
        cambios["sla_auto_escalate"] = body.sla_auto_escalate
    if not cambios:
        return {"status": "ok", "sla": {}}

    antes = await conn.fetchrow(
        "SELECT sla_minutes_by_severity, sla_auto_escalate FROM soc_settings WHERE id = 1"
    )
    if "sla_minutes_by_severity" in cambios:
        await conn.execute(
            "UPDATE soc_settings SET sla_minutes_by_severity = $1::jsonb, updated_at = now() "
            "WHERE id = 1",
            json.dumps(cambios["sla_minutes_by_severity"]),
        )
    if "sla_auto_escalate" in cambios:
        await conn.execute(
            "UPDATE soc_settings SET sla_auto_escalate = $1, updated_at = now() WHERE id = 1",
            cambios["sla_auto_escalate"],
        )
    await registrar(
        conn,
        user.username,
        "settings.sla_updated",
        "soc_settings",
        {
            "antes": (
                {
                    "sla_minutes_by_severity": plazos_sla(antes["sla_minutes_by_severity"]),
                    "sla_auto_escalate": antes["sla_auto_escalate"],
                }
                if antes
                else None
            ),
            "despues": cambios,
        },
    )
    return {"status": "ok", "sla": cambios}
