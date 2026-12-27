"""Router de reportes: el reporte ejecutivo del período en PDF.

Usa las funciones de `routers/dashboard.py`: la pantalla y el PDF dan los mismos números. Lo
dibuja `services.soc_api.informes`.

RBAC: `dashboard:read`, el permiso de los datos que resume. No alcanza `reports:read`, que
también tienen los analistas y el auditor externo.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response

from services.common.auditoria import registrar
from services.common.escalacion import SEVERIDADES
from services.common.graph import PILLARS, dominant_rel, pillar_of_rel
from services.soc_api import informes
from services.soc_api.deps import MAX_DIAS, get_pg
from services.soc_api.privacy import Masker, efectivo
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission
from services.soc_api.routers import audit, dashboard
from services.soc_api.routers.dashboard import EN_BANDEJA, con_periodo, desde

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/reports", tags=["reports"])

DIAS_POR_DEFECTO = 30


def pilar_de(aristas: Sequence[dict]) -> str:
    """El pilar de una alerta: el de su clase de arista dominante (ADR-11).

    `dominant_rel` es la función que pone el título, así que el reporte y la bandeja la ubican
    igual. Sin aristas novedosas no hay pilar.
    """
    return pillar_of_rel(dominant_rel(list(aristas))) if aristas else informes.SIN_NOVEDAD


def _aristas(valor: Any) -> list[dict]:
    if isinstance(valor, str):
        try:
            valor = json.loads(valor)
        except ValueError:
            return []
    return [e for e in valor or () if isinstance(e, dict)]


async def distribucion(
    conn: asyncpg.Connection, days: int | None
) -> tuple[dict[str, int], dict[str, int]]:
    """Incidentes del período por severidad y por pilar.

    Cuenta el mismo conjunto que `total` del resumen (`dashboard.EN_BANDEJA`).
    """
    filas = await conn.fetch(
        f"SELECT a.severity, a.target_edges FROM alerts a WHERE {EN_BANDEJA}"
        + desde("a.created_at", 1, days),
        *con_periodo(days),
    )
    severidad = dict.fromkeys(SEVERIDADES, 0)
    pilares = dict.fromkeys((*PILLARS, informes.SIN_NOVEDAD), 0)
    for f in filas:
        if f["severity"] in severidad:
            severidad[f["severity"]] += 1
        pilares[pilar_de(_aristas(f["target_edges"]))] += 1
    return severidad, pilares


async def estado_de_la_cadena(conn: asyncpg.Connection) -> dict:
    """La cadena verificada en el momento (`audit.verificacion`) y el último sello."""
    cadena = await audit.verificacion(conn)
    sello = await conn.fetchrow(
        "SELECT seq, sealed_at, hasta, tsa_token IS NOT NULL AS tsa "
        "FROM evidence_seals ORDER BY seq DESC LIMIT 1"
    )
    return {**cadena, "ultimo_sello": dict(sello) if sello else None}


@router.get("/executive.pdf")
async def executive_pdf(
    days: int = Query(default=DIAS_POR_DEFECTO, ge=1, le=MAX_DIAS),
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("dashboard:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> Response:
    """Reporte ejecutivo de los últimos `days` días en PDF.

    Trae KPIs, incidentes por severidad y por pilar, rendimiento por analista y, con
    `audit:read`, el estado de la cadena de custodia. La descarga queda en `audit_log` con el
    SHA-256 del PDF.
    """
    masker = efectivo(masker)
    resumen = await dashboard.resumen(conn, days)
    analistas = await dashboard.rendimiento(conn, masker, days)
    severidad, pilares = await distribucion(conn, days)
    cadena = (
        await estado_de_la_cadena(conn) if _u is None or _u.can("audit:read") else None
    )

    pdf = informes.reporte_ejecutivo(
        days=days,
        resumen=resumen,
        severidad=severidad,
        pilares=pilares,
        analistas=analistas,
        cadena=cadena,
        generado_por=(_u.full_name or _u.username) if _u is not None else "sistema",
        generado_en=datetime.now(UTC),
    )
    if _u is not None:
        await registrar(
            conn,
            _u.username,
            "reports.executive_exported",
            f"reporte-ejecutivo-{days}d",
            {
                "days": days,
                "sha256": hashlib.sha256(pdf).hexdigest(),
                "enmascarado": not masker.ve_todo,
            },
        )
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="reporte-ejecutivo-{days}d.pdf"'
        },
    )
