"""Router de alertas (incidentes): listado, detalle, ciclo de vida, fusión y exportación.

RBAC: `alerts:read` para listar y ver, `alerts:export` para el CSV y el informe en PDF, y
`alerts:write` para asignar, cambiar de estado, escalar y fusionar.

Una alerta fuera del alcance del usuario (ADR-27) responde 404 y no 403, para no confirmar
que existe (BOLA, OWASP API1:2023).
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field

from services.common import fusion
from services.common.auditoria import registrar
from services.common.escalacion import MAX_MOTIVO, NoEscalable, escalar
from services.soc_api import alcance, informes
from services.soc_api.deps import Periodo, get_pg
from services.soc_api.privacy import (
    OCULTO,
    Masker,
    auditar_lectura,
    efectivo,
    registrar_alias,
    resolver,
)
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission
from services.soc_api.routers.audit import fila_visible
from services.soc_api.routers.playbooks import alert_playbook

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertPatch(BaseModel):
    status: str | None = None
    assigned_to: int | None = None


class AssignIn(BaseModel):
    analyst_id: int


def _load_json(value, default):
    if value is None:
        return default
    if isinstance(value, (list, dict)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def _row(r) -> dict:
    nodes = _load_json(r["target_nodes"], [])
    return {
        "id": r["id"],
        "created_at": r["created_at"].isoformat(),
        "window": {"start": r["window_start"].isoformat(), "end": r["window_end"].isoformat()},
        "score": float(r["score"]),
        "confidence": round(float(r["score"]) * 100, 1),
        "severity": r["severity"],
        "status": r["status"],
        "title": r["title"],
        "description": r["description"],
        "environment": r["environment"],
        "mitre": _load_json(r["mitre"], []),
        "ip": nodes[0] if nodes else None,
        "target_nodes": nodes,
        "target_edges": _load_json(r["target_edges"], []),
        "assigned_to": r["assigned_to"],
        "analyst": r["analyst_name"],
        "analyst_initials": r["analyst_initials"],
        "team": r["team"],
        "auto_resolution_proposed": r["auto_resolution_proposed"],
        # regla que cerró la alerta o propuso cerrarla (`services.common.auto_close`)
        "auto_close_rule": r["auto_close_rule"],
        "suppressed": r["suppressed"],
        "suppressed_reason": r["suppressed_reason"],
        "severity_reason": r["severity_reason"],
        "prior_alert_id": r["prior_alert_id"],
        # deduplicación: cuántas ventanas la observaron
        "occurrences": r["occurrences"],
        "last_seen_at": r["last_seen_at"].isoformat() if r["last_seen_at"] else None,
        "sla_deadline": _iso(r["sla_deadline"]),
        "sla_breached": r["sla_breached"],
        "escalated_at": _iso(r["escalated_at"]),
        "escalated_auto": r["escalated_at"] is not None and r["escalated_by"] is None,
        "escalated_by": r["escalated_by"],
        "escalated_by_name": r["escalated_by_name"],
        "escalated_by_initials": r["escalated_by_initials"],
        "escalated_to": r["escalated_to"],
        "escalated_to_name": r["escalated_to_name"],
        "escalated_to_initials": r["escalated_to_initials"],
        "escalation_reason": r["escalation_reason"],
        # fusión: en cuál quedó absorbida, o cuántas absorbió
        "merged_into_id": r["merged_into_id"],
        "merged_at": _iso(r["merged_at"]),
        "merged_count": int(r["merged_count"] or 0),
        "merged": [],
    }


def _iso(valor) -> str | None:
    return valor.isoformat() if valor else None


_SELECT = """
    SELECT a.id, a.created_at, a.window_start, a.window_end, a.score, a.severity, a.status,
           a.title, a.description, a.environment, a.mitre, a.target_nodes, a.target_edges,
           a.assigned_to, a.auto_resolution_proposed, a.auto_close_rule,
           a.suppressed, a.suppressed_reason, a.severity_reason, a.prior_alert_id,
           a.occurrences, a.last_seen_at,
           a.sla_deadline, a.sla_breached, a.escalated_at, a.escalated_by, a.escalated_to,
           a.escalation_reason, a.merged_into_id, a.merged_at,
           (SELECT count(*) FROM alerts m WHERE m.merged_into_id = a.id) AS merged_count,
           u.full_name AS analyst_name, u.initials AS analyst_initials, t.name AS team,
           ub.full_name AS escalated_by_name, ub.initials AS escalated_by_initials,
           ue.full_name AS escalated_to_name, ue.initials AS escalated_to_initials
    FROM alerts a
    LEFT JOIN users u ON u.id = a.assigned_to
    LEFT JOIN teams t ON t.id = u.team_id
    LEFT JOIN users ub ON ub.id = a.escalated_by
    LEFT JOIN users ue ON ue.id = a.escalated_to
"""

# Filtros compartidos por el listado, el total y el CSV: los tres ven lo mismo.
#
#   $4       texto libre en título, descripción y activos: sólo para quien ve todo;
#   $7       activo exacto, resuelto desde un seudónimo;
#   $8       técnica MITRE o número de alerta: lo único que busca quien ve datos
#            enmascarados. Con texto libre, buscar «jperez» y tener resultados
#            delataría la identidad (ADR-25);
#   $9, $10  alcance del usuario: `(restringido, id)`;
#   $11      últimos N días, por fecha de creación.
#
# Las absorbidas sólo salen filtrando por `merged`: ya las cuenta su principal. Las
# retenidas (ADR-29) no salen nunca: se consultan en `/backbone/retained`.
_WHERE = """
    WHERE ($1::text IS NULL OR a.status = $1)
      AND a.status <> 'retained'
      AND (a.merged_into_id IS NULL OR $1::text = 'merged')
      AND ($2::text IS NULL OR a.severity = $2)
      AND ($3::text IS NULL OR t.name = $3)
      AND ($4::text IS NULL OR a.title ILIKE '%'||$4||'%' OR a.description ILIKE '%'||$4||'%'
           OR a.target_nodes::text ILIKE '%'||$4||'%')
      AND ($5::bool OR NOT a.suppressed)
      AND ($6::int IS NULL OR a.assigned_to = $6)
      AND ($7::text IS NULL OR a.target_nodes ? $7)
      AND ($8::text IS NULL OR a.mitre::text ILIKE '%'||$8||'%' OR a.id::text = $8)""" + (
    alcance.predicado(9, 10)
    + "\n      AND ($11::int IS NULL OR a.created_at >= now() - make_interval(days => $11::int))\n"
)


async def _busqueda(
    conn, q: str | None, masker: Masker
) -> tuple[str | None, str | None, str | None]:
    """`(texto libre, activo exacto, búsqueda restringida)` para los $4, $7 y $8 del WHERE."""
    if not q or masker.ve_todo:
        return q, None, None
    real = await resolver(conn, q.strip())
    if real != q.strip():
        return None, real, None
    return None, None, q


def _conocidas(d: dict) -> list[str]:
    """Las identidades de una alerta, que su título y su descripción citan."""
    nodos = list(d.get("target_nodes") or [])
    for e in d.get("target_edges") or []:
        nodos += [e.get("src"), e.get("dst")]
    return [n for n in nodos if n]


def _identidades(fila) -> list[str]:
    """`_conocidas` de una fila de `alerts` sin decodificar."""
    return _conocidas(
        {"target_nodes": _load_json(fila["target_nodes"], []),
         "target_edges": _load_json(fila["target_edges"], [])}
    )


def _enmascarar(d: dict, masker: Masker, extra=()) -> dict:
    """Enmascara una alerta según el rol, en el lugar."""
    if masker.ve_todo:
        return d
    conocidas = _conocidas(d) + [n for n in extra if n]
    for campo in ("title", "description", "suppressed_reason", "severity_reason"):
        d[campo] = masker.texto(d.get(campo), conocidas)
    # el motivo de la escalación lo escribe una persona, como las notas
    d["escalation_reason"] = masker.nota(masker.texto(d.get("escalation_reason"), conocidas))
    for quien in ("escalated_by", "escalated_to"):
        d[f"{quien}_name"] = masker.persona_soc(
            d.get(f"{quien}_name"), d.get(f"{quien}_initials")
        )
    d["target_nodes"] = masker.entidades(d["target_nodes"])
    d["ip"] = d["target_nodes"][0] if d["target_nodes"] else None
    d["target_edges"] = [
        {**e, "src": masker.entidad(e.get("src")), "dst": masker.entidad(e.get("dst"))}
        for e in d["target_edges"]
    ]
    d["analyst"] = masker.persona_soc(d.get("analyst"), d.get("analyst_initials"))
    # `conocidas` alcanza: los activos de la principal son la unión del grupo
    for m in d.get("merged") or []:
        m["title"] = masker.texto(m.get("title"), conocidas)
    return d


# Alertas absorbidas por las principales de una página.
_ABSORBIDAS_SQL = """
SELECT m.id, m.merged_into_id, m.title, m.severity, m.created_at, m.merged_at,
       m.merged_prev_status
FROM alerts m
WHERE m.merged_into_id = ANY($1::bigint[])
ORDER BY m.merged_into_id, m.created_at, m.id
"""


async def _adjuntar_absorbidas(conn, items: list[dict]) -> None:
    """Completa `merged` de cada principal de `items`. En el lugar."""
    principales = {d["id"]: d for d in items if d.get("merged_count")}
    if not principales:
        return
    for r in await conn.fetch(_ABSORBIDAS_SQL, list(principales)):
        principales[r["merged_into_id"]]["merged"].append(
            {
                "id": r["id"],
                "title": r["title"],
                "severity": r["severity"],
                "created_at": r["created_at"].isoformat(),
                "merged_at": _iso(r["merged_at"]),
                "previous_status": r["merged_prev_status"],
            }
        )


@router.get("")
async def list_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    team: str | None = Query(default=None),
    q: str | None = Query(default=None, description="busca en título/descripción/IP"),
    analyst: int | None = Query(default=None, description="id del analista asignado"),
    include_suppressed: bool = Query(
        default=False,
        description="incluye las alertas cerradas por la regla determinista de supresión "
        "(feedback_fp_sin_novedad)",
    ),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0, ge=0),
    days: Periodo = None,
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Lista incidentes con filtros de estado, severidad, equipo, analista y búsqueda.

    `count` es el tamaño de la página y `total`, los registros que cumplen los filtros.
    Las alertas cerradas por la regla determinista de supresión quedan fuera salvo con
    `include_suppressed=true`. `days` deja sólo las creadas en los últimos N días. Los
    datos personales salen según el rol.
    """
    masker = efectivo(masker)
    q_texto, q_nodo, q_restringida = await _busqueda(conn, q, masker)
    filtros = (status, severity, team, q_texto, include_suppressed, analyst, q_nodo, q_restringida,
               *alcance.parametros(_u), days)
    rows = await conn.fetch(
        _SELECT
        + _WHERE
        + """
        ORDER BY a.created_at DESC
        LIMIT $12 OFFSET $13
        """,
        *filtros, limit, offset,
    )
    # No se usa `count(*) OVER ()`: con un offset más allá del final no devuelve total.
    total = await conn.fetchval(
        """
        SELECT count(*)
        FROM alerts a
        LEFT JOIN users u ON u.id = a.assigned_to
        LEFT JOIN teams t ON t.id = u.team_id
        """
        + _WHERE,
        *filtros,
    )
    items = [_row(r) for r in rows]
    await _adjuntar_absorbidas(conn, items)
    items = [_enmascarar(d, masker) for d in items]
    await registrar_alias(conn, masker)
    return {
        "count": len(rows),
        "total": int(total or 0),
        "limit": limit,
        "offset": offset,
        "items": items,
    }


#: Caracteres iniciales con los que una planilla interpreta la celda como fórmula
#: (OWASP, «CSV Injection»). Algunos lectores saltean tab y CR y evalúan lo que sigue.
_INICIO_DE_FORMULA = ("=", "+", "-", "@", "\t", "\r")


def _celda_csv(valor):
    """Antepone un apóstrofo a la celda que una planilla ejecutaría como fórmula.

    El título y la IP citan identificadores de la telemetría, o sea, texto que puede
    elegir un atacante.
    """
    if isinstance(valor, str) and valor.startswith(_INICIO_DE_FORMULA):
        return "'" + valor
    return valor


@router.get("/export.csv")
async def export_csv(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    team: str | None = Query(default=None),
    q: str | None = Query(default=None),
    analyst: int | None = Query(default=None),
    include_suppressed: bool = Query(default=False),
    days: Periodo = None,
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:export")),
    masker: Masker = Depends(masker_del_usuario),
) -> StreamingResponse:
    """Exporta a CSV los incidentes filtrados, con los mismos filtros y enmascarado del listado.

    La descarga queda en `audit_log` (`alerts.exported`).
    """
    masker = efectivo(masker)
    q_texto, q_nodo, q_restringida = await _busqueda(conn, q, masker)
    filtros = (status, severity, team, q_texto, include_suppressed, analyst, q_nodo, q_restringida,
               *alcance.parametros(_u), days)
    rows = await conn.fetch(_SELECT + _WHERE + " ORDER BY a.created_at DESC", *filtros)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["id", "created_at", "severity", "status", "title", "team", "analyst", "ip",
                "suprimida", "regla_automatica", "motivo"])
    for r in rows:
        d = _enmascarar(_row(r), masker)
        w.writerow([_celda_csv(v) for v in (
            d["id"], d["created_at"], d["severity"], d["status"], d["title"],
            d["team"] or "", d["analyst"] or "", d["ip"] or "",
            "sí" if d["suppressed"] else "no",
            d["auto_close_rule"] or "",
            d["suppressed_reason"] or d["severity_reason"] or "",
        )])
    await registrar_alias(conn, masker)
    if _u is not None:
        await registrar(
            conn,
            _u.username,
            "alerts.exported",
            "incidentes.csv",
            {
                "filas": len(rows),
                "filtros": {"status": status, "severity": severity, "team": team,
                            "q": q, "analyst": analyst, "include_suppressed": include_suppressed,
                            "days": days},
                "enmascarado": not masker.ve_todo,
            },
        )
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=incidentes.csv"},
    )


@router.get("/{alert_id}")
async def get_alert(
    alert_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Detalle con explicación, resolución, activos afectados e incidentes correlacionados.

    Los datos personales salen según el rol; `masked_entities` lista los seudónimos que se
    pueden revelar con motivo. `proposals` son los veredictos de terceros que esperan
    aprobación. Fuera del alcance del usuario, 404. La lectura queda en `audit_log`.
    """
    masker = efectivo(masker)
    detail = await _detalle(conn, _u, masker, alert_id)
    await auditar_lectura(conn, _u, "alert.viewed", str(alert_id))
    return detail


async def _detalle(conn, user, masker: Masker, alert_id: int) -> dict:
    """El detalle tal como lo puede ver `user`, sin auditar la lectura.

    Lo comparten `get_alert` y `report_pdf`: el PDF dice lo mismo que la pantalla.
    """
    r = await conn.fetchrow(_SELECT + " WHERE a.id = $1", alert_id)
    if r is None or not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    detail = _row(r)

    # La principal lista sus absorbidas; una absorbida, su principal.
    await _adjuntar_absorbidas(conn, [detail])
    detail["merged_into"] = None
    if detail["merged_into_id"] is not None:
        p = await conn.fetchrow(
            "SELECT id, title, severity, status, target_nodes, target_edges "
            "FROM alerts WHERE id = $1",
            detail["merged_into_id"],
        )
        if p is not None:
            titulo = p["title"]
            if not masker.ve_todo:
                titulo = masker.texto(titulo, _conocidas(detail) + _identidades(p))
            detail["merged_into"] = {
                "id": p["id"], "title": titulo, "severity": p["severity"], "status": p["status"],
            }

    expl = await conn.fetchrow(
        "SELECT nlg_text, features, subgraph, generated_at, method, params, model_version, "
        "feature_attribution FROM explanations "
        "WHERE alert_id = $1 ORDER BY generated_at DESC LIMIT 1",
        alert_id,
    )
    # Dos bloques (ADR-15): `features` es la magnitud de la máscara de GNNExplainer, sin
    # signo; `feature_attribution` es Integrated Gradients, con signo, y suma
    # `params.logit − params.baseline_logit`.
    detail["explanation"] = (
        {
            "text": expl["nlg_text"],
            "features": _load_json(expl["features"], {}),
            "subgraph": _load_json(expl["subgraph"], {}),
            "generated_at": expl["generated_at"].isoformat(),
            "method": expl["method"],
            "params": _load_json(expl["params"], {}),
            "model_version": expl["model_version"],
            "feature_attribution": _load_json(expl["feature_attribution"], {}),
        }
        if expl else None
    )

    # La última resolución vigente: una revertida no cuenta.
    res = await conn.fetchrow(
        "SELECT verdict, notes, graduated_edges, confirmed_edges, resolved_at, analyst_id, "
        "auto, reviewed FROM alert_resolutions WHERE alert_id = $1 AND reverted_at IS NULL "
        "ORDER BY resolved_at DESC, id DESC LIMIT 1",
        alert_id,
    )
    detail["resolution"] = (
        {
            "verdict": res["verdict"],
            "notes": res["notes"],
            "graduated_edges": _load_json(res["graduated_edges"], []),
            "confirmed_edges": _load_json(res["confirmed_edges"], []),
            "resolved_at": res["resolved_at"].isoformat(),
            "analyst_id": res["analyst_id"],
            "auto": res["auto"],
            "reviewed": res["reviewed"],
        }
        if res else None
    )

    # Correlacionados: comparten algún activo objetivo. Las absorbidas ya salen en `merged`.
    detail["affected_assets"] = detail["target_nodes"]
    if detail["target_nodes"]:
        corr = await conn.fetch(
            "SELECT a.id, a.title, a.severity, a.status, a.target_nodes, a.target_edges "
            "FROM alerts a "
            "WHERE a.id <> $1 AND a.target_nodes ?| $2 AND a.merged_into_id IS NULL"
            " AND a.status <> 'retained'"
            + alcance.predicado(3, 4)
            + " ORDER BY a.created_at DESC LIMIT 5",
            alert_id, detail["target_nodes"], *alcance.parametros(user),
        )
        detail["correlated"] = [
            {
                "id": c["id"],
                # cada título cita las identidades de su propia alerta, no las de ésta
                "title": c["title"] if masker.ve_todo
                else masker.texto(c["title"], _identidades(c)),
                "severity": c["severity"],
                "status": c["status"],
            }
            for c in corr
        ]
    else:
        detail["correlated"] = []

    # Veredictos de terceros que esperan aprobación (cuatro ojos, ADR-27)
    propuestas = await conn.fetch(
        """
        SELECT p.id, p.verdict::text AS verdict, p.notes, p.retain, p.created_at,
               p.proposed_by, u.username, u.full_name, u.initials
        FROM verdict_proposals p
        JOIN users u ON u.id = p.proposed_by
        WHERE p.alert_id = $1 AND p.state = 'pending'
        ORDER BY p.created_at
        """,
        alert_id,
    )
    detail["proposals"] = [
        {
            "id": pr["id"],
            "verdict": pr["verdict"],
            "notes": pr["notes"],
            "retain": _load_json(pr["retain"], []),
            "created_at": pr["created_at"].isoformat(),
            "proposed_by": pr["proposed_by"],
            "proposed_by_name": pr["full_name"] or pr["username"],
            "proposed_by_initials": pr["initials"],
        }
        for pr in propuestas
    ]

    if not masker.ve_todo:
        _enmascarar_detalle(detail, masker)
        await registrar_alias(conn, masker)
    detail["masked_entities"] = sorted(masker.alias_emitidos)
    return detail


def _enmascarar_detalle(detail: dict, masker: Masker) -> None:
    """Enmascara el detalle de una alerta según el rol, en el lugar."""
    expl = detail.get("explanation") or {}
    sub = expl.get("subgraph") or {}
    del_subgrafo = [x for e in sub.get("edges") or [] for x in (e.get("src"), e.get("dst"))]
    del_subgrafo += list(sub.get("top_peers") or [])
    conocidas = _conocidas(detail) + [n for n in del_subgrafo if n]

    _enmascarar(detail, masker, extra=del_subgrafo)
    detail["affected_assets"] = detail["target_nodes"]
    if expl:
        expl["text"] = masker.texto(expl.get("text"), conocidas)
        # el dueño que cita el NLG es texto libre: se ve con el nivel de las notas
        dueno = sub.get("owner")
        if dueno and expl["text"] and masker.nota(dueno) != dueno:
            expl["text"] = expl["text"].replace(f"dueño: {dueno}", f"dueño: {OCULTO}")
            sub["owner"] = OCULTO
        if sub:
            sub["edges"] = [
                {**e, "src": masker.entidad(e.get("src")), "dst": masker.entidad(e.get("dst"))}
                for e in sub.get("edges") or []
            ]
            sub["top_peers"] = masker.entidades(sub.get("top_peers") or [])
    res = detail.get("resolution")
    if res:
        res["notes"] = masker.nota(masker.texto(res.get("notes"), conocidas))
        for campo in ("graduated_edges", "confirmed_edges"):
            res[campo] = [
                {**e, "src": masker.entidad(e.get("src")), "dst": masker.entidad(e.get("dst"))}
                for e in res.get(campo) or []
            ]
    for pr in detail.get("proposals") or []:
        pr["notes"] = masker.nota(masker.texto(pr.get("notes"), conocidas))
        pr["retain"] = [
            {
                **r,
                "asset_id": masker.entidad(r.get("asset_id")),
                "reason": masker.nota(masker.texto(r.get("reason"), conocidas)),
            }
            for r in pr.get("retain") or []
        ]
        pr["proposed_by_name"] = masker.persona_soc(
            pr.get("proposed_by_name"), pr.get("proposed_by_initials")
        )


# Informe técnico en PDF.
#
# Último asiento en la cadena de cada decisión que cita el informe: la alerta, la
# explicación y el veredicto vigente. El informe muestra la huella; recalcularla y
# compararla es trabajo del verificador (`services.common.custodia`).
_HUELLAS_SQL = """
WITH objetos(tabla, id) AS (
    SELECT 'alerts'::text, $1::bigint
    UNION ALL
    (SELECT 'explanations'::text, id::bigint FROM explanations
     WHERE alert_id = $1 ORDER BY generated_at DESC LIMIT 1)
    UNION ALL
    (SELECT 'alert_resolutions'::text, id::bigint FROM alert_resolutions
     WHERE alert_id = $1 AND reverted_at IS NULL ORDER BY resolved_at DESC, id DESC LIMIT 1)
)
SELECT o.tabla, o.id, l.chain_seq, l.ts, l.payload->>'huella' AS huella
FROM objetos o
LEFT JOIN LATERAL (
    SELECT chain_seq, ts, payload FROM audit_log
    WHERE action LIKE 'evidence.' || o.tabla || '.%' AND target = o.id::text
    ORDER BY chain_seq DESC NULLS LAST, id DESC
    LIMIT 1
) l ON TRUE
"""

#: Lo que se hizo sobre la alerta, en el orden de la cadena. Sin las lecturas ni las
#: reobservaciones de la inferencia, que son una por ventana.
_HISTORIAL_SQL = """
SELECT ts, actor, action, target, payload, outcome, chain_seq
FROM audit_log
WHERE target = $1
  AND (action LIKE 'alert.%' OR action LIKE 'feedback.%' OR action LIKE 'playbook.step%')
  AND action NOT IN ('alert.viewed', 'alert.reobserved')
ORDER BY chain_seq NULLS FIRST, id
LIMIT $2
"""
MAX_HISTORIAL = 200


def _quien(user) -> str:
    if user is None:
        return "sistema"
    return user.full_name or user.username


@router.get("/{alert_id}/report.pdf")
async def report_pdf(
    alert_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:export")),
    masker: Masker = Depends(masker_del_usuario),
) -> Response:
    """Informe técnico del incidente en PDF, con el mismo contenido y enmascarado del detalle.

    Suma la huella de cada decisión y, con `audit:read`, el historial de la alerta. Si el
    incidente sigue abierto, se rotula «preliminar». La descarga queda en `audit_log` con el
    SHA-256 del PDF, para verificar después una copia.
    """
    masker = efectivo(masker)
    detail = await _detalle(conn, _u, masker, alert_id)
    guia = await alert_playbook(alert_id, conn=conn, user=_u, masker=masker)
    estado = await conn.fetchrow(
        "SELECT display, is_terminal FROM alert_statuses WHERE name = $1", detail["status"]
    )

    firmado_por = None
    res = detail.get("resolution")
    if res and res.get("analyst_id") is not None:
        autor = await conn.fetchrow(
            "SELECT full_name, username, initials FROM users WHERE id = $1", res["analyst_id"]
        )
        if autor is not None:
            firmado_por = masker.persona_soc(
                autor["full_name"] or autor["username"], autor["initials"]
            )

    huellas = [dict(h) for h in await conn.fetch(_HUELLAS_SQL, alert_id)]
    historial = None
    if _u is None or _u.can("audit:read"):
        historial = [
            fila_visible(masker, {**dict(f), "payload": _load_json(f["payload"], {})})
            for f in await conn.fetch(_HISTORIAL_SQL, str(alert_id), MAX_HISTORIAL)
        ]
    await registrar_alias(conn, masker)

    pdf = informes.informe_tecnico(
        detail,
        estado=(estado["display"] if estado else None) or detail["status"],
        terminal=bool(estado and estado["is_terminal"]),
        firmado_por=firmado_por,
        playbooks=guia["items"],
        huellas=huellas,
        historial=historial,
        generado_por=_quien(_u),
        generado_en=datetime.now(UTC),
    )
    if _u is not None:
        await _audit(
            conn,
            _u.username,
            "alert.report_exported",
            alert_id,
            {
                "sha256": hashlib.sha256(pdf).hexdigest(),
                "alert_status": detail["status"],
                "enmascarado": not masker.ve_todo,
            },
        )
    nombre = f"{fusion.codigo(alert_id)}-informe-tecnico.pdf"
    return Response(
        content=pdf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{nombre}"'},
    )


#: Estado de una alerta retenida por un período de observación (ADR-29).
ESTADO_RETENIDA = "retained"


def _rechazar_retenida(estado: str | None) -> None:
    """409 si la alerta está retenida: se consulta, pero no se trabaja."""
    if estado == ESTADO_RETENIDA:
        raise HTTPException(
            status_code=409,
            detail="es una alerta retenida por un período de observación: no se asigna "
            "ni cambia de estado",
        )


async def _exigir_asignable(conn, user_id: int) -> None:
    """400 si la cuenta no existe o está inactiva."""
    if not await conn.fetchval("SELECT 1 FROM users WHERE id = $1 AND is_active", user_id):
        raise HTTPException(
            status_code=400, detail="el usuario asignado no existe o está inactivo"
        )


async def _status_exists(conn, name: str) -> bool:
    return bool(await conn.fetchval("SELECT 1 FROM alert_statuses WHERE name = $1", name))


@router.patch("/{alert_id}")
async def patch_alert(
    alert_id: int,
    patch: AlertPatch,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Cambia el estado (validado contra `alert_statuses`) y/o la asignación.

    `assigned_to: null` desasigna. `merged` y `retained` no se ponen a mano (422). Una alerta
    retenida no se modifica y una absorbida no cambia de estado (409).
    """
    fila = await conn.fetchrow(
        "SELECT id, merged_into_id, status FROM alerts WHERE id = $1", alert_id
    )
    if fila is None or not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    _rechazar_retenida(fila.get("status"))
    if patch.assigned_to is not None:
        await _exigir_asignable(conn, patch.assigned_to)
    if patch.status is not None:
        if patch.status == ESTADO_RETENIDA:
            raise HTTPException(
                status_code=422, detail="una alerta sólo la retiene un período de observación"
            )
        if patch.status == fusion.ESTADO_FUSIONADA:
            raise HTTPException(
                status_code=422, detail="una alerta se fusiona con «Fusionar en un incidente»"
            )
        if fila["merged_into_id"] is not None:
            raise HTTPException(
                status_code=409,
                detail=f"está fusionada en {fusion.codigo(fila['merged_into_id'])}: "
                "el estado se maneja en la principal",
            )
        if not await _status_exists(conn, patch.status):
            raise HTTPException(status_code=422, detail=f"estado inválido: {patch.status}")
        await conn.execute("UPDATE alerts SET status = $1 WHERE id = $2", patch.status, alert_id)
    if "assigned_to" in patch.model_fields_set:
        await conn.execute(
            "UPDATE alerts SET assigned_to = $1 WHERE id = $2", patch.assigned_to, alert_id
        )
    await _audit(conn, user.username, "alert.updated", alert_id,
                 patch.model_dump(exclude_unset=True))
    return {"status": "ok", "alert_id": alert_id}


@router.post("/{alert_id}/assign")
async def assign(
    alert_id: int,
    body: AssignIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Asigna el incidente a un analista (Reasignar)."""
    estado = await conn.fetchval("SELECT status FROM alerts WHERE id = $1", alert_id)
    if estado is None or not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    _rechazar_retenida(estado)
    await _exigir_asignable(conn, body.analyst_id)
    await conn.execute("UPDATE alerts SET assigned_to = $1 WHERE id = $2", body.analyst_id, alert_id)
    await _audit(conn, user.username, "alert.assigned", alert_id, {"analyst_id": body.analyst_id})
    return {"status": "ok", "alert_id": alert_id, "assigned_to": body.analyst_id}


@router.post("/{alert_id}/assign-me")
async def assign_me(
    alert_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Asigna el incidente al usuario actual."""
    estado = await conn.fetchval("SELECT status FROM alerts WHERE id = $1", alert_id)
    if estado is None or not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    _rechazar_retenida(estado)
    await conn.execute("UPDATE alerts SET assigned_to = $1 WHERE id = $2", user.id, alert_id)
    await _audit(conn, user.username, "alert.assign_me", alert_id, {"analyst_id": user.id})
    return {"status": "ok", "alert_id": alert_id, "assigned_to": user.id}


class EscalateIn(BaseModel):
    reason: str | None = Field(default=None, max_length=MAX_MOTIVO)


@router.post("/{alert_id}/escalate")
async def escalate(
    alert_id: int,
    body: EscalateIn | None = None,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Escala el incidente a un líder, que queda como corresponsable y recibe el aviso.

    El analista asignado sigue a cargo; sin asignado, queda a cargo quien escala. Fuera de
    alcance, 404; ya escalada, cerrada o sin otro líder activo, 409. Cómo se elige al líder:
    `services.common.escalacion`.
    """
    if not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    try:
        hecha = await escalar(
            conn,
            alert_id,
            actor=user.username,
            actor_id=user.id,
            motivo=body.reason if body else None,
        )
    except NoEscalable as exc:
        codigo = 404 if exc.codigo == "no_encontrada" else 409
        raise HTTPException(status_code=codigo, detail=exc.motivo) from exc
    return {
        "status": "ok",
        "alert_id": alert_id,
        "escalated_to": hecha.escalated_to,
        "assigned_to": hecha.assigned_to,
        "autoasignada": hecha.autoasignada,
    }


class MergeIn(BaseModel):
    target_id: int
    source_ids: list[int] = Field(min_length=1, max_length=fusion.MAX_ABSORBIDAS)


#: `NoFusionable.codigo` → status HTTP.
_HTTP_DE_FUSION = {"no_encontrada": 404, "invalida": 422}


def _http(exc: fusion.NoFusionable) -> HTTPException:
    return HTTPException(status_code=_HTTP_DE_FUSION.get(exc.codigo, 409), detail=exc.motivo)


def _resumen(c: fusion.Consolidacion) -> dict:
    return {
        "status": "ok",
        "alert_id": c.principal,
        "merged": c.absorbidas,
        "severity": c.severidad,
        "previous_severity": c.severidad_antes,
        "assets": c.activos,
    }


@router.post("/merge")
async def merge(
    body: MergeIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Fusiona las alertas `source_ids` en la principal `target_id`.

    Las absorbidas pasan a `merged`. La principal queda con la unión de activos, conexiones y
    técnicas MITRE y con la severidad máxima, y su veredicto cubre a todo el grupo. Si alguna
    está cerrada, ya fusionada o ya agrupa a otras, 409; fuera de alcance, 404.
    """
    for i in (body.target_id, *body.source_ids):
        if not await alcance.alerta_en_alcance(conn, user, i):
            raise HTTPException(status_code=404, detail=f"{fusion.codigo(i)} no existe")
    try:
        c = await fusion.fusionar(
            conn, body.target_id, body.source_ids, actor=user.username, actor_id=user.id
        )
    except fusion.NoFusionable as exc:
        raise _http(exc) from exc
    return _resumen(c)


@router.post("/{alert_id}/unmerge")
async def unmerge(
    alert_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
) -> dict:
    """Saca una alerta absorbida de su incidente y la devuelve al estado que tenía.

    La principal se recalcula sin ella. Si la principal ya está cerrada, 409: primero hay que
    revertir su veredicto.
    """
    if not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    try:
        c = await fusion.desagrupar(conn, alert_id, actor=user.username)
    except fusion.NoFusionable as exc:
        raise _http(exc) from exc
    return {**_resumen(c), "released": alert_id}


async def _audit(conn, actor: str, action: str, alert_id: int, payload: dict) -> None:
    await registrar(conn, actor, action, str(alert_id), payload)
