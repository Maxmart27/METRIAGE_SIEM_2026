"""Router de feedback: el veredicto del analista, su consecuencia en el grafo y su reversión.

- `false_positive` gradúa las aristas de la alerta al backbone (`[:MANTIENE_AUTORIZADO]`).
- `true_positive` las marca `[:CONFIRMADO_MALICIOSO]`, que no atenúa la novedad.
- `inconclusive` registra la resolución sin tocar el grafo.

La inferencia lee ese estado en la ventana siguiente y suprime o escala con reglas
deterministas (`scoring.apply_feedback_policy`). El veredicto no entrena nada: los pesos del
STGCN no cambian. Revertir deshace sólo lo que escribió esa resolución; `[:VALIDADO]` no se
toca nunca.

RBAC: `feedback:write` aplica el veredicto. `feedback:propose` lo deja propuesto hasta que lo
aprueba personal interno con `feedback:approve`, distinto de quien lo propuso (ADR-27).
"""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from services.common.auditoria import registrar
from services.common.fusion import codigo
from services.common.graph import (
    CONFIRMED_REL,
    backbone_cypher,
    group_ids_by_type,
    group_pairs_by_type,
    retain_cypher,
    unlink_cypher,
)
from services.soc_api import alcance
from services.soc_api.deps import get_neo4j, get_pg
from services.soc_api.privacy import Masker, efectivo, registrar_alias, resolver
from services.soc_api.rbac import (
    CurrentUser,
    masker_del_usuario,
    require_any_permission,
    require_permission,
)

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(prefix="/alerts", tags=["feedback"])

_VALID_VERDICTS = {"true_positive", "false_positive", "inconclusive"}

_GRADUATE_REL = "MANTIENE_AUTORIZADO"

# Procedencia de la arista que escribe un veredicto.
_ON_CREATE_FEEDBACK = (
    "r.since = datetime(), r.source = 'analyst-feedback', r.alert_id = $alert_id"
)

# El Cypher se arma por par de tipos de extremo (`graph.backbone_cypher`): cada nodo se busca
# por el ancla de su tipo (`:Host` para host o IP, `:Activo` para el resto). Con otra ancla, el
# MERGE crearía un segundo nodo con el mismo id y `activo_id_unique` lo rechazaría. Estas
# constantes son la instancia IP↔IP.
#
# `MANTIENE_AUTORIZADO` es backbone. `CONFIRMADO_MALICIOSO` no: `loader.fetch_backbone` no la
# lee y la novedad del par sigue contando.
_GRADUATE_CYPHER = backbone_cypher(_GRADUATE_REL, "ip", "ip", on_create=_ON_CREATE_FEEDBACK)
_CONFIRM_CYPHER = backbone_cypher(CONFIRMED_REL, "ip", "ip", on_create=_ON_CREATE_FEEDBACK)

# Conservar es una propiedad del nodo, nunca una arista: una arista inventada contaminaría la
# máscara de novedad (ADR-8).
_RETAIN_CYPHER = retain_cypher("ip")


def _escribir_pares(neo4j, rel: str, pairs: list[dict], alert_id: int) -> int:
    """MERGE de `pairs` como aristas `rel`, un statement por par de tipos de extremo."""
    escritas = 0
    with neo4j.session() as session:
        for (src_tipo, dst_tipo), grupo in group_pairs_by_type(pairs).items():
            cypher = backbone_cypher(rel, src_tipo, dst_tipo, on_create=_ON_CREATE_FEEDBACK)
            rec = session.run(cypher, edges=grupo, alert_id=alert_id).single()
            escritas += int(rec["escritas"]) if rec else 0
    return escritas


def _conservar_en_el_grafo(neo4j, ids: list[str]) -> None:
    """Proyecta `retained = true`, un statement por tipo de nodo."""
    with neo4j.session() as session:
        for tipo, grupo in group_ids_by_type(ids).items():
            session.run(retain_cypher(tipo), ids=grupo)


class RetainIn(BaseModel):
    """Activo que el analista quiere conservar en la memoria de la red."""

    asset_id: str
    # Obligatoria: también la exige el CHECK `asset_retencion_con_razon` de la base.
    reason: str


class FeedbackIn(BaseModel):
    verdict: str                    # true_positive | false_positive | inconclusive
    notes: str | None = None
    retain: list[RetainIn] | None = None


def _load_edges(value) -> list[dict]:
    if isinstance(value, list):
        return value
    try:
        return json.loads(value) if value else []
    except (TypeError, ValueError):
        return []


#: SQLSTATE de violación de unicidad: ya hay una propuesta pendiente de esa persona.
_UNIQUE_VIOLATION = "23505"

#: En una principal de una fusión, `target_edges` es la unión del grupo: el veredicto lo cubre.
_ALERTA_SQL = (
    "SELECT id, target_nodes, target_edges, merged_into_id, status FROM alerts WHERE id = $1"
)

#: Se bloquea antes que cualquier otra fila: la base encadena la auditoría al escribir una
#: resolución, y dos transacciones que tomen los dos bloqueos al revés se traban.
_ALERTA_BLOQUEADA_SQL = _ALERTA_SQL + " FOR UPDATE"


#: Campos de las respuestas que listan aristas.
_CAMPOS_DE_PARES = ("graduated_edges", "confirmed_edges", "removed_edges", "kept_edges")


def _exigir_no_fusionada(alert) -> None:
    """409 si la alerta está absorbida (la cubre el veredicto de su principal) o retenida.

    Un `false_positive` sobre una retenida graduaría backbone sin la aprobación de un
    administrador (ADR-29).
    """
    if alert.get("status") == "retained":
        raise HTTPException(
            status_code=409,
            detail="es una alerta retenida por un período de observación: no admite "
            "veredicto. Se reevalúa al aprobar el período",
        )
    if alert["merged_into_id"] is not None:
        raise HTTPException(
            status_code=409,
            detail=f"está fusionada en {codigo(alert['merged_into_id'])}: el veredicto va "
            "en la principal, que cubre a todo el grupo",
        )


async def _validar(conn: asyncpg.Connection, body: FeedbackIn, masker: Masker) -> list[dict]:
    """Valida el veredicto y las retenciones antes de escribir nada.

    Resuelve los activos que llegan como seudónimo y devuelve las retenciones normalizadas.
    """
    if body.verdict not in _VALID_VERDICTS:
        raise HTTPException(status_code=422, detail=f"veredicto inválido: {body.verdict}")
    if body.retain and not masker.ve_todo:
        for r in body.retain:
            r.asset_id = await resolver(conn, r.asset_id.strip())

    retener = [
        {"asset_id": r.asset_id.strip(), "reason": (r.reason or "").strip()}
        for r in (body.retain or [])
    ]
    for r in retener:
        if not r["reason"]:
            raise HTTPException(
                status_code=422,
                # Sin citar el id: puede venir resuelto desde un seudónimo.
                detail="falta la razón para conservar el activo: sin razón no se conserva",
            )
    return retener


def _exigir_activos_de_la_alerta(alert, retener: list[dict]) -> None:
    """422 si se pide conservar un activo que la alerta no cita.

    `retain_cypher` hace `MERGE`: un id mal escrito crearía un nodo que no se poda nunca.
    """
    propios = set(_load_edges(alert["target_nodes"]))
    for e in _load_edges(alert["target_edges"]):
        propios |= {e.get("src"), e.get("dst")}
    if any(r["asset_id"] not in propios for r in retener):
        # Sin citar el id: puede venir resuelto desde un seudónimo.
        raise HTTPException(
            status_code=422, detail="sólo se conservan activos que la alerta cita"
        )


async def _enmascarar_efecto(conn: asyncpg.Connection, masker: Masker, out: dict) -> dict:
    """La respuesta de un veredicto o de su reversión, con las identidades según el rol.

    Va después de confirmar la transacción: enmascara la respuesta, nunca lo que se guarda.
    """
    if masker.ve_todo:
        return out
    out = dict(out)
    pares = [e for campo in _CAMPOS_DE_PARES for e in out.get(campo) or []]
    conocidas = [n for e in pares for n in (e["src"], e["dst"])]
    conocidas += [r["asset_id"] for r in out.get("retained_assets") or []]
    for campo in _CAMPOS_DE_PARES:
        if campo in out:
            out[campo] = [
                {**e, "src": masker.entidad(e["src"]), "dst": masker.entidad(e["dst"])}
                for e in out[campo]
            ]
    if "retained_assets" in out:
        out["retained_assets"] = [
            {
                "asset_id": masker.entidad(r["asset_id"]),
                "reason": masker.nota(masker.texto(r["reason"], conocidas)),
            }
            for r in out["retained_assets"]
        ]
    await registrar_alias(conn, masker)
    return out


async def _aplicar_veredicto(
    conn: asyncpg.Connection,
    neo4j,
    *,
    alert_id: int,
    target_edges,
    verdict: str,
    notes: str | None,
    retener: list[dict],
    autor_id: int,
    actor: str,
    aprobado_por: int | None = None,
    propuesta: dict | None = None,
) -> dict:
    """La consecuencia de un veredicto: grafo, retenciones, resolución y auditoría.

    Sirve al veredicto directo y a la propuesta aprobada. `autor_id` es quien analizó y firma
    la resolución; `actor`, quien la hace efectiva y firma la auditoría; `aprobado_por`, el
    aprobador, si lo hubo.

    Va dentro de la transacción del llamador y escribe en Neo4j al final: si algo falla antes,
    el grafo no se tocó, y si falla Neo4j, PostgreSQL se deshace.
    """
    edges = _load_edges(target_edges)
    pairs = [{"src": e["src"], "dst": e["dst"]} for e in edges if e.get("src") and e.get("dst")]

    graduated: list[dict] = []
    confirmed: list[dict] = []
    if pairs and verdict in ("false_positive", "true_positive"):
        if verdict == "false_positive":
            graduated = pairs
        else:
            confirmed = pairs

    for r in retener:
        await conn.execute(
            """
            INSERT INTO asset_metadata
                (asset_id, retained, retention_reason, retained_by, retained_at, updated_by)
            VALUES ($1, TRUE, $2, $3, now(), $3)
            ON CONFLICT (asset_id) DO UPDATE
                SET retained = TRUE, retention_reason = EXCLUDED.retention_reason,
                    retained_by = EXCLUDED.retained_by, retained_at = now(),
                    updated_by = EXCLUDED.updated_by, updated_at = now()
            """,
            r["asset_id"],
            r["reason"],
            actor,
        )

    # Guarda los pares que el veredicto escribió en el grafo: con eso se lo puede revertir.
    await conn.execute(
        """
        INSERT INTO alert_resolutions
            (alert_id, analyst_id, verdict, notes, graduated_edges, confirmed_edges,
             auto, reviewed, approved_by)
        VALUES ($1, $2, $3::alert_verdict, $4, $5::jsonb, $6::jsonb, FALSE, TRUE, $7)
        """,
        alert_id,
        autor_id,
        verdict,
        notes,
        json.dumps(graduated),
        json.dumps(confirmed),
        aprobado_por,
    )
    # la propuesta automática, si la había, queda revisada
    await conn.execute(
        "UPDATE alert_resolutions SET reviewed = TRUE WHERE alert_id = $1 AND auto = TRUE", alert_id
    )
    await conn.execute(
        "UPDATE alerts SET status = 'resolved', auto_resolution_proposed = FALSE WHERE id = $1",
        alert_id,
    )
    # Las demás propuestas pendientes quedan superadas. Las del propio decisor no se tocan: el
    # CHECK de cuatro ojos no deja que alguien decida la suya.
    superadas = await conn.fetch(
        """
        UPDATE verdict_proposals
           SET state = 'rejected', decided_by = $2, decided_at = now(), decision_reason = $3
         WHERE alert_id = $1 AND state = 'pending' AND proposed_by <> $2
     RETURNING id
        """,
        alert_id,
        aprobado_por if aprobado_por is not None else autor_id,
        f"superada: la alerta se resolvió como {verdict}",
    )
    payload = {
        "verdict": verdict,
        "graduated_edges": graduated,
        "confirmed_edges": confirmed,
        "retained_assets": retener,
    }
    if propuesta is not None:
        payload |= {"proposal_id": propuesta["id"], "proposed_by": propuesta["proposed_by"]}
    if superadas:
        payload["superseded_proposals"] = sorted(r["id"] for r in superadas)
    await registrar(conn, actor, "alert.feedback", str(alert_id), payload)

    # PostgreSQL es la fuente de la retención y `services.maintenance` la proyecta al grafo en
    # cada pasada; acá se proyecta en el acto. El driver es síncrono: va en un hilo.
    if retener:
        await asyncio.to_thread(_conservar_en_el_grafo, neo4j, [r["asset_id"] for r in retener])
    if graduated or confirmed:
        rel = _GRADUATE_REL if graduated else CONFIRMED_REL
        await asyncio.to_thread(_escribir_pares, neo4j, rel, pairs, alert_id)
    return {
        "status": "ok",
        "alert_id": alert_id,
        "verdict": verdict,
        "graduated_edges": graduated,
        "confirmed_edges": confirmed,
        "retained_assets": retener,
    }


async def _proponer(
    conn: asyncpg.Connection,
    user: CurrentUser,
    alert_id: int,
    body: FeedbackIn,
    retener: list[dict],
) -> JSONResponse:
    """Deja el veredicto propuesto (ADR-27), sin tocar el grafo ni la alerta."""
    try:
        propuesta_id = await conn.fetchval(
            """
            INSERT INTO verdict_proposals (alert_id, proposed_by, verdict, notes, retain)
            VALUES ($1, $2, $3::alert_verdict, $4, $5::jsonb)
            RETURNING id
            """,
            alert_id,
            user.id,
            body.verdict,
            body.notes,
            json.dumps(retener),
        )
    except Exception as exc:  # noqa: BLE001
        if getattr(exc, "sqlstate", None) == _UNIQUE_VIOLATION:
            raise HTTPException(
                status_code=409,
                detail="ya tenés una propuesta pendiente sobre esta alerta: "
                "esperá a que la aprueben o la rechacen",
            ) from exc
        raise
    await registrar(
        conn,
        user.username,
        "feedback.proposed",
        str(alert_id),
        {
            "proposal_id": propuesta_id,
            "verdict": body.verdict,
            "retained_assets": retener,
            "party_id": user.party_id,
        },
    )
    return JSONResponse(
        status_code=202,
        content={
            "status": "proposed",
            "alert_id": alert_id,
            "proposal_id": propuesta_id,
            "verdict": body.verdict,
        },
    )


@router.post("/{alert_id}/feedback")
async def submit_feedback(
    alert_id: int,
    body: FeedbackIn,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    user: CurrentUser = Depends(require_any_permission("feedback:write", "feedback:propose")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Registra el veredicto del analista y aplica su consecuencia en el grafo.

    Con `feedback:write` se aplica en el acto. Con sólo `feedback:propose` queda propuesto
    (202) hasta que lo apruebe personal interno. `retain` conserva activos, cada uno con su
    razón y citado por la alerta (422 si no), y acepta seudónimos.
    """
    masker = efectivo(masker)
    retener = await _validar(conn, body, masker)

    async with conn.transaction():
        alert = await conn.fetchrow(_ALERTA_BLOQUEADA_SQL, alert_id)
        if alert is None or not await alcance.alerta_en_alcance(conn, user, alert_id):
            raise HTTPException(status_code=404, detail="alerta no encontrada")
        _exigir_no_fusionada(alert)
        if retener:
            _exigir_activos_de_la_alerta(alert, retener)

        if not user.can("feedback:write"):
            return await _proponer(conn, user, alert_id, body, retener)

        out = await _aplicar_veredicto(
            conn,
            neo4j,
            alert_id=alert_id,
            target_edges=alert["target_edges"],
            verdict=body.verdict,
            notes=body.notes,
            retener=retener,
            autor_id=user.id,
            actor=user.username,
        )
    return await _enmascarar_efecto(conn, masker, out)


# Cuatro ojos: aprobar o rechazar una propuesta (ADR-27)
class DecisionIn(BaseModel):
    """Motivo de la decisión: opcional al aprobar, obligatorio al rechazar."""

    reason: str | None = None


_PROPUESTA_SQL = """
SELECT p.id, p.proposed_by, p.verdict::text AS verdict, p.notes, p.retain, p.state,
       u.username AS proposer
FROM verdict_proposals p
JOIN users u ON u.id = p.proposed_by
WHERE p.id = $1 AND p.alert_id = $2
FOR UPDATE OF p
"""

_ESTADO_LEGIBLE = {"approved": "aprobada", "rejected": "rechazada"}


async def _propuesta_decidible(
    conn: asyncpg.Connection, user: CurrentUser, alert_id: int, propuesta_id: int
):
    """La propuesta bloqueada para decidirla, o el error que corresponda.

    Va dentro de la transacción del llamador: `FOR UPDATE` evita que dos aprobadores
    simultáneos la apliquen dos veces.
    """
    if user.party_id is not None:
        # Defensa en profundidad: `rbac.PERMISOS_DE_TERCERO` ya le quita el permiso.
        raise HTTPException(status_code=403, detail="aprobar es de personal interno (ADR-27)")
    prop = await conn.fetchrow(_PROPUESTA_SQL, propuesta_id, alert_id)
    if prop is None:
        raise HTTPException(status_code=404, detail="propuesta no encontrada")
    if prop["state"] != "pending":
        raise HTTPException(
            status_code=409,
            detail=f"la propuesta ya fue {_ESTADO_LEGIBLE.get(prop['state'], prop['state'])}",
        )
    if prop["proposed_by"] == user.id:
        raise HTTPException(
            status_code=403,
            detail="cuatro ojos: una propuesta la decide alguien distinto de quien la hizo",
        )
    return prop


@router.post("/{alert_id}/feedback/proposals/{proposal_id}/approve")
async def approve_proposal(
    alert_id: int,
    proposal_id: int,
    body: DecisionIn | None = None,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    user: CurrentUser = Depends(require_permission("feedback:approve")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Aprueba una propuesta y aplica el veredicto, con su autor y su aprobador.

    Si Neo4j falla, la propuesta sigue pendiente y se puede reintentar sin duplicar nada.
    """
    if not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    motivo = ((body.reason if body else None) or "").strip() or None
    async with conn.transaction():
        alert = await conn.fetchrow(_ALERTA_BLOQUEADA_SQL, alert_id)
        prop = await _propuesta_decidible(conn, user, alert_id, proposal_id)
        _exigir_no_fusionada(alert)
        await conn.execute(
            "UPDATE verdict_proposals SET state = 'approved', decided_by = $2, "
            "decided_at = now(), decision_reason = $3 WHERE id = $1",
            proposal_id,
            user.id,
            motivo,
        )
        out = await _aplicar_veredicto(
            conn,
            neo4j,
            alert_id=alert_id,
            target_edges=alert["target_edges"],
            verdict=prop["verdict"],
            notes=prop["notes"],
            retener=_load_edges(prop["retain"]),
            autor_id=prop["proposed_by"],
            actor=user.username,
            aprobado_por=user.id,
            propuesta={"id": proposal_id, "proposed_by": prop["proposer"]},
        )
    masker = efectivo(masker)
    out = await _enmascarar_efecto(conn, masker, out)
    return {**out, "proposal_id": proposal_id,
            "proposed_by": masker.persona_soc(prop["proposer"]), "approved_by": user.username}


@router.post("/{alert_id}/feedback/proposals/{proposal_id}/reject")
async def reject_proposal(
    alert_id: int,
    proposal_id: int,
    body: DecisionIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("feedback:approve")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Rechaza una propuesta. El motivo es obligatorio: lo lee quien la hizo."""
    motivo = (body.reason or "").strip()
    if not motivo:
        raise HTTPException(
            status_code=422,
            detail="falta el motivo para rechazar la propuesta: es lo que lee quien la hizo",
        )
    if not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    async with conn.transaction():
        prop = await _propuesta_decidible(conn, user, alert_id, proposal_id)
        await conn.execute(
            "UPDATE verdict_proposals SET state = 'rejected', decided_by = $2, "
            "decided_at = now(), decision_reason = $3 WHERE id = $1",
            proposal_id,
            user.id,
            motivo,
        )
        await registrar(
            conn,
            user.username,
            "feedback.proposal_rejected",
            str(alert_id),
            {
                "proposal_id": proposal_id,
                "proposed_by": prop["proposer"],
                "verdict": prop["verdict"],
                "reason": motivo,
            },
        )
    return {
        "status": "rejected",
        "alert_id": alert_id,
        "proposal_id": proposal_id,
        "proposed_by": efectivo(masker).persona_soc(prop["proposer"]),
        "reason": motivo,
    }


@router.get("/feedback/proposals")
async def pending_proposals(
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("feedback:approve")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Cola de propuestas pendientes, de la más vieja a la más nueva, dentro del alcance."""
    masker = efectivo(masker)
    filas = await conn.fetch(
        """
        SELECT p.id, p.alert_id, p.verdict::text AS verdict, p.created_at, p.proposed_by,
               u.username, u.full_name, u.initials, x.name AS party,
               a.title, a.severity, a.target_nodes, a.target_edges
        FROM verdict_proposals p
        JOIN users u ON u.id = p.proposed_by
        LEFT JOIN external_parties x ON x.id = u.party_id
        JOIN alerts a ON a.id = p.alert_id
        WHERE p.state = 'pending'"""
        + alcance.predicado(1, 2)
        + """
        ORDER BY p.created_at
        LIMIT 200
        """,
        *alcance.parametros(user),
    )
    items = []
    for f in filas:
        conocidas = list(_load_edges(f["target_nodes"]))
        for e in _load_edges(f["target_edges"]):
            conocidas += [e.get("src"), e.get("dst")]
        items.append(
            {
                "id": f["id"],
                "alert_id": f["alert_id"],
                "verdict": f["verdict"],
                "created_at": f["created_at"].isoformat(),
                "proposed_by": f["proposed_by"],
                "proposed_by_name": masker.persona_soc(
                    f["full_name"] or f["username"], f["initials"]
                ),
                "party": f["party"],
                "title": masker.texto(f["title"], [n for n in conocidas if n]),
                "severity": f["severity"],
            }
        )
    if not masker.ve_todo:
        await registrar_alias(conn, masker)
    return {"count": len(items), "items": items}


# Revertir el veredicto

#: Roles que pueden revertir la resolución de otro analista. El autor siempre puede la suya.
_REVERT_ROLES: frozenset[str] = frozenset({"lead", "admin"})

#: Columna de `alert_resolutions` → arista que el veredicto escribió con ella. Sólo se borra
#: lo que está acá: `[:VALIDADO]` queda afuera y `graph.unlink_cypher` además lo rechaza.
_EDGE_COLUMNS: dict[str, str] = {
    "graduated_edges": _GRADUATE_REL,
    "confirmed_edges": CONFIRMED_REL,
}

#: La última resolución humana vigente de la alerta. `id` desempata las del mismo instante y
#: `FOR UPDATE` evita que dos reversiones tomen la misma.
_VIGENTE_SQL = """
SELECT id, analyst_id, verdict::text AS verdict, graduated_edges, confirmed_edges
FROM alert_resolutions
WHERE alert_id = $1 AND NOT auto AND reverted_at IS NULL
ORDER BY resolved_at DESC, id DESC
LIMIT 1
FOR UPDATE
"""

#: La alerta y las que su falso positivo suprimió, bloqueadas antes que nada
#: (`_ALERTA_BLOQUEADA_SQL`).
_BLOQUEAR_ALERTAS_SQL = (
    "SELECT id FROM alerts WHERE id = $1 OR prior_alert_id = $1 ORDER BY id FOR UPDATE"
)

#: Devuelve a la bandeja las alertas que ese falso positivo había suprimido, salvo las que
#: tienen un veredicto humano propio vigente. Limpia `auto_close_rule` porque la regla ya no
#: aplica; la huella queda en `suppressed_reason` y en `audit_log`.
_DEVOLVER_A_LA_BANDEJA_SQL = """
UPDATE alerts a SET
    suppressed = FALSE,
    status = 'open',
    suppressed_reason = 'revertido: ' || coalesce(a.suppressed_reason, ''),
    auto_close_rule = NULL,
    auto_resolution_proposed = FALSE
WHERE a.prior_alert_id = $1
  AND a.suppressed
  AND NOT EXISTS (
      SELECT 1 FROM alert_resolutions r
      WHERE r.alert_id = a.id AND NOT r.auto AND r.reverted_at IS NULL
  )
RETURNING a.id
"""

#: Reabre la alerta. Una que nació cerrada por la regla (`suppressed`) vuelve a `resolved`:
#: abierta y suprimida a la vez, se contaría como abierta sin aparecer en la bandeja. La
#: propuesta automática, si la había, vuelve a quedar pendiente.
_REABRIR_SQL = """
UPDATE alerts SET
    status = CASE WHEN suppressed THEN 'resolved' ELSE 'open' END,
    auto_resolution_proposed = EXISTS (
        SELECT 1 FROM alert_resolutions r
        WHERE r.alert_id = alerts.id AND r.auto AND r.reverted_at IS NULL
    )
WHERE id = $1
RETURNING status
"""


class RevertIn(BaseModel):
    """Motivo de la reversión, obligatorio."""

    reason: str


def _puede_revertir(user: CurrentUser, analyst_id: int | None) -> bool:
    return (
        (analyst_id is not None and user.id == analyst_id)
        or user.is_superuser
        or bool(_REVERT_ROLES & set(user.roles))
    )


def _pares(value) -> list[dict]:
    """`[{"src", "dst"}]` de una columna JSONB de pares, sin repetidos."""
    vistos: dict[tuple[str, str], dict] = {}
    for e in _load_edges(value):
        if isinstance(e, dict) and e.get("src") and e.get("dst"):
            vistos.setdefault((e["src"], e["dst"]), {"src": e["src"], "dst": e["dst"]})
    return list(vistos.values())


async def _pares_citados(
    conn: asyncpg.Connection, columna: str, excluir_id: int, pairs: list[dict]
) -> set[tuple[str, str]]:
    """Pares de `pairs` que alguna otra resolución vigente cita en `columna`.

    Son dirigidos, como la arista: citar `d → s` no respalda a `s → d`.
    """
    if columna not in _EDGE_COLUMNS:  # se interpola: lista blanca
        raise ValueError(f"columna de pares desconocida: {columna!r}")
    if not pairs:
        return set()
    rows = await conn.fetch(
        f"""
        SELECT DISTINCT e->>'src' AS src, e->>'dst' AS dst
        FROM alert_resolutions r
        CROSS JOIN LATERAL jsonb_array_elements(r.{columna}) AS e
        WHERE r.id <> $1
          AND r.reverted_at IS NULL
          AND (e->>'src', e->>'dst') IN (SELECT * FROM unnest($2::text[], $3::text[]))
        """,
        excluir_id,
        [p["src"] for p in pairs],
        [p["dst"] for p in pairs],
    )
    return {(r["src"], r["dst"]) for r in rows}


def _desvincular_pares(neo4j, rel: str, pairs: list[dict]) -> int:
    """Borra las aristas `rel` de `pairs`, un statement por par de tipos de extremo."""
    borradas = 0
    if not pairs:
        return borradas
    with neo4j.session() as session:
        for (src_tipo, dst_tipo), grupo in group_pairs_by_type(pairs).items():
            rec = session.run(unlink_cypher(rel, src_tipo, dst_tipo), edges=grupo).single()
            borradas += int(rec["borradas"]) if rec else 0
    return borradas


@router.post("/{alert_id}/feedback/revert")
async def revert_feedback(
    alert_id: int,
    body: RevertIn,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    user: CurrentUser = Depends(require_permission("feedback:write")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Revierte el último veredicto humano vigente de la alerta y deshace su efecto.

    Sólo el autor o un `lead`/`admin` (403). Borra las aristas que escribió, salvo las que cita
    otra resolución vigente, reabre la alerta y devuelve a la bandeja las que ese falso positivo
    había suprimido. Sin veredicto vigente, 409.
    """
    reason = (body.reason or "").strip()
    if not reason:
        raise HTTPException(
            status_code=422,
            detail="falta el motivo para revertir el veredicto: sin motivo no se revierte",
        )
    if not await conn.fetchval(
        "SELECT 1 FROM alerts WHERE id = $1", alert_id
    ) or not await alcance.alerta_en_alcance(conn, user, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")

    borradas: list[dict] = []
    conservadas: list[dict] = []
    devueltas: list[int] = []
    # Si Neo4j falla a mitad, PostgreSQL no marca nada como revertido y se puede reintentar:
    # el borrado es idempotente.
    async with conn.transaction():
        # Serializa las reversiones: dos simultáneas que citan el mismo par verían a la otra
        # como vigente, y la arista quedaría en el grafo sin resolución que la respalde.
        await conn.execute("SELECT pg_advisory_xact_lock(hashtext('feedback.revert'))")

        await conn.execute(_BLOQUEAR_ALERTAS_SQL, alert_id)
        res = await conn.fetchrow(_VIGENTE_SQL, alert_id)
        if res is None:
            raise HTTPException(
                status_code=409,
                detail="la alerta no tiene un veredicto de analista vigente para revertir",
            )
        if not _puede_revertir(user, res["analyst_id"]):
            raise HTTPException(
                status_code=403,
                detail="sólo el autor de la resolución o un usuario con rol lead/admin "
                "puede revertirla",
            )

        await conn.execute(
            "UPDATE alert_resolutions SET reverted_at = now(), reverted_by = $2, "
            "revert_reason = $3 WHERE id = $1",
            res["id"],
            user.id,
            reason,
        )

        for columna, rel in _EDGE_COLUMNS.items():
            pares = _pares(res[columna])
            citados = await _pares_citados(conn, columna, res["id"], pares)
            borrar = [p for p in pares if (p["src"], p["dst"]) not in citados]
            try:
                await asyncio.to_thread(_desvincular_pares, neo4j, rel, borrar)
            except Exception as exc:  # noqa: BLE001 - el driver levanta de todo
                raise HTTPException(
                    status_code=503,
                    detail=f"Neo4j no respondió al borrar [:{rel}]: el veredicto no se "
                    f"revirtió ({exc})",
                ) from exc
            borradas += [{**p, "rel": rel} for p in borrar]
            conservadas += [{**p, "rel": rel} for p in pares if (p["src"], p["dst"]) in citados]

        # Con otro veredicto humano vigente, la alerta sigue resuelta por ése.
        queda_humano = await conn.fetchval(
            "SELECT EXISTS (SELECT 1 FROM alert_resolutions "
            "WHERE alert_id = $1 AND NOT auto AND reverted_at IS NULL)",
            alert_id,
        )
        reabierta = not queda_humano
        if reabierta:
            await conn.execute(
                "UPDATE alert_resolutions SET reviewed = FALSE "
                "WHERE alert_id = $1 AND auto AND reverted_at IS NULL",
                alert_id,
            )
            estado = await conn.fetchval(_REABRIR_SQL, alert_id)
        else:
            estado = await conn.fetchval("SELECT status FROM alerts WHERE id = $1", alert_id)

        # Las suprimidas vuelven, salvo que otro falso positivo vigente las justifique.
        if res["verdict"] == "false_positive":
            otro_fp = await conn.fetchval(
                "SELECT EXISTS (SELECT 1 FROM alert_resolutions WHERE alert_id = $1 "
                "AND NOT auto AND reverted_at IS NULL AND verdict = 'false_positive')",
                alert_id,
            )
            if not otro_fp:
                filas = await conn.fetch(_DEVOLVER_A_LA_BANDEJA_SQL, alert_id)
                devueltas = sorted(r["id"] for r in filas)
            if devueltas:
                # su cierre automático nacía de este falso positivo
                await conn.execute(
                    "UPDATE alert_resolutions SET reverted_at = now(), reverted_by = $2, "
                    "revert_reason = $3 WHERE alert_id = ANY($1::bigint[]) "
                    "AND auto AND reverted_at IS NULL",
                    devueltas,
                    user.id,
                    f"revertido con el veredicto de INC-{alert_id}: {reason}",
                )

        await registrar(
            conn,
            user.username,
            "feedback.reverted",
            str(alert_id),
            {
                "resolution_id": res["id"],
                "verdict": res["verdict"],
                "resolution_author_id": res["analyst_id"],
                "reason": reason,
                "removed_edges": borradas,
                "kept_edges": conservadas,
                "reopened": reabierta,
                "alert_status": estado,
                "unsuppressed_alerts": devueltas,
            },
        )

    return await _enmascarar_efecto(conn, efectivo(masker), {
        "status": "ok",
        "alert_id": alert_id,
        "resolution_id": res["id"],
        "verdict": res["verdict"],
        "reason": reason,
        "removed_edges": borradas,
        "kept_edges": conservadas,
        "reopened": reabierta,
        "alert_status": estado,
        "unsuppressed_alerts": devueltas,
    })
