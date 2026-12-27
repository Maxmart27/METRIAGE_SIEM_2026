"""Router de grafo: subgrafos K-hop desde Neo4j y fichas de activos y conexiones.

Los subgrafos salen como elementos de Cytoscape (`{elements: {nodes, edges}}`), con el riesgo
de cada nodo y el estado de cada conexión. RBAC: `graph:read`; editar una ficha pide
`alerts:write`.

Un usuario con alcance (ADR-27) sólo ve activos que aparecen en sus alertas (lo demás es
404), con un K-hop de un salto, sin búsqueda libre y con el tráfico de una conexión acotado a
la ventana de esas alertas.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from services.common.auditoria import registrar
from services.common.config import settings
from services.common.graph import (
    ACTIVITY_REL_PATTERN,
    DEFAULT_REL,
    SUPER_LABEL,
    entity_type_of,
    retain_cypher,
)
from services.common.logging import get_logger
from services.soc_api import alcance
from services.soc_api.clase_activo import (
    TIPOS_CON_CLASE,
    ClaseActivo,
    rol_efectivo,
    sugerir_clase,
)
from services.soc_api.deps import get_clickhouse, get_neo4j, get_pg
from services.soc_api.privacy import (
    Masker,
    auditar_lectura,
    efectivo,
    registrar_alias,
    resolver,
    sin_valores_enmascarados,
)
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

log = get_logger("soc-api.graph")

router = APIRouter(prefix="/graph", tags=["graph"])


def _jsonable(value):
    """Convierte los tipos temporales de Neo4j (`neo4j.time`), que pydantic no serializa."""
    if hasattr(value, "iso_format"):
        return value.iso_format()
    return value


def _clean_props(props: dict) -> dict:
    return {k: _jsonable(v) for k, v in props.items()}


def _undirected_pair(a: str, b: str) -> tuple[str, str]:
    """Par normalizado (menor, mayor): la conexión no tiene dirección."""
    return (a, b) if a <= b else (b, a)


def _serialize(nodes, rels) -> dict:
    cy_nodes = []
    for n in nodes:
        props = _clean_props(dict(n))
        # `id` está reservado por Cytoscape: pisa al de los props.
        cy_nodes.append(
            {"data": {**props, "id": props.get("id", n.element_id), "labels": list(n.labels)}}
        )
    cy_edges = []
    for r in rels:
        props = _clean_props(dict(r))
        # `id`, `source` y `target` están reservadas por Cytoscape y van después de los props.
        # Las aristas del backbone traen su propio `source` (la procedencia): si pisara al
        # extremo, la arista apuntaría a un nodo inexistente. Se expone como `origin`.
        provenance = props.pop("source", None)
        props.pop("target", None)
        props.pop("id", None)
        if provenance is not None:
            props["origin"] = provenance
        cy_edges.append(
            {
                "data": {
                    **props,
                    "id": r.element_id,
                    "source": dict(r.start_node).get("id", r.start_node.element_id),
                    "target": dict(r.end_node).get("id", r.end_node.element_id),
                    "type": r.type,
                    "validated": r.type in ("VALIDADO", "MANTIENE_AUTORIZADO"),
                    # graduada al backbone por un analista
                    "graduated": r.type == "MANTIENE_AUTORIZADO",
                    # confirmada maliciosa por un analista: no es backbone
                    "confirmed": r.type == "CONFIRMADO_MALICIOSO",
                }
            }
        )
    return {"elements": {"nodes": cy_nodes, "edges": cy_edges}}


#: Estado de dibujo de cada relación, de mayor a menor prioridad. Un par con varias relaciones
#: se dibuja con la primera (mismo orden que `ESTADO_RANK` en `frontend/src/lib/graphView.ts`):
#:
#: - `confirmada`: `[:CONFIRMADO_MALICIOSO]`;
#: - `graduada`: `[:MANTIENE_AUTORIZADO]`;
#: - `motivo`: actividad sobre un par de la evidencia de la alerta (`target_edges`) o, sin
#:   alerta (`/graph/node`), sobre un par fuera del backbone;
#: - `nueva`: sólo con alerta, actividad fuera del backbone que no es evidencia de ESTA alerta;
#: - `autorizada`: actividad sobre un par que ya está en el backbone;
#: - `backbone`: `[:VALIDADO]`.
#:
#: Los tres de actividad sólo se asignan a relaciones que tocan al sujeto; el resto del K-hop
#: queda sin estado.
_ESTADOS = ("confirmada", "graduada", "motivo", "nueva", "autorizada", "backbone")


def _assign_risk(
    elements: dict, incident_ids: set[str], motivos: set[frozenset[str]] | None = None
) -> None:
    """Asigna el estado de cada relación (`_ESTADOS`) y el riesgo de cada nodo.

    `motivos` son los pares no dirigidos de la evidencia de la alerta; `None` en el K-hop de un
    activo. Un par está en el backbone si alguna relación del subgrafo lo valida, sin mirar
    dirección ni clase: es el criterio de la máscara de novedad (`loader.classify_novelty`).
    """
    nodes = elements["elements"]["nodes"]
    edges = elements["elements"]["edges"]
    backbone = {
        frozenset((e["data"]["source"], e["data"]["target"]))
        for e in edges
        if e["data"].get("validated")
    }
    high: set[str] = set()
    for e in edges:
        d = e["data"]
        par = frozenset((d["source"], d["target"]))
        if d.get("confirmed"):
            d["estado"] = "confirmada"
        elif d.get("graduated"):
            d["estado"] = "graduada"
        elif d.get("validated"):
            d["estado"] = "backbone"
        elif d["source"] in incident_ids or d["target"] in incident_ids:
            if motivos is not None and par in motivos:
                d["estado"] = "motivo"
            elif par in backbone:
                d["estado"] = "autorizada"
            else:
                d["estado"] = "nueva" if motivos is not None else "motivo"
        if d.get("estado") in ("confirmada", "motivo"):
            high.add(d["source"])
            high.add(d["target"])
    has_activity = {
        e["data"]["source"] for e in edges if not e["data"].get("validated")
    } | {e["data"]["target"] for e in edges if not e["data"].get("validated")}
    for n in nodes:
        nid = n["data"]["id"]
        if nid in incident_ids:
            n["data"]["risk"] = "incident"
        elif nid in high:
            n["data"]["risk"] = "high"
        elif nid in has_activity:
            n["data"]["risk"] = "medium"
        else:
            n["data"]["risk"] = "low"


#: Orden de prioridad al recortar: primero se conservan los nodos de mayor riesgo.
_ORDEN_RIESGO = {"incident": 0, "high": 1, "medium": 2, "low": 3}


def _cap_subgraph(elements: dict, targets: set[str], max_nodes: int) -> bool:
    """Recorta el subgrafo a `max_nodes` nodos y devuelve si tuvo que recortar.

    `apoc.path.subgraphAll` no acepta límite, y un K-hop sobre un hub puede traer buena parte
    de la red. Tienen prioridad los `targets`, los extremos de la evidencia de la alerta y los
    activos conservados; el resto entra por `(riesgo, -grado, id)`, donde el `id` hace que el
    recorte sea determinista.

    Se llama después de `_assign_risk`: el riesgo se calcula sobre el grafo completo.
    """
    nodes = elements["elements"]["nodes"]
    edges = elements["elements"]["edges"]
    if max_nodes <= 0 or len(nodes) <= max_nodes:
        return False

    grado: dict[str, int] = {}
    for e in edges:
        d = e["data"]
        grado[d["source"]] = grado.get(d["source"], 0) + 1
        grado[d["target"]] = grado.get(d["target"], 0) + 1

    intocables = set(targets)
    for e in edges:
        if e["data"].get("evidence"):
            intocables.add(e["data"]["source"])
            intocables.add(e["data"]["target"])
    for n in nodes:
        if n["data"].get("retained"):
            intocables.add(n["data"]["id"])

    def clave(n: dict) -> tuple:
        nid = n["data"]["id"]
        return (
            0 if nid in intocables else 1,
            _ORDEN_RIESGO.get(n["data"].get("risk", "low"), 3),
            -grado.get(nid, 0),
            nid,
        )

    conservados = sorted(nodes, key=clave)[:max_nodes]
    vivos = {n["data"]["id"] for n in conservados}
    elements["elements"]["nodes"] = [n for n in nodes if n["data"]["id"] in vivos]
    # Cytoscape lanza una excepción si una arista apunta a un nodo que no está.
    elements["elements"]["edges"] = [
        e for e in edges if e["data"]["source"] in vivos and e["data"]["target"] in vivos
    ]
    return True


def _as_list(raw) -> list:
    """Lista de una columna `jsonb`, que puede llegar decodificada o como texto."""
    if raw is None:
        return []
    return raw if isinstance(raw, list) else json.loads(raw)


def _merge_evidence(elements: dict, targets: list[str], evidence: list[dict]) -> None:
    """Superpone las conexiones que motivaron la alerta (`target_edges`).

    La capa de actividad de Neo4j vence por TTL (ADR-1); la evidencia vive en PostgreSQL con la
    alerta y se dibuja aunque el grafo ya la haya podado.
    """
    nodes = elements["elements"]["nodes"]
    edges = elements["elements"]["edges"]

    known_nodes = {n["data"]["id"] for n in nodes}
    # se comparan sin dirección
    known_pairs = {
        frozenset((e["data"]["source"], e["data"]["target"])) for e in edges
    }

    def _ensure_node(node_id: str) -> None:
        if node_id and node_id not in known_nodes:
            known_nodes.add(node_id)
            nodes.append({"data": {"id": node_id}})

    for t in targets:
        _ensure_node(t)

    for ev in evidence:
        src, dst = ev.get("src"), ev.get("dst")
        if not src or not dst:
            continue
        _ensure_node(src)
        _ensure_node(dst)
        pair = frozenset((src, dst))
        if pair in known_pairs:
            continue  # el grafo ya la trae
        known_pairs.add(pair)
        edges.append(
            {
                "data": {
                    "id": f"evidence:{src}->{dst}",
                    "source": src,
                    "target": dst,
                    # clase de arista (ADR-11); sin ella, se toma la de red
                    "type": ev.get("rel") or DEFAULT_REL,
                    "validated": False,
                    # viene de la alerta, no de la actividad viva del grafo
                    "evidence": True,
                    "proto": ev.get("proto", ""),
                    "bytes": ev.get("bytes", 0),
                }
            }
        )


#: Lo que hace falta de la ficha de los hosts e IPs para resolver su clase.
_CLASES_SQL = (
    "SELECT asset_id, clase, role, ad_role FROM asset_metadata WHERE asset_id = ANY($1::text[])"
)


async def _anotar_clases(conn, elements: dict) -> None:
    """Anota la clase elegida y la sugerida de cada host/IP del subgrafo, en el lugar.

    La sugerida sale del mismo rol que muestra la ficha (`rol_efectivo`), leído de PostgreSQL:
    el rol que edita el analista o trae el directorio no se proyecta a Neo4j. Va antes del
    enmascaramiento porque necesita los ids reales.
    """
    nodos = [
        n["data"]
        for n in elements["elements"]["nodes"]
        if entity_type_of(n["data"]["id"]) in TIPOS_CON_CLASE
    ]
    if not nodos:
        return
    fichas = {f["asset_id"]: f for f in await conn.fetch(_CLASES_SQL, [d["id"] for d in nodos])}
    for d in nodos:
        ficha = fichas.get(d["id"])
        d["clase"] = ficha["clase"] if ficha else None
        d["clase_sugerida"] = sugerir_clase(
            rol_efectivo(
                ficha["ad_role"] if ficha else None,
                ficha["role"] if ficha else None,
                d.get("role"),
            )
        )


@router.get("/incident/{alert_id}")
async def subgraph_for_incident(
    alert_id: int,
    k: int = Query(default=None, ge=1, le=4),
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    _u: CurrentUser = Depends(require_permission("graph:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Subgrafo del incidente: K-hop desde todos sus activos objetivo, más su evidencia.

    `truncated` avisa si se recortó y `meta` trae los totales. Los ids salen con el seudónimo que
    corresponda al rol. Fuera del alcance del usuario, 404.
    """
    masker = efectivo(masker)
    k = 1 if alcance.restringido(_u) else (k or settings.soc_khop_default)
    row = await conn.fetchrow(
        "SELECT target_nodes, target_edges FROM alerts WHERE id = $1", alert_id
    )
    if row is None or not await alcance.alerta_en_alcance(conn, _u, alert_id):
        raise HTTPException(status_code=404, detail="alerta no encontrada")
    targets = _as_list(row["target_nodes"])
    evidence = _as_list(row["target_edges"])
    if not targets and not evidence:
        return {"elements": {"nodes": [], "edges": []}}

    cypher = f"""
    MATCH (a:{SUPER_LABEL}) WHERE a.id IN $ids
    WITH collect(a) AS starts
    CALL apoc.path.subgraphAll(starts, {{maxLevel: $k}}) YIELD nodes, relationships
    RETURN nodes, relationships
    """

    # El driver de Neo4j es síncrono: va en un hilo para no bloquear el event loop.
    def _run():
        with neo4j.session() as session:
            return session.run(cypher, ids=targets, k=k).single()

    rec = await asyncio.to_thread(_run) if targets else None
    out = (
        _serialize(rec["nodes"], rec["relationships"])
        if rec is not None
        else {"elements": {"nodes": [], "edges": []}}
    )
    _merge_evidence(out, targets, evidence)
    motivos = {
        frozenset((ev["src"], ev["dst"]))
        for ev in evidence
        if ev.get("src") and ev.get("dst")
    }
    _assign_risk(out, set(targets), motivos)
    total_n = len(out["elements"]["nodes"])
    total_e = len(out["elements"]["edges"])
    out["truncated"] = _cap_subgraph(out, set(targets), settings.soc_graph_max_nodes)
    out["meta"] = {"nodes_total": total_n, "edges_total": total_e, "k": k}
    await _anotar_clases(conn, out)
    if not masker.ve_todo:
        masker.cytoscape(out)
        await registrar_alias(conn, masker)
    return out


# `:Activo` hace que el planner use `activo_id_unique`. La actividad son las cinco clases de
# arista del ADR-11.
_NODE_CONTEXT_CYPHER = f"""
MATCH (a:{SUPER_LABEL} {{id: $id}})
OPTIONAL MATCH (a)-[v:VALIDADO|MANTIENE_AUTORIZADO]-()
WITH a, count(DISTINCT v) AS backbone
OPTIONAL MATCH (a)-[c:{ACTIVITY_REL_PATTERN}]-()
WITH a, backbone, count(DISTINCT c) AS activity
OPTIONAL MATCH (a)-[m:CONFIRMADO_MALICIOSO]-()
RETURN a, backbone, activity, count(DISTINCT m) AS confirmed
"""

_EVENTS_24H_SQL = """
SELECT count() AS n, min(event_time) AS primero, max(event_time) AS ultimo
FROM siem.events
WHERE (src_ip = %(id)s OR dst_ip = %(id)s)
  AND event_time >= now() - INTERVAL 24 HOUR
"""


@router.get("/node/{node_id:path}/context")
async def node_context(
    node_id: str,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    clickhouse=Depends(get_clickhouse),
    _u: CurrentUser = Depends(require_permission("graph:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Ficha de un activo: identidad y grados, eventos de 24 h, incidentes, retención y datos editables.

    Cruza Neo4j, ClickHouse y PostgreSQL. `node_id` puede ser un seudónimo y la ficha sale
    enmascarada según el rol. Con alcance, 404 si el activo no está en ninguna alerta suya. La
    lectura queda en `audit_log`.
    """
    masker = efectivo(masker)
    if not masker.ve_todo:
        node_id = await resolver(conn, node_id)
    if not await alcance.nodo_en_alcance(conn, _u, node_id):
        raise HTTPException(status_code=404, detail="activo no encontrado")

    def _fetch_neo4j():
        with neo4j.session() as session:
            return session.run(_NODE_CONTEXT_CYPHER, id=node_id).single()

    rec = await asyncio.to_thread(_fetch_neo4j)

    # El activo puede no estar en Neo4j (poda por inactividad, ADR-8) y seguir en alertas de
    # PostgreSQL: se responde igual, con `in_graph = false` y el resto del contexto.
    props = _clean_props(dict(rec["a"])) if rec is not None else {}
    out: dict = {
        "id": props.get("id", node_id),
        "name": props.get("name"),
        "role": props.get("role"),
        "criticality": props.get("criticality"),
        "labels": list(rec["a"].labels) if rec is not None else [],
        "first_seen": props.get("first_seen"),
        # última actividad: con ella el panel calcula cuánto falta para la poda
        "last_seen": props.get("last_seen") or props.get("first_seen"),
        "in_graph": rec is not None,
        "degree": {
            "backbone": rec["backbone"] if rec is not None else 0,
            "activity": rec["activity"] if rec is not None else 0,
            "confirmed": rec["confirmed"] if rec is not None else 0,
        },
        "events_24h": None,
        "first_event": None,
        "last_event": None,
    }

    # ClickHouse: eventos de las últimas 24 h. Con alcance no se cuentan: esa telemetría se
    # limita a la ventana de sus alertas.
    if clickhouse is not None and not alcance.restringido(_u):
        try:
            result = await asyncio.to_thread(
                clickhouse.query, _EVENTS_24H_SQL, {"id": node_id}
            )
            if result.result_rows:
                n, primero, ultimo = result.result_rows[0]
                out["events_24h"] = int(n)
                if n:
                    out["first_event"] = primero.isoformat()
                    out["last_event"] = ultimo.isoformat()
        except Exception as exc:  # noqa: BLE001
            log.warning("conteo de eventos de %s no disponible: %s", node_id, exc)

    # PostgreSQL: historial de incidentes, con su resolución y el analista asignado.
    incidents = await conn.fetch(
        """
        SELECT a.id, a.title, a.severity, a.status, a.created_at, a.suppressed,
               a.auto_close_rule, a.target_nodes, a.target_edges,
               asg.username        AS assignee,
               asg.full_name       AS assignee_name,
               r.verdict::text     AS verdict,
               r.notes             AS resolution_notes,
               r.resolved_at       AS resolved_at,
               r.auto              AS resolution_auto,
               r.reviewed          AS resolution_reviewed,
               res.username        AS resolved_by,
               res.full_name       AS resolved_by_name
        FROM alerts a
        LEFT JOIN users asg ON asg.id = a.assigned_to
        -- última resolución vigente de cada alerta (puede haber propuesta
        -- automática y luego la revisión del analista; una revertida no
        -- cuenta)
        LEFT JOIN LATERAL (
            SELECT * FROM alert_resolutions ar
            WHERE ar.alert_id = a.id AND ar.reverted_at IS NULL
            ORDER BY ar.resolved_at DESC, ar.id DESC LIMIT 1
        ) r ON TRUE
        LEFT JOIN users res ON res.id = r.analyst_id
        -- una retenida por un período de observación sólo se ve en su sección
        WHERE a.target_nodes ? $1 AND a.status <> 'retained'"""
        + alcance.predicado(2, 3)
        + """
        ORDER BY a.created_at DESC
        LIMIT 20
        """,
        node_id,
        *alcance.parametros(_u),
    )
    out["incidents"] = [
        {
            "id": r["id"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "created_at": r["created_at"].isoformat(),
            "suppressed": r["suppressed"],
            # regla determinista que actuó sobre la alerta; None = ninguna
            "auto_close_rule": r["auto_close_rule"],
            "assignee": r["assignee_name"] or r["assignee"],
            "resolution": (
                {
                    "verdict": r["verdict"],
                    "notes": r["resolution_notes"],
                    "resolved_at": r["resolved_at"].isoformat() if r["resolved_at"] else None,
                    "auto": r["resolution_auto"],
                    "reviewed": r["resolution_reviewed"],
                    "by": r["resolved_by_name"] or r["resolved_by"],
                }
                if r["verdict"]
                else None
            ),
        }
        for r in incidents
    ]

    # PostgreSQL: ficha editable
    meta = await conn.fetchrow(
        """
        SELECT m.display_name, m.role, m.criticality, m.owner, m.notes,
               m.assigned_to, m.updated_by, m.updated_at,
               m.retained, m.retention_reason, m.retained_by, m.retained_at,
               m.infraestructura, m.clase,
               m.ad_display_name, m.ad_role, m.ad_owner, m.ad_synced_at,
               u.username AS assigned_username, u.full_name AS assigned_name
        FROM asset_metadata m
        LEFT JOIN users u ON u.id = m.assigned_to
        WHERE m.asset_id = $1
        """,
        node_id,
    )
    # Retención (ADR-8): un activo conservado no se poda. Para el resto, el plazo sale de
    # `soc_settings`; el de un nodo confirmado malicioso es más corto.
    out["retained"] = bool(meta["retained"]) if meta else False
    out["retention_reason"] = meta["retention_reason"] if meta else None
    out["retained_by"] = meta["retained_by"] if meta else None
    out["retained_at"] = (
        meta["retained_at"].isoformat() if meta and meta["retained_at"] else None
    )
    plazos = await conn.fetchrow(
        "SELECT node_inactivity_days, malicious_inactivity_days FROM soc_settings WHERE id = 1"
    )
    es_malicioso = bool(out["degree"]["confirmed"])
    out["inactivity_days"] = (
        (plazos["malicious_inactivity_days"] if es_malicioso else plazos["node_inactivity_days"])
        if plazos
        else None
    )
    # Donde cabe un solo valor gana el del directorio; los dos salen en `fuentes`.
    out["owner"] = ((meta.get("ad_owner") or meta["owner"]) if meta else None)
    out["notes"] = meta["notes"] if meta else None
    out["assigned_to"] = meta["assigned_to"] if meta else None
    out["assigned_to_name"] = (
        (meta["assigned_name"] or meta["assigned_username"]) if meta else None
    )
    out["updated_by"] = meta["updated_by"] if meta else None
    out["updated_at"] = (
        meta["updated_at"].isoformat() if meta and meta["updated_at"] else None
    )
    if meta:
        # precedencia: directorio, analista, inventario del grafo
        out["name"] = meta.get("ad_display_name") or meta["display_name"] or out["name"]
        out["role"] = rol_efectivo(meta.get("ad_role"), meta["role"], out["role"])
        out["criticality"] = meta["criticality"] or out["criticality"]
    out["fuentes"] = _fuentes_de_la_ficha(meta)
    out["infraestructura"] = bool(meta and meta.get("infraestructura"))
    # Clase elegida y sugerida, con la misma función que anota el subgrafo. `admite_clase` se
    # decide con el id real: el seudónimo no dice de qué tipo es el activo.
    out["admite_clase"] = entity_type_of(node_id) in TIPOS_CON_CLASE
    out["clase"] = (meta.get("clase") if meta else None) if out["admite_clase"] else None
    out["clase_sugerida"] = sugerir_clase(out["role"]) if out["admite_clase"] else None
    if not masker.ve_todo:
        citadas = {r["id"]: _identidades(r) for r in incidents}
        _enmascarar_ficha(out, node_id, masker, citadas)
        await registrar_alias(conn, masker)
    await auditar_lectura(conn, _u, "asset.viewed", node_id)
    return out


def _fuentes_de_la_ficha(meta) -> dict | None:
    """Origen por campo: lo del analista y lo del directorio.

    `None` si el directorio nunca trajo nada para este activo.
    """
    if not meta or not meta.get("ad_synced_at"):
        return None
    campos = ("display_name", "role", "owner")
    return {
        "analista": {c: meta.get(c) for c in campos},
        "directorio": {c: meta.get(f"ad_{c}") for c in campos},
        "sincronizado": meta["ad_synced_at"].isoformat(),
    }


def _identidades(alerta) -> list[str]:
    """Activos y extremos de la evidencia de una alerta: lo que su título y sus notas citan."""
    nodos = list(_as_list(alerta["target_nodes"]))
    for e in _as_list(alerta["target_edges"]):
        nodos += [e.get("src"), e.get("dst")]
    return [n for n in nodos if n]


def _enmascarar_ficha(
    out: dict, node_id: str, masker: Masker, citadas: dict[int, list[str]]
) -> None:
    """Enmascara la ficha de un activo según el rol, en el lugar.

    `citadas` trae las identidades de cada incidente: su título nombra también al par.
    """
    conocidas = [node_id]
    out["id"] = masker.entidad(node_id)
    out["name"] = masker.nombre_de_activo(out.get("name"), node_id)
    out["owner"] = masker.nota(masker.texto(out.get("owner"), conocidas))
    out["notes"] = masker.nota(masker.texto(out.get("notes"), conocidas))
    out["retention_reason"] = masker.nota(masker.texto(out.get("retention_reason"), conocidas))
    for campo in ("retained_by", "updated_by", "assigned_to_name"):
        out[campo] = masker.persona_soc(out.get(campo))
    # los dos orígenes de la ficha se enmascaran como sus campos
    for fuente in (out.get("fuentes") or {}).values():
        if isinstance(fuente, dict):
            fuente["display_name"] = masker.nombre_de_activo(fuente.get("display_name"), node_id)
            fuente["owner"] = masker.nota(masker.texto(fuente.get("owner"), conocidas))
    for inc in out.get("incidents") or []:
        del_incidente = [node_id, *citadas[inc["id"]]]
        inc["title"] = masker.texto(inc.get("title"), del_incidente)
        inc["assignee"] = masker.persona_soc(inc.get("assignee"))
        if inc.get("resolution"):
            res = inc["resolution"]
            res["notes"] = masker.nota(masker.texto(res.get("notes"), del_incidente))
            res["by"] = masker.persona_soc(res.get("by"))


@router.get("/node/{node_id:path}")
async def subgraph_for_node(
    node_id: str,
    k: int = Query(default=None, ge=1, le=4),
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    _u: CurrentUser = Depends(require_permission("graph:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Subgrafo K-hop alrededor de un activo, por su `id`.

    `node_id` puede ser un seudónimo; el error cita lo que se pidió, nunca el id resuelto. Con
    alcance, un salto y sólo desde activos de sus alertas.
    """
    # Va declarada después de `/node/{node_id}/context`: con `:path` matchea cualquier sufijo y
    # Starlette resuelve por orden de declaración.
    masker = efectivo(masker)
    pedido = node_id
    if not masker.ve_todo:
        node_id = await resolver(conn, node_id)
    if not await alcance.nodo_en_alcance(conn, _u, node_id):
        raise HTTPException(status_code=404, detail=f"nodo no encontrado: {pedido}")
    k = 1 if alcance.restringido(_u) else (k or settings.soc_khop_default)
    cypher = f"""
    MATCH (a:{SUPER_LABEL} {{id: $id}})
    CALL apoc.path.subgraphAll(a, {{maxLevel: $k}}) YIELD nodes, relationships
    RETURN nodes, relationships
    """

    def _run():
        with neo4j.session() as session:
            return session.run(cypher, id=node_id, k=k).single()

    rec = await asyncio.to_thread(_run)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"nodo no encontrado: {pedido}")
    out = _serialize(rec["nodes"], rec["relationships"])
    _assign_risk(out, {node_id})
    total_n = len(out["elements"]["nodes"])
    total_e = len(out["elements"]["edges"])
    out["truncated"] = _cap_subgraph(out, {node_id}, settings.soc_graph_max_nodes)
    out["meta"] = {"nodes_total": total_n, "edges_total": total_e, "k": k}
    await _anotar_clases(conn, out)
    if not masker.ve_todo:
        masker.cytoscape(out)
        await registrar_alias(conn, masker)
    return out


class AssetPatch(BaseModel):
    """Ficha editable del activo. Sólo se cambian los campos presentes."""

    display_name: str | None = None
    role: str | None = None
    criticality: str | None = None
    owner: str | None = None
    assigned_to: int | None = None
    notes: str | None = None
    # Conservar: el activo no se poda nunca. Exige `retention_reason`.
    retained: bool | None = None
    retention_reason: str | None = None
    # El activo no identifica a una persona y se ve en claro. Pide `privacy:admin`: si no, un
    # analista podría desenmascarar un host marcándolo.
    infraestructura: bool | None = None
    # Clase de un host/IP, de una lista cerrada. `None` la borra y se dibuja la sugerida.
    clase: ClaseActivo | None = None


@router.put("/node/{node_id:path}")
async def update_node(
    node_id: str,
    patch: AssetPatch,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    user: CurrentUser = Depends(require_permission("alerts:write")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Edita la ficha del activo. Queda en `audit_log`.

    `node_id` puede ser un seudónimo; la respuesta lo devuelve igual que llegó. Conservar un
    activo sin razón responde 422 y marcar `infraestructura` pide `privacy:admin`.
    """
    # La ficha vive en PostgreSQL: sobrevive a la poda y no altera la topología que alimenta la
    # novedad. Sólo `retained` se proyecta al grafo, como propiedad del nodo.
    masker = efectivo(masker)
    pedido = node_id
    if not masker.ve_todo:
        node_id = await resolver(conn, node_id)
    if not await alcance.nodo_en_alcance(conn, user, node_id):
        raise HTTPException(status_code=404, detail="activo no encontrado")
    fields = patch.model_dump(exclude_unset=True)
    if not masker.ve_todo:
        fields = sin_valores_enmascarados(fields)
    if not fields:
        raise HTTPException(status_code=400, detail="nada para actualizar")
    if "infraestructura" in fields and not user.can("privacy:admin"):
        raise HTTPException(
            status_code=403,
            detail="marcar un activo como infraestructura lo deja visible en claro: "
            "pide el permiso privacy:admin",
        )
    if fields.get("clase") is not None and entity_type_of(node_id) not in TIPOS_CON_CLASE:
        raise HTTPException(
            status_code=422,
            detail="la clase sólo se elige para un host o una IP: el resto se dibuja por su tipo",
        )

    # Una cadena vacía del formulario significa «sin dato».
    cleaned = {
        k: (v.strip() or None if isinstance(v, str) else v) for k, v in fields.items()
    }
    if cleaned.get("assigned_to") is not None:
        exists = await conn.fetchval("SELECT 1 FROM users WHERE id = $1", cleaned["assigned_to"])
        if not exists:
            raise HTTPException(status_code=400, detail="el usuario asignado no existe")

    # Conservar exige razón (el CHECK de la base lo impone igual). Dejar de conservar la limpia:
    # si se vuelve a conservar, hay que dar una nueva.
    retencion = cleaned.get("retained")
    if retencion is True:
        razon = cleaned.get("retention_reason") or await conn.fetchval(
            "SELECT retention_reason FROM asset_metadata WHERE asset_id = $1", node_id
        )
        if not razon:
            raise HTTPException(
                status_code=422,
                detail="falta la razón para conservar el activo: sin razón no se conserva",
            )
        cleaned["retention_reason"] = razon
        cleaned["retained_by"] = user.username
        cleaned["retained_at"] = datetime.now(UTC)
    elif retencion is False:
        cleaned["retention_reason"] = None
        cleaned["retained_by"] = None
        cleaned["retained_at"] = None

    columns = list(cleaned)
    values = [cleaned[c] for c in columns]
    # UPSERT: la primera edición crea la ficha.
    insert_cols = ", ".join(["asset_id", *columns, "updated_by"])
    placeholders = ", ".join(f"${i}" for i in range(1, len(columns) + 3))
    updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in columns)
    await conn.execute(
        f"""
        INSERT INTO asset_metadata ({insert_cols})
        VALUES ({placeholders})
        ON CONFLICT (asset_id) DO UPDATE
            SET {updates}, updated_by = EXCLUDED.updated_by, updated_at = now()
        """,
        node_id,
        *values,
        user.username,
    )
    # Al conservar, el MERGE crea el nodo si su actividad ya se podó.
    if retencion is True:
        await asyncio.to_thread(_set_retained_in_graph, neo4j, node_id, True)
    elif retencion is False:
        await asyncio.to_thread(_set_retained_in_graph, neo4j, node_id, False)

    await registrar(
        conn,
        user.username,
        "asset.retain" if retencion is not None else "asset.update",
        node_id,
        cleaned,
    )
    return {"status": "ok", "asset_id": pedido, "updated": cleaned}


def _set_retained_in_graph(driver, node_id: str, retained: bool) -> None:
    """Marca o desmarca el nodo como conservado: una propiedad, nunca una arista (ADR-8)."""
    with driver.session() as session:
        if retained:
            session.run(retain_cypher(entity_type_of(node_id)), ids=[node_id])
        else:
            session.run(
                f"MATCH (n:{SUPER_LABEL}) WHERE n.id = $id REMOVE n.retained", id=node_id
            )


class EdgePatch(BaseModel):
    """Anotación editable de una conexión."""

    label: str | None = None
    notes: str | None = None


_EDGE_CYPHER = f"""
MATCH (a:{SUPER_LABEL} {{id: $src}})-[r]-(b:{SUPER_LABEL} {{id: $dst}})
RETURN type(r) AS tipo, properties(r) AS props
"""

_EDGE_FLOWS_SQL = """
SELECT count() AS flujos, sum(in_bytes + out_bytes) AS bytes,
       min(event_time) AS primero, max(event_time) AS ultimo,
       groupUniqArray(10)(dst_port) AS puertos, any(proto) AS proto
FROM siem.events
WHERE ((src_ip = %(a)s AND dst_ip = %(b)s) OR (src_ip = %(b)s AND dst_ip = %(a)s))
"""
#: Ventana de un usuario con alcance (ADR-27): sólo el tráfico cercano a sus alertas.
_EDGE_FLOWS_VENTANA = "  AND event_time BETWEEN %(desde)s AND %(hasta)s\n"


async def _extremos_en_alcance(conn, user, src: str, dst: str) -> tuple[str, ...]:
    """Los extremos de una conexión que el usuario puede ver; sin alcance, los dos."""
    if not alcance.restringido(user):
        return (src, dst)
    return tuple([n for n in (src, dst) if await alcance.nodo_en_alcance(conn, user, n)])


@router.get("/edge")
async def edge_context(
    src: str = Query(min_length=1),
    dst: str = Query(min_length=1),
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    clickhouse=Depends(get_clickhouse),
    _u: CurrentUser = Depends(require_permission("graph:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Ficha de una conexión: estado, tráfico, puertos y alertas que la citan.

    Los extremos pueden llegar como seudónimos y la ficha sale enmascarada según el rol. Con
    alcance, basta que un extremo esté en sus alertas, pero el tráfico y las alertas se limitan
    a su alcance. La lectura queda en `audit_log`.
    """
    masker = efectivo(masker)
    if not masker.ve_todo:
        src, dst = await resolver(conn, src), await resolver(conn, dst)
    visibles = await _extremos_en_alcance(conn, _u, src, dst)
    if not visibles:
        raise HTTPException(status_code=404, detail="conexión no encontrada")
    ventana = (
        await alcance.ventana_de_nodos(conn, _u, visibles) if alcance.restringido(_u) else None
    )
    lo, hi = _undirected_pair(src, dst)

    def _fetch():
        with neo4j.session() as session:
            return list(session.run(_EDGE_CYPHER, src=src, dst=dst))

    records = await asyncio.to_thread(_fetch)
    tipos = [r["tipo"] for r in records]
    props: dict = {}
    for r in records:
        props.update(_clean_props(dict(r["props"])))
    props.pop("source", None)  # procedencia del backbone, no un extremo

    out: dict = {
        "src": src,
        "dst": dst,
        "types": tipos,
        "validated": any(t in ("VALIDADO", "MANTIENE_AUTORIZADO") for t in tipos),
        "graduated": "MANTIENE_AUTORIZADO" in tipos,
        "confirmed_malicious": "CONFIRMADO_MALICIOSO" in tipos,
        "in_graph": bool(tipos),
        "count": props.get("count"),
        "bytes": props.get("bytes"),
        "proto": props.get("proto"),
        "first_seen": props.get("first_seen"),
        "last_seen": props.get("last_seen"),
        "flows": None,
        "ports": [],
    }

    # ClickHouse: tráfico observado entre el par
    if clickhouse is not None:
        try:
            res = await asyncio.to_thread(_EDGE_FLOWS_SQL_RUN, clickhouse, lo, hi, ventana)
            if res:
                flujos, byts, primero, ultimo, puertos, proto = res
                out["flows"] = int(flujos)
                if flujos:
                    out["bytes"] = int(byts)
                    out["first_seen"] = out["first_seen"] or primero.isoformat()
                    out["last_seen"] = out["last_seen"] or ultimo.isoformat()
                    out["ports"] = [int(p) for p in puertos]
                    out["proto"] = out["proto"] or proto
        except Exception as exc:  # noqa: BLE001
            log.warning("tráfico de %s-%s no disponible: %s", src, dst, exc)

    # PostgreSQL: alertas que citan esta conexión como evidencia
    alerts = await conn.fetch(
        """
        SELECT a.id, a.title, a.severity, a.status, a.created_at,
               a.target_nodes, a.target_edges
        FROM alerts a
        WHERE (a.target_edges @> $1::jsonb OR a.target_edges @> $2::jsonb)
          AND a.status <> 'retained'"""
        + alcance.predicado(3, 4)
        + """
        ORDER BY a.created_at DESC LIMIT 10
        """,
        json.dumps([{"src": src, "dst": dst}]),
        json.dumps([{"src": dst, "dst": src}]),
        *alcance.parametros(_u),
    )
    out["incidents"] = [
        {
            "id": r["id"],
            "title": r["title"],
            "severity": r["severity"],
            "status": r["status"],
            "created_at": r["created_at"].isoformat(),
        }
        for r in alerts
    ]

    meta = await conn.fetchrow(
        "SELECT label, notes, updated_by, updated_at FROM edge_metadata WHERE src=$1 AND dst=$2",
        lo,
        hi,
    )
    out["label"] = meta["label"] if meta else None
    out["notes"] = meta["notes"] if meta else None
    out["updated_by"] = meta["updated_by"] if meta else None
    out["updated_at"] = meta["updated_at"].isoformat() if meta and meta["updated_at"] else None
    if not masker.ve_todo:
        conocidas = [src, dst]
        out["src"], out["dst"] = masker.entidad(src), masker.entidad(dst)
        out["label"] = masker.nota(masker.texto(out["label"], conocidas))
        out["notes"] = masker.nota(masker.texto(out["notes"], conocidas))
        out["updated_by"] = masker.persona_soc(out["updated_by"])
        for inc, r in zip(out["incidents"], alerts, strict=True):
            inc["title"] = masker.texto(inc["title"], conocidas + _identidades(r))
        await registrar_alias(conn, masker)
    await auditar_lectura(conn, _u, "edge.viewed", f"{lo}-{hi}")
    return out


def _EDGE_FLOWS_SQL_RUN(clickhouse, a: str, b: str, ventana=None):  # noqa: N802 - helper de hilo
    sql, params = _EDGE_FLOWS_SQL, {"a": a, "b": b}
    if ventana is not None:
        sql += _EDGE_FLOWS_VENTANA
        params |= {"desde": ventana[0], "hasta": ventana[1]}
    result = clickhouse.query(sql, params)
    return result.result_rows[0] if result.result_rows else None


@router.put("/edge")
async def update_edge(
    patch: EdgePatch,
    src: str = Query(min_length=1),
    dst: str = Query(min_length=1),
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(require_permission("alerts:write")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Anota una conexión con una etiqueta y notas del analista. No la valida.

    Para validarla está el veredicto de la alerta. Los extremos pueden llegar como seudónimos.
    """
    # Va a PostgreSQL con el par normalizado: escribir en Neo4j falsearía la novedad.
    masker = efectivo(masker)
    fields = patch.model_dump(exclude_unset=True)
    if not masker.ve_todo:
        fields = sin_valores_enmascarados(fields)
    if not fields:
        raise HTTPException(status_code=400, detail="nada para actualizar")
    cleaned = {k: (v.strip() or None if isinstance(v, str) else v) for k, v in fields.items()}
    pedido = (src, dst)
    if not masker.ve_todo:
        src, dst = await resolver(conn, src), await resolver(conn, dst)
    if not await _extremos_en_alcance(conn, user, src, dst):
        raise HTTPException(status_code=404, detail="conexión no encontrada")
    lo, hi = _undirected_pair(src, dst)

    columns = list(cleaned)
    values = [cleaned[c] for c in columns]
    insert_cols = ", ".join(["src", "dst", *columns, "updated_by"])
    placeholders = ", ".join(f"${i}" for i in range(1, len(columns) + 4))
    updates = ", ".join(f"{c} = EXCLUDED.{c}" for c in columns)
    await conn.execute(
        f"""
        INSERT INTO edge_metadata ({insert_cols})
        VALUES ({placeholders})
        ON CONFLICT (src, dst) DO UPDATE
            SET {updates}, updated_by = EXCLUDED.updated_by, updated_at = now()
        """,
        lo,
        hi,
        *values,
        user.username,
    )
    await registrar(conn, user.username, "edge.update", f"{lo}-{hi}", cleaned)
    if masker.ve_todo:
        return {"status": "ok", "src": lo, "dst": hi, "updated": cleaned}
    return {"status": "ok", "src": pedido[0], "dst": pedido[1], "updated": cleaned}


_BUSQUEDA_LIBRE = """
MATCH (n)
WHERE toLower(coalesce(n.id, '')) CONTAINS toLower($q)
   OR toLower(coalesce(n.role, '')) CONTAINS toLower($q)
   OR toLower(coalesce(n.name, '')) CONTAINS toLower($q)
RETURN n LIMIT $limit
"""

#: Para quien ve datos enmascarados: un activo exacto (resuelto desde su seudónimo) o el rol,
#: nunca el id ni el nombre. Buscar «jperez» y tener un resultado delataría la identidad.
_BUSQUEDA_POR_ID = f"MATCH (n:{SUPER_LABEL} {{id: $id}}) RETURN n LIMIT 1"
_BUSQUEDA_POR_ROL = """
MATCH (n)
WHERE toLower(coalesce(n.role, '')) CONTAINS toLower($q)
RETURN n LIMIT $limit
"""


@router.get("/search")
async def search_assets(
    q: str = Query(min_length=1, description="IP / nombre / usuario / rol"),
    limit: int = Query(default=25, le=100),
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    _u: CurrentUser = Depends(require_permission("graph:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Busca activos por coincidencia parcial de id, nombre o rol.

    Con datos enmascarados busca sólo por seudónimo exacto o por rol. Con alcance responde 403:
    se navega desde las alertas.
    """

    if alcance.restringido(_u):
        raise HTTPException(
            status_code=403,
            detail="una cuenta con alcance navega desde sus alertas: la búsqueda de "
            "activos no está disponible",
        )
    masker = efectivo(masker)
    if masker.ve_todo:
        cypher, params = _BUSQUEDA_LIBRE, {"q": q, "limit": limit}
    else:
        real = await resolver(conn, q.strip())
        if real != q.strip():
            cypher, params = _BUSQUEDA_POR_ID, {"id": real}
        else:
            cypher, params = _BUSQUEDA_POR_ROL, {"q": q, "limit": limit}

    def _run():
        with neo4j.session() as session:
            return list(session.run(cypher, **params))

    records = await asyncio.to_thread(_run)
    items = []
    for r in records:
        props = _clean_props(dict(r["n"]))
        real_id = props.get("id", r["n"].element_id)
        item = {"id": real_id, "labels": list(r["n"].labels), **props}
        if not masker.ve_todo:
            item["id"] = masker.entidad(real_id)
            if item.get("name"):
                item["name"] = masker.nombre_de_activo(item["name"], real_id)
            for campo in ("owner", "notes"):
                if campo in item:
                    item[campo] = masker.nota(item[campo])
        items.append(item)
    if not masker.ve_todo:
        await registrar_alias(conn, masker)
    return {"count": len(items), "items": items}
