"""Sandbox de la demo remota: siembra y resetea un escenario por la SOC API.

Lo usa `demo/remota/demo_remota.py`, que sólo ve las superficies HTTP. Qué lo hace seguro en un
servidor con datos reales:

- Apagado por defecto (`SOC_DEMO_SANDBOX_ENABLED=false`): responde 404 antes de autenticar.
- Pide `admin:all` y rechaza a un administrador con alcance (ADR-27).
- Sólo toca claves del ADR-10 de un namespace de `SOC_DEMO_NAMESPACES` (`host:demo:SRV-DC-01`);
  una IP suelta se rechaza.
- El reset no borra eventos de ClickHouse: rompería la raíz de Merkle de su lote (ADR-26). Los
  cuenta y dice cuándo salen de la ventana de inferencia (`window_clear_at`).
- Nunca borra `audit_log` ni preservaciones legales: si una pendiente o activa cita algo del
  namespace, responde 409 sin tocar nada.

Cada llamada queda en `audit_log` (`demo.*`).
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, timedelta
from typing import TYPE_CHECKING, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from services.common.auditoria import registrar
from services.common.config import settings
from services.common.graph import (
    LEGACY_LABEL,
    SUPER_LABEL,
    anchor_label,
    assert_label,
    backbone_cypher,
    group_pairs_by_type,
    label_set_suffix,
    parse_node_key,
)
from services.common.logging import get_logger
from services.common.schemas import ENTITY_TYPES
from services.soc_api.deps import get_clickhouse, get_neo4j, get_pg
from services.soc_api.rbac import CurrentUser, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

log = get_logger("soc-api.sandbox")


def _sandbox_habilitado() -> None:
    """404 con la flag apagada. Es dependencia del router: corre antes que la autenticación,
    así que estas rutas no se distinguen de una inexistente."""
    if not settings.soc_demo_sandbox_enabled:
        raise HTTPException(status_code=404, detail="Not Found")


router = APIRouter(
    prefix="/admin/demo",
    tags=["admin-demo"],
    dependencies=[Depends(_sandbox_habilitado)],
)

#: Forma del namespace: nunca vacío (ése es el de la telemetría en vivo) y sin `:`.
_NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")

#: Etiquetas por las que se busca un nodo del namespace. `:Host` cubre a un host o IP que no
#: tenga la super-etiqueta `:Activo`.
_ETIQUETAS_DE_BUSQUEDA = (SUPER_LABEL, LEGACY_LABEL)


def namespaces_habilitados() -> frozenset[str]:
    """Los namespaces de `SOC_DEMO_NAMESPACES` con forma válida."""
    return frozenset(
        n.strip()
        for n in settings.soc_demo_namespaces.split(",")
        if _NAMESPACE_RE.fullmatch(n.strip())
    )


def prefijos_del_namespace(namespace: str) -> list[str]:
    """Un prefijo por tipo de entidad: `["ip:demo:", "host:demo:", …]`."""
    return [f"{tipo}:{namespace}:" for tipo in ENTITY_TYPES]


# Validación
def _exigir_namespace(namespace: str) -> str:
    ns = namespace.strip()
    if not _NAMESPACE_RE.fullmatch(ns):
        raise HTTPException(
            status_code=422,
            detail=f"namespace inválido: {namespace!r} (minúsculas, dígitos y '-', 2 a 32)",
        )
    if ns not in namespaces_habilitados():
        raise HTTPException(
            status_code=422,
            detail=f"el namespace {ns!r} no está habilitado para el sandbox "
            f"(SOC_DEMO_NAMESPACES={settings.soc_demo_namespaces!r})",
        )
    return ns


def _tipo_en_namespace(node_id: str, namespace: str) -> str:
    """Tipo de entidad de `node_id` si es una clave de `namespace`; si no, 422."""
    parsed = parse_node_key(node_id)
    if parsed is None or parsed[1] != namespace:
        raise HTTPException(
            status_code=422,
            detail=f"{node_id!r} no es una clave del namespace {namespace!r} "
            f"(se espera tipo:{namespace}:id, con tipo en {sorted(ENTITY_TYPES)}). "
            "El sandbox no acepta IPs ni activos de otro namespace.",
        )
    return parsed[0]


async def _exigir_sin_alcance(conn: asyncpg.Connection, user: CurrentUser, ruta: str) -> None:
    """403 a un administrador con alcance: el reset borra todo el namespace."""
    if user.restringido:
        await registrar(
            conn,
            user.username,
            "authz.denied",
            ruta,
            {"permission": "admin:all sin alcance", "method": "POST"},
            resultado="denied",
        )
        raise HTTPException(
            status_code=403,
            detail="un usuario con alcance restringido no opera el sandbox de demo",
        )


# Siembra
Criticidad = Literal["alta", "media", "baja"]


class ActivoSemilla(BaseModel):
    """Un activo del escenario con su contexto empresarial (ficha + nodo)."""

    id: str = Field(min_length=1, max_length=256)  # "host:demo:SRV-DC-01"
    name: str = Field(min_length=1, max_length=128)
    role: str = Field(min_length=1, max_length=128)
    # Eje de impacto de la matriz de severidad (`scoring.assign_severity`).
    criticality: Criticidad
    owner: str | None = Field(default=None, max_length=128)


class ParSemilla(BaseModel):
    """Una relación ya autorizada por la organización, que se siembra como `[:VALIDADO]`."""

    src: str = Field(min_length=1, max_length=256)
    dst: str = Field(min_length=1, max_length=256)


class SeedIn(BaseModel):
    namespace: str = Field(min_length=2, max_length=32)
    assets: list[ActivoSemilla] = Field(min_length=1, max_length=500)
    validated: list[ParSemilla] = Field(default_factory=list, max_length=5000)


def _nodos_cypher(tipo: str) -> str:
    """Cypher de los nodos de un tipo con su ficha.

    `MERGE` por la etiqueta de ancla del tipo (`:Host` para host/IP, `:Activo` para el resto) y
    las demás con un `SET` aparte, para que también las gane un nodo que ya existía.
    """
    ancla = assert_label(anchor_label(tipo))
    sufijo = label_set_suffix(tipo)
    etiquetas = f"n{sufijo}, " if sufijo else ""
    return (
        "UNWIND $nodes AS a\n"
        f"MERGE (n:{ancla} {{id: a.id}})\n"
        "  ON CREATE SET n.first_seen = datetime()\n"
        f"SET {etiquetas}n.name = a.name, n.role = a.role, n.criticality = a.criticality,\n"
        "    n.owner = a.owner, n.source = $source\n"
        "RETURN count(n) AS escritos"
    )


#: Procedencia de la semilla; `$source` empieza con `seed:` (`graph.SEED_SOURCE_PREFIX`).
_ON_CREATE_SEMILLA = "r.since = datetime(), r.source = $source"


def _sembrar_grafo(
    driver, namespace: str, activos: list[ActivoSemilla], tipos: dict[str, str],
    pares: list[ParSemilla],
) -> tuple[int, int]:
    """Escribe los nodos y sus `[:VALIDADO]`. Devuelve `(nodos, aristas)`."""
    por_tipo: dict[str, list[dict]] = {}
    for a in activos:
        por_tipo.setdefault(tipos[a.id], []).append(a.model_dump())
    nodos = aristas = 0
    with driver.session() as session:
        for tipo, lote in sorted(por_tipo.items()):
            rec = session.run(
                _nodos_cypher(tipo), nodes=lote, source=f"sandbox:{namespace}"
            ).single()
            nodos += int(rec["escritos"]) if rec else 0
        grupos = group_pairs_by_type([p.model_dump() for p in pares])
        for (src_tipo, dst_tipo), grupo in sorted(grupos.items()):
            cypher = backbone_cypher(
                "VALIDADO", src_tipo, dst_tipo, on_create=_ON_CREATE_SEMILLA
            )
            rec = session.run(cypher, edges=grupo, source=f"seed:sandbox:{namespace}").single()
            aristas += int(rec["escritas"]) if rec else 0
    return nodos, aristas


_UPSERT_FICHA_SQL = """
INSERT INTO asset_metadata (asset_id, display_name, role, criticality, owner, updated_by)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (asset_id) DO UPDATE
    SET display_name = EXCLUDED.display_name, role = EXCLUDED.role,
        criticality = EXCLUDED.criticality, owner = EXCLUDED.owner,
        updated_by = EXCLUDED.updated_by, updated_at = now()
"""


@router.post("/seed")
async def seed(
    body: SeedIn,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    user: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Siembra la topología del escenario: nodos con su ficha y backbone `[:VALIDADO]`.

    Es idempotente. Todo id tiene que ser una clave del namespace, y los extremos de cada par
    tienen que estar entre los activos.
    """
    await _exigir_sin_alcance(conn, user, "/admin/demo/seed")
    ns = _exigir_namespace(body.namespace)

    tipos: dict[str, str] = {}
    for a in body.assets:
        if a.id in tipos:
            raise HTTPException(status_code=422, detail=f"activo repetido: {a.id!r}")
        tipos[a.id] = _tipo_en_namespace(a.id, ns)
    for p in body.validated:
        for extremo in (p.src, p.dst):
            _tipo_en_namespace(extremo, ns)
            if extremo not in tipos:
                raise HTTPException(
                    status_code=422,
                    detail=f"el par {p.src!r} → {p.dst!r} cita {extremo!r}, que no está en assets",
                )

    try:
        nodos, aristas = await asyncio.to_thread(
            _sembrar_grafo, neo4j, ns, body.assets, tipos, body.validated
        )
    except Exception as exc:  # noqa: BLE001
        log.error("seed del sandbox: Neo4j falló: %s", exc)
        raise HTTPException(status_code=503, detail=f"Neo4j no respondió: {exc}") from exc

    async with conn.transaction():
        await conn.executemany(
            _UPSERT_FICHA_SQL,
            [
                (a.id, a.name, a.role, a.criticality, a.owner, user.username)
                for a in body.assets
            ],
        )
        conteo_tipos: dict[str, int] = {}
        for t in tipos.values():
            conteo_tipos[t] = conteo_tipos.get(t, 0) + 1
        resumen = {
            "namespace": ns,
            "nodes_written": nodos,
            "validated_written": aristas,
            "asset_metadata_upserted": len(body.assets),
            "assets_by_type": dict(sorted(conteo_tipos.items())),
        }
        await registrar(conn, user.username, "demo.seed", ns, resumen)
    return resumen


# Reset
class ResetIn(BaseModel):
    namespace: str = Field(min_length=2, max_length=32)
    # Repite el namespace, para no resetear con un cuerpo mal copiado.
    confirm: str
    # Sólo cuenta lo que se borraría.
    dry_run: bool = False


def _del_namespace(col: str, ns: str = "$1", tipos: str = "$2") -> str:
    """Predicado SQL: `col` es una clave del ADR-10 del namespace.

    Compara por segmento (`split_part`) y no con `LIKE`: una IPv6 u otro texto que contenga
    `:demo:` no entra.
    """
    return (
        f"(split_part({col}, ':', 1) = ANY({tipos}::text[]) "
        f"AND split_part({col}, ':', 2) = {ns} AND split_part({col}, ':', 3) <> '')"
    )


#: Alertas con algún activo objetivo del namespace.
_ALERTAS_DEL_NS = (
    "EXISTS (SELECT 1 FROM jsonb_array_elements_text(a.target_nodes) AS t(nodo) WHERE "
    + _del_namespace("t.nodo")
    + ")"
)

_IDS_ALERTAS_SQL = f"SELECT a.id FROM alerts a WHERE {_ALERTAS_DEL_NS}"

_INVENTARIO_PG_SQL = f"""
SELECT
    (SELECT count(*) FROM alert_resolutions WHERE alert_id = ANY($3::bigint[])) AS resoluciones,
    (SELECT count(*) FROM explanations WHERE alert_id = ANY($3::bigint[])) AS explicaciones,
    (SELECT count(*) FROM asset_metadata WHERE {_del_namespace("asset_id")}) AS fichas,
    (SELECT count(*) FROM edge_metadata
      WHERE {_del_namespace("src")} OR {_del_namespace("dst")}) AS notas
"""

#: Preservaciones legales vivas que citan una alerta o un activo del namespace.
_PRESERVACIONES_SQL = f"""
SELECT id, case_ref, state FROM legal_holds
WHERE state IN ('pending', 'active')
  AND (alert_ids && $3::bigint[]
       OR EXISTS (SELECT 1 FROM unnest(nodes) AS n(nodo) WHERE {_del_namespace("n.nodo")}))
ORDER BY id
"""

#: Alertas de afuera del namespace fusionadas en una de adentro: borrar la principal violaría
#: su `merged_into_id` (FK sin ON DELETE).
_FUSIONADAS_AJENAS_SQL = """
SELECT id FROM alerts
WHERE merged_into_id = ANY($1::bigint[]) AND NOT (id = ANY($1::bigint[]))
ORDER BY id
"""

#: Borrado de PostgreSQL en una sentencia. `alerts` arrastra por cascada sus resoluciones,
#: explicaciones, propuestas, notificaciones y playbooks; `privacy_reveals.alert_id` y
#: `prior_alert_id` quedan en NULL.
_BORRAR_PG_SQL = f"""
WITH a AS (
    DELETE FROM alerts a WHERE {_ALERTAS_DEL_NS} RETURNING 1
), m AS (
    DELETE FROM asset_metadata WHERE {_del_namespace("asset_id")} RETURNING 1
), e AS (
    DELETE FROM edge_metadata
    WHERE {_del_namespace("src")} OR {_del_namespace("dst")} RETURNING 1
)
SELECT (SELECT count(*) FROM a) AS alertas, (SELECT count(*) FROM m) AS fichas,
       (SELECT count(*) FROM e) AS notas
"""


def _buscar_nodos_cypher(label: str) -> str:
    return (
        "UNWIND $prefijos AS p\n"
        f"MATCH (n:{assert_label(label)}) WHERE n.id STARTS WITH p\n"
        "OPTIONAL MATCH (n)-[r]-()\n"
        "RETURN n.id AS id, collect(DISTINCT [type(r), elementId(r)]) AS rels"
    )


def _borrar_nodos_cypher(label: str) -> str:
    return (
        "UNWIND $prefijos AS p\n"
        f"MATCH (n:{assert_label(label)}) WHERE n.id STARTS WITH p\n"
        "DETACH DELETE n\n"
        "RETURN count(*) AS borrados"
    )


def _inventario_grafo(driver, prefijos: list[str]) -> dict:
    """Nodos del namespace por tipo y aristas que los tocan por clase.

    Deduplica: un host sale por sus dos etiquetas y una arista interna, desde sus dos extremos.
    """
    ids: set[str] = set()
    aristas: dict[str, str] = {}  # elementId → tipo
    with driver.session() as session:
        for label in _ETIQUETAS_DE_BUSQUEDA:
            for rec in session.run(_buscar_nodos_cypher(label), prefijos=prefijos):
                ids.add(rec["id"])
                for tipo, eid in rec["rels"]:
                    if eid is not None:
                        aristas[eid] = tipo
    nodos: dict[str, int] = {}
    for i in ids:
        tipo = i.split(":", 1)[0]
        nodos[tipo] = nodos.get(tipo, 0) + 1
    rels: dict[str, int] = {}
    for tipo in aristas.values():
        rels[tipo] = rels.get(tipo, 0) + 1
    return {
        "nodes": dict(sorted(nodos.items())),
        "relationships": dict(sorted(rels.items())),
        "total_nodes": len(ids),
        "total_relationships": len(aristas),
    }


def _borrar_grafo(driver, prefijos: list[str]) -> int:
    borrados = 0
    with driver.session() as session:
        for label in _ETIQUETAS_DE_BUSQUEDA:
            rec = session.run(_borrar_nodos_cypher(label), prefijos=prefijos).single()
            borrados += int(rec["borrados"]) if rec else 0
    return borrados


#: Eventos del namespace en las últimas 24 h. El filtro de tiempo poda particiones: sin él
#: recorrería toda la tabla.
_EVENTOS_CH_SQL = """
SELECT count() AS eventos, max(event_time) AS ultimo
FROM siem.events
WHERE event_time >= now() - INTERVAL 1 DAY
  AND dataset = ''
  AND (arrayExists(p -> startsWith(src_ip, p), %(prefijos)s)
       OR arrayExists(p -> startsWith(dst_ip, p), %(prefijos)s))
"""

_NOTA_CLICKHOUSE = (
    "los eventos están sellados en lotes de la cadena de custodia: no se borran. "
    "Salen solos de la ventana de inferencia (window_clear_at) y vencen por TTL."
)


def _inventario_clickhouse(clickhouse, prefijos: list[str]) -> dict:
    """Cuenta los eventos del namespace y dice cuándo dejan la ventana. Nunca los modifica."""
    base = {"deleted": 0, "note": _NOTA_CLICKHOUSE}
    if clickhouse is None:
        return {**base, "available": False, "events_last_24h": None,
                "last_event_at": None, "window_clear_at": None}
    try:
        filas = clickhouse.query(_EVENTOS_CH_SQL, {"prefijos": prefijos}).result_rows
    except Exception as exc:  # noqa: BLE001
        log.warning("reset del sandbox: no se pudo contar en ClickHouse: %s", exc)
        return {**base, "available": False, "events_last_24h": None,
                "last_event_at": None, "window_clear_at": None, "error": str(exc)}
    eventos, ultimo = (filas[0] if filas else (0, None))
    eventos = int(eventos or 0)
    if not eventos:
        ultimo = None  # `max` de un conjunto vacío es 1970-01-01 en ClickHouse, no NULL
    elif ultimo.tzinfo is None:  # la columna es UTC, pero el cliente puede devolverla sin zona
        ultimo = ultimo.replace(tzinfo=UTC)
    limpio = (
        (ultimo + timedelta(seconds=settings.inference_window_seconds)).isoformat()
        if ultimo is not None
        else None
    )
    return {
        **base,
        "available": True,
        "events_last_24h": eventos,
        "last_event_at": ultimo.isoformat() if ultimo is not None else None,
        "window_clear_at": limpio,
    }


async def _inventario_pg(conn: asyncpg.Connection, ns: str, tipos: list[str]) -> dict:
    ids = [r["id"] for r in await conn.fetch(_IDS_ALERTAS_SQL, ns, tipos)]
    fila = await conn.fetchrow(_INVENTARIO_PG_SQL, ns, tipos, ids)
    return {
        "alert_ids": ids,
        "alerts": len(ids),
        "alert_resolutions": int(fila["resoluciones"]),
        "explanations": int(fila["explicaciones"]),
        "asset_metadata": int(fila["fichas"]),
        "edge_metadata": int(fila["notas"]),
    }


async def _conflictos(conn: asyncpg.Connection, ns: str, tipos: list[str], ids: list[int]) -> list:
    conflictos: list[dict] = []
    for r in await conn.fetch(_PRESERVACIONES_SQL, ns, tipos, ids):
        conflictos.append(
            {"kind": "legal_hold", "id": r["id"], "case_ref": r["case_ref"], "state": r["state"]}
        )
    for r in await conn.fetch(_FUSIONADAS_AJENAS_SQL, ids):
        conflictos.append({"kind": "merged_from_outside", "alert_id": r["id"]})
    return conflictos


def _sin_ids(pg: dict) -> dict:
    """El inventario de PostgreSQL sin la lista de ids."""
    return {k: v for k, v in pg.items() if k != "alert_ids"}


@router.post("/reset")
async def reset(
    body: ResetIn,
    conn: asyncpg.Connection = Depends(get_pg),
    neo4j=Depends(get_neo4j),
    clickhouse=Depends(get_clickhouse),
    user: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Borra el escenario del namespace y devuelve un resumen verificable.

    Si hay preservaciones legales o alertas ajenas en conflicto, 409 sin tocar nada. `remaining`
    se cuenta después de borrar. Con `dry_run` sólo cuenta.
    """
    # Neo4j va primero: si falla, PostgreSQL no se tocó. Si después falla PostgreSQL, reintentar
    # completa el borrado, porque todo es idempotente.
    await _exigir_sin_alcance(conn, user, "/admin/demo/reset")
    ns = _exigir_namespace(body.namespace)
    if body.confirm.strip() != ns:
        raise HTTPException(
            status_code=422,
            detail=f"`confirm` tiene que repetir el namespace ({ns!r}) para resetearlo",
        )
    prefijos = prefijos_del_namespace(ns)
    tipos = list(ENTITY_TYPES)

    antes_pg = await _inventario_pg(conn, ns, tipos)
    if conflictos := await _conflictos(conn, ns, tipos, antes_pg["alert_ids"]):
        await registrar(
            conn, user.username, "demo.reset", ns, {"conflicts": conflictos}, resultado="failure"
        )
        raise HTTPException(
            status_code=409,
            detail={
                "message": "el reset tocaría evidencia preservada o alertas de otro "
                "namespace: no se borró nada",
                "conflicts": conflictos,
            },
        )

    try:
        antes_grafo = await asyncio.to_thread(_inventario_grafo, neo4j, prefijos)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail=f"Neo4j no respondió: {exc}") from exc
    eventos = await asyncio.to_thread(_inventario_clickhouse, clickhouse, prefijos)

    if body.dry_run:
        despues_grafo, despues_pg = antes_grafo, antes_pg
    else:
        try:
            await asyncio.to_thread(_borrar_grafo, neo4j, prefijos)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(
                status_code=503,
                detail=f"Neo4j no respondió al borrar ({exc}); PostgreSQL no se tocó",
            ) from exc
        try:
            async with conn.transaction():
                await conn.fetchrow(_BORRAR_PG_SQL, ns, tipos)
        except Exception as exc:  # noqa: BLE001
            log.error("reset del sandbox: PostgreSQL falló tras limpiar Neo4j: %s", exc)
            raise HTTPException(
                status_code=503,
                detail=f"PostgreSQL falló ({type(exc).__name__}); Neo4j ya quedó limpio: "
                "reintentá el reset para completarlo",
            ) from exc
        despues_grafo = await asyncio.to_thread(_inventario_grafo, neo4j, prefijos)
        despues_pg = await _inventario_pg(conn, ns, tipos)

    remaining = {
        "neo4j_nodes": despues_grafo["total_nodes"],
        "alerts": despues_pg["alerts"],
        "asset_metadata": despues_pg["asset_metadata"],
        "edge_metadata": despues_pg["edge_metadata"],
    }
    resumen = {
        "namespace": ns,
        "dry_run": body.dry_run,
        "neo4j": antes_grafo,
        "postgres": _sin_ids(antes_pg),
        "clickhouse": eventos,
        "remaining": remaining,
        "clean": not body.dry_run and not any(remaining.values()),
    }
    await registrar(
        conn,
        user.username,
        "demo.reset.dry_run" if body.dry_run else "demo.reset",
        ns,
        {
            "neo4j": {"nodes": antes_grafo["total_nodes"],
                      "relationships": antes_grafo["total_relationships"]},
            "postgres": _sin_ids(antes_pg),
            "clickhouse_events_last_24h": eventos.get("events_last_24h"),
            "remaining": remaining,
        },
    )
    return resumen
