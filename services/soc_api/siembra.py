"""Períodos de observación, aprobación y reversión del backbone sembrado (ADR-29).

Es la lógica detrás de `routers/backbone.py`; todo cambio exige un admin sin alcance. El
vencimiento del período y el directorio corren en `services/maintenance/`; la reevaluación
de las alertas retenidas, en la inferencia. Invariantes:

- dos períodos vivos no se superponen;
- sin aprobación no se escribe ninguna arista;
- revertir borra sólo aristas con el `r.source` exacto del lote (`seed:t38:<lote>`).
"""

from __future__ import annotations

import asyncio
import json
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from fastapi import HTTPException

from services.common.auditoria import registrar
from services.common.graph import (
    BACKBONE_REL_PATTERN,
    SUPER_LABEL,
    group_pairs_by_type,
    seed_t38_cypher,
    seed_t38_source,
    unseed_t38_cypher,
)
from services.common.identidad import es_clave_viva, normalizar_clave
from services.common.periodo import Alcance, normalizar_cidrs

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    from neo4j import Driver

    from services.soc_api.rbac import CurrentUser

#: Cómo se nombra cada origen en la arista sembrada (`r.origen`).
ORIGEN_EN_GRAFO = {"observed": "observado", "directory": "directorio"}
ORIGENES = tuple(ORIGEN_EN_GRAFO)


def _par(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a < b else (b, a)


# --- Períodos ---
_LOCK_SQL = "SELECT pg_advisory_xact_lock(hashtext('observation_periods'))"

_VIVOS_SQL = """
SELECT id, scope_cidrs, scope_assets FROM observation_periods
WHERE status IN ('open', 'in_review')
"""

_ABRIR_SQL = """
INSERT INTO observation_periods (scope_cidrs, scope_assets, opened_by, ends_at)
SELECT $1::text[], $2::text[], $3, now() + make_interval(days => s.observation_days)
FROM soc_settings s WHERE s.id = 1
RETURNING id, opened_at, ends_at
"""


def normalizar_alcance(cidrs: Iterable[str], activos: Iterable[str]) -> tuple[list[str], list[str]]:
    """Rangos canónicos y claves normalizadas con la regla del worker. 422 si un rango no vale."""
    try:
        rangos = normalizar_cidrs(cidrs)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    claves: list[str] = []
    for a in activos:
        clave = normalizar_clave(str(a).strip())
        if clave and clave not in claves:
            claves.append(clave)
    return rangos, claves


async def abrir_periodo(
    conn: asyncpg.Connection, user: CurrentUser, cidrs: list[str], activos: list[str]
) -> dict[str, Any]:
    """Abre un período global (alcance vacío) o acotado. 409 si se superpone."""
    rangos, claves = normalizar_alcance(cidrs, activos)
    nuevo = Alcance.de(rangos, claves)
    async with conn.transaction():
        await conn.execute(_LOCK_SQL)
        for vivo in await conn.fetch(_VIVOS_SQL):
            otro = Alcance.de(vivo["scope_cidrs"] or (), vivo["scope_assets"] or ())
            if nuevo.se_superpone(otro):
                raise HTTPException(
                    status_code=409,
                    detail=f"se superpone con el período {vivo['id']}, que sigue vivo: "
                    "un activo pertenece a lo sumo a un período",
                )
        fila = await conn.fetchrow(_ABRIR_SQL, rangos, claves, user.id)
        await registrar(
            conn, user.username, "backbone.period_opened", str(fila["id"]),
            {"cidrs": rangos, "assets": claves, "global": nuevo.es_global,
             "ends_at": fila["ends_at"].isoformat()},
        )
    return {"id": fila["id"], "global": nuevo.es_global, "cidrs": rangos, "assets": claves,
            "opened_at": fila["opened_at"].isoformat(), "ends_at": fila["ends_at"].isoformat()}


_CANCELAR_SQL = """
UPDATE observation_periods
SET status = 'cancelled', cancelled_by = $2, cancelled_at = now(), cancel_reason = $3
WHERE id = $1 AND status IN ('open', 'in_review')
RETURNING id
"""

_DESCARTAR_PROPUESTA_SQL = """
UPDATE backbone_proposals SET status = 'discarded', updated_at = now()
WHERE period_id = $1 AND status = 'pending'
"""


async def cancelar_periodo(
    conn: asyncpg.Connection, user: CurrentUser, periodo_id: int, motivo: str | None
) -> dict[str, Any]:
    """Cancela un período vivo. Sus alertas retenidas quedan como histórico."""
    async with conn.transaction():
        fila = await conn.fetchrow(_CANCELAR_SQL, periodo_id, user.id, motivo)
        if fila is None:
            raise HTTPException(
                status_code=409, detail="el período no existe o ya no está vivo"
            )
        await conn.execute(_DESCARTAR_PROPUESTA_SQL, periodo_id)
        await registrar(
            conn, user.username, "backbone.period_cancelled", str(periodo_id),
            {"reason": motivo},
        )
    return {"id": periodo_id, "status": "cancelled"}


# --- Aprobación ---
@dataclass
class Exclusiones:
    """Lo que el admin saca de la propuesta: por par, por activo y por origen."""

    pares: set[tuple[str, str]] = field(default_factory=set)
    activos: set[str] = field(default_factory=set)
    origenes: set[str] = field(default_factory=set)

    def motivo(self, a: str, b: str, origenes: Iterable[str]) -> str | None:
        """Por qué queda afuera el par (`pair`, `asset`, `origin`), o `None` si entra."""
        if _par(a, b) in self.pares:
            return "pair"
        if a in self.activos or b in self.activos:
            return "asset"
        restantes = set(origenes) - self.origenes
        if not restantes:
            return "origin"
        return None

    def a_dict(self) -> dict[str, Any]:
        return {
            "pairs": [list(p) for p in sorted(self.pares)],
            "assets": sorted(self.activos),
            "origins": sorted(self.origenes),
        }


_PROPUESTA_SQL = """
SELECT id, origin, period_id, status FROM backbone_proposals WHERE id = $1 FOR UPDATE
"""

_PARES_SQL = """
SELECT a, b, src, dst, origins FROM backbone_proposal_pairs
WHERE proposal_id = $1 ORDER BY a, b
"""

_MARCAR_EXCLUIDO_SQL = """
UPDATE backbone_proposal_pairs SET excluded = $4 WHERE proposal_id = $1 AND a = $2 AND b = $3
"""

_LOTE_SQL = """
INSERT INTO seed_batches (proposal_id, approved_by, pairs, excluded)
VALUES ($1, $2, $3, $4::jsonb)
RETURNING id, approved_at
"""

_PAR_LOTE_SQL = """
INSERT INTO seed_batch_pairs (batch_id, a, b, src, dst, origins)
VALUES ($1, $2, $3, $4, $5, $6::text[])
"""

_APROBAR_PROPUESTA_SQL = """
UPDATE backbone_proposals SET status = 'approved', approved_by = $2, approved_at = now(),
       updated_at = now()
WHERE id = $1
"""

_ENCOLAR_REEVAL_SQL = """
UPDATE observation_periods
SET status = 'approved', reeval_status = 'pending', reeval_requested_at = now()
WHERE id = $1
"""


def sembrar(neo4j: Driver, lote: int, pares: list[dict]) -> int:
    """Escribe los `[:VALIDADO]` del lote, un statement por par de tipos de extremo.

    Todos en una transacción: si uno falla, no queda ninguna arista del lote.
    """
    escritas = 0
    with neo4j.session() as session, session.begin_transaction() as tx:
        for (st, dt), grupo in group_pairs_by_type(pares).items():
            edges = [{"src": p["src"], "dst": p["dst"], "origen": p["origen"]} for p in grupo]
            rec = tx.run(
                seed_t38_cypher(st, dt), edges=edges, source=seed_t38_source(lote), lote=lote
            ).single()
            escritas += int(rec["escritas"]) if rec else 0
        tx.commit()
    return escritas


async def aprobar(
    conn: asyncpg.Connection,
    neo4j: Driver,
    user: CurrentUser,
    proposal_id: int,
    excluir: Exclusiones,
) -> dict[str, Any]:
    """Aprueba una propuesta pendiente: crea el lote, siembra y encola la reevaluación.

    La escritura en Neo4j va dentro de la transacción de PostgreSQL: si el grafo falla, no
    queda un lote sin aristas.
    """
    async with conn.transaction():
        prop = await conn.fetchrow(_PROPUESTA_SQL, proposal_id)
        if prop is None:
            raise HTTPException(status_code=404, detail="propuesta no encontrada")
        if prop["status"] != "pending":
            raise HTTPException(status_code=409, detail=f"la propuesta está {prop['status']}")

        entran: list[dict] = []
        excluidos: dict[str, int] = {}
        for p in await conn.fetch(_PARES_SQL, proposal_id):
            motivo = excluir.motivo(p["a"], p["b"], p["origins"])
            if motivo is not None:
                excluidos[motivo] = excluidos.get(motivo, 0) + 1
                await conn.execute(_MARCAR_EXCLUIDO_SQL, proposal_id, p["a"], p["b"], motivo)
                continue
            origenes = [o for o in p["origins"] if o not in excluir.origenes]
            entran.append({
                "a": p["a"], "b": p["b"], "src": p["src"], "dst": p["dst"],
                "origins": origenes,
                "origen": ",".join(ORIGEN_EN_GRAFO.get(o, o) for o in origenes),
            })

        lote = await conn.fetchrow(
            _LOTE_SQL, proposal_id, user.id, len(entran),
            json.dumps({**excluir.a_dict(), "counts": excluidos}),
        )
        lote_id = int(lote["id"])
        await conn.executemany(
            _PAR_LOTE_SQL,
            [(lote_id, p["a"], p["b"], p["src"], p["dst"], p["origins"]) for p in entran],
        )
        await conn.execute(_APROBAR_PROPUESTA_SQL, proposal_id, user.id)
        if prop["period_id"] is not None:
            await conn.execute(_ENCOLAR_REEVAL_SQL, prop["period_id"])
        escritas = await asyncio.to_thread(sembrar, neo4j, lote_id, entran) if entran else 0
        resumen = {
            "proposal_id": proposal_id, "batch_id": lote_id, "period_id": prop["period_id"],
            "origin": prop["origin"], "pairs": len(entran), "written": escritas,
            "excluded": excluidos, "exclusions": excluir.a_dict(),
            "source": seed_t38_source(lote_id),
        }
        await registrar(conn, user.username, "backbone.approved", str(lote_id), resumen)
    return resumen


# --- Reversión ---
_LOTE_POR_ID_SQL = "SELECT id, reverted_at FROM seed_batches WHERE id = $1 FOR UPDATE"

_PARES_VIGENTES_SQL = """
SELECT a, b, src, dst FROM seed_batch_pairs
WHERE batch_id = $1 AND reverted_at IS NULL
"""

_PAR_VIGENTE_SQL = """
SELECT a, b, src, dst FROM seed_batch_pairs
WHERE batch_id = $1 AND a = $2 AND b = $3 AND reverted_at IS NULL
FOR UPDATE
"""

_REVERTIR_PARES_SQL = """
UPDATE seed_batch_pairs SET reverted_at = now(), reverted_by = $2, revert_reason = $3
WHERE batch_id = $1 AND reverted_at IS NULL AND ($4::text IS NULL OR (a = $4 AND b = $5))
"""

_REVERTIR_LOTE_SQL = """
UPDATE seed_batches SET reverted_at = now(), reverted_by = $2, revert_reason = $3
WHERE id = $1
"""


def exigir_motivo(motivo: str | None) -> str:
    """El motivo de una reversión, sin espacios sobrantes. 422 si falta."""
    texto = (motivo or "").strip()
    if not texto:
        raise HTTPException(status_code=422, detail="revertir exige un motivo")
    return texto


def desembrar(neo4j: Driver, lote: int, pares: list[dict]) -> int:
    """Borra las aristas del lote, todas o ninguna; el Cypher exige su `r.source` exacto."""
    borradas = 0
    with neo4j.session() as session, session.begin_transaction() as tx:
        for (st, dt), grupo in group_pairs_by_type(pares).items():
            edges = [{"src": p["src"], "dst": p["dst"]} for p in grupo]
            rec = tx.run(
                unseed_t38_cypher(st, dt), edges=edges, source=seed_t38_source(lote), lote=lote
            ).single()
            borradas += int(rec["borradas"]) if rec else 0
        tx.commit()
    return borradas


async def revertir(
    conn: asyncpg.Connection,
    neo4j: Driver,
    user: CurrentUser,
    lote_id: int,
    motivo: str | None,
    par: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """Revierte un lote entero o un par de él. 404 si no hay nada vigente que revertir."""
    texto = exigir_motivo(motivo)
    async with conn.transaction():
        lote = await conn.fetchrow(_LOTE_POR_ID_SQL, lote_id)
        if lote is None:
            raise HTTPException(status_code=404, detail="lote no encontrado")
        if par is None:
            if lote["reverted_at"] is not None:
                raise HTTPException(status_code=409, detail="el lote ya se revirtió")
            pares = [dict(p) for p in await conn.fetch(_PARES_VIGENTES_SQL, lote_id)]
        else:
            a, b = _par(*par)
            fila = await conn.fetchrow(_PAR_VIGENTE_SQL, lote_id, a, b)
            if fila is None:
                raise HTTPException(
                    status_code=404, detail="el par no está vigente en este lote"
                )
            pares = [dict(fila)]
        await conn.execute(
            _REVERTIR_PARES_SQL, lote_id, user.id, texto,
            None if par is None else pares[0]["a"], None if par is None else pares[0]["b"],
        )
        if par is None:
            await conn.execute(_REVERTIR_LOTE_SQL, lote_id, user.id, texto)
        borradas = await asyncio.to_thread(desembrar, neo4j, lote_id, pares) if pares else 0
        resumen = {
            "batch_id": lote_id, "pairs": len(pares), "deleted": borradas, "reason": texto,
            "pair": None if par is None else [pares[0]["a"], pares[0]["b"]],
        }
        await registrar(
            conn, user.username,
            "backbone.batch_reverted" if par is None else "backbone.pair_reverted",
            str(lote_id), resumen,
        )
    return resumen


# --- ¿Hay backbone vivo? ---
# Prefiltro en Cypher (namespace vacío o IP sin prefijo), confirmado en Python con
# `identidad.es_clave_viva`. Arranca por los nodos porque el backbone de un dataset puede
# tener cientos de miles de aristas.
_VIVO_CYPHER = (
    f"MATCH (a:{SUPER_LABEL}) "
    "WHERE a.id CONTAINS '::' OR a.id =~ '^[0-9a-fA-F.:]+$' "
    f"MATCH (a)-[:{BACKBONE_REL_PATTERN}]-(b:{SUPER_LABEL}) "
    "WHERE a.id < b.id AND (b.id CONTAINS '::' OR b.id =~ '^[0-9a-fA-F.:]+$') "
    "RETURN a.id AS a, b.id AS b LIMIT 50"
)

#: Segundos que se cachea el resultado: la consola lo consulta seguido.
_CACHE_SEG = 30.0
_cache: dict[str, Any] = {"hasta": 0.0, "valor": None}


def backbone_vivo_vacio(neo4j: Driver, *, ahora: float | None = None) -> bool:
    """Si no hay ninguna arista de backbone de la telemetría viva. Bloquea: va en un hilo."""
    ahora = time.monotonic() if ahora is None else ahora
    valor = _cache["valor"]  # una sola lectura: `olvidar_cache` corre en otro hilo
    if valor is not None and ahora < _cache["hasta"]:
        return bool(valor)
    with neo4j.session() as session:
        filas = list(session.run(_VIVO_CYPHER))
    vacio = not any(es_clave_viva(f["a"]) and es_clave_viva(f["b"]) for f in filas)
    _cache.update(hasta=ahora + _CACHE_SEG, valor=vacio)
    return vacio


def olvidar_cache() -> None:
    """Fuerza a recalcular el estado del backbone tras un cambio."""
    _cache.update(hasta=0.0, valor=None)
