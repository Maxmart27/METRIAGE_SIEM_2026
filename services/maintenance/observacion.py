"""Período de observación: arma la propuesta del backbone inicial (ADR-29).

Corre en `graph-maintenance` cada `OBSERVACION_CHECK_INTERVAL_SEC`. En cada pasada sincroniza
el directorio si le toca y pasa a revisión, con su propuesta, cada período vencido.

La propuesta sale de la telemetría viva de ClickHouse (`dataset = ''`), porque la actividad de
Neo4j vence antes que el período. Agrupa por par no dirigido y descarta, en este orden:

- `fuera_del_alcance`: ningún extremo está en el alcance del período;
- `externo`: un extremo no es de la organización (RFC 1918 más los rangos propios);
- `fallida`: sólo hubo autenticaciones fallidas;
- `repeticion`: no alcanza los días distintos con las ocurrencias mínimas, sin contar fallidas;
- `amenaza`: el par está en una alerta de cualquier fecha confirmada como amenaza;
- `ya_en_backbone`: ya es `VALIDADO` o `MANTIENE_AUTORIZADO`.

A los pares del directorio sólo les aplican el alcance, la amenaza y el backbone.

Acá no se siembra nada: la propuesta espera la aprobación de un administrador en la API del
SOC (`services.soc_api.siembra`).

    python -m services.maintenance.observacion --once
"""

from __future__ import annotations

import argparse
import asyncio
import ipaddress
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from services.common.auditoria import registrar
from services.common.config import settings
from services.common.graph import BACKBONE_REL_PATTERN, SUPER_LABEL, rel_for_pillar
from services.common.logging import get_logger
from services.common.periodo import Alcance, Red, es_interno
from services.maintenance.pulso import dormir, latido_de

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver

log = get_logger("maintenance.observacion")

ACTOR = "system:observacion"

#: Piso del intervalo del chequeo (segundos).
MIN_INTERVALO_SEC = 30

#: Espera mínima tras una sincronización fallida (segundos). Más corta, una contraseña de bind
#: vencida podría bloquear la cuenta en el dominio.
REINTENTO_SYNC_SEC = 30 * 60

ORIGEN_OBSERVADO = "observed"
ORIGEN_DIRECTORIO = "directory"

#: Clase con la que el resumen cuenta los pares del directorio, que no tienen arista observada.
CLASE_DIRECTORIO = "DIRECTORIO"


# --- Lo observado: ClickHouse ---

# Una fila por par no dirigido. `dias_ok` cuenta los días (en la zona del SOC) con al menos
# `min_occ` ocurrencias no fallidas. `ab` cuenta cuántas veces se vio a → b, para escribir la
# arista en la dirección dominante.
_OBSERVADO_SQL = """
SELECT a, b,
       groupUniqArrayArray(pilares)  AS pilares,
       sum(n)                        AS ocurrencias,
       sum(nf)                       AS fallidas,
       countIf(n - nf >= {min_occ:UInt32}) AS dias_ok,
       sum(ab)                       AS ab
FROM (
    SELECT least(src_ip, dst_ip)    AS a,
           greatest(src_ip, dst_ip) AS b,
           toDate(event_time, {zona:String}) AS dia,
           groupUniqArray(pillar)   AS pilares,
           count()                  AS n,
           countIf(outcome = 'failure') AS nf,
           countIf(src_ip <= dst_ip) AS ab
    FROM siem.events
    WHERE dataset = ''
      AND event_time >= {desde:DateTime64(3, 'UTC')}
      AND event_time <  {hasta:DateTime64(3, 'UTC')}
      AND src_ip != '' AND dst_ip != '' AND src_ip != dst_ip
    GROUP BY a, b, dia
)
GROUP BY a, b
"""


@dataclass(frozen=True)
class ParObservado:
    """Un par no dirigido visto durante el período."""

    a: str
    b: str
    pilares: tuple[str, ...]
    ocurrencias: int
    fallidas: int
    dias_ok: int
    ab: int = 0

    @property
    def src(self) -> str:
        """El extremo de origen en la dirección dominante."""
        return self.a if self.ab * 2 >= self.ocurrencias else self.b

    @property
    def dst(self) -> str:
        return self.b if self.src == self.a else self.a

    @property
    def rels(self) -> tuple[str, ...]:
        return tuple(sorted({rel_for_pillar(p or "network", self.dst) for p in self.pilares}))


def instante_ch(t: datetime) -> str:
    """`2026-10-22 03:00:00.000` en UTC, el literal de `DateTime64(3, 'UTC')`. Uno naive se toma como UTC."""
    if t.tzinfo is None:
        t = t.replace(tzinfo=UTC)
    return t.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def leer_observado(
    ch: CHClient, desde: datetime, hasta: datetime, zona: str, min_occ: int
) -> list[ParObservado]:
    """Los pares de la telemetría viva entre `desde` y `hasta`, agregados por día."""
    res = ch.query(
        _OBSERVADO_SQL,
        parameters={
            "desde": instante_ch(desde), "hasta": instante_ch(hasta),
            "zona": zona, "min_occ": int(min_occ),
        },
    )
    return [
        ParObservado(
            a=r[0], b=r[1], pilares=tuple(r[2] or ()), ocurrencias=int(r[3]),
            fallidas=int(r[4]), dias_ok=int(r[5]), ab=int(r[6]),
        )
        for r in res.result_rows
    ]


# --- Filtros ---
@dataclass(frozen=True)
class Criterios:
    """Lo que decide qué par entra. Sale de `soc_settings` y del período."""

    alcance: Alcance = field(default_factory=Alcance)
    rangos_propios: tuple[Red, ...] = ()
    min_dias: int = 2
    backbone: frozenset[tuple[str, str]] = frozenset()
    amenazas: frozenset[tuple[str, str]] = frozenset()


def par(a: str, b: str) -> tuple[str, str]:
    """El par no dirigido, `a < b`."""
    return (a, b) if a < b else (b, a)


def motivo_observado(p: ParObservado, c: Criterios) -> str | None:
    """Por qué un par observado no entra, o `None` si entra."""
    if not c.alcance.toca(p.a, p.b):
        return "fuera_del_alcance"
    if not (es_interno(p.a, c.rangos_propios) and es_interno(p.b, c.rangos_propios)):
        return "externo"
    if p.ocurrencias - p.fallidas <= 0:
        return "fallida"
    if p.dias_ok < c.min_dias:
        return "repeticion"
    clave = par(p.a, p.b)
    if clave in c.amenazas:
        return "amenaza"
    if clave in c.backbone:
        return "ya_en_backbone"
    return None


def motivo_directorio(src: str, dst: str, c: Criterios) -> str | None:
    """Por qué un par del directorio no entra, o `None` si entra."""
    if not c.alcance.toca(src, dst):
        return "fuera_del_alcance"
    clave = par(src, dst)
    if clave in c.amenazas:
        return "amenaza"
    if clave in c.backbone:
        return "ya_en_backbone"
    return None


@dataclass
class Propuesta:
    """Los pares que entran y el resumen de lo filtrado."""

    pares: dict[tuple[str, str], dict[str, Any]] = field(default_factory=dict)
    resumen: dict[str, Any] = field(default_factory=dict)


def _contar(resumen: dict, origen: str, clase: str, motivo: str | None) -> None:
    bloque = resumen.setdefault(origen, {"entran": 0, "filtrados": {}, "por_clase": {}})
    por_clase = bloque["por_clase"].setdefault(clase, {"entran": 0, "filtrados": {}})
    if motivo is None:
        bloque["entran"] += 1
        por_clase["entran"] += 1
    else:
        bloque["filtrados"][motivo] = bloque["filtrados"].get(motivo, 0) + 1
        por_clase["filtrados"][motivo] = por_clase["filtrados"].get(motivo, 0) + 1


def armar_propuesta(
    observados: Iterable[ParObservado],
    directorio: Iterable[tuple[str, str]],
    c: Criterios,
) -> Propuesta:
    """Aplica los filtros y junta los dos orígenes; un par visto por ambos lleva los dos."""
    prop = Propuesta()
    for p in observados:
        motivo = motivo_observado(p, c)
        for rel in p.rels or ("CONECTO",):
            _contar(prop.resumen, ORIGEN_OBSERVADO, rel, motivo)
        if motivo is None:
            prop.pares[par(p.a, p.b)] = {
                "src": p.src, "dst": p.dst, "origins": [ORIGEN_OBSERVADO],
                "rels": list(p.rels), "days": p.dias_ok, "occurrences": p.ocurrencias - p.fallidas,
            }
    for src, dst in directorio:
        motivo = motivo_directorio(src, dst, c)
        _contar(prop.resumen, ORIGEN_DIRECTORIO, CLASE_DIRECTORIO, motivo)
        if motivo is not None:
            continue
        existente = prop.pares.get(par(src, dst))
        if existente is not None:
            existente["origins"] = sorted({*existente["origins"], ORIGEN_DIRECTORIO})
        else:
            prop.pares[par(src, dst)] = {
                "src": src, "dst": dst, "origins": [ORIGEN_DIRECTORIO],
                "rels": [], "days": 0, "occurrences": 0,
            }
    return prop


# --- Lo que ya hay: Neo4j y PostgreSQL ---
_BACKBONE_CYPHER = (
    "UNWIND $nodes AS nid "
    f"MATCH (a:{SUPER_LABEL} {{id: nid}})-[:{BACKBONE_REL_PATTERN}]-(b) "
    "WHERE b.id IN $nodes AND a.id < b.id "
    "RETURN a.id AS a, b.id AS b"
)


def backbone_entre(driver: Driver, nodos: Iterable[str]) -> frozenset[tuple[str, str]]:
    """Los pares de backbone entre estos nodos."""
    lista = sorted(set(nodos))
    if not lista:
        return frozenset()
    with driver.session() as s:
        return frozenset(par(r["a"], r["b"]) for r in s.run(_BACKBONE_CYPHER, nodes=lista))


# Pares de las alertas con un veredicto `true_positive` vigente, de cualquier fecha: una amenaza
# confirmada antes del período puede seguir activa.
_AMENAZAS_SQL = """
SELECT a.target_edges
FROM alerts a
WHERE EXISTS (
    SELECT 1 FROM alert_resolutions r
    WHERE r.alert_id = a.id AND r.verdict = 'true_positive' AND r.reverted_at IS NULL
)
"""


def _json(valor: Any) -> Any:
    return json.loads(valor) if isinstance(valor, str) else valor


async def pares_de_amenazas(conn: asyncpg.Connection) -> frozenset[tuple[str, str]]:
    out: set[tuple[str, str]] = set()
    for fila in await conn.fetch(_AMENAZAS_SQL):
        for e in _json(fila["target_edges"]) or []:
            if isinstance(e, dict) and e.get("src") and e.get("dst"):
                out.add(par(e["src"], e["dst"]))
    return frozenset(out)


_CONFIG_SQL = """
SELECT observation_min_days, observation_min_occurrences, internal_ranges, timezone,
       directory_sync_hours
FROM soc_settings WHERE id = 1
"""


def rangos(valores: Iterable[str] | None) -> tuple[Red, ...]:
    return tuple(ipaddress.ip_network(v, strict=False) for v in valores or () if v)


_DIRECTORIO_SQL = "SELECT DISTINCT src, dst FROM directory_pairs ORDER BY src, dst"


async def pares_del_directorio(conn: asyncpg.Connection) -> list[tuple[str, str]]:
    return [(r["src"], r["dst"]) for r in await conn.fetch(_DIRECTORIO_SQL)]


# --- Guardar ---
_INSERT_PROPUESTA_SQL = """
INSERT INTO backbone_proposals (origin, period_id, summary)
VALUES ($1, $2, $3::jsonb)
RETURNING id
"""

_INSERT_PAR_SQL = """
INSERT INTO backbone_proposal_pairs
    (proposal_id, a, b, src, dst, origins, rels, days, occurrences, sync_id)
VALUES ($1, $2, $3, $4, $5, $6::text[], $7::text[], $8, $9, $10)
ON CONFLICT (proposal_id, a, b) DO UPDATE SET
    origins = ARRAY(SELECT DISTINCT unnest(backbone_proposal_pairs.origins || EXCLUDED.origins)
                    ORDER BY 1)
"""


async def guardar_pares(
    conn: asyncpg.Connection, proposal_id: int, pares: dict, sync_id: int | None = None
) -> None:
    await conn.executemany(
        _INSERT_PAR_SQL,
        [
            (proposal_id, a, b, p["src"], p["dst"], p["origins"], p["rels"],
             int(p["days"]), int(p["occurrences"]), sync_id)
            for (a, b), p in sorted(pares.items())
        ],
    )


_VENCIDOS_SQL = """
SELECT id, scope_cidrs, scope_assets, opened_at, ends_at
FROM observation_periods
WHERE status = 'open' AND ends_at <= now()
ORDER BY ends_at
FOR UPDATE SKIP LOCKED
"""

_A_REVISION_SQL = """
UPDATE observation_periods SET status = 'in_review', closed_at = now()
WHERE id = $1 AND status = 'open'
"""


async def cerrar_vencidos(conn: asyncpg.Connection, ch: CHClient, driver: Driver) -> list[int]:
    """Arma la propuesta de cada período vencido y lo pasa a revisión. Devuelve los ids."""
    cfg = await conn.fetchrow(_CONFIG_SQL)
    hechos: list[int] = []
    async with conn.transaction():
        vencidos = await conn.fetch(_VENCIDOS_SQL)
        for v in vencidos:
            alcance = Alcance.de(v["scope_cidrs"] or (), v["scope_assets"] or ())
            observados = await asyncio.to_thread(
                leer_observado, ch, v["opened_at"], v["ends_at"], cfg["timezone"],
                cfg["observation_min_occurrences"],
            )
            directorio = await pares_del_directorio(conn)
            nodos = {n for p in observados for n in (p.a, p.b)} | {
                n for p in directorio for n in p
            }
            criterios = Criterios(
                alcance=alcance,
                rangos_propios=rangos(cfg["internal_ranges"]),
                min_dias=int(cfg["observation_min_days"]),
                backbone=await asyncio.to_thread(backbone_entre, driver, nodos),
                amenazas=await pares_de_amenazas(conn),
            )
            prop = armar_propuesta(observados, directorio, criterios)
            prop.resumen["parametros"] = {
                "desde": v["opened_at"].isoformat(),
                "hasta": v["ends_at"].isoformat(),
                "min_dias": criterios.min_dias,
                "min_ocurrencias": int(cfg["observation_min_occurrences"]),
                "zona": cfg["timezone"],
                "alcance": alcance.a_dict(),
            }
            pid = await conn.fetchval(
                _INSERT_PROPUESTA_SQL, "observation", v["id"], json.dumps(prop.resumen)
            )
            await guardar_pares(conn, pid, prop.pares)
            await conn.execute(_A_REVISION_SQL, v["id"])
            await registrar(
                conn, ACTOR, "backbone.proposal_built", str(pid),
                {"period_id": v["id"], "pairs": len(prop.pares),
                 "observed": prop.resumen.get(ORIGEN_OBSERVADO, {}).get("entran", 0),
                 "directory": prop.resumen.get(ORIGEN_DIRECTORIO, {}).get("entran", 0)},
            )
            log.info(
                "período %d vencido: propuesta %d con %d par(es), a revisión",
                v["id"], pid, len(prop.pares),
            )
            hechos.append(int(v["id"]))
    return hechos


# --- Bucle ---
def intervalo_sec() -> int:
    return max(int(settings.observacion_check_interval_sec), MIN_INTERVALO_SEC)


_ULTIMA_SYNC_SQL = """
SELECT max(started_at) FILTER (WHERE ok) AS exitosa, max(started_at) AS intento
FROM directory_syncs
"""


async def toca_sincronizar(conn: asyncpg.Connection, horas: int, ahora: datetime) -> bool:
    """Pasaron `horas` desde la última exitosa y `REINTENTO_SYNC_SEC` desde el último intento."""
    ultima = await conn.fetchrow(_ULTIMA_SYNC_SQL)

    def pasaron(desde: datetime | None, segundos: int) -> bool:
        return desde is None or (ahora - desde).total_seconds() >= segundos

    return pasaron(ultima["exitosa"], int(horas) * 3600) and pasaron(
        ultima["intento"], REINTENTO_SYNC_SEC
    )


async def run_once() -> dict[str, Any]:
    """Una pasada: el directorio si le toca y los períodos vencidos."""
    from services.common.clients import (
        connect_postgres,
        get_clickhouse_client,
        get_neo4j_driver,
    )
    from services.maintenance import directorio

    conn = await connect_postgres()
    driver = get_neo4j_driver()
    ch = get_clickhouse_client()
    resumen: dict[str, Any] = {"sincronizacion": None, "periodos": []}
    try:
        if settings.ldap_url:
            cfg = await conn.fetchrow(_CONFIG_SQL)
            if await toca_sincronizar(conn, cfg["directory_sync_hours"], datetime.now(UTC)):
                resumen["sincronizacion"] = await directorio.sincronizar(conn, driver)
        resumen["periodos"] = await cerrar_vencidos(conn, ch, driver)
        return resumen
    finally:
        ch.close()
        driver.close()
        await conn.close()


async def bucle() -> None:
    """Repite `run_once`. Una pasada que falla no corta el bucle."""
    latido = latido_de("observacion")
    while True:
        latido.marcar()
        try:
            await run_once()
        except Exception as exc:  # noqa: BLE001 — no morir por una pasada
            log.error("error en la pasada del período de observación: %s", exc)
        await dormir(intervalo_sec(), latido)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SIEM Cognitivo — período de observación y directorio"
    )
    parser.add_argument("--once", action="store_true", help="una pasada y sale")
    parser.parse_args()
    print(json.dumps(asyncio.run(run_once()), indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
