"""Poda del grafo según la política de retención del SOC (ADR-8).

La política se edita en Configuración y vive en `soc_settings` (PostgreSQL). Decide, en orden:

- conservado por un analista: nunca se poda;
- en el backbone: nunca se poda;
- con conexiones confirmadas maliciosas: ventana corta (`malicious_inactivity_days`);
- el resto: ventana común (`node_inactivity_days`).

El plazo corre desde la última actividad: un atacante que sigue apareciendo no se poda. La
ventana corta evita que un *password spray* deje cientos de IPs externas en el grafo. Al podar
el nodo se pierden sus aristas `[:CONFIRMADO_MALICIOSO]`, no el veredicto: la escalada de
severidad sale de `alert_resolutions`.

    python -m services.maintenance.retention --once --dry-run   # qué se podaría
    python -m services.maintenance.retention --once             # una pasada
    python -m services.maintenance.retention --loop             # el servicio

Con `--loop` corren además, cada uno con su intervalo, el SLA (`services.maintenance.sla`) y el
período de observación con el directorio (`services.maintenance.observacion`).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING, Any

from services.common.auditoria import registrar
from services.common.config import settings
from services.common.graph import ACTIVITY_REL_PATTERN
from services.common.logging import get_logger
from services.maintenance.pulso import dormir, latido_de

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    from neo4j import Driver

log = get_logger("maintenance.retention")

# Mínimos del CHECK de `soc_settings`. Un valor fuera de rango se recorta en vez de tumbar
# la pasada.
MIN_DAYS = 1
MIN_INTERVAL_MIN = 5
# Tope de borrado por tanda, para no bloquear la base con una transacción enorme.
BATCH_LIMIT = 10_000
# Cuánto puede seguir borrando tandas cada poda (aristas y nodos) en una pasada (segundos).
PLAZO_DE_PODA_S = 300.0
# Nodos que se listan en el resumen.
MUESTRA = 20


@dataclass(frozen=True)
class RetentionPolicy:
    """Plazos vigentes: los de `soc_settings` o, si faltan, las variables de entorno."""

    node_inactivity_days: int
    malicious_inactivity_days: int
    activity_ttl_days: int
    maintenance_interval_min: int

    @property
    def interval_sec(self) -> int:
        return self.maintenance_interval_min * 60


def _clamp(value: Any, minimum: int, default: int) -> int:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return default
    return n if n >= minimum else minimum


def build_policy(row: Any | None) -> RetentionPolicy:
    """Arma la política desde una fila de `soc_settings`, o desde el entorno si es `None`."""
    def field(name: str, default: int, minimum: int = MIN_DAYS) -> int:
        raw = None
        if row is not None:
            try:
                raw = row[name]
            except (KeyError, IndexError, TypeError):
                raw = None
        return _clamp(raw if raw is not None else default, minimum, default)

    return RetentionPolicy(
        node_inactivity_days=field("node_inactivity_days", settings.node_inactivity_days),
        malicious_inactivity_days=field(
            "malicious_inactivity_days", settings.malicious_inactivity_days
        ),
        activity_ttl_days=field("activity_ttl_days", settings.activity_ttl_days),
        maintenance_interval_min=field(
            "maintenance_interval_min",
            settings.maintenance_interval_min,
            MIN_INTERVAL_MIN,
        ),
    )


def should_prune_node(
    *,
    days_inactive: float | None,
    retained: bool,
    has_backbone: bool,
    confirmed_malicious: bool,
    policy: RetentionPolicy,
) -> bool:
    """Regla de poda de un nodo, en versión testeable sin Neo4j.

    Tiene que coincidir con `_PRUNE_NODES_CYPHER`: si se cambia una, se cambia la otra. Un nodo
    sin marca temporal (`days_inactive=None`) no se poda.
    """
    if retained or has_backbone:
        return False
    if days_inactive is None:
        return False
    limite = (
        policy.malicious_inactivity_days if confirmed_malicious else policy.node_inactivity_days
    )
    return days_inactive > limite


# `should_prune_node` en Cypher. `DETACH DELETE` se lleva también las aristas del nodo.
_PRUNE_NODES_CYPHER = """
MATCH (n)
WHERE coalesce(n.retained, false) = false
  AND NOT (n)-[:VALIDADO|MANTIENE_AUTORIZADO]-()
  AND coalesce(n.last_seen, n.first_seen) IS NOT NULL
WITH n, CASE WHEN (n)-[:CONFIRMADO_MALICIOSO]-()
             THEN $dias_malicioso ELSE $dias_comun END AS limite
WHERE coalesce(n.last_seen, n.first_seen) < datetime() - duration({days: limite})
WITH n LIMIT $batch
DETACH DELETE n
RETURN count(*) AS podados
"""

# Mismo filtro, sin borrar: `--dry-run` tiene que ver exactamente lo que se borraría. Los
# conservados van por parámetro porque `--dry-run` no proyecta `n.retained`.
_NODOS_VENCIDOS = """
MATCH (n)
WHERE NOT n.id IN $conservados
  AND NOT (n)-[:VALIDADO|MANTIENE_AUTORIZADO]-()
  AND coalesce(n.last_seen, n.first_seen) IS NOT NULL
WITH n, CASE WHEN (n)-[:CONFIRMADO_MALICIOSO]-()
             THEN $dias_malicioso ELSE $dias_comun END AS limite
WHERE coalesce(n.last_seen, n.first_seen) < datetime() - duration({days: limite})
"""
_PRUNE_NODES_PREVIEW = _NODOS_VENCIDOS + "RETURN n.id AS id, limite AS ventana_dias LIMIT $muestra"
_PRUNE_NODES_COUNT = _NODOS_VENCIDOS + "RETURN count(n) AS podados"

# El TTL cubre las cinco aristas de actividad (ADR-11). El patrón sale de
# `services.common.graph`, el mismo que usa el loader para leer la ventana.
_PRUNE_EDGES_CYPHER = f"""
MATCH ()-[r:{ACTIVITY_REL_PATTERN}]->()
WHERE r.last_seen < datetime() - duration({{days: $dias}})
WITH r LIMIT $batch
DELETE r
RETURN count(*) AS podadas
"""

_PRUNE_EDGES_PREVIEW = f"""
MATCH ()-[r:{ACTIVITY_REL_PATTERN}]->()
WHERE r.last_seen < datetime() - duration({{days: $dias}})
RETURN count(r) AS podadas
"""

# Proyecta al grafo lo conservado en PostgreSQL. Es una propiedad del nodo y no una arista,
# que contaminaría la máscara de novedad (ADR-2).
_SET_RETAINED = """
UNWIND $ids AS id
MATCH (n) WHERE n.id = id
SET n.retained = true
RETURN count(n) AS marcados
"""

_CLEAR_RETAINED = """
MATCH (n) WHERE n.retained = true AND NOT n.id IN $ids
REMOVE n.retained
RETURN count(n) AS liberados
"""


async def load_policy(conn: asyncpg.Connection) -> RetentionPolicy:
    """Lee la política de `soc_settings`; si no se puede, usa los valores de entorno."""
    columnas = (
        "node_inactivity_days, malicious_inactivity_days, "
        "activity_ttl_days, maintenance_interval_min"
    )
    try:
        row = await conn.fetchrow(f"SELECT {columnas} FROM soc_settings WHERE id = 1")
    except Exception as exc:  # noqa: BLE001 — base sin migrar todavía
        log.warning("soc_settings incompleta (%s); uso los valores de entorno", exc)
        row = None
    return build_policy(row)


def project_retained(driver: Driver, ids: list[str]) -> dict[str, int]:
    """Marca en el grafo los activos conservados y desmarca los que ya no lo están."""
    with driver.session() as session:
        marcados = session.run(_SET_RETAINED, ids=ids).single()["marcados"] if ids else 0
        liberados = session.run(_CLEAR_RETAINED, ids=ids).single()["liberados"]
    return {"marcados": marcados, "liberados": liberados}


def _por_tandas(session: Any, cypher: str, params: dict[str, Any], campo: str) -> int:
    """Borra de a `BATCH_LIMIT` hasta vaciar o agotar `PLAZO_DE_PODA_S`. Devuelve el total."""
    limite = time.monotonic() + PLAZO_DE_PODA_S
    total = 0
    while True:
        tanda = int(session.run(cypher, **params, batch=BATCH_LIMIT).single()[campo])
        total += tanda
        if tanda < BATCH_LIMIT:
            return total
        if time.monotonic() >= limite:
            log.warning(
                "la poda llegó a su plazo de %.0f s con %d %s: puede quedar trabajo, sigue en "
                "la próxima pasada",
                PLAZO_DE_PODA_S, total, campo,
            )
            return total


def prune_activity_edges(driver: Driver, policy: RetentionPolicy, dry_run: bool) -> int:
    params: dict[str, Any] = {"dias": policy.activity_ttl_days}
    with driver.session() as session:
        if dry_run:
            return int(session.run(_PRUNE_EDGES_PREVIEW, **params).single()["podadas"])
        return _por_tandas(session, _PRUNE_EDGES_CYPHER, params, "podadas")


def prune_nodes(
    driver: Driver, policy: RetentionPolicy, dry_run: bool, conservados: list[str]
) -> tuple[int, list[dict[str, Any]]]:
    """Poda los nodos según la regla. Devuelve `(cantidad, muestra)`."""
    params = {
        "dias_comun": policy.node_inactivity_days,
        "dias_malicioso": policy.malicious_inactivity_days,
    }
    with driver.session() as session:
        # La muestra se toma antes de borrar.
        filas = session.run(
            _PRUNE_NODES_PREVIEW, **params, conservados=conservados, muestra=MUESTRA
        )
        muestra = [dict(r) for r in filas]
        if dry_run:
            total = session.run(_PRUNE_NODES_COUNT, **params, conservados=conservados)
            return int(total.single()["podados"]), muestra
        return _por_tandas(session, _PRUNE_NODES_CYPHER, params, "podados"), muestra


async def run_once(dry_run: bool = False) -> dict[str, Any]:
    """Una pasada completa. Devuelve el resumen, que se audita si hubo poda."""
    from services.common.clients import connect_postgres, get_neo4j_driver

    conn = await connect_postgres()
    driver = get_neo4j_driver()
    try:
        policy = await load_policy(conn)
        retained = [
            r["asset_id"]
            for r in await conn.fetch("SELECT asset_id FROM asset_metadata WHERE retained")
        ]

        proyeccion = None
        if not dry_run:
            proyeccion = await asyncio.to_thread(project_retained, driver, retained)
        aristas = await asyncio.to_thread(prune_activity_edges, driver, policy, dry_run)
        nodos, muestra = await asyncio.to_thread(
            prune_nodes, driver, policy, dry_run, retained
        )

        resumen: dict[str, Any] = {
            "dry_run": dry_run,
            "politica": asdict(policy),
            "conservados": len(retained),
            "proyeccion": proyeccion,
            "aristas_podadas": aristas,
            "nodos_podados": nodos,
            "muestra": muestra,
        }

        if not dry_run and (aristas or nodos):
            await registrar(conn, "system:maintenance", "graph.prune", "neo4j", resumen)
        log.info(
            "mantenimiento%s: %d arista(s) y %d nodo(s) podados "
            "(común %dd · malicioso %dd · TTL aristas %dd · %d conservado(s))",
            " [dry-run]" if dry_run else "",
            aristas,
            nodos,
            policy.node_inactivity_days,
            policy.malicious_inactivity_days,
            policy.activity_ttl_days,
            len(retained),
        )
        return resumen
    finally:
        driver.close()
        await conn.close()


async def _loop() -> None:
    """Repite `run_once`. Relee la política en cada pasada: un cambio rige sin reiniciar."""
    latido = latido_de("poda")
    while True:
        latido.marcar()
        try:
            resumen = await run_once()
            espera = RetentionPolicy(**resumen["politica"]).interval_sec
        except Exception as exc:  # noqa: BLE001 — no morir por una pasada
            log.error("error en la pasada de mantenimiento: %s", exc)
            espera = settings.maintenance_interval_min * 60
        await dormir(espera, latido)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SIEM Cognitivo — mantenimiento del grafo (retención y poda)"
    )
    parser.add_argument("--once", action="store_true", help="una pasada y sale")
    parser.add_argument("--loop", action="store_true", help="cada MAINTENANCE_INTERVAL_MIN")
    parser.add_argument(
        "--dry-run", action="store_true", help="lista lo que podaría, sin borrar nada"
    )
    args = parser.parse_args()

    if args.loop:
        from services.maintenance import directorio, observacion, sla

        # Con el directorio mal configurado, el servicio no arranca.
        conexion = directorio.validar_configuracion()
        log.info(
            "directorio: %s",
            "apagado (sin LDAP_URL)" if conexion is None
            else f"{conexion.url} ({'TLS' if conexion.tls else 'SIN TLS'})",
        )

        async def _bucles() -> None:
            await asyncio.gather(_loop(), sla.bucle(), observacion.bucle())

        asyncio.run(_bucles())
        return

    resumen = asyncio.run(run_once(dry_run=args.dry_run))
    print(json.dumps(resumen, indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
