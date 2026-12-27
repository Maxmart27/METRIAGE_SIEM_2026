"""Escenario de la demo local: siembra, reset y envío de los casos definidos en la remota.

Los activos con su ficha, el backbone autorizado, los diez casos y el de supresión viven en
`demo/remota/demo_remota.py`. La local sólo cambia el camino: siembra y resetea abriendo
Neo4j, PostgreSQL y ClickHouse desde el host, sin el sandbox (`POST /admin/demo/seed|reset`)
que usa la remota.

Todo activo es una clave del ADR-10 del namespace `demo` (`host:demo:WS-CONTA-014`). El reset
borra `*:demo:*` y también las IPs `10.20.*` (`DEMO_PREFIX`).

Ejemplos:
    # topología + línea de base (una vez, al empezar)
    python -m demo.demo_scenario --act baseline --reset --yes

    # un caso suelto (el guion de la defensa es demo/demo_defensa.py)
    python -m demo.demo_scenario --act p3-tp
    python -m demo.demo_scenario --act p4-db-fp

Runbook completo en `demo/demo.md`.
"""

from __future__ import annotations

import argparse
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

# La redirección va ANTES de importar `services.*`: `services.common.config` congela los
# hosts del .env, que desde el host no resuelven. Sólo bajo `__main__`, para no afectar a
# quien importa el módulo.
if __name__ == "__main__":  # pragma: no cover
    # Invocado por ruta, Python pone `demo/` en sys.path y no la raíz del repo.
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))

    from herramientas_dev.db_hosts import redirigir_bases_a_localhost

    redirigir_bases_a_localhost()

# `ingest_auth` vive en `common`: un emisor no necesita FastAPI.
from services.common.graph import (  # noqa: E402
    anchor_label,
    assert_label,
    backbone_cypher,
    group_pairs_by_type,
    label_set_suffix,
    parse_node_key,
)
from services.common.ingest_auth import ingest_headers  # noqa: E402
from services.common.schemas import Event  # noqa: E402  (ver el bloque de arriba)

# La remota no importa nada del repositorio: la dependencia va sólo en este sentido.
from demo.remota.demo_remota import (  # noqa: E402
    ACTIVOS,
    BACKBONE,
    NS,
    PILARES,
    SUPRESION,
    construir_eventos,
    trafico_normal,
)

DEMO_NAMESPACE = NS

#: Prefijo de IP que el escenario no usa y que el reset también limpia. En una red real puede
#: ser un rango en uso: el reset local es sólo para el stack de desarrollo.
DEMO_PREFIX = "10.20."


def es_del_escenario(node_id: str) -> bool:
    """¿El activo es de la demo? Una clave del namespace `demo` o una IP `10.20.*`."""
    return f":{DEMO_NAMESPACE}:" in node_id or node_id.startswith(DEMO_PREFIX)


def nodos_del_escenario() -> list[str]:
    """Ids de todos los activos del escenario (cota de lectura de `demo_defensa.leer_grafo`)."""
    return sorted(a.id for a in ACTIVOS)


def actos() -> dict[str, tuple[str, list]]:
    """`acto → (descripción, specs)`: la línea de base, cada caso suelto y la supresión."""
    out: dict[str, tuple[str, list]] = {
        "baseline": ("línea de base benigna de los cuatro pilares", trafico_normal()),
    }
    for clave, p in PILARES.items():
        out[f"{clave}-fp"] = (p.fp.titulo, p.fp.specs())
        out[f"{clave}-tp"] = (p.tp.titulo, p.tp.specs())
    out["supresion"] = (SUPRESION.titulo, SUPRESION.specs())
    return out


# --- Construcción y envío de eventos ---
def build_events(specs: list, minutes: float, intensity: float, seed: int) -> list[Event]:
    """Los eventos de la remota (`construir_eventos`), validados contra el esquema."""
    eventos = construir_eventos(specs, datetime.now(UTC), minutes, intensity, seed)
    return [Event.model_validate(e) for e in eventos]


def post_events(events: list[Event], gateway: str, batch: int, rate: float) -> int:
    """Envía los eventos en lotes por `POST /events/batch` y devuelve cuántos fallaron."""
    import httpx

    endpoint = gateway.rstrip("/") + "/events/batch"
    delay = (batch / rate) if rate > 0 else 0.0
    sent = errors = 0

    with httpx.Client(timeout=30.0, headers=ingest_headers()) as client:
        for i in range(0, len(events), batch):
            chunk = events[i : i + batch]
            payload = {"events": [e.model_dump(mode="json") for e in chunk]}
            try:
                resp = client.post(endpoint, json=payload)
                if resp.status_code != 202:
                    errors += len(chunk)
                    print(f"  ! HTTP {resp.status_code}: {resp.text[:200]}")
                else:
                    sent += len(chunk)
            except httpx.HTTPError as exc:
                errors += len(chunk)
                print(f"  ! error de red: {exc}")
            if delay:
                time.sleep(delay)

    print(f"enviados={sent} errores={errors} → {endpoint}")
    return errors


# --- Neo4j + PostgreSQL: topología y reset ---
def _typed_nodes_cypher(tipo: str) -> str:
    """Nodos de un tipo con su ficha, anclados como los ancla el worker.

    `MERGE` por la etiqueta de ancla y las del ADR-10 en un `SET` aparte, como
    `routers.sandbox._nodos_cypher`.
    """
    ancla = assert_label(anchor_label(tipo))
    sufijo = label_set_suffix(tipo)
    etiquetas = f"h{sufijo}, " if sufijo else ""
    return (
        "UNWIND $nodes AS n\n"
        f"MERGE (h:{ancla} {{id: n.id}})\n"
        "  ON CREATE SET h.first_seen = datetime()\n"
        f"SET {etiquetas}h.name = n.name, h.role = n.role, h.criticality = n.criticality,\n"
        "    h.owner = n.owner, h.source = 'demo-scenario'"
    )


_ON_CREATE_SEED = "r.since = datetime(), r.source = 'seed:demo-scenario'"

# La ficha que edita el SOC: sin ella, el panel del activo no muestra el dueño.
_UPSERT_FICHA_SQL = """
INSERT INTO asset_metadata (asset_id, display_name, role, criticality, owner, updated_by)
VALUES ($1, $2, $3, $4, $5, 'demo-scenario')
ON CONFLICT (asset_id) DO UPDATE
    SET display_name = EXCLUDED.display_name, role = EXCLUDED.role,
        criticality = EXCLUDED.criticality, owner = EXCLUDED.owner,
        updated_by = EXCLUDED.updated_by, updated_at = now()
"""


def seed_topology() -> dict:
    """Crea los activos con su ficha + el backbone validado. Devuelve el resumen."""
    import asyncio

    from services.common.clients import connect_postgres, get_neo4j_driver

    por_tipo: dict[str, list[dict]] = {}
    for a in ACTIVOS:
        tipo = parse_node_key(a.id)[0]  # type: ignore[index]  # todo activo es una clave
        por_tipo.setdefault(tipo, []).append(
            {"id": a.id, "name": a.name, "role": a.role, "criticality": a.criticality,
             "owner": a.owner}
        )
    pares = [{"src": s, "dst": d} for s, d in BACKBONE]

    driver = get_neo4j_driver()
    aristas = 0
    try:
        with driver.session() as session:
            for tipo, lote in sorted(por_tipo.items()):
                session.run(_typed_nodes_cypher(tipo), nodes=lote)
            for (src_tipo, dst_tipo), grupo in sorted(group_pairs_by_type(pares).items()):
                rec = session.run(
                    backbone_cypher("VALIDADO", src_tipo, dst_tipo, on_create=_ON_CREATE_SEED),
                    edges=grupo,
                ).single()
                aristas += int(rec["escritas"]) if rec else 0
    finally:
        driver.close()

    async def _fichas() -> None:
        conn = await connect_postgres()
        try:
            await conn.executemany(
                _UPSERT_FICHA_SQL,
                [(a.id, a.name, a.role, a.criticality, a.owner) for a in ACTIVOS],
            )
        finally:
            await conn.close()

    asyncio.run(_fichas())
    return {
        "nodes_written": len(ACTIVOS),
        "validated_written": aristas,
        "assets_by_type": {t: len(v) for t, v in sorted(por_tipo.items())},
    }


@dataclass
class ResetReport:
    """Qué borró cada base y qué falló.

    Un reset incompleto no se nota enseguida: la corrida siguiente nace con la alerta
    escalada o el falso positivo suprimido.
    """

    alertas: int = 0            # filas de `alerts` borradas
    fichas: int = 0             # filas de asset_metadata + edge_metadata borradas
    problemas: list[str] = field(default_factory=list)   # "base: motivo"
    # Aparte y no bloqueante: la mutación de ClickHouse es asíncrona, y los eventos viejos
    # salen igual de la ventana por tiempo.
    aviso_clickhouse: str | None = None

    @property
    def ok(self) -> bool:
        return not self.problemas


# Borra SÓLO los nodos del escenario, nunca el resto del grafo.
_RESET_CYPHER = f"""
MATCH (n) WHERE n.id STARTS WITH '{DEMO_PREFIX}' OR n.id CONTAINS ':{DEMO_NAMESPACE}:'
DETACH DELETE n
"""


def reset_scenario() -> ResetReport:
    """Borra el estado del escenario en las tres bases.

    Neo4j es la única cuyo fallo se propaga como excepción: sin limpiar el grafo no hay demo
    posible. `audit_log` **no** se borra: es la traza de auditoría.

    Los eventos de ClickHouse sí, y por eso sus lotes dejan de verificar contra la raíz de
    Merkle (ADR-26); el sandbox de la remota no los borra.
    """
    from services.common.clients import get_clickhouse_client, get_neo4j_driver

    driver = get_neo4j_driver()
    try:
        with driver.session() as session:
            session.run(_RESET_CYPHER)
    finally:
        driver.close()
    print(f"Neo4j: nodos *:{DEMO_NAMESPACE}:* (y {DEMO_PREFIX}* viejos) borrados")

    reporte = _reset_postgres()

    try:  # best-effort: la mutación de ClickHouse es asíncrona
        ch = get_clickhouse_client()
        ch.command(
            "ALTER TABLE siem.events DELETE WHERE "
            f"src_ip LIKE '{DEMO_PREFIX}%' OR src_ip LIKE '%:{DEMO_NAMESPACE}:%'"
        )
        ch.command(
            "ALTER TABLE siem.events DELETE WHERE "
            f"dst_ip LIKE '{DEMO_PREFIX}%' OR dst_ip LIKE '%:{DEMO_NAMESPACE}:%'"
        )
        ch.close()
        print("ClickHouse: mutación de borrado encolada")
    except Exception as exc:  # noqa: BLE001
        reporte.aviso_clickhouse = str(exc)
        print(f"ClickHouse: no se pudo limpiar ({exc}) — no bloquea la demo")

    return reporte


# Una sola sentencia: o queda todo limpio o nada.
#   * `alerts`         → cascada a `alert_resolutions` y `explanations`. Un veredicto que
#     sobreviva haría que la corrida siguiente nazca escalada o suprimida.
#   * `asset_metadata` → la ficha, incluido `retained` con su razón (ADR-8).
#   * `edge_metadata`  → las notas del analista sobre una conexión.
#   $1/$3: patrón sobre `target_nodes` (IP `10.20.*` / clave del namespace demo)
#   $2/$4: patrón sobre ids de activo y extremos de conexión
_RESET_PG_SQL = """
WITH a AS (
    DELETE FROM alerts
    WHERE target_nodes::text LIKE $1 OR target_nodes::text LIKE $3 RETURNING 1
), m AS (
    DELETE FROM asset_metadata WHERE asset_id LIKE $2 OR asset_id LIKE $4 RETURNING 1
), e AS (
    DELETE FROM edge_metadata
    WHERE src LIKE $2 OR dst LIKE $2 OR src LIKE $4 OR dst LIKE $4 RETURNING 1
)
SELECT (SELECT count(*) FROM a), (SELECT count(*) FROM m) + (SELECT count(*) FROM e)
"""


def _reset_postgres() -> ResetReport:
    """Borra alertas + fichas del escenario. Reporta en vez de tragarse el error."""
    import asyncio

    async def _run() -> tuple[int, int]:
        from services.common.clients import connect_postgres

        conn = await connect_postgres()
        try:
            row = await conn.fetchrow(
                _RESET_PG_SQL,
                f"%\"{DEMO_PREFIX}%",
                f"{DEMO_PREFIX}%",
                f"%:{DEMO_NAMESPACE}:%",
                f"%:{DEMO_NAMESPACE}:%",
            )
            return int(row[0]), int(row[1])
        finally:
            await conn.close()

    try:
        alertas, fichas = asyncio.run(_run())
    except Exception as exc:  # noqa: BLE001
        print(f"PostgreSQL: NO se pudo limpiar ({type(exc).__name__}: {exc})")
        return ResetReport(problemas=[f"postgres: {type(exc).__name__}: {exc}"])

    print(f"PostgreSQL: {alertas} alertas del escenario borradas, {fichas} fichas de activo/conexión")
    return ResetReport(alertas=alertas, fichas=fichas)


# --- CLI ---
def main() -> int:
    disponibles = actos()
    parser = argparse.ArgumentParser(
        description="Escenario de la demo local: inyecta un acto (ver demo/demo.md)"
    )
    parser.add_argument(
        "--act", choices=sorted(disponibles), default="baseline", help="qué acto emitir"
    )
    parser.add_argument("--gateway", default="http://localhost:8000", help="URL del gateway")
    parser.add_argument("--rate", type=float, default=2000.0, help="eventos por segundo")
    parser.add_argument("--batch", type=int, default=200, help="eventos por POST /events/batch")
    parser.add_argument(
        "--minutes",
        type=float,
        default=4.0,
        help="ventana hacia atrás en la que se reparten los eventos (< INFERENCE_WINDOW)",
    )
    parser.add_argument(
        "--intensity",
        type=float,
        default=1.0,
        help="multiplicador de volumen (subilo si el score no cruza ALERT_THRESHOLD)",
    )
    parser.add_argument("--seed", type=int, default=27, help="semilla (determinismo)")
    parser.add_argument(
        "--reset", action="store_true", help="borra el estado previo del escenario"
    )
    parser.add_argument("--yes", action="store_true", help="confirma --reset (destructivo)")
    parser.add_argument(
        "--no-seed-topology", action="store_true", help="no sembrar activos/backbone"
    )
    args = parser.parse_args()

    if args.reset:
        if not args.yes:
            parser.error(
                f"--reset borra los nodos *:{DEMO_NAMESPACE}:* de Neo4j y sus alertas: "
                "confirmalo con --yes"
            )
        reset_scenario()

    if not args.no_seed_topology:
        resumen = seed_topology()
        print(
            f"topología sembrada: {resumen['nodes_written']} activos con ficha, "
            f"{resumen['validated_written']} aristas [:VALIDADO]"
        )

    descripcion, specs = disponibles[args.act]
    events = build_events(specs, args.minutes, args.intensity, args.seed)
    print(f"\nacto '{args.act}' — {descripcion}")
    print(f"  {len(specs)} pares · {len(events)} eventos · últimos {args.minutes:g} min")
    if errores := post_events(events, args.gateway, args.batch, args.rate):
        print(f"\n{errores} eventos no entraron: la escena quedó incompleta.")
        return 1
    print("\nLa inferencia y el XAI corren en bucle: la alerta aparece sola en la bandeja.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
