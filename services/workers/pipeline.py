"""Pipeline de normalización de un lote: Drain3, ClickHouse y Neo4j.

1. Drain3 extrae la plantilla de cada evento.
2. ClickHouse recibe los eventos (`siem.events`) y las plantillas (`siem.log_keys`).
3. Neo4j recibe las aristas de actividad con contadores (`MERGE`, nunca duplica).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from services.common.identidad import normalizar_evento
from services.common.logging import get_logger
from services.common.schemas import Event
from services.workers.sinks import merge_activity, upsert_templates, write_events
from services.workers.templating import extract_template

if TYPE_CHECKING:  # pragma: no cover
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver

    from services.common.streams import Procedencia

log = get_logger("workers.pipeline")


@dataclass
class Sinks:
    """Clientes de persistencia que usa el pipeline.

    `graph_activity=False` es para cargas masivas de datasets (ADR-19): escriben en ClickHouse
    pero no en la capa de actividad. Como `last_seen` es la hora de escritura, un dataset
    histórico entraría entero en la ventana viva de la inferencia.
    """

    clickhouse: CHClient
    neo4j: Driver
    graph_activity: bool = True


@dataclass
class Etapas:
    """Lo que un lote ya dejó confirmado, para que su reintento en el mismo proceso no lo repita.

    Si el worker muere, el lote vuelve sin etapas y `write_events` evita duplicar filas. Los
    hashes viajan con el lote para que Drain3 no aprenda dos veces el mismo mensaje.
    """

    hashes: list[str] | None = None
    plantillas: dict[str, str] | None = None
    clickhouse: bool = False
    diccionario: bool = False
    grafo: bool = False


def process_batch(
    events: list[Event],
    sinks: Sinks,
    procedencias: list[Procedencia] | None = None,
    etapas: Etapas | None = None,
) -> dict[str, int]:
    """Procesa un lote de punta a punta y devuelve cuánto escribió en este intento.

    `procedencias` viene sólo si el lote salió de la cola: quién envió cada evento, cuándo
    llegó y la huella de su sobre. `etapas` es la del intento anterior del mismo lote.
    """
    if not events:
        return {"events": 0, "templates": 0, "edges": 0}
    etapas = etapas if etapas is not None else Etapas()

    # Normaliza las claves de usuario y host de la telemetría viva (ADR-29), igual que el
    # conector del directorio. El sobre sellado y las columnas `host` y `user` no cambian.
    events = [normalizar_evento(ev) for ev in events]

    if etapas.hashes is None:
        etapas.hashes, etapas.plantillas = [], {}
        for ev in events:
            template, h = extract_template(ev.raw_message)
            etapas.hashes.append(h)
            etapas.plantillas.setdefault(h, template)
    hashes, template_of_hash = etapas.hashes, etapas.plantillas or {}

    n_events = 0
    if not etapas.clickhouse:
        n_events = (
            write_events(sinks.clickhouse, events, hashes)
            if procedencias is None
            else write_events(sinks.clickhouse, events, hashes, procedencias)
        )
        etapas.clickhouse = True
    n_templates = 0
    if not etapas.diccionario:
        n_templates = upsert_templates(sinks.clickhouse, template_of_hash)
        etapas.diccionario = True

    n_edges = 0
    if sinks.graph_activity and not etapas.grafo:
        n_edges = merge_activity(sinks.neo4j, events)
        etapas.grafo = True

    log.info(
        "lote procesado: eventos=%d plantillas_unicas=%d aristas=%s",
        n_events,
        n_templates,
        n_edges if sinks.graph_activity else "omitidas (ADR-19)",
    )
    return {"events": n_events, "templates": n_templates, "edges": n_edges}
