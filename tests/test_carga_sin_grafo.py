"""ADR-19: una carga masiva de dataset no escribe actividad en el grafo vivo.

El worker escribe `last_seen` con la hora actual, no con `event_time`: un dataset histórico
entraría entero en la ventana viva y diluiría el z-score del tráfico real.

Puros: dobles para Drain3 y los tres destinos. Los casos que dependen de `entrenamiento/`
están en `entrenamiento/tests/test_carga_sin_grafo.py`.
"""

from __future__ import annotations

from services.common.schemas import Event
from services.workers import pipeline


def _patch_destinos(monkeypatch) -> dict[str, int]:
    llamadas = {"write_events": 0, "upsert_templates": 0, "merge_activity": 0}

    def _write(client, events, hashes):
        llamadas["write_events"] += 1
        return len(events)

    def _upsert(client, template_of_hash):
        llamadas["upsert_templates"] += 1
        return len(template_of_hash)

    def _merge(driver, events):
        llamadas["merge_activity"] += 1
        return len(events)

    monkeypatch.setattr(pipeline, "write_events", _write)
    monkeypatch.setattr(pipeline, "upsert_templates", _upsert)
    monkeypatch.setattr(pipeline, "merge_activity", _merge)
    monkeypatch.setattr(pipeline, "extract_template", lambda raw: (raw, "h" * 40))
    return llamadas


def _eventos() -> list[Event]:
    return [
        Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", proto="TCP", raw_message="netflow a"),
        Event(src_ip="10.0.0.1", dst_ip="10.0.0.3", proto="TCP", raw_message="netflow b"),
    ]


def test_por_defecto_el_pipeline_escribe_los_tres_destinos(monkeypatch) -> None:
    llamadas = _patch_destinos(monkeypatch)
    sinks = pipeline.Sinks(clickhouse=object(), neo4j=object())
    resumen = pipeline.process_batch(_eventos(), sinks)
    assert llamadas == {"write_events": 1, "upsert_templates": 1, "merge_activity": 1}
    assert resumen["edges"] == 2


def test_una_carga_masiva_no_escribe_actividad_en_neo4j(monkeypatch) -> None:
    llamadas = _patch_destinos(monkeypatch)
    sinks = pipeline.Sinks(clickhouse=object(), neo4j=object(), graph_activity=False)
    resumen = pipeline.process_batch(_eventos(), sinks)
    assert llamadas["merge_activity"] == 0, "ADR-19: el grafo vivo es de la telemetría viva"
    assert llamadas["write_events"] == 1, "ClickHouse sí: es de donde lee el entrenamiento"
    assert llamadas["upsert_templates"] == 1
    assert resumen["edges"] == 0
