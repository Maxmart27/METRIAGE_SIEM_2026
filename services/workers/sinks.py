"""Escritores de persistencia del worker: ClickHouse (evidencia) y Neo4j (grafo de actividad).

La cola entrega «al menos una vez», así que un lote puede volver ya escrito (ADR-32):

* `write_events` pregunta qué eventos ya están y escribe sólo los que faltan. Si un lote
  quedó sin raíz de Merkle, la repone.
* `merge_activity` escribe todas las aristas del lote en una transacción, siempre con
  `MERGE` y contadores: nunca crea aristas repetidas.

El vocabulario del grafo (etiquetas, tipos de arista, ids) vive en `services.common.graph`.
"""

from __future__ import annotations

import socket
import uuid
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import TYPE_CHECKING

from services.common import merkle
from services.common.graph import (
    anchor_label,
    assert_label,
    assert_relationship,
    event_endpoints,
    label_set_suffix,
    relationship_type,
)
from services.common.logging import get_logger
from services.common.schemas import Event
from services.common.streams import CAMPO_HUELLA, CAMPO_SOBRE, FIELD, Procedencia, orden_de_cola

if TYPE_CHECKING:  # pragma: no cover
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver, ManagedTransaction

    from services.common.streams import Descarte

log = get_logger("workers.sinks")

_EVENTS_COLUMNS = [
    "event_id",
    "event_time",
    "host",
    "user",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "event_type",
    "raw_message",
    "log_key_hash",
    "in_bytes",
    "out_bytes",
    "label",
    "attack",
    "dataset",
    "pillar",
    "action",
    "outcome",
]

#: Procedencia de un evento que llegó por la cola: recepción, agente, posición en la cola,
#: huella y sobre. Una carga directa de dataset no la trae.
_COLUMNAS_PROCEDENCIA = [
    "received_at",
    "agent_id",
    "stream_id",
    "content_sha256",
    "envelope",
]

#: Espacio de nombres del `event_id` determinista. No cambiarlo: cambiaría el id de cada mensaje.
_NS_EVENTOS = uuid.UUID("6a1f3c4e-9b0d-5e2a-8c7f-0d4b2e9a1c35")

#: Ídem para el `batch_id`: un lote reprocesado da el mismo id, y `siem.evidence_batches`
#: (ReplacingMergeTree) no guarda dos raíces.
_NS_LOTES = uuid.UUID("0c7e2b91-4d3a-5f68-9a1e-6b5d8c2f4e03")

_COLUMNAS_LOTE = [
    "batch_id",
    "worker",
    "first_stream_id",
    "last_stream_id",
    "events",
    "merkle_root",
]


def resumen_de_lote(procedencias: list[Procedencia]) -> dict[str, object]:
    """La fila de `siem.evidence_batches` de un lote (ADR-26).

    Las hojas del árbol de Merkle son las huellas de los sobres en orden de cola, el mismo
    orden que usa el verificador.
    """
    ordenadas = sorted(procedencias, key=lambda p: orden_de_cola(p.stream_id))
    primero, ultimo = ordenadas[0].stream_id, ordenadas[-1].stream_id
    return {
        "batch_id": str(uuid.uuid5(_NS_LOTES, f"{primero}|{ultimo}|{len(ordenadas)}")),
        "worker": socket.gethostname(),
        "first_stream_id": primero,
        "last_stream_id": ultimo,
        "events": len(ordenadas),
        "merkle_root": merkle.raiz([bytes.fromhex(p.huella) for p in ordenadas]).hex(),
    }


def event_id_de(procedencia: Procedencia | None) -> uuid.UUID:
    """`event_id` derivado del id en la cola, para reconocer un mensaje reprocesado.

    Sin procedencia (carga directa) es aleatorio.
    """
    if procedencia is not None and procedencia.stream_id:
        return uuid.uuid5(_NS_EVENTOS, procedencia.stream_id)
    return uuid.uuid4()


# --- ClickHouse ---
def utc_aware(value: datetime) -> datetime:
    """`event_time` como instante UTC con zona; uno naive se toma como UTC.

    clickhouse-connect interpreta un `datetime` naive en la zona local del proceso, así que sin
    esto la hora guardada dependería de la máquina.
    """
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


#: Qué eventos de un lote ya están escritos, por clave primaria (`host`, `event_time`,
#: `event_id`). El rango viaja sin milisegundos y por eso se ensancha un segundo por lado.
_YA_ESCRITOS_SQL = """
SELECT toString(event_id), batch_id
FROM siem.events
WHERE host IN {hosts:Array(String)}
  AND event_time BETWEEN toDateTime64({desde:String}, 3, 'UTC')
                     AND toDateTime64({hasta:String}, 3, 'UTC')
  AND event_id IN {ids:Array(UUID)}
"""

#: Cuáles de estos lotes ya tienen su raíz de Merkle.
_RAICES_SQL = """
SELECT DISTINCT batch_id FROM siem.evidence_batches WHERE batch_id IN {lotes:Array(String)}
"""

#: Las hojas de un lote, para reponer su raíz. `batch_id` no está en la clave primaria: el
#: rango de tiempo acota las particiones.
_HOJAS_SQL = """
SELECT stream_id, any(content_sha256)
FROM siem.events
WHERE batch_id = {lote:String}
  AND event_time BETWEEN toDateTime64({desde:String}, 3, 'UTC')
                     AND toDateTime64({hasta:String}, 3, 'UTC')
GROUP BY stream_id
"""

#: Cuánto alrededor de los eventos conocidos se buscan las demás hojas de su lote: un día
#: cubre a un agente con el reloj corrido sin barrer la tabla.
_MARGEN_DE_HOJAS = timedelta(days=1)


def _ch_instante(valor: datetime) -> str:
    """`YYYY-MM-DD HH:MM:SS` en UTC: lo que recibe `toDateTime64({x:String}, 3, 'UTC')`."""
    return utc_aware(valor).strftime("%Y-%m-%d %H:%M:%S")


def eventos_ya_escritos(
    client: CHClient, events: list[Event], ids: list[uuid.UUID]
) -> dict[str, str]:
    """`{event_id: batch_id}` de los eventos del lote que ya están en `siem.events`."""
    tiempos = [utc_aware(ev.event_time) for ev in events]
    filas = client.query(
        _YA_ESCRITOS_SQL,
        parameters={
            "hosts": sorted({ev.host for ev in events}),
            "desde": _ch_instante(min(tiempos) - timedelta(seconds=1)),
            "hasta": _ch_instante(max(tiempos) + timedelta(seconds=1)),
            "ids": [str(i) for i in ids],
        },
    ).result_rows
    return {str(eid): str(lote) for eid, lote in filas}


def reponer_raices(
    client: CHClient,
    ya: dict[str, str],
    events: list[Event],
    procedencias: list[Procedencia],
    ids: list[uuid.UUID],
) -> int:
    """Escribe la raíz de Merkle de cada lote que tiene eventos y no tiene raíz. Devuelve cuántas.

    Pasa si el proceso murió entre los dos INSERT. Sólo se escribe si están todas las hojas, lo
    que se comprueba volviendo a derivar el `batch_id`.
    """
    lotes = sorted({lote for lote in ya.values() if lote})
    if not lotes:
        return 0
    con_raiz = {
        str(fila[0])
        for fila in client.query(_RAICES_SQL, parameters={"lotes": lotes}).result_rows
    }
    repuestas = 0
    for lote in lotes:
        if lote in con_raiz:
            continue
        resumen = _resumen_completo(client, lote, ya, events, procedencias, ids)
        if resumen is None:
            log.error(
                "lote %s: tiene eventos sin raíz de Merkle y no se pudieron reunir todas sus "
                "hojas; queda para el verificador de custodia",
                lote,
            )
            continue
        client.insert(
            "siem.evidence_batches",
            [[resumen[c] for c in _COLUMNAS_LOTE]],
            column_names=_COLUMNAS_LOTE,
        )
        log.warning("lote %s: raíz de Merkle repuesta (faltaba tras un reproceso)", lote)
        repuestas += 1
    return repuestas


def _resumen_completo(
    client: CHClient,
    lote: str,
    ya: dict[str, str],
    events: list[Event],
    procedencias: list[Procedencia],
    ids: list[uuid.UUID],
) -> dict[str, object] | None:
    """La fila de `evidence_batches` de `lote`, o `None` si faltan hojas.

    Primero prueba con los eventos en memoria y, si no alcanzan, con las hojas de ClickHouse.
    """
    propios = [i for i, eid in enumerate(ids) if ya.get(str(eid)) == lote]
    candidato = resumen_de_lote([procedencias[i] for i in propios])
    if candidato["batch_id"] == lote:
        return candidato
    tiempos = [utc_aware(events[i].event_time) for i in propios]
    filas = client.query(
        _HOJAS_SQL,
        parameters={
            "lote": lote,
            "desde": _ch_instante(min(tiempos) - _MARGEN_DE_HOJAS),
            "hasta": _ch_instante(max(tiempos) + _MARGEN_DE_HOJAS),
        },
    ).result_rows
    if not filas:
        return None
    candidato = resumen_de_lote([Procedencia(stream_id=s, huella=h) for s, h in filas])
    return candidato if candidato["batch_id"] == lote else None


def write_events(
    client: CHClient,
    events: list[Event],
    hashes: list[str],
    procedencias: list[Procedencia] | None = None,
) -> int:
    """Inserta un lote en `siem.events` y, si trae procedencia, la raíz de Merkle del lote.

    Con procedencia es idempotente: pregunta qué eventos ya están y escribe sólo los que faltan,
    como un lote propio. Pregunta siempre, no sólo en los reintentos, porque tras una caída del
    host Redis puede volver a entregar como nuevo un mensaje ya escrito. Sin procedencia (carga
    directa de dataset) no pregunta: sus `event_id` son aleatorios.

    Args:
        hashes: el hash de la plantilla de cada evento; la plantilla vive en `siem.log_keys`.
        procedencias: la de cada evento, en el mismo orden, o `None`.

    Returns:
        Cuántos eventos escribió.
    """
    if not events:
        return 0
    if procedencias is not None and len(procedencias) != len(events):
        raise ValueError("cada evento necesita su procedencia (o ninguno la lleva)")
    ids = [event_id_de(procedencias[i] if procedencias else None) for i in range(len(events))]
    if procedencias:
        ya = eventos_ya_escritos(client, events, ids)
        if ya:
            reponer_raices(client, ya, events, procedencias, ids)
            nuevos = [i for i, eid in enumerate(ids) if str(eid) not in ya]
            log.info("reproceso: %d de %d evento(s) ya estaban escritos", len(ya), len(ids))
            if not nuevos:
                return 0
            events = [events[i] for i in nuevos]
            hashes = [hashes[i] for i in nuevos]
            procedencias = [procedencias[i] for i in nuevos]
            ids = [ids[i] for i in nuevos]
    lote = resumen_de_lote(procedencias) if procedencias else None
    columnas = _EVENTS_COLUMNS + (
        [*_COLUMNAS_PROCEDENCIA, "batch_id"] if procedencias is not None else []
    )
    rows = []
    for i, (ev, h) in enumerate(zip(events, hashes, strict=True)):
        procedencia = procedencias[i] if procedencias is not None else None
        rows.append(
            [
                ids[i],
                utc_aware(ev.event_time),
                ev.host,
                ev.user,
                ev.src_ip,
                ev.dst_ip,
                ev.src_port,
                ev.dst_port,
                ev.proto,
                ev.event_type,
                ev.raw_message,
                h,
                ev.in_bytes,
                ev.out_bytes,
                ev.label,
                ev.attack,
                ev.dataset,
                ev.pillar,
                ev.action,
                ev.outcome,
            ]
        )
        if procedencia is not None:
            rows[-1].extend(
                [
                    utc_aware(procedencia.recibido) if procedencia.recibido else None,
                    procedencia.agente,
                    procedencia.stream_id,
                    procedencia.huella,
                    procedencia.sobre.decode("utf-8") if procedencia.sobre else "",
                    lote["batch_id"] if lote else "",
                ]
            )
    client.insert("siem.events", rows, column_names=columnas)
    if lote is not None:
        client.insert(
            "siem.evidence_batches",
            [[lote[c] for c in _COLUMNAS_LOTE]],
            column_names=_COLUMNAS_LOTE,
        )
    return len(rows)


def upsert_templates(client: CHClient, template_of_hash: dict[str, str]) -> int:
    """Inserta las plantillas `{sha1: plantilla}` en `siem.log_keys`.

    `ReplacingMergeTree` colapsa las reinserciones del mismo hash.
    """
    if not template_of_hash:
        return 0
    rows = [[h, tpl] for h, tpl in template_of_hash.items()]
    client.insert(
        "siem.log_keys",
        rows,
        column_names=["log_key_hash", "template"],
    )
    return len(rows)


# --- Neo4j — capa de actividad ---

# `last_seen` va también en el nodo: la arista vence por TTL, y con ese dato la poda decide
# si el nodo se queda (`services.maintenance.retention`).
#
# Cypher no parametriza etiquetas ni tipos de relación, así que se interpolan. Por seguridad
# pasan antes por `assert_label` y `assert_relationship`, que sólo aceptan los declarados en
# `services.common.graph`.
_ACTIVITY_TEMPLATE = """
UNWIND $edges AS e
MERGE (s:{src_anchor} {{id: e.src}})
  ON CREATE SET s.first_seen = datetime(), s.last_seen = datetime()
  ON MATCH  SET s.last_seen = datetime(){set_src}
MERGE (d:{dst_anchor} {{id: e.dst}})
  ON CREATE SET d.first_seen = datetime(), d.last_seen = datetime()
  ON MATCH  SET d.last_seen = datetime(){set_dst}
MERGE (s)-[r:{rel} {{proto: e.proto}}]->(d)
  ON CREATE SET r.count = e.count, r.bytes = e.bytes,
                r.first_seen = datetime(), r.last_seen = datetime(),
                r.ports = CASE WHEN size(coalesce(e.ports, [])) = 0 THEN null
                               ELSE e.ports END
  ON MATCH  SET r.count = r.count + e.count, r.bytes = r.bytes + e.bytes,
                r.last_seen = datetime(),
                r.ports = CASE WHEN size(coalesce(e.ports, [])) = 0 THEN r.ports ELSE
                    reduce(acc = coalesce(r.ports, []), p IN e.ports |
                           CASE WHEN p IN acc OR size(acc) >= {max_ports} THEN acc
                                ELSE acc + p END) END
"""

#: Tope de puertos destino distintos por arista, para que un barrido no la haga crecer. Los lee
#: `loader.fetch_activity`, y `mitre.map_mitre` los usa para elegir la técnica.
MAX_PORTS_POR_ARISTA = 8


@lru_cache(maxsize=64)
def activity_cypher(rel: str, src_tipo: str, dst_tipo: str) -> str:
    """Consulta de `MERGE` para una clase de arista y un par de tipos de extremo.

    Las etiquetas nuevas se agregan con un `SET` después del `MERGE`: dentro del patrón, dejaría
    de coincidir con los nodos que sólo tienen la etiqueta de ancla y los duplicaría.
    """

    def _set(var: str, tipo: str) -> str:
        sufijo = label_set_suffix(tipo)
        return ("\nSET " + var + sufijo) if sufijo else ""

    return _ACTIVITY_TEMPLATE.format(
        rel=assert_relationship(rel),
        src_anchor=assert_label(anchor_label(src_tipo)),
        dst_anchor=assert_label(anchor_label(dst_tipo)),
        set_src=_set("s", src_tipo),
        set_dst=_set("d", dst_tipo),
        max_ports=MAX_PORTS_POR_ARISTA,
    )


def merge_activity(driver: Driver, events: list[Event]) -> int:
    """MERGE de las aristas de actividad del lote, tipadas por pilar (ADR-11).

    Agrega en memoria por par y emite una consulta por clase de arista, todas en una transacción:
    un lote que falla a mitad no deja contadores sumados. `execute_write` reintenta los errores
    transitorios de Neo4j.

    Returns:
        Cuántas aristas distintas escribió.
    """
    # (rel, tipo de origen, tipo de destino) → {(src, dst, proto): contadores}
    agg: dict[tuple[str, str, str], dict[tuple[str, str, str], dict]] = {}
    for ev in events:
        src, dst = event_endpoints(ev)
        if not src or not dst:
            continue
        clase = (relationship_type(ev), ev.src_entity.type, ev.dst_entity.type)
        par = (src, dst, ev.proto or "")
        acc = agg.setdefault(clase, {}).setdefault(
            par, {"count": 0, "bytes": 0, "ports": []}
        )
        acc["count"] += 1
        acc["bytes"] += ev.in_bytes + ev.out_bytes
        if (ev.dst_port and ev.dst_port not in acc["ports"]
                and len(acc["ports"]) < MAX_PORTS_POR_ARISTA):
            acc["ports"].append(ev.dst_port)

    if not agg:
        return 0

    # En orden, para que dos workers que tocan los mismos nodos tomen los candados igual y
    # sea improbable un deadlock.
    consultas = [
        (
            activity_cypher(rel, src_tipo, dst_tipo),
            [
                {
                    "src": s, "dst": d, "proto": p, "count": v["count"],
                    "bytes": v["bytes"], "ports": sorted(v["ports"]),
                }
                for (s, d, p), v in sorted(pares.items())
            ],
        )
        for (rel, src_tipo, dst_tipo), pares in sorted(agg.items())
    ]

    def _escribir(tx: ManagedTransaction) -> None:
        for cypher, edges in consultas:
            tx.run(cypher, edges=edges).consume()

    with driver.session() as session:
        session.execute_write(_escribir)
    return sum(len(edges) for _, edges in consultas)


# --- Cuarentena durable ---
_COLUMNAS_DESCARTE = [
    "stream_id",
    "etapa",
    "motivo",
    "intentos",
    "worker",
    "agent_id",
    "content_sha256",
    "envelope",
]


def archivar_descartes(client: CHClient, descartes: list[Descarte], worker: str) -> int:
    """Copia cada mensaje en cuarentena a `siem.ingest_descartes`.

    `ingest:descartes` tiene tope; ésta es la copia que perdura. El sobre va en bytes porque uno
    ilegible puede no ser UTF-8 y hay que conservarlo intacto.
    """
    if not descartes:
        return 0
    filas = []
    for d in descartes:
        crudo = d.campos.get(CAMPO_SOBRE) or d.campos.get(FIELD) or b""
        huella = d.campos.get(CAMPO_HUELLA) or b""
        filas.append(
            [
                d.stream_id,
                d.etapa,
                d.motivo,
                d.intentos,
                worker,
                d.agente,
                huella.decode("ascii", "replace") if isinstance(huella, bytes) else str(huella),
                crudo if isinstance(crudo, bytes) else str(crudo).encode("utf-8"),
            ]
        )
    client.insert("siem.ingest_descartes", filas, column_names=_COLUMNAS_DESCARTE)
    return len(filas)
