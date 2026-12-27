"""Router de búsqueda de logs: la telemetría cruda de ClickHouse (`siem.events`).

- Todo valor del usuario viaja como parámetro del servidor (`{nombre:Tipo}`), nunca
  interpolado en el SQL.
- `label` y `attack` no se devuelven: son la verdad de terreno de los datasets.
- El total sale de sumar el histograma, así que hay una sola pasada de conteo.

RBAC: `logs:search`. Un usuario con alcance (ADR-27) busca sólo desde los activos de sus
alertas y dentro de la ventana de esas alertas.
"""

from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from services.common.logging import get_logger
from services.soc_api import alcance
from services.soc_api.deps import get_clickhouse, get_pg
from services.soc_api.privacy import (
    Masker,
    auditar_lectura,
    efectivo,
    registrar_alias,
    resolver,
)
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

log = get_logger("soc-api.logs")

router = APIRouter(prefix="/logs", tags=["logs"])

Pillar = Literal["identity", "host", "network", "appdb"]
Outcome = Literal["success", "failure", "unknown"]
#: `live` = telemetría en vivo y demo (`dataset = ''`); `corpus` = datasets cargados.
Origin = Literal["live", "corpus"]

#: Rango por defecto si el cliente no manda `start`/`end`.
DEFAULT_SPAN = timedelta(hours=24)
#: Activos por búsqueda: cada uno es una condición sobre `src_ip`/`dst_ip`.
MAX_NODES = 20
MAX_LIMIT = 500
#: Tope de paginación: el costo de OFFSET crece con la profundidad.
MAX_OFFSET = 10_000
#: Tope de ejecución de cada consulta en ClickHouse, en segundos.
QUERY_TIMEOUT_S = 30
#: Intervalos posibles del histograma, en segundos. Se elige el menor que deje a lo sumo
#: `TARGET_BUCKETS` barras.
BUCKET_STEPS = (1, 5, 10, 30, 60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86_400)
TARGET_BUCKETS = 60


#: Columnas en las que busca el texto libre.
COLUMNAS_DE_BUSQUEDA = ("raw_message", "host", "`user`", "src_ip", "dst_ip", "event_type", "action")
#: Las que no son identidades, únicas para quien ve datos enmascarados: buscar «jperez» en
#: `user` o en la línea cruda y tener resultados delataría la identidad (ADR-25).
COLUMNAS_SIN_IDENTIDAD = ("event_type", "action")


@dataclass(frozen=True)
class LogFilters:
    start: datetime
    end: datetime
    q: str | None = None
    nodes: tuple[str, ...] = ()
    pillar: str | None = None
    outcome: str | None = None
    origin: str | None = None
    #: dónde busca `q`; `None` = en `COLUMNAS_DE_BUSQUEDA`
    q_columnas: tuple[str, ...] | None = None


def _utc(value: datetime) -> datetime:
    """Un `datetime` sin zona se toma como UTC."""
    if value.tzinfo is None or value.utcoffset() is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _ch_time(value: datetime) -> str:
    """Instante UTC en el formato que parsea `toDateTime64(…, 3, 'UTC')`."""
    return _utc(value).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _iso(value: datetime | None) -> str | None:
    return _utc(value).isoformat() if value is not None else None


def bucket_step(span_seconds: float) -> int:
    """El menor de `BUCKET_STEPS` que no supera `TARGET_BUCKETS` barras, o el último si no hay."""
    for step in BUCKET_STEPS:
        if span_seconds / step <= TARGET_BUCKETS:
            return step
    return BUCKET_STEPS[-1]


def build_where(f: LogFilters) -> tuple[str, dict]:
    """`WHERE` y parámetros de servidor para los filtros.

    El rango es cerrado en los dos extremos, como la ventana de una alerta.
    """
    clauses = [
        "event_time >= toDateTime64({start:String}, 3, 'UTC')",
        "event_time <= toDateTime64({end:String}, 3, 'UTC')",
    ]
    params: dict = {"start": _ch_time(f.start), "end": _ch_time(f.end)}

    if f.nodes:
        # Una igualdad por activo, y no `has(array, col)`, para que el índice bloom_filter
        # de `src_ip`/`dst_ip` pueda saltear gránulos.
        por_activo = []
        for i, node in enumerate(f.nodes):
            params[f"n{i}"] = node
            por_activo.append(f"src_ip = {{n{i}:String}} OR dst_ip = {{n{i}:String}}")
        clauses.append("(" + " OR ".join(por_activo) + ")")

    if f.q:
        params["q"] = f.q
        columnas = f.q_columnas or COLUMNAS_DE_BUSQUEDA
        clauses.append(
            "("
            + " OR ".join(f"positionCaseInsensitiveUTF8({c}, {{q:String}}) > 0" for c in columnas)
            + ")"
        )

    if f.pillar:
        params["pillar"] = f.pillar
        clauses.append("pillar = {pillar:String}")
    if f.outcome:
        params["outcome"] = f.outcome
        clauses.append("outcome = {outcome:String}")
    if f.origin == "live":
        clauses.append("dataset = ''")
    elif f.origin == "corpus":
        clauses.append("dataset != ''")

    return "WHERE " + "\n  AND ".join(clauses), params


_COLUMNS = """
    toString(event_id) AS event_id, event_time, ingest_time, host, `user`,
    src_ip, src_port, dst_ip, dst_port, proto, event_type, action, outcome,
    pillar, dataset, in_bytes, out_bytes, raw_message,
    toString(log_key_hash) AS log_key_hash
"""


def _run_search(client, f: LogFilters, limit: int, offset: int) -> dict:
    """Histograma, página de eventos y plantillas, en serie.

    El cliente es síncrono: se llama con `asyncio.to_thread`.
    """
    where, params = build_where(f)
    settings = {"max_execution_time": QUERY_TIMEOUT_S}

    # Histograma y total
    start_s = int(f.start.timestamp())
    step = bucket_step((f.end - f.start).total_seconds())
    t0 = start_s - start_s % step  # alineado a un múltiplo del intervalo
    hist = client.query(
        f"""
        SELECT intDiv(toInt64(toUInt32(event_time)) - {{t0:Int64}}, {{step:UInt32}}) AS b,
               count() AS n
        FROM siem.events
        {where}
        GROUP BY b ORDER BY b
        """,
        parameters={**params, "t0": t0, "step": step},
        settings=settings,
    )
    counts = {int(b): int(n) for b, n in hist.result_rows}
    n_buckets = int((f.end.timestamp() - t0) // step) + 1
    buckets = [
        {
            "t": datetime.fromtimestamp(t0 + i * step, tz=UTC).isoformat(),
            "count": counts.get(i, 0),
        }
        for i in range(n_buckets)
    ]
    total = sum(counts.values())

    # Página de eventos
    items: list[dict] = []
    if total and offset < total:
        res = client.query(
            f"""
            SELECT {_COLUMNS}
            FROM siem.events
            {where}
            ORDER BY event_time DESC, event_id
            LIMIT {{limit:UInt32}} OFFSET {{offset:UInt32}}
            """,
            parameters={**params, "limit": limit, "offset": offset},
            settings=settings,
        )
        items = [dict(zip(res.column_names, row, strict=True)) for row in res.result_rows]

    # Plantilla Drain3 de cada log key. Un FixedString sin valor son bytes nulos: no hay key.
    for it in items:
        it["log_key_hash"] = it["log_key_hash"].strip("\x00") or None
    templates: dict[str, str] = {}
    hashes = sorted({it["log_key_hash"] for it in items if it["log_key_hash"]})
    if hashes:
        res = client.query(
            """
            SELECT toString(log_key_hash) AS h, any(template) AS template
            FROM siem.log_keys
            WHERE has({hashes:Array(String)}, toString(log_key_hash))
            GROUP BY h
            """,
            parameters={"hashes": hashes},
            settings=settings,
        )
        templates = {h: t for h, t in res.result_rows}

    for it in items:
        it["event_time"] = _iso(it["event_time"])
        it["ingest_time"] = _iso(it["ingest_time"])
        it["template"] = templates.get(it["log_key_hash"] or "")

    return {
        "total": total,
        "items": items,
        "histogram": {"step_seconds": step, "buckets": buckets},
    }


def enmascarar_evento(it: dict, masker: Masker) -> None:
    """Enmascara una fila de la búsqueda según el rol, en el lugar.

    Las identidades se toman de la fila antes de reemplazarlas: son las que citan su línea
    cruda y su plantilla.
    """
    conocidas = masker.conocidas_de_evento(it)
    it["raw_message"] = masker.linea_cruda(it.get("raw_message"), it.get("template"), conocidas)
    it["template"] = masker.texto(it.get("template"), conocidas)
    it["src_ip"] = masker.entidad(it.get("src_ip"))
    it["dst_ip"] = masker.entidad(it.get("dst_ip"))
    it["host"] = masker.valor(it.get("host"), "host")
    it["user"] = masker.valor(it.get("user"), "usuario")


async def _rango_en_alcance(
    conn: asyncpg.Connection,
    user: CurrentUser,
    nodes: tuple[str, ...],
    start_dt: datetime,
    end_dt: datetime,
    *,
    pedido: bool,
) -> tuple[datetime, datetime]:
    """El rango que puede buscar un usuario con alcance (ADR-27).

    Es la intersección del pedido con la ventana de sus alertas; sin rango pedido, la ventana
    entera. Sin activo responde 422 y con un activo ajeno, 404.
    """
    if not nodes:
        raise HTTPException(
            status_code=422,
            detail="una cuenta con alcance busca desde los activos de sus alertas: "
            "indicá al menos uno",
        )
    ventana = await alcance.ventana_de_nodos(conn, user, nodes)
    if ventana is None:
        raise HTTPException(status_code=404, detail="activo no encontrado")
    if not pedido:
        return ventana
    desde, hasta = max(start_dt, ventana[0]), min(end_dt, ventana[1])
    if desde >= hasta:
        raise HTTPException(
            status_code=422,
            detail="el rango queda fuera de la ventana de tus alertas "
            f"({ventana[0].isoformat()} a {ventana[1].isoformat()})",
        )
    return desde, hasta


@router.get("/search")
async def search_logs(
    start: datetime | None = Query(default=None, description="inicio del rango (ISO 8601; sin zona = UTC)"),
    end: datetime | None = Query(default=None, description="fin del rango (ISO 8601; sin zona = UTC)"),
    q: str | None = Query(
        default=None, max_length=200,
        description="texto libre: mensaje crudo, host, usuario, origen, destino, tipo, acción",
    ),
    node: list[str] = Query(
        default=[], description="activo exacto (id del nodo); matchea como origen o destino",
    ),
    pillar: Pillar | None = Query(default=None),
    outcome: Outcome | None = Query(default=None),
    origin: Origin | None = Query(default=None, description="live = en vivo · corpus = datasets"),
    limit: int = Query(default=100, ge=1, le=MAX_LIMIT),
    offset: int = Query(default=0, ge=0, le=MAX_OFFSET),
    clickhouse=Depends(get_clickhouse),
    _u: CurrentUser = Depends(require_permission("logs:search")),
    conn: asyncpg.Connection = Depends(get_pg),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Busca eventos en `siem.events`, del más reciente al más viejo.

    Sin `start` ni `end` busca en las últimas 24 h. Devuelve `total`, la página pedida y el
    histograma del rango. La búsqueda queda en `audit_log`.

    Con datos enmascarados, `node` acepta seudónimos, el texto libre busca sólo en tipo y acción
    del evento, y la línea cruda sale según el rol. Con alcance, `node` es obligatorio y el rango
    se recorta a la ventana de sus alertas.
    """
    masker = efectivo(masker)
    if clickhouse is None:
        raise HTTPException(
            status_code=503,
            detail="ClickHouse no está disponible: la búsqueda de logs necesita el disco forense",
        )

    end_dt = _utc(end) if end else datetime.now(UTC)
    start_dt = _utc(start) if start else end_dt - DEFAULT_SPAN
    if start_dt >= end_dt:
        raise HTTPException(status_code=422, detail="el inicio del rango tiene que ser anterior al fin")

    nodes = tuple(dict.fromkeys(n.strip() for n in node if n.strip()))
    if len(nodes) > MAX_NODES:
        raise HTTPException(status_code=422, detail=f"a lo sumo {MAX_NODES} activos por búsqueda")
    if not masker.ve_todo:
        nodes = tuple([await resolver(conn, n) for n in nodes])
    if alcance.restringido(_u):
        start_dt, end_dt = await _rango_en_alcance(
            conn, _u, nodes, start_dt, end_dt, pedido=start is not None or end is not None
        )

    filters = LogFilters(
        start=start_dt,
        end=end_dt,
        q=(q or "").strip() or None,
        nodes=nodes,
        pillar=pillar,
        outcome=outcome,
        origin=origin,
        q_columnas=None if masker.ve_todo else COLUMNAS_SIN_IDENTIDAD,
    )
    try:
        result = await asyncio.to_thread(_run_search, clickhouse, filters, limit, offset)
    except Exception as exc:  # noqa: BLE001
        texto = str(exc)
        if "TIMEOUT_EXCEEDED" in texto or "Timeout exceeded" in texto:
            raise HTTPException(
                status_code=504,
                detail=f"la búsqueda superó {QUERY_TIMEOUT_S} s: acotá el rango horario o el texto",
            ) from exc
        log.warning("búsqueda de logs fallida: %s", exc)
        raise HTTPException(status_code=502, detail="ClickHouse no pudo resolver la búsqueda") from exc

    if not masker.ve_todo:
        for it in result["items"]:
            enmascarar_evento(it, masker)
        await registrar_alias(conn, masker)
    await auditar_lectura(
        conn,
        _u,
        "logs.searched",
        hashlib.sha256(repr((start_dt, end_dt, q, nodes, pillar, outcome, origin)).encode())
        .hexdigest()[:16],
        {"q": q, "nodes": list(nodes), "pillar": pillar, "outcome": outcome,
         "start": start_dt.isoformat(), "end": end_dt.isoformat(), "total": result["total"]},
    )
    return {
        "start": start_dt.isoformat(),
        "end": end_dt.isoformat(),
        "limit": limit,
        "offset": offset,
        "count": len(result["items"]),
        **result,
    }
