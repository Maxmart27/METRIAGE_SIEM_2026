"""Dependencias de FastAPI con las conexiones que el `lifespan` deja en `app.state`."""

from __future__ import annotations

import time
from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Annotated

from fastapi import Query, Request

from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver

log = get_logger("soc-api.deps")

#: Tope, en días, del período de Reportes y del reporte ejecutivo.
MAX_DIAS = 365

#: Cada cuántos segundos se reintenta abrir ClickHouse si no estaba al arrancar.
REINTENTO_CLICKHOUSE_S = 30.0

#: `days` opcional. Con `Annotated`, el valor por defecto es `None` también cuando un
#: test llama al endpoint como función.
Periodo = Annotated[int | None, Query(ge=1, le=MAX_DIAS, description="últimos N días")]


async def get_pg(request: Request) -> AsyncIterator[asyncpg.Connection]:
    """Cede una conexión del pool async de PostgreSQL (RBAC, alertas, auditoría)."""
    pool = request.app.state.pg
    async with pool.acquire() as conn:
        yield conn


def get_neo4j(request: Request) -> Driver:
    """Driver de Neo4j (subgrafos K-hop, inyección de feedback al backbone)."""
    return request.app.state.neo4j


def get_clickhouse(request: Request) -> CHClient | None:
    """Cliente de ClickHouse, o `None` si no está disponible.

    Si no se pudo abrir al arrancar, se reintenta como mucho cada
    `REINTENTO_CLICKHOUSE_S`. El cliente es **síncrono**: desde un `async def` hay que
    usarlo con `asyncio.to_thread`, o bloquea el event loop de toda la API.
    """
    estado = request.app.state
    cliente = getattr(estado, "clickhouse", None)
    if cliente is not None:
        return cliente
    ahora = time.monotonic()
    if ahora < getattr(estado, "clickhouse_reintento", 0.0):
        return None
    estado.clickhouse_reintento = ahora + REINTENTO_CLICKHOUSE_S
    from services.common import clients

    try:
        cliente = clients.get_clickhouse_client()
    except Exception as exc:  # noqa: BLE001 — sigue degradada; se reintenta en el próximo plazo
        log.warning("ClickHouse sigue sin responder (%s); próximo intento en %.0f s",
                    exc, REINTENTO_CLICKHOUSE_S)
        return None
    estado.clickhouse = cliente
    log.info("ClickHouse volvió a estar disponible para la API del SOC")
    return cliente
