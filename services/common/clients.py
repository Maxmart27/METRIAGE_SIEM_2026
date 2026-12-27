"""Constructores de clientes de las cuatro bases.

Los drivers se importan dentro de cada función: un servicio que usa una sola base no
carga los demás.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, TypeVar

from services.common.config import settings
from services.common.logging import get_logger

log = get_logger("clients")

T = TypeVar("T")

if TYPE_CHECKING:  # pragma: no cover - solo para type checkers
    import asyncpg
    import redis
    import redis.asyncio as aioredis
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver


# ClickHouse (síncrono)
def get_clickhouse_client() -> CHClient:
    """Cliente con la cuenta de privilegio mínimo del servicio, o la dueña si no hay."""
    import clickhouse_connect

    usuario, clave = settings.clickhouse_cuenta()
    return clickhouse_connect.get_client(
        host=settings.clickhouse_host,
        port=settings.clickhouse_port,
        username=usuario,
        password=clave,
        database=settings.clickhouse_db,
    )


# Neo4j (driver síncrono)
def get_neo4j_driver() -> Driver:
    from neo4j import GraphDatabase

    return GraphDatabase.driver(
        settings.neo4j_uri,
        auth=(settings.neo4j_user, settings.neo4j_password),
    )


# Redis
def get_redis() -> redis.Redis:
    import redis as _redis

    # `socket_timeout` tiene que superar el BLOCK de 5 s de XREADGROUP: si empatan, la
    # lectura bloqueante aborta. Es finito para detectar conexiones muertas.
    return _redis.Redis.from_url(
        settings.redis_url,
        decode_responses=False,
        socket_timeout=30,
        socket_connect_timeout=5,
    )


def get_async_redis() -> aioredis.Redis:
    import redis.asyncio as _aioredis

    # Con plazos, un Redis colgado hace que el gateway responda 503 en vez de esperar
    # para siempre. Este cliente no hace lecturas bloqueantes.
    return _aioredis.Redis.from_url(
        settings.redis_url,
        decode_responses=False,
        socket_timeout=10,
        socket_connect_timeout=5,
        health_check_interval=30,
    )


# PostgreSQL (asyncpg)
def nombre_de_aplicacion() -> str:
    """`application_name` de las sesiones: `siem:<servicio>`, según `SIEM_SERVICIO`.

    Queda asentado con cada versión de una decisión (migración 0021): distingue lo que
    escribió un servicio de un cambio hecho desde `psql`.
    """
    return f"siem:{settings.siem_servicio or 'host'}"


async def get_postgres_pool(**kwargs: Any) -> asyncpg.Pool:
    import asyncpg

    server_settings = {"application_name": nombre_de_aplicacion(), **kwargs.pop("server_settings", {})}
    return await asyncpg.create_pool(
        dsn=settings.postgres_dsn, server_settings=server_settings, **kwargs
    )


async def connect_postgres(*, duena: bool = False) -> asyncpg.Connection:
    """Conexión suelta, con el rol `siem_app` si está configurado.

    `duena=True` fuerza la cuenta dueña (migraciones y tests que la necesitan).
    """
    import asyncpg

    return await asyncpg.connect(
        dsn=settings.postgres_owner_dsn if duena else settings.postgres_dsn,
        server_settings={"application_name": nombre_de_aplicacion()},
    )


# Espera de arranque: tras un reinicio del host las bases tardan más que los servicios
# (docs/architecture.md §3). `inference`, `xai-nlg` y `graph-maintenance` no la usan:
# conectan dentro de su bucle y atrapan la excepción en cada pasada.
def wait_until_ready(
    probe: Callable[[], T],
    *,
    name: str,
    timeout_sec: float | None = None,
    interval_sec: float = 3.0,
) -> T:
    """Llama a `probe()` hasta que no lance y devuelve su resultado.

    Agotado `timeout_sec` (por defecto, `settings.startup_wait_sec`) relanza la última
    excepción: el contenedor sale y el daemon lo reinicia.
    """
    limite = time.monotonic() + (settings.startup_wait_sec if timeout_sec is None else timeout_sec)
    while True:
        try:
            return probe()
        except Exception as exc:  # noqa: BLE001 — cualquier fallo de conexión cuenta
            if time.monotonic() + interval_sec > limite:
                log.error("%s no respondió en el plazo de arranque: %s", name, exc)
                raise
            log.warning("%s no responde todavía (%s); reintento en %.0fs", name, exc, interval_sec)
            time.sleep(interval_sec)


async def await_until_ready(
    probe: Callable[[], Awaitable[T]],
    *,
    name: str,
    timeout_sec: float | None = None,
    interval_sec: float = 3.0,
) -> T:
    """Variante async de `wait_until_ready` (la sonda es una corutina)."""
    limite = time.monotonic() + (settings.startup_wait_sec if timeout_sec is None else timeout_sec)
    while True:
        try:
            return await probe()
        except Exception as exc:  # noqa: BLE001
            if time.monotonic() + interval_sec > limite:
                log.error("%s no respondió en el plazo de arranque: %s", name, exc)
                raise
            log.warning("%s no responde todavía (%s); reintento en %.0fs", name, exc, interval_sec)
            await asyncio.sleep(interval_sec)
