"""Qué fallas se arreglan esperando y cuánto esperar (ADR-32).

Una base caída, lenta o reiniciándose es una falla transitoria: se reintenta lo mismo. El
resto es del dato (un evento que una base rechaza, un NaN en una explicación) y hay que
apartarlo para que no frene a los demás. Se decide por el tipo de la excepción, nunca por
su mensaje. Los drivers se importan sólo si están instalados.
"""

from __future__ import annotations

import random
from collections.abc import Callable
from functools import cache


@cache
def _tipos_transitorios() -> tuple[type[BaseException], ...]:
    """Lo que lanza cada driver cuando la base no está, no responde o se reinicia.

    `OSError` cubre errores de conexión, de plazo y de resolución de nombres, y también un
    disco lleno, que tampoco es culpa del mensaje.
    """
    tipos: list[type[BaseException]] = [OSError]
    try:
        import redis

        tipos += [
            redis.exceptions.ConnectionError,
            redis.exceptions.TimeoutError,
            redis.exceptions.BusyLoadingError,
        ]
    except ImportError:  # pragma: no cover - el servicio no usa Redis
        pass
    try:
        from neo4j import exceptions as neo4j_exc

        # `IncompleteCommit` (commit ambiguo) hereda de `ServiceUnavailable`: al
        # reintentarlo, un contador de Neo4j puede sumar dos veces.
        tipos += [neo4j_exc.ServiceUnavailable, neo4j_exc.SessionExpired, neo4j_exc.TransientError]
    except ImportError:  # pragma: no cover
        pass
    try:
        # Falla de conexión. Un error del servidor (tipo, columna, permiso) es
        # `DatabaseError` y no entra acá.
        from clickhouse_connect.driver.exceptions import OperationalError

        tipos.append(OperationalError)
    except ImportError:  # pragma: no cover
        pass
    try:
        import asyncpg

        tipos += [
            asyncpg.exceptions.ConnectionDoesNotExistError,
            asyncpg.exceptions.PostgresConnectionError,
            asyncpg.exceptions.CannotConnectNowError,
            asyncpg.exceptions.AdminShutdownError,
            asyncpg.exceptions.TooManyConnectionsError,
        ]
    except ImportError:  # pragma: no cover
        pass
    return tuple(tipos)


def es_transitoria(exc: BaseException) -> bool:
    """¿La falla es de una base (se arregla esperando) y no del dato?"""
    return isinstance(exc, _tipos_transitorios())


def espera_de_reintento(
    intento: int,
    *,
    base: float = 1.0,
    tope: float = 60.0,
    jitter: float = 0.2,
    azar: Callable[[], float] = random.random,
) -> float:
    """Segundos antes del reintento número `intento` (desde 1): 1, 2, 4… hasta `tope`.

    `jitter` (0,2 = ±20 %) evita que varios procesos vuelvan a golpear la base a la vez.
    """
    bruto = min(tope, base * 2 ** min(max(intento - 1, 0), 30))
    return bruto * (1 + jitter * (2 * azar() - 1))
