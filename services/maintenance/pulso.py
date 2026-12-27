"""Latido de los bucles de `graph-maintenance`, uno por archivo.

Los bucles comparten el proceso: con un solo archivo, los sanos taparían al colgado. Cada uno
marca `LATIDO_ARCHIVO-<bucle>` al empezar una pasada y mientras espera la siguiente.
"""

from __future__ import annotations

import asyncio

from services.common.config import settings
from services.common.latido import Latido

#: Cada cuánto se marca el latido durante una espera (segundos).
TRAMO_S = 30.0


def latido_de(bucle: str) -> Latido:
    return Latido(f"{settings.latido_archivo}-{bucle}")


async def dormir(segundos: float, latido: Latido) -> None:
    """Espera `segundos` en tramos, marcando el latido en cada uno."""
    latido.marcar()
    restante = segundos
    while restante > 0:
        tramo = min(TRAMO_S, restante)
        await asyncio.sleep(tramo)
        restante -= tramo
        latido.marcar()
