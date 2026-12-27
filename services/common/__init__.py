"""Librería compartida por todos los servicios de METRIAGE.

Reúne configuración, esquemas, vocabulario del grafo, clientes de las bases, cola de
ingesta y cadena de custodia. No depende de FastAPI ni de torch.
"""

from services.common.config import settings

__all__ = ["settings"]
