"""Clase de un host o una IP: qué ícono dibuja su nodo en el grafo del SOC.

Es un dato de presentación de la ficha: no entra al scoring, al XAI ni a la adyacencia
del STGCN. La clase **elegida** la fija un analista de una lista cerrada; la
**sugerida** se deduce del rol, se dibuja tenue y nunca se guarda sola. Se resuelve en
el servidor para que la ficha y el subgrafo partan del mismo rol (`rol_efectivo`).
"""

from __future__ import annotations

import re
import unicodedata
from typing import Literal, get_args

ClaseActivo = Literal["workstation", "servidor", "basedatos", "red", "otro"]

#: Lista cerrada, en el orden en que la ofrece la ficha. Coincide con el CHECK de la
#: migración 0027 y con el tipo del frontend (`tests/test_clase_activo.py`).
CLASES: tuple[str, ...] = get_args(ClaseActivo)

#: Tipos de nodo que tienen clase. El resto se dibuja por su tipo.
TIPOS_CON_CLASE: frozenset[str] = frozenset({"ip", "host"})

# Palabras clave del rol, sin tildes ni mayúsculas. Gana la primera regla que coincide y
# el orden importa: «servidor de base de datos» es una base de datos y «Terminal Server»
# es un servidor.
_REGLAS: tuple[tuple[ClaseActivo, re.Pattern[str]], ...] = (
    (
        "basedatos",
        re.compile(
            r"bases? de datos|database|\bdb\b|\bbd\b|\bsql\b"
            r"|oracle|postgres|mysql|mongo|warehouse"
        ),
    ),
    (
        "servidor",
        re.compile(
            r"server|servidor|controller|controlador|\bdc\b|\berp\b|\bdns\b|\bdhcp\b"
            r"|hipervisor|hypervisor"
        ),
    ),
    (
        "red",
        re.compile(
            r"router|enrutador|\bswitch|conmutador|firewall|cortafuegos"
            r"|access point|punto de acceso"
        ),
    ),
    (
        "workstation",
        # `\b` evita coincidir con «estacionamiento» o «compuesto».
        re.compile(
            r"workstation|\bestacion(es)?\b|\bpuestos?\b|laptop|notebook|desktop"
            r"|escritorio|\bpc\b|terminal"
        ),
    ),
)


def _plano(texto: str) -> str:
    """Sin tildes ni mayúsculas: «Estación» y «estacion» son lo mismo."""
    descompuesto = unicodedata.normalize("NFKD", texto)
    return "".join(c for c in descompuesto if not unicodedata.combining(c)).lower()


def sugerir_clase(rol: object) -> ClaseActivo | None:
    """La clase que sugiere un rol, o `None` si ninguna palabra clave coincide."""
    if not isinstance(rol, str) or not rol.strip():
        return None
    texto = _plano(rol)
    for clase, patron in _REGLAS:
        if patron.search(texto):
            return clase
    return None


def rol_efectivo(ad_role: str | None, role: str | None, rol_grafo: str | None) -> str | None:
    """El rol que se muestra: el del directorio; si falta, el del analista; si no, el del grafo.

    La justificación NLG usa la misma precedencia (`xai_nlg.run._ficha_del_activo`).
    """
    return ad_role or role or rol_grafo
