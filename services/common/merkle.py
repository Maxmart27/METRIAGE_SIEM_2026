"""Árbol de Merkle de RFC 6962 §2.1, para la cadena de custodia (ADR-26).

Cada lote de `siem.events` se resume en una raíz sobre las huellas de sus sobres
(`content_sha256`), en orden de cola; se guarda en `siem.evidence_batches` y la firma el
sellador. Alterar, quitar o agregar un evento cambia la raíz, y un evento se prueba con
log₂ n hashes, sin mostrar los demás.

Los prefijos `0x00` (hoja) y `0x01` (nodo) impiden que una hoja pase por nodo interno. Con
hojas impares no se duplica ninguna: se parte en la mayor potencia de dos menor que n.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

PREFIJO_HOJA = b"\x00"
PREFIJO_NODO = b"\x01"

#: Raíz de un árbol sin hojas (RFC 6962: el hash de la cadena vacía).
RAIZ_VACIA = hashlib.sha256(b"").digest()


def hash_hoja(datos: bytes) -> bytes:
    return hashlib.sha256(PREFIJO_HOJA + datos).digest()


def hash_nodo(izquierdo: bytes, derecho: bytes) -> bytes:
    return hashlib.sha256(PREFIJO_NODO + izquierdo + derecho).digest()


def _corte(n: int) -> int:
    """La mayor potencia de dos estrictamente menor que `n` (n ≥ 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def raiz(hojas: Sequence[bytes]) -> bytes:
    """MTH(D[n]) de RFC 6962 §2.1. `hojas` son los datos, no sus hashes."""
    n = len(hojas)
    if n == 0:
        return RAIZ_VACIA
    if n == 1:
        return hash_hoja(hojas[0])
    k = _corte(n)
    return hash_nodo(raiz(hojas[:k]), raiz(hojas[k:]))


def prueba(hojas: Sequence[bytes], indice: int) -> list[bytes]:
    """Camino de auditoría PATH(m, D[n]) de RFC 6962 §2.1.1, de la hoja a la raíz."""
    n = len(hojas)
    if not 0 <= indice < n:
        raise IndexError(f"hoja {indice} fuera de un árbol de {n}")
    if n == 1:
        return []
    k = _corte(n)
    if indice < k:
        return prueba(hojas[:k], indice) + [raiz(hojas[k:])]
    return prueba(hojas[k:], indice - k) + [raiz(hojas[:k])]


def verificar(datos: bytes, indice: int, tamano: int, camino: Sequence[bytes], esperada: bytes) -> bool:
    """¿`datos` es la hoja `indice` de un árbol de `tamano` hojas con raíz `esperada`?

    Algoritmo de RFC 9162 §2.1.3.2.
    """
    if not 0 <= indice < tamano:
        return False
    fn, sn = indice, tamano - 1
    r = hash_hoja(datos)
    for p in camino:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = hash_nodo(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = hash_nodo(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == esperada
