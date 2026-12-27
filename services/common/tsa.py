"""Sello de tiempo RFC 3161 de una autoridad interna de la organización (ADR-26).

El sellador le pide un token sobre la huella de cada declaración: un tercero de confianza
dentro de la red da fe de que existía a esa hora. La URL tiene que resolver a direcciones
privadas, de loopback o de enlace local; si no, el sellador no arranca.

El pedido se codifica en DER acá, sin dependencias. De la respuesta sólo se comprueba que
fue concedida y que trae la huella y el nonce del pedido; la firma y el certificado de la
TSA los valida el perito con `openssl ts -verify` (ver el LEEME.txt del paquete pericial).
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import urllib.request
from collections.abc import Callable
from urllib.parse import urlsplit

#: AlgorithmIdentifier de SHA-256: OID 2.16.840.1.101.3.4.2.1 con parámetros NULL.
_ALG_SHA256 = bytes.fromhex("300d06096086480165030402010500")

#: PKIStatus que valen: granted (0) y grantedWithMods (1).
CONCEDIDO = (0, 1)


def _largo(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    cuerpo = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(cuerpo)]) + cuerpo


def _tlv(etiqueta: int, valor: bytes) -> bytes:
    return bytes([etiqueta]) + _largo(len(valor)) + valor


def entero(n: int) -> bytes:
    """INTEGER DER de un no negativo, en su forma mínima."""
    return _tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big"))


def pedido(digest: bytes, nonce: int) -> bytes:
    """`TimeStampReq` v1 sobre un SHA-256, con nonce y pidiendo el certificado."""
    if len(digest) != 32:
        raise ValueError("el pedido es sobre un SHA-256 (32 bytes)")
    imprint = _tlv(0x30, _ALG_SHA256 + _tlv(0x04, digest))
    return _tlv(0x30, entero(1) + imprint + entero(nonce) + b"\x01\x01\xff")


def _leer(der: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """Un TLV desde `pos`: (etiqueta, valor, posición siguiente)."""
    etiqueta, largo = der[pos], der[pos + 1]
    pos += 2
    if largo & 0x80:
        n = largo & 0x7F
        largo = int.from_bytes(der[pos : pos + n], "big")
        pos += n
    if pos + largo > len(der):
        raise ValueError("DER truncado")
    return etiqueta, der[pos : pos + largo], pos + largo


def estado(respuesta: bytes) -> int:
    """El `PKIStatus` de un `TimeStampResp` (SEQUENCE { SEQUENCE { INTEGER … } … })."""
    etiqueta, cuerpo, _ = _leer(respuesta)
    if etiqueta != 0x30:
        raise ValueError("la respuesta no es un TimeStampResp")
    etiqueta, info, _ = _leer(cuerpo)
    if etiqueta != 0x30:
        raise ValueError("falta el PKIStatusInfo")
    etiqueta, valor, _ = _leer(info)
    if etiqueta != 0x02:
        raise ValueError("falta el PKIStatus")
    return int.from_bytes(valor, "big", signed=True)


def corresponde(respuesta: bytes, digest: bytes, nonce: int) -> bool:
    """¿La respuesta fue concedida y trae la huella y el nonce de este pedido?"""
    try:
        return estado(respuesta) in CONCEDIDO and digest in respuesta and entero(nonce) in respuesta
    except (ValueError, IndexError):
        return False


Resolver = Callable[[str], list[str]]


def _resolver(host: str) -> list[str]:
    return [info[4][0] for info in socket.getaddrinfo(host, None)]


def es_interna(url: str, resolver: Resolver = _resolver) -> bool:
    """¿La URL apunta adentro de la red? Exige que todas sus direcciones sean internas."""
    host = urlsplit(url).hostname
    if not host or urlsplit(url).scheme not in ("http", "https"):
        return False
    try:
        direcciones = {ipaddress.ip_address(ip.split("%")[0]) for ip in resolver(host)}
    except (OSError, ValueError):
        return False
    return bool(direcciones) and all(
        ip.is_private or ip.is_loopback or ip.is_link_local for ip in direcciones
    )


def sellar(url: str, digest: bytes, *, timeout: float = 10.0) -> bytes:
    """Pide el token a la TSA interna y lo devuelve (DER). Lanza si no sirve."""
    nonce = secrets.randbits(63)
    req = urllib.request.Request(
        url,
        data=pedido(digest, nonce),
        headers={"Content-Type": "application/timestamp-query"},
        method="POST",
    )
    # Sin proxies: un HTTP_PROXY del entorno sacaría el pedido de la red.
    abridor = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with abridor.open(req, timeout=timeout) as resp:
        respuesta = resp.read()
    if not corresponde(respuesta, digest, nonce):
        raise RuntimeError("la TSA no concedió el sello o la respuesta no corresponde al pedido")
    return respuesta
