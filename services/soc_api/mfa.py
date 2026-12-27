"""Segundo factor por código de un solo uso (TOTP, RFC 6238), con la biblioteca estándar.

Es obligatorio para el personal de terceros (ADR-27) y opcional para el resto. Un código
se acepta en el paso actual ±1, pero sólo si es posterior al último aceptado
(`users.mfa_last_step`): uno interceptado no sirve dos veces.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

PERIODO_S = 30
DIGITOS = 6
#: Pasos de tolerancia hacia cada lado, por relojes desfasados hasta 30 s.
VENTANA = 1
EMISOR = "METRIAGE"


def nuevo_secreto() -> str:
    """160 bits al azar en base32 sin relleno, el formato que esperan las apps."""
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii").rstrip("=")


def _clave(secreto: str) -> bytes:
    relleno = "=" * (-len(secreto) % 8)
    return base64.b32decode(secreto.upper() + relleno)


def hotp(secreto: str, contador: int, digitos: int = DIGITOS) -> str:
    """HOTP (RFC 4226): HMAC-SHA1 del contador, truncado dinámico."""
    mac = hmac.new(_clave(secreto), struct.pack(">Q", contador), hashlib.sha1).digest()
    inicio = mac[-1] & 0x0F
    valor = struct.unpack(">I", mac[inicio : inicio + 4])[0] & 0x7FFFFFFF
    return str(valor % 10**digitos).zfill(digitos)


def paso(ahora: float | None = None) -> int:
    return int((time.time() if ahora is None else ahora) // PERIODO_S)


def verificar(
    secreto: str, codigo: str, ultimo_paso: int | None, ahora: float | None = None
) -> int | None:
    """El paso aceptado si `codigo` vale y no se usó antes; si no, `None`."""
    codigo = (codigo or "").strip().replace(" ", "")
    # `isdigit` acepta dígitos no ASCII y `compare_digest` falla con ellos.
    if not (codigo.isascii() and codigo.isdigit()) or len(codigo) != DIGITOS:
        return None
    actual = paso(ahora)
    for candidato in range(actual - VENTANA, actual + VENTANA + 1):
        if ultimo_paso is not None and candidato <= ultimo_paso:
            continue
        if hmac.compare_digest(hotp(secreto, candidato), codigo):
            return candidato
    return None


def uri(secreto: str, usuario: str) -> str:
    """URI `otpauth://` para cargar el secreto en una app autenticadora."""
    etiqueta = quote(f"{EMISOR}:{usuario}", safe="")
    return (
        f"otpauth://totp/{etiqueta}?secret={secreto}&issuer={EMISOR}"
        f"&digits={DIGITOS}&period={PERIODO_S}&algorithm=SHA1"
    )
