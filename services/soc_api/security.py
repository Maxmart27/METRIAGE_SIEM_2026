"""Primitivas de autenticación local: hash de contraseñas (PBKDF2) y JWT (HS256).

Los hashes usan el formato de Django, `pbkdf2_sha256$<iteraciones>$<salt>$<hash>`. El token
lleva la identidad y la versión de tokens de la cuenta, **no los permisos**: esos se
resuelven en cada request (`services.soc_api.rbac`).

Para generar un hash: `python -m services.soc_api.security --hash '<contraseña>'`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time
from functools import lru_cache
from typing import Any

import jwt
from fastapi import HTTPException, status

from services.common.config import settings

# --- Hash de contraseñas ---

ALGORITHM = "pbkdf2_sha256"
ITERATIONS = 600_000  # recomendación OWASP 2023 para PBKDF2-HMAC-SHA256
SALT_BYTES = 16

#: Largo mínimo de una contraseña elegida o reseteada desde la consola. Es bajo a propósito
#: para la demostración; en producción hay que subirlo acá y en `frontend/src/lib/password.ts`.
MIN_PASSWORD_LENGTH = 4


def hash_password(
    password: str, *, iterations: int = ITERATIONS, salt: bytes | None = None
) -> str:
    """Hash serializado de `password`. `salt` sólo se pasa en los tests."""
    if salt is None:
        salt = os.urandom(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return (
        f"{ALGORITHM}${iterations}"
        f"${base64.b64encode(salt).decode('ascii')}"
        f"${base64.b64encode(digest).decode('ascii')}"
    )


def verify_password(password: str, stored: str | None) -> bool:
    """Compara `password` contra el hash serializado, en tiempo constante.

    Devuelve `False`, sin lanzar, ante un hash ausente o malformado: las migraciones
    siembran cuentas con el literal `'dev-not-a-real-hash'`.
    """
    if not stored:
        return False
    try:
        algorithm, raw_iterations, raw_salt, raw_digest = stored.split("$", 3)
        if algorithm != ALGORITHM:
            return False
        expected = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            base64.b64decode(raw_salt),
            int(raw_iterations),
        )
        return hmac.compare_digest(expected, base64.b64decode(raw_digest))
    except (ValueError, TypeError, base64.binascii.Error):  # type: ignore[attr-defined]
        return False


@lru_cache(maxsize=1)
def _hash_de_relleno() -> str:
    """Hash de una clave aleatoria, contra el que se compara cuando no hay uno real."""
    return hash_password(base64.b64encode(os.urandom(18)).decode("ascii"))


def verify_password_parejo(password: str, stored: str | None) -> bool:
    """`verify_password` que calcula el PBKDF2 aunque no haya hash contra qué comparar.

    Así un usuario inexistente tarda lo mismo que uno real y el tiempo no permite enumerar
    cuentas.
    """
    if not stored:
        verify_password(password, _hash_de_relleno())
        return False
    return verify_password(password, stored)


# --- JWT ---

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "metriage-soc"

#: Largo mínimo de la clave HMAC: el de la salida de SHA-256 (RFC 7518 §3.2).
MIN_JWT_SECRET_BYTES = 32

#: Secretos que no pueden firmar porque están vacíos o publicados en el repositorio: con uno
#: de ellos, cualquiera se fabrica un token de administrador.
KNOWN_INSECURE_SECRETS = frozenset(
    {
        "",
        "__inseguro__definir__SOC_JWT_SECRET__",
        "metriage-dev-secret-change-me-in-production-0001",
    }
)

_COMO_GENERARLO = (
    'python -c "import secrets; print(secrets.token_urlsafe(48))"'
    "   # y pegalo en .env como SOC_JWT_SECRET="
)


def jwt_secret_problem(secret: str) -> str | None:
    """Describe por qué `secret` no puede firmar tokens, o `None` si sirve."""
    if secret.strip() in KNOWN_INSECURE_SECRETS:
        return (
            "SOC_JWT_SECRET no está definido o conserva el valor publicado en el "
            "repositorio: cualquiera que lea el código puede firmar un token de "
            "administrador válido contra este despliegue."
        )
    if len(secret.encode("utf-8")) < MIN_JWT_SECRET_BYTES:
        return (
            f"SOC_JWT_SECRET mide menos de {MIN_JWT_SECRET_BYTES} bytes; RFC 7518 §3.2 "
            "exige que la clave HMAC no sea más corta que la salida del hash (SHA-256)."
        )
    return None


def assert_jwt_secret_usable(secret: str | None = None) -> None:
    """Aborta el arranque si el secreto de firma no sirve.

    Se llama desde el `lifespan` y no al importar, para que los tests puedan usar estas
    primitivas.
    """
    problema = jwt_secret_problem(settings.soc_jwt_secret if secret is None else secret)
    if problema:
        raise RuntimeError(f"{problema}\nGeneralo con:\n  {_COMO_GENERARLO}")


def create_access_token(*, sub: str, uid: int, ttl_min: int, tv: int = 0) -> tuple[str, int]:
    """Firma un token de acceso. Devuelve `(token, segundos_hasta_expirar)`.

    `tv` es la versión de tokens de la cuenta: cuando la cuenta la sube, el token deja de
    valer.
    """
    now = int(time.time())
    expires_in = ttl_min * 60
    payload = {
        "sub": sub,
        "uid": uid,
        "iat": now,
        "exp": now + expires_in,
        "iss": JWT_ISSUER,
        "tv": tv,
    }
    token = jwt.encode(payload, settings.soc_jwt_secret, algorithm=JWT_ALGORITHM)
    return token, expires_in


def decode_access_token(token: str) -> dict[str, Any]:
    """Valida firma y expiración. Lanza 401 si el token no sirve."""
    try:
        return jwt.decode(
            token,
            settings.soc_jwt_secret,
            algorithms=[JWT_ALGORITHM],
            issuer=JWT_ISSUER,
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="la sesión expiró",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="token inválido",
            headers={"WWW-Authenticate": "Bearer"},
        ) from None


def bearer_token(authorization: str | None) -> str | None:
    """El token de `Authorization: Bearer <token>`, o `None` si el esquema es otro.

    Tolera espacios de más alrededor del esquema y del token.
    """
    if not authorization:
        return None
    scheme, _, token = authorization.strip().partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token:
        return None
    return token


# --- CLI: generar hashes para las migraciones ---
if __name__ == "__main__":  # pragma: no cover
    import argparse

    parser = argparse.ArgumentParser(description="Genera el hash de una contraseña")
    parser.add_argument("--hash", required=True, metavar="PASSWORD")
    parser.add_argument("--iterations", type=int, default=ITERATIONS)
    args = parser.parse_args()
    print(hash_password(args.hash, iterations=args.iterations))
