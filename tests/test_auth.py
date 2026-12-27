"""Las dos primitivas del login de la API del SOC: hash de contraseñas y JWT local.

Puros, sin bases ni red.
"""

from __future__ import annotations

import time
from pathlib import Path

import jwt
import pytest
from fastapi import HTTPException
from services.common.config import settings
from services.soc_api.security import (
    ITERATIONS,
    MIN_PASSWORD_LENGTH,
    bearer_token,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)

REPO = Path(__file__).resolve().parents[1]

# Hashes sembrados por `db/postgres/migrations/0004_auth.sql` (copias literales).
HASH_ADMIN_0004 = (
    "pbkdf2_sha256$600000$9zDUbJ7KtXoWr8P+QC7MuA=="
    "$1VERyUGbTIbYoZnIcWun9jgK4mcjlQm4fItz98/zGfg="
)
HASH_USERS = (
    "pbkdf2_sha256$600000$Kq2xKvMab/hvN6TMFK4FPQ=="
    "$AIn8xgnARzYcfEf7Cqb4lCxopa/eR2AXhVZyKVCLzo0="
)

# El hash que `0006_user_admin.sql` le deja al administrador (admin/admin).
HASH_ADMIN = (
    "pbkdf2_sha256$600000$0fK+zguc76Lu9PxkoYvQfQ=="
    "$6HYj7snhpPOb0hbX+vjYydbatoYdTiP9bG+3DaY72bA="
)

# Iteraciones bajas: estos tests corren el KDF muchas veces.
FAST = 1_000


# --- Hash de contraseñas ---
def test_hash_y_verificacion_roundtrip():
    stored = hash_password("Metriage.2026", iterations=FAST)
    assert verify_password("Metriage.2026", stored)


def test_contrasena_incorrecta_no_verifica():
    stored = hash_password("Metriage.2026", iterations=FAST)
    assert not verify_password("Metriage.2027", stored)
    assert not verify_password("", stored)


def test_el_salt_hace_distintos_dos_hashes_de_la_misma_clave():
    a = hash_password("misma", iterations=FAST)
    b = hash_password("misma", iterations=FAST)
    assert a != b
    assert verify_password("misma", a) and verify_password("misma", b)


def test_el_formato_incluye_algoritmo_e_iteraciones():
    stored = hash_password("x", iterations=FAST)
    algorithm, iterations, salt, digest = stored.split("$")
    assert algorithm == "pbkdf2_sha256"
    assert int(iterations) == FAST
    assert salt and digest


@pytest.mark.parametrize(
    "stored",
    [
        None,
        "",
        "dev-not-a-real-hash",  # el placeholder de la migración 0001
        "pbkdf2_sha256$sin-los-cuatro-campos",
        "bcrypt$12$otro$algoritmo",
        "pbkdf2_sha256$no-es-un-entero$c2FsdA==$aGFzaA==",
    ],
)
def test_un_hash_invalido_devuelve_false_sin_reventar(stored):
    """Un registro heredado o corrupto no autentica, pero tampoco tira la API."""
    assert verify_password("cualquier-cosa", stored) is False


def test_los_hashes_de_la_migracion_0004_son_los_documentados():
    assert verify_password("Metriage.Admin.2026", HASH_ADMIN_0004)
    assert verify_password("Metriage.2026", HASH_USERS)
    assert not verify_password("Metriage.2026", HASH_ADMIN_0004)
    ruta = REPO / "db" / "postgres" / "migrations" / "0004_auth.sql"
    sql = ruta.read_text(encoding="utf-8")
    assert HASH_ADMIN_0004 in sql and HASH_USERS in sql, "la 0004 siembra otros hashes"


def test_la_credencial_del_administrador_es_admin_admin():
    """`0006_user_admin.sql` deja al administrador en admin/admin, la credencial
    documentada de la demo."""
    assert verify_password("admin", HASH_ADMIN)
    assert not verify_password("Admin", HASH_ADMIN)
    assert not verify_password("Metriage.Admin.2026", HASH_ADMIN)


def test_la_0006_pisa_exactamente_el_hash_que_dejo_la_0004():
    """El WHERE de la 0006 enumera hashes literales: si no reconociera el de la 0004, no
    haría nada y el login quedaría con la clave anterior."""
    ruta = REPO / "db" / "postgres" / "migrations" / "0006_user_admin.sql"
    sql = ruta.read_text(encoding="utf-8")
    assert HASH_ADMIN_0004 in sql, "la 0006 ya no reconoce la clave que sembró la 0004"
    assert HASH_ADMIN in sql


def test_las_iteraciones_por_defecto_siguen_la_recomendacion_owasp():
    assert ITERATIONS >= 600_000


def test_la_politica_de_largo_minimo_admite_la_credencial_de_demo():
    """`admin` tiene 5 caracteres: con un mínimo mayor no se podría volver a poner esa
    clave desde Configuración."""
    assert len("admin") >= MIN_PASSWORD_LENGTH


# --- JWT ---
def test_token_roundtrip_conserva_la_identidad():
    token, expires_in = create_access_token(sub="mtorres", uid=4, ttl_min=480)
    claims = decode_access_token(token)
    assert claims["sub"] == "mtorres"
    assert claims["uid"] == 4
    assert claims["iss"] == "metriage-soc"
    assert expires_in == 480 * 60


def test_el_token_no_transporta_permisos():
    """Los permisos se resuelven contra PostgreSQL en cada request: revocar un rol tiene
    efecto inmediato."""
    token, _ = create_access_token(sub="admin", uid=1, ttl_min=10)
    claims = decode_access_token(token)
    assert "permissions" not in claims
    assert "roles" not in claims


def test_una_firma_alterada_es_401():
    token, _ = create_access_token(sub="admin", uid=1, ttl_min=10)
    falsificado = token[:-4] + ("aaaa" if not token.endswith("aaaa") else "bbbb")
    with pytest.raises(HTTPException) as exc:
        decode_access_token(falsificado)
    assert exc.value.status_code == 401


def test_un_token_firmado_con_otro_secreto_es_401():
    ajeno = jwt.encode(
        {"sub": "admin", "uid": 1, "exp": int(time.time()) + 600, "iss": "metriage-soc"},
        "otro-secreto-completamente-distinto",
        algorithm="HS256",
    )
    with pytest.raises(HTTPException) as exc:
        decode_access_token(ajeno)
    assert exc.value.status_code == 401


def test_un_token_vencido_es_401():
    vencido = jwt.encode(
        {
            "sub": "admin",
            "uid": 1,
            "iat": int(time.time()) - 7200,
            "exp": int(time.time()) - 3600,
            "iss": "metriage-soc",
        },
        settings.soc_jwt_secret,
        algorithm="HS256",
    )
    with pytest.raises(HTTPException) as exc:
        decode_access_token(vencido)
    assert exc.value.status_code == 401
    assert "expir" in exc.value.detail


def test_un_emisor_distinto_es_401():
    otro = jwt.encode(
        {"sub": "admin", "uid": 1, "exp": int(time.time()) + 600, "iss": "otro-sistema"},
        settings.soc_jwt_secret,
        algorithm="HS256",
    )
    with pytest.raises(HTTPException):
        decode_access_token(otro)


# --- Cabecera Authorization ---
@pytest.mark.parametrize(
    ("header", "esperado"),
    [
        ("Bearer abc.def.ghi", "abc.def.ghi"),
        ("bearer abc.def.ghi", "abc.def.ghi"),  # el esquema no distingue mayúsculas
        ("  Bearer   abc.def.ghi  ", "abc.def.ghi"),
        ("Basic dXNlcjpwYXNz", None),  # otro esquema
        ("abc.def.ghi", None),  # sin esquema
        ("Bearer", None),
        ("Bearer    ", None),
        ("", None),
        (None, None),
    ],
)
def test_extraccion_del_bearer(header, esperado):
    assert bearer_token(header) == esperado
