"""Secretos y autenticación de la ingesta.

Los servicios no arrancan con un secreto vacío, publicado o corto, `POST /events*` exige clave
y las contraseñas publicadas se detectan para avisar. Los casos que dependen de `demo/` están
en `demo/tests/test_security_hardening.py`.
"""

from __future__ import annotations

import asyncio
import secrets

import pytest
from fastapi import HTTPException
from services.common.config import PUBLISHED_DEV_PASSWORDS, Settings, insecure_defaults
from services.ingest_gateway.auth import (
    INGEST_HEADER,
    Emisor,
    assert_ingest_key_configured,
    emisor_autenticado,
    ingest_headers,
    ingest_key_valid,
)
from services.soc_api.security import (
    KNOWN_INSECURE_SECRETS,
    MIN_JWT_SECRET_BYTES,
    assert_jwt_secret_usable,
    create_access_token,
    decode_access_token,
    jwt_secret_problem,
)

BUENO = secrets.token_urlsafe(48)


# Secreto de firma del JWT
@pytest.mark.parametrize("malo", sorted(KNOWN_INSECURE_SECRETS))
def test_rechaza_los_secretos_publicados(malo: str) -> None:
    # con un secreto publicado cualquiera firma un token de admin: el arranque aborta, no avisa
    assert jwt_secret_problem(malo) is not None
    with pytest.raises(RuntimeError):
        assert_jwt_secret_usable(malo)


def test_rechaza_el_valor_historico_del_env_example() -> None:
    # ese valor se publicó y puede seguir copiado en algún .env
    assert "metriage-dev-secret-change-me-in-production-0001" in KNOWN_INSECURE_SECRETS


def test_rechaza_secretos_cortos() -> None:
    corto = "a" * (MIN_JWT_SECRET_BYTES - 1)
    assert jwt_secret_problem(corto) is not None
    with pytest.raises(RuntimeError):
        assert_jwt_secret_usable(corto)


def test_acepta_un_secreto_generado() -> None:
    assert jwt_secret_problem(BUENO) is None
    assert_jwt_secret_usable(BUENO)  # no lanza


def test_el_mensaje_dice_como_generarlo() -> None:
    # el operador tiene que poder resolverlo con lo que dice el log
    with pytest.raises(RuntimeError, match="secrets.token_urlsafe"):
        assert_jwt_secret_usable("")


def test_el_guard_no_rompe_el_round_trip_del_token(monkeypatch) -> None:
    # la validación vive en el arranque, no en las primitivas de firma
    token, expires_in = create_access_token(sub="mtorres", uid=4, ttl_min=30)
    assert decode_access_token(token)["sub"] == "mtorres"
    assert expires_in == 30 * 60


# Clave compartida de la ingesta
def test_gateway_no_arranca_sin_clave() -> None:
    for vacia in ("", "   "):
        with pytest.raises(RuntimeError, match="INGEST_API_KEY"):
            assert_ingest_key_configured(vacia)


def test_gateway_arranca_con_clave() -> None:
    assert_ingest_key_configured(BUENO)  # no lanza


@pytest.mark.parametrize("presentada", [None, "", "otra-clave", BUENO[:-1], BUENO + "x"])
def test_clave_invalida_no_pasa(presentada: str | None) -> None:
    assert ingest_key_valid(presentada, BUENO) is False


def test_clave_correcta_pasa() -> None:
    assert ingest_key_valid(BUENO, BUENO) is True


def test_clave_configurada_vacia_no_habilita_a_nadie() -> None:
    # con la clave esperada vacía, mandar "" no equivale a acertar, aunque el arranque ya lo impida
    assert ingest_key_valid("", "") is False
    assert ingest_key_valid(None, "") is False


def test_dependencia_responde_401(monkeypatch) -> None:
    import services.common.ingest_auth as mod

    monkeypatch.setattr(mod.settings, "ingest_api_key", BUENO, raising=False)

    with pytest.raises(HTTPException) as exc:
        asyncio.run(emisor_autenticado(x_ingest_key="incorrecta"))
    assert exc.value.status_code == 401

    with pytest.raises(HTTPException) as sin:
        asyncio.run(emisor_autenticado(x_ingest_key=None))
    # mismo 401 con clave ausente o equivocada: no se delata en qué se equivocó
    assert sin.value.status_code == 401
    assert exc.value.detail == sin.value.detail

    emisor = asyncio.run(emisor_autenticado(x_ingest_key=BUENO))
    assert emisor == Emisor("compartida", "cargador")


def test_los_emisores_usan_la_misma_cabecera(monkeypatch) -> None:
    import services.common.ingest_auth as mod

    monkeypatch.setattr(mod.settings, "ingest_api_key", BUENO, raising=False)
    assert ingest_headers() == {INGEST_HEADER: BUENO}
    assert INGEST_HEADER == "X-Ingest-Key"


# Credenciales publicadas
def test_detecta_las_contrasenas_publicadas() -> None:
    cfg = Settings(
        postgres_password="siem_dev_pass",
        neo4j_password="siem_dev_pass",
        clickhouse_password="siem_dev_pass",
    )
    assert set(insecure_defaults(cfg)) == {
        "postgres_password",
        "neo4j_password",
        "clickhouse_password",
    }


def test_no_avisa_con_credenciales_propias() -> None:
    cfg = Settings(
        postgres_password=secrets.token_urlsafe(16),
        neo4j_password=secrets.token_urlsafe(16),
        clickhouse_password=secrets.token_urlsafe(16),
    )
    assert insecure_defaults(cfg) == []


def test_una_contrasena_vacia_cuenta_como_insegura() -> None:
    assert "" in PUBLISHED_DEV_PASSWORDS
    cfg = Settings(postgres_password="", neo4j_password=BUENO, clickhouse_password=BUENO)
    assert insecure_defaults(cfg) == ["postgres_password"]
