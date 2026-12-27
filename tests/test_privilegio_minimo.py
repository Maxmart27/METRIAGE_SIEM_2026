"""Privilegio mínimo en las bases: ningún servicio debe usar la cuenta dueña (ADR-26).

Las cuentas acotadas son opcionales: sin su contraseña, el servicio usa la dueña y avisa al
arrancar. La prueba `integration` se conecta como `siem_app` a PostgreSQL real.
"""

from __future__ import annotations

import asyncio
import re
import secrets
from pathlib import Path

import pytest
from services.common.config import (
    CLASE_CLICKHOUSE_POR_SERVICIO,
    CUENTAS_CLICKHOUSE,
    Settings,
    privilegio_minimo_pendiente,
)

RAIZ = Path(__file__).resolve().parents[1]
MIGRACION = (RAIZ / "db/postgres/migrations/0018_rol_de_aplicacion.sql").read_text(encoding="utf-8")
APLICADOR_CH = (RAIZ / "db/clickhouse/aplicador/apply_migrations.sh").read_text(encoding="utf-8")
APLICADOR_PG = (RAIZ / "db/postgres/apply_migrations.sh").read_text(encoding="utf-8")
COMPOSE = (RAIZ / "docker-compose.yml").read_text(encoding="utf-8")


def _cfg(**kw) -> Settings:
    base = {"postgres_user": "duena", "postgres_password": "clave-duena",
            "clickhouse_user": "duena", "clickhouse_password": "clave-duena"}
    return Settings(_env_file=None, **{**base, **kw})


# Qué cuenta usa cada servicio
def test_sin_rol_de_aplicacion_los_servicios_usan_la_duena() -> None:
    cfg = _cfg()
    assert cfg.postgres_dsn == cfg.postgres_owner_dsn
    assert "duena:clave-duena@" in cfg.postgres_dsn


def test_con_rol_de_aplicacion_los_servicios_dejan_de_ser_superusuario() -> None:
    cfg = _cfg(postgres_app_password="otra")
    assert cfg.postgres_dsn.startswith("postgresql://siem_app:otra@")
    assert "duena" in cfg.postgres_owner_dsn, "las migraciones siguen con la dueña"


def test_las_contrasenas_van_citadas_en_la_cadena_de_conexion() -> None:
    cfg = _cfg(postgres_app_password="a@b:c/d")
    assert "siem_app:a%40b%3Ac%2Fd@" in cfg.postgres_dsn


@pytest.mark.parametrize(
    "servicio,clase",
    sorted(CLASE_CLICKHOUSE_POR_SERVICIO.items()),
)
def test_cada_servicio_usa_su_cuenta_de_clickhouse(servicio: str, clase: str) -> None:
    usuario, campo = CUENTAS_CLICKHOUSE[clase]
    con = _cfg(siem_servicio=servicio, **{campo: "secreta"})
    assert con.clickhouse_cuenta() == (usuario, "secreta")
    sin = _cfg(siem_servicio=servicio)
    assert sin.clickhouse_cuenta() == ("duena", "clave-duena"), "sin contraseña, la dueña"


def test_fuera_de_un_contenedor_clickhouse_usa_la_duena() -> None:
    """Los scripts del host (demo, entrenamiento) borran y cargan: necesitan la dueña."""
    cfg = _cfg(clickhouse_reader_password="x", clickhouse_ingest_password="y")
    assert cfg.clickhouse_cuenta() == ("duena", "clave-duena")


def test_redis_con_contrasena() -> None:
    lugar = {"redis_host": "redis", "redis_port": 6379, "redis_db": 0}
    assert _cfg(**lugar).redis_url == "redis://redis:6379/0"
    assert _cfg(redis_password="p@ss", **lugar).redis_url == "redis://:p%40ss@redis:6379/0"


def test_avisa_lo_que_falta_configurar() -> None:
    assert privilegio_minimo_pendiente(_cfg()) == [
        "postgres_app_password", "clickhouse_ingest_password", "clickhouse_reader_password",
        "redis_password",
    ]
    completo = _cfg(postgres_app_password="a", clickhouse_ingest_password="b",
                    clickhouse_reader_password="c", redis_password="e")
    assert privilegio_minimo_pendiente(completo) == []


# Forma de las migraciones y del compose
def test_el_rol_nace_sin_login_ni_superusuario() -> None:
    assert re.search(r"CREATE ROLE siem_app NOLOGIN NOSUPERUSER", MIGRACION)
    assert re.search(r"REVOKE UPDATE, DELETE, TRUNCATE ON audit_log FROM siem_app", MIGRACION)
    assert re.search(r"REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON audit_chain_head", MIGRACION)
    assert "TRUNCATE ON ALL TABLES" not in MIGRACION


def test_la_contrasena_del_rol_llega_por_el_entorno_y_citada() -> None:
    """Nunca en una migración, y siempre como literal citado por psql."""
    assert "PASSWORD :'pw'" in APLICADOR_PG
    assert "POSTGRES_APP_PASSWORD" in APLICADOR_PG
    assert "PASSWORD '" not in MIGRACION


def test_ninguna_cuenta_de_clickhouse_puede_mutar_evidencia() -> None:
    permisos = re.findall(r'"((?:INSERT|SELECT|SHOW)[^"]*)"', APLICADOR_CH)
    assert permisos, "no se encontraron los GRANT de las cuentas"
    for permiso in permisos:
        assert not re.search(r"\b(ALTER|DELETE|UPDATE|DROP|TRUNCATE|ALL)\b", permiso), permiso
    assert "sha256_hash" in APLICADOR_CH, "la contraseña se guarda como huella"


def test_cada_servicio_del_compose_declara_su_clase() -> None:
    for servicio in CLASE_CLICKHOUSE_POR_SERVICIO:
        assert re.search(rf"SIEM_SERVICIO: {re.escape(servicio)}\b", COMPOSE), servicio


def test_neo4j_no_importa_archivos_con_apoc() -> None:
    assert "apoc_import_file_enabled" not in COMPOSE.replace("`apoc.import.file.enabled`", "")
    assert not re.search(r"NEO4J_apoc_import_file_enabled:\s*\"true\"", COMPOSE)


def test_redis_pide_contrasena_si_esta_definida() -> None:
    assert "--requirepass" in COMPOSE and "REDISCLI_AUTH" in COMPOSE


# Como siem_app, contra PostgreSQL real
@pytest.mark.integration
def test_siem_app_no_puede_lo_que_no_debe() -> None:
    asyncio.run(_como_siem_app())


async def _como_siem_app() -> None:
    import asyncpg
    from services.common.auditoria import registrar
    from services.common.clients import connect_postgres
    from services.common.config import settings

    try:
        duena = await connect_postgres(duena=True)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    rol = await duena.fetchrow("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'siem_app'")
    if rol is None:
        await duena.close()
        pytest.skip("falta la migración 0018 (docker compose up -d postgres-init)")

    temporal = None
    if rol["rolcanlogin"]:
        if not settings.postgres_app_password:
            await duena.close()
            pytest.skip("siem_app ya tiene login y este entorno no tiene su contraseña")
        clave = settings.postgres_app_password
    else:
        # login temporal con clave al azar; su alfabeto es seguro entre comillas
        temporal = clave = secrets.token_urlsafe(24)
        await duena.execute(f"ALTER ROLE siem_app LOGIN PASSWORD '{temporal}'")

    app = None
    try:
        app = await asyncpg.connect(
            host=settings.postgres_host, port=settings.postgres_port,
            user="siem_app", password=clave, database=settings.postgres_db,
        )
        assert not await app.fetchval("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
        assert await app.fetchval("SELECT count(*) FROM alerts") >= 0

        tx = app.transaction()
        await tx.start()
        try:
            # puede escribir auditoría: el eslabón lo pone el trigger SECURITY DEFINER
            await registrar(app, "prueba-b1c", "test.rol", "x", {})
            fila = await app.fetchrow(
                "SELECT chain_seq, row_hash FROM audit_log WHERE actor = 'prueba-b1c'"
            )
            assert fila["chain_seq"] and fila["row_hash"]
        finally:
            await tx.rollback()

        prohibidas = (
            "UPDATE audit_log SET actor = 'x' WHERE id = -1",
            "DELETE FROM audit_log WHERE id = -1",
            "TRUNCATE audit_log",
            "UPDATE audit_chain_head SET last_hash = 'x'",
            "ALTER TABLE audit_log DISABLE TRIGGER trg_audit_no_update",
            "SET session_replication_role = replica",
            "CREATE TABLE intruso (x int)",
            "COPY (SELECT 1) TO PROGRAM 'true'",
            "INSERT INTO schema_migrations (filename) VALUES ('intruso.sql')",
        )
        for sentencia in prohibidas:
            with pytest.raises(asyncpg.exceptions.InsufficientPrivilegeError):
                await app.execute(sentencia)
    finally:
        if app is not None:
            await app.close()
        if temporal is not None:
            await duena.execute("ALTER ROLE siem_app NOLOGIN PASSWORD NULL")
        await duena.close()
