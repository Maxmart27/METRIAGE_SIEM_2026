"""`audit_log` encadenado, con origen y resultado de cada acción.

1. Puros: forma canónica, huellas y verificador sobre filas en memoria.
2. Con dobles: `registrar` lleva el origen del request; el 403 por falta de permiso y
   los cambios de configuración quedan auditados.
3. `integration`, contra PostgreSQL y en una transacción que se revierte: el trigger
   encadena, UPDATE/DELETE/TRUNCATE fallan y una fila reescrita sin él se detecta.
"""

from __future__ import annotations

import asyncio
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from services.common import audit_chain
from services.common.audit_chain import (
    CAMPOS_CANONICOS,
    forma_canonica,
    huella_eslabon,
    huella_genesis,
    verificar_filas,
)
from services.common.auditoria import (
    _ORIGEN,
    SQL_REGISTRO,
    MiddlewareDeOrigen,
    Origen,
    origen_actual,
    registrar,
)
from services.soc_api.rbac import CurrentUser, require_permission

RAIZ = Path(__file__).resolve().parents[1]
MIGRACION = (RAIZ / "db/postgres/migrations/0017_auditoria_encadenada.sql").read_text(
    encoding="utf-8"
)
T0 = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)


# --- 1) Puros ---
def _fila(i: int, **extra) -> dict:
    base = {
        "id": i, "ts": T0 + timedelta(seconds=i), "actor": "mtorres", "action": "alert.updated",
        "target": str(i), "payload": '{"status": "open"}', "source_ip": "172.18.0.9",
        "forwarded_for": "10.0.5.23", "user_agent": "pytest", "outcome": "success",
    }
    return {**base, **extra}


def test_la_forma_canonica_pone_el_largo_delante_de_cada_campo() -> None:
    canonica = forma_canonica(_fila(1))
    assert canonica.startswith("1:1" + "27:2026-10-10T12:00:01.000000Z" + "7:mtorres")
    assert canonica.endswith("7:success")


def test_dos_filas_distintas_no_dan_la_misma_forma() -> None:
    """Sin el largo, «ab|c» y «a|bc» serían la misma cadena (y la misma huella)."""
    a = forma_canonica(_fila(1, actor="ab", target="c"))
    b = forma_canonica(_fila(1, actor="a", target="bc"))
    assert a != b


def test_null_y_vacio_se_canonizan_igual() -> None:
    assert forma_canonica(_fila(1, source_ip=None)) == forma_canonica(_fila(1, source_ip=""))


def test_el_orden_de_los_campos_es_el_de_la_funcion_sql() -> None:
    """Python y `audit_log_canonica` tienen que leer los campos en el mismo orden."""
    cuerpo = re.search(r"unnest\(ARRAY\[(.*?)\]\)", MIGRACION, re.DOTALL).group(1)
    en_sql = re.findall(r"p_(\w+)", cuerpo)
    assert tuple(en_sql) == CAMPOS_CANONICOS


def _cadena(n: int) -> tuple[dict, list[dict], list[dict]]:
    """Génesis de 2 filas + `n` eslabones bien formados, como los dejaría el trigger."""
    previas = [_fila(1), _fila(2)]
    genesis = huella_genesis(forma_canonica(f) for f in previas)
    encadenadas, previo = [], genesis
    for seq in range(1, n + 1):
        fila = _fila(2 + seq, chain_seq=seq, prev_hash=previo)
        fila["row_hash"] = huella_eslabon(previo, forma_canonica(fila))
        encadenadas.append(fila)
        previo = fila["row_hash"]
    cabeza = {"genesis_hash": genesis, "genesis_count": 2, "genesis_max_id": 2,
              "last_seq": n, "last_hash": previo}
    return cabeza, previas, encadenadas


def test_una_cadena_intacta_verifica() -> None:
    cabeza, previas, encadenadas = _cadena(5)
    res = verificar_filas(cabeza, previas, encadenadas)
    assert res.integra, res.problemas
    assert (res.filas_genesis, res.eslabones) == (2, 5)


def test_una_fila_reescrita_se_detecta() -> None:
    cabeza, previas, encadenadas = _cadena(5)
    encadenadas[2]["payload"] = '{"status": "resolved"}'
    res = verificar_filas(cabeza, previas, encadenadas)
    assert not res.integra
    assert any("eslabón 3" in p for p in res.problemas)


def test_una_fila_borrada_se_detecta() -> None:
    cabeza, previas, encadenadas = _cadena(5)
    del encadenadas[1]
    res = verificar_filas(cabeza, previas, encadenadas)
    assert any("falta el eslabón 2" in p for p in res.problemas)


def test_una_fila_anterior_a_la_cadena_reescrita_rompe_el_genesis() -> None:
    cabeza, previas, encadenadas = _cadena(3)
    previas[0]["actor"] = "otro"
    res = verificar_filas(cabeza, previas, encadenadas)
    assert any("génesis" in p for p in res.problemas)


def test_una_fila_insertada_con_el_trigger_apagado_se_detecta() -> None:
    cabeza, previas, encadenadas = _cadena(3)
    previas.append(_fila(99))  # sin chain_seq y posterior al génesis
    res = verificar_filas(cabeza, previas, encadenadas)
    assert any("trigger desactivado" in p for p in res.problemas)


def test_una_cabeza_que_no_apunta_al_ultimo_eslabon_se_detecta() -> None:
    cabeza, previas, encadenadas = _cadena(3)
    encadenadas.pop()  # se borró el último: la cadena sigue bien formada
    res = verificar_filas(cabeza, previas, encadenadas)
    assert not res.integra and any("cabeza" in p for p in res.problemas)


def test_sin_cabeza_no_hay_cadena() -> None:
    assert not verificar_filas(None, [], []).integra


# --- 2) Con dobles ---
class _PgRegistro:
    def __init__(self) -> None:
        self.llamadas: list[tuple] = []

    async def execute(self, sql: str, *args):
        self.llamadas.append((sql, args))
        return "INSERT 0 1"

    async def fetchrow(self, sql: str, *args):
        return {"auto_resolve_severities": ["low"], "node_inactivity_days": 30}


def test_registrar_lleva_el_origen_del_request_en_curso() -> None:
    pg = _PgRegistro()
    token = _ORIGEN.set(Origen(ip="172.18.0.9", reenviada="10.0.5.23", agente="Firefox"))
    try:
        asyncio.run(registrar(pg, "mtorres", "alert.updated", "7", {"status": "open"}))
    finally:
        _ORIGEN.reset(token)
    sql, args = pg.llamadas[0]
    assert sql == SQL_REGISTRO
    assert args[:3] == ("mtorres", "alert.updated", "7")
    assert json.loads(args[3]) == {"status": "open"}
    assert args[4:] == ("172.18.0.9", "10.0.5.23", "Firefox", "success")


def test_fuera_de_un_request_registra_sin_origen() -> None:
    pg = _PgRegistro()
    asyncio.run(registrar(pg, "inference", "alert.created", "1", resultado=None))
    assert pg.llamadas[0][1][4:] == (None, None, None, None)


def test_el_middleware_anota_y_limpia_el_origen() -> None:
    visto: list[Origen | None] = []

    async def app(scope, receive, send):
        visto.append(origen_actual())

    scope = {
        "type": "http",
        "client": ("172.18.0.9", 51000),
        "headers": [(b"x-real-ip", b"10.0.5.23"), (b"user-agent", b"x" * 400)],
    }
    asyncio.run(MiddlewareDeOrigen(app)(scope, None, None))
    assert visto[0].ip == "172.18.0.9" and visto[0].reenviada == "10.0.5.23"
    assert len(visto[0].agente) == 256, "el User-Agent lo elige el cliente: se recorta"
    assert origen_actual() is None, "el origen no puede quedar pegado al siguiente request"


class _Request:
    def __init__(self, path: str, method: str = "PUT") -> None:
        self.method = method
        self.url = type("URL", (), {"path": path})()


def test_un_403_por_falta_de_permiso_queda_auditado() -> None:
    dep = require_permission("admin:all")
    analista = CurrentUser(id=4, username="mtorres", segment=None, permissions={"alerts:read"})
    pg = _PgRegistro()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(dep(request=_Request("/settings"), user=analista, conn=pg))
    assert exc.value.status_code == 403
    _, args = pg.llamadas[0]
    assert args[:3] == ("mtorres", "authz.denied", "/settings")
    assert json.loads(args[3]) == {"permission": "admin:all", "method": "PUT"}
    assert args[7] == "denied"


def test_con_permiso_no_se_audita_nada() -> None:
    dep = require_permission("alerts:read")
    analista = CurrentUser(id=4, username="mtorres", segment=None, permissions={"alerts:read"})
    pg = _PgRegistro()
    assert asyncio.run(dep(request=_Request("/alerts"), user=analista, conn=pg)) is analista
    assert pg.llamadas == []


def test_un_cambio_de_configuracion_queda_con_el_antes_y_el_despues() -> None:
    from services.soc_api.routers import settings as settings_router

    pg = _PgRegistro()
    admin = CurrentUser(id=1, username="jefa", segment=None, permissions={"admin:all"})
    body = settings_router.SocSettingsIn(auto_resolve_severities=["low", "medium"])
    asyncio.run(settings_router.update_settings(body, conn=pg, user=admin))
    auditoria = [a for s, a in pg.llamadas if s == SQL_REGISTRO]
    assert len(auditoria) == 1
    payload = json.loads(auditoria[0][3])
    assert auditoria[0][1] == "settings.updated"
    assert payload["antes"]["auto_resolve_severities"] == ["low"]
    assert payload["despues"] == {"auto_resolve_severities": ["low", "medium"]}


def test_una_severidad_mal_escrita_no_se_guarda() -> None:
    """La regla de cierre nunca coincidiría con ella y nadie se enteraría."""
    from pydantic import ValidationError
    from services.soc_api.routers import settings as settings_router

    with pytest.raises(ValidationError):
        settings_router.SocSettingsIn(auto_resolve_severities=["baja"])


def test_ningun_router_escribe_audit_log_a_mano() -> None:
    """Todo pasa por `registrar`: un INSERT suelto perdería el origen y el resultado."""
    for archivo in (RAIZ / "services/soc_api").rglob("*.py"):
        texto = archivo.read_text(encoding="utf-8")
        assert "INSERT INTO audit_log" not in texto, archivo


# --- 3) Contra PostgreSQL real ---
@pytest.mark.integration
def test_la_cadena_contra_postgres_real() -> None:
    asyncio.run(_cadena_real())


async def _cadena_real() -> None:
    from services.common.clients import connect_postgres

    try:
        # dueña: el último paso apaga un trigger, que es justo lo que `siem_app` no puede
        conn = await connect_postgres(duena=True)
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    if not await conn.fetchval("SELECT to_regclass('audit_chain_head') IS NOT NULL"):
        await conn.close()
        pytest.skip("falta la migración 0017 (docker compose up -d postgres-init)")

    tx = conn.transaction()
    await tx.start()
    try:
        antes = await audit_chain.verificar(conn)
        assert antes.integra, antes.problemas

        token = _ORIGEN.set(Origen(ip="172.18.0.9", reenviada="10.0.5.23", agente="pytest"))
        try:
            for i in range(3):
                await registrar(conn, "prueba-cadena", "test.cadena", str(i), {"i": i})
        finally:
            _ORIGEN.reset(token)
        filas = await conn.fetch(
            "SELECT chain_seq, prev_hash, row_hash, source_ip, outcome FROM audit_log "
            "WHERE actor = 'prueba-cadena' ORDER BY chain_seq"
        )
        assert [f["chain_seq"] - filas[0]["chain_seq"] for f in filas] == [0, 1, 2]
        assert filas[1]["prev_hash"] == filas[0]["row_hash"]
        assert filas[0]["source_ip"] == "172.18.0.9" and filas[0]["outcome"] == "success"

        despues = await audit_chain.verificar(conn)
        assert despues.integra, despues.problemas
        assert despues.eslabones == antes.eslabones + 3

        # la huella no se puede declarar desde afuera: el trigger la pisa
        await conn.execute(
            "INSERT INTO audit_log (actor, action, payload, chain_seq, prev_hash, row_hash) "
            "VALUES ('prueba-cadena', 'test.forjada', '{}', 1, 'x', 'y')"
        )
        assert (await audit_chain.verificar(conn)).integra

        for sentencia in (
            "UPDATE audit_log SET actor = 'otro' WHERE actor = 'prueba-cadena'",
            "DELETE FROM audit_log WHERE actor = 'prueba-cadena'",
            "TRUNCATE audit_log",
            "UPDATE audit_chain_head SET last_hash = 'x'",
        ):
            with pytest.raises(Exception, match="append-only|sólo avanza"):
                async with conn.transaction():  # savepoint: la transacción sigue viva
                    await conn.execute(sentencia)

        # quien administra la base puede apagar el trigger y reescribir: se detecta
        await conn.execute("ALTER TABLE audit_log DISABLE TRIGGER trg_audit_no_update")
        await conn.execute(
            "UPDATE audit_log SET payload = '{\"i\": 42}' WHERE actor = 'prueba-cadena' "
            "AND target = '1'"
        )
        alterada = await audit_chain.verificar(conn)
        assert not alterada.integra
        assert any("no coincide con su huella" in p for p in alterada.problemas)
    finally:
        await tx.rollback()
        await conn.close()
