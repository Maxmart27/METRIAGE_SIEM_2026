"""Personal de terceros bajo control de la organización (ADR-27).

Protege lo que el sistema impone sin depender de la configuración: MFA obligatorio, permisos
recortados, revocación inmediata, datos mínimos, alcance, doble aprobación y auditoría con
seudónimos. La última prueba corre el alcance y la aprobación contra PostgreSQL real.
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.soc_api import alcance, mfa, privacy
from services.soc_api.rbac import (
    PERMISOS_DE_TERCERO,
    CurrentUser,
    current_user,
    load_user,
)
from services.soc_api.routers import audit as audit_router
from services.soc_api.routers import auth as auth_router
from services.soc_api.routers import feedback
from services.soc_api.routers.parties import PartyIn, ScopeIn
from services.soc_api.routers.users import UserPatch, _no_a_uno_mismo
from services.soc_api.security import create_access_token

# Semilla de los vectores del apéndice B de la RFC 6238 (SHA-1), en base32.
SEMILLA_RFC = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def _usuario(**kw) -> CurrentUser:
    base = {"id": 10, "username": "tercero", "segment": None, "permissions": set()}
    return CurrentUser(**{**base, **kw})


# MFA
@pytest.mark.parametrize(
    ("t", "esperado"),
    [
        (59, "94287082"),
        (1111111109, "07081804"),
        (1111111111, "14050471"),
        (1234567890, "89005924"),
        (2000000000, "69279037"),
        (20000000000, "65353130"),
    ],
)
def test_hotp_reproduce_los_vectores_de_la_rfc_6238(t: int, esperado: str) -> None:
    assert mfa.hotp(SEMILLA_RFC, t // mfa.PERIODO_S, digitos=8) == esperado


def test_verificar_acepta_el_paso_actual_y_sus_vecinos() -> None:
    ahora = 1_800_000_000.0
    actual = mfa.paso(ahora)
    for desfase in (-1, 0, 1):
        codigo = mfa.hotp(SEMILLA_RFC, actual + desfase)
        assert mfa.verificar(SEMILLA_RFC, codigo, None, ahora) == actual + desfase
    lejano = mfa.hotp(SEMILLA_RFC, actual + 3)
    assert mfa.verificar(SEMILLA_RFC, lejano, None, ahora) is None


def test_un_codigo_no_sirve_dos_veces() -> None:
    """Sólo valen pasos posteriores al último aceptado: un código interceptado no se reusa."""
    ahora = 1_800_000_000.0
    actual = mfa.paso(ahora)
    codigo = mfa.hotp(SEMILLA_RFC, actual)
    assert mfa.verificar(SEMILLA_RFC, codigo, None, ahora) == actual
    assert mfa.verificar(SEMILLA_RFC, codigo, actual, ahora) is None
    # tampoco uno anterior al último aceptado
    viejo = mfa.hotp(SEMILLA_RFC, actual - 1)
    assert mfa.verificar(SEMILLA_RFC, viejo, actual, ahora) is None


@pytest.mark.parametrize("codigo", ["", "12345", "1234567", "abcdef", "12 34 5x", None,
                                    "１２３４５６"])
def test_codigos_malformados_no_valen(codigo) -> None:
    assert mfa.verificar(SEMILLA_RFC, codigo, None, 1_800_000_000.0) is None


def test_el_secreto_nuevo_es_base32_de_160_bits_y_la_uri_lo_lleva() -> None:
    secreto = mfa.nuevo_secreto()
    assert len(secreto) == 32 and secreto.isalnum() and secreto.isupper()
    uri = mfa.uri(secreto, "j.perez")
    assert uri.startswith("otpauth://totp/METRIAGE%3Aj.perez?")
    assert f"secret={secreto}" in uri and "period=30" in uri and "digits=6" in uri


# Techo de permisos y vigencia
class _PgUsuario:
    """`load_user`: una fila de usuario y sus permisos por rol."""

    def __init__(self, permisos: set[str], **fila) -> None:
        self.permisos = permisos
        self.fila = {
            "id": 10, "username": "tercero", "segment": None, "is_active": True,
            "full_name": None, "must_change_password": False, "team": None,
            "party_id": None, "dpa_ref": None, "token_version": 0, "mfa_enabled": False,
            "vencida": False, "dpa_invalido": False, "restringido": False, **fila,
        }

    async def fetchrow(self, sql: str, *args):
        return self.fila

    async def fetch(self, sql: str, *args):
        return [{"permission": p, "role": "analyst"} for p in sorted(self.permisos)]


_TODO_ANALISTA = {
    "alerts:read", "alerts:write", "alerts:export", "feedback:write", "graph:read",
    "logs:search", "pii:reveal", "users:read", "reports:read",
}


def test_un_tercero_queda_recortado_a_su_lista_blanca_tenga_el_rol_que_tenga() -> None:
    """Con el rol `analyst` asignado por error, un tercero tampoco exporta, revela ni aplica
    veredictos: el recorte está en el código."""
    pg = _PgUsuario(_TODO_ANALISTA | {"admin:all"}, party_id=3, dpa_ref="DPA-1",
                    restringido=True)
    u = asyncio.run(load_user(pg, "tercero"))
    assert u.permissions <= PERMISOS_DE_TERCERO
    for prohibido in ("alerts:export", "pii:reveal", "feedback:write", "alerts:write"):
        assert not u.can(prohibido)
    assert not u.is_superuser
    assert u.restringido and u.dpa_ref == "DPA-1"


def test_el_personal_interno_conserva_sus_permisos() -> None:
    u = asyncio.run(load_user(_PgUsuario(_TODO_ANALISTA), "interno"))
    assert u.permissions == _TODO_ANALISTA and not u.restringido


@pytest.mark.parametrize("motivo", ["vencida", "dpa_invalido", "inactiva"])
def test_una_cuenta_vencida_o_con_el_dpa_fuera_de_vigencia_no_entra(motivo: str) -> None:
    fila = {"is_active": False} if motivo == "inactiva" else {motivo: True}
    with pytest.raises(HTTPException) as exc:
        asyncio.run(load_user(_PgUsuario({"alerts:read"}, party_id=3, **fila), "tercero"))
    assert exc.value.status_code == 401


# Revocación por versión de token
def _request(path: str = "/alerts"):
    return SimpleNamespace(url=SimpleNamespace(path=path), method="GET")


def test_un_token_de_otra_version_fue_revocado() -> None:
    """Cerrar sesión, cambiar la clave o dar de baja sube `token_version`."""
    token, _ = create_access_token(sub="tercero", uid=10, ttl_min=10, tv=2)
    pg = _PgUsuario({"alerts:read"}, token_version=3)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(current_user(_request(), pg, f"Bearer {token}", None))
    assert exc.value.status_code == 401 and "revocada" in exc.value.detail


def test_un_token_de_la_version_vigente_entra() -> None:
    token, _ = create_access_token(sub="tercero", uid=10, ttl_min=10, tv=3)
    u = asyncio.run(current_user(_request(), _PgUsuario({"alerts:read"}, token_version=3),
                                 f"Bearer {token}", None))
    assert u.token_version == 3


def test_un_token_sin_version_vale_como_la_0() -> None:
    """Un token sin la claim `tv` se trata como versión 0."""
    import jwt
    from services.common.config import settings
    from services.soc_api.security import JWT_ALGORITHM, JWT_ISSUER

    ahora = int(datetime.now(UTC).timestamp())
    viejo = jwt.encode(
        {"sub": "interno", "uid": 1, "iat": ahora, "exp": ahora + 600, "iss": JWT_ISSUER},
        settings.soc_jwt_secret, algorithm=JWT_ALGORITHM,
    )
    assert asyncio.run(current_user(_request(), _PgUsuario(set()), f"Bearer {viejo}", None))
    with pytest.raises(HTTPException):
        asyncio.run(current_user(_request(), _PgUsuario(set(), token_version=1),
                                 f"Bearer {viejo}", None))


# Datos mínimos para un tercero
class _PgPolitica:
    def __init__(self, filas: list[dict]) -> None:
        self.filas = filas
        self.consultas: list[str] = []

    async def fetch(self, sql: str, *args):
        self.consultas.append(sql)
        if "privacy_policy" in sql:
            return self.filas
        return []


def test_un_tercero_no_ve_la_linea_cruda_ni_usa_revelados() -> None:
    pg = _PgPolitica([{"category": "linea_cruda", "level": "completo"},
                      {"category": "usuario", "level": "completo"}])
    tercero = _usuario(roles=["analyst"], party_id=3)
    m = asyncio.run(privacy.cargar_masker(pg, tercero))
    assert m.nivel("linea_cruda") == "oculto"
    assert not any("privacy_reveals" in q for q in pg.consultas), "a un tercero no se le revela"


def test_a_un_tercero_lo_que_su_politica_no_dice_le_queda_en_el_minimo() -> None:
    """Una categoría sin fila queda `completo` para un interno y en el mínimo para un tercero."""
    vacia = _PgPolitica([])
    tercero = asyncio.run(privacy.cargar_masker(vacia, _usuario(roles=["custom"], party_id=3)))
    assert tercero.nivel("usuario") == "seudonimo"
    assert tercero.nivel("personal_soc") == "oculto"
    assert tercero.nivel("notas") == "oculto"
    interno = asyncio.run(privacy.cargar_masker(_PgPolitica([]), _usuario(roles=["custom"])))
    assert interno.ve_todo


class _PgAuditoria:
    def __init__(self) -> None:
        self.filas: list[tuple] = []

    async def execute(self, sql: str, *args):
        if "INSERT INTO audit_log" in sql:
            self.filas.append(args)
        return "INSERT 0 1"


def test_cada_lectura_de_un_tercero_queda_auditada_con_su_contrato() -> None:
    pg = _PgAuditoria()
    tercero = _usuario(id=901, party_id=3, dpa_ref="DPA-2026-014")
    asyncio.run(privacy.auditar_lectura(pg, tercero, "alert.viewed", "contrato-1"))
    payload = json.loads(pg.filas[0][3])
    assert payload == {"party_id": 3, "dpa_ref": "DPA-2026-014"}


# Alcance
def test_el_predicado_usa_los_parametros_pedidos_y_no_like() -> None:
    sql = alcance.predicado(9, 10)
    assert "NOT $9::bool" in sql and "us.user_id = $10::int" in sql
    # un prefijo con % o _ no se vuelve comodín
    assert "starts_with(" in sql and "LIKE" not in sql.upper()


class _PgProhibido:
    async def fetchval(self, *a):
        raise AssertionError("sin alcance no se consulta nada")

    fetchrow = fetch = fetchval


def test_sin_alcance_no_hay_consulta() -> None:
    interno = _usuario(restringido=False)
    assert asyncio.run(alcance.alerta_en_alcance(_PgProhibido(), interno, 1))
    assert asyncio.run(alcance.nodo_en_alcance(_PgProhibido(), interno, "10.0.0.1"))
    assert alcance.parametros(interno) == (False, 10)
    # un endpoint llamado como función, sin usuario resuelto, tampoco filtra
    assert alcance.parametros(object()) == (False, 0)


# Login con segundo factor
class _PgLogin:
    def __init__(self, *, consume: bool = True) -> None:
        self.acciones: list[str] = []
        self.consumidos: list[int] = []
        self.fallos = 0
        self.consume = consume

    async def execute(self, sql: str, *args):
        if "INSERT INTO audit_log" in sql:
            self.acciones.append(args[1])
        return "OK"

    async def fetchval(self, sql: str, *args):
        assert "mfa_last_step < $2" in sql, "el consumo del código es condicional"
        self.consumidos.append(args[1])
        return 1 if self.consume else None

    async def fetchrow(self, sql: str, *args):
        assert "failed_logins" in sql
        self.fallos += 1
        return {"locked_until": None}


def _fila_login(**kw) -> dict:
    return {"id": 10, "username": "tercero", "party_id": None, "mfa_enabled": False,
            "mfa_secret": None, "mfa_last_step": None, **kw}


def _login(otp: str | None = None):
    return auth_router.LoginIn(username="tercero", password="x", otp=otp)


def test_un_tercero_sin_mfa_no_entra() -> None:
    pg = _PgLogin()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(auth_router._segundo_factor(
            pg, _fila_login(party_id=3), _login(), datetime.now(UTC)))
    assert exc.value.status_code == 403
    assert pg.acciones == ["auth.mfa_missing"]


def test_con_mfa_y_sin_codigo_pide_el_codigo() -> None:
    with pytest.raises(HTTPException) as exc:
        asyncio.run(auth_router._segundo_factor(
            _PgLogin(), _fila_login(mfa_enabled=True, mfa_secret=SEMILLA_RFC), _login(),
            datetime.now(UTC)))
    assert exc.value.status_code == 401 and exc.value.detail == "mfa_requerido"


def test_un_codigo_valido_entra_y_queda_consumido() -> None:
    pg = _PgLogin()
    codigo = mfa.hotp(SEMILLA_RFC, mfa.paso())
    asyncio.run(auth_router._segundo_factor(
        pg, _fila_login(mfa_enabled=True, mfa_secret=SEMILLA_RFC), _login(codigo),
        datetime.now(UTC)))
    assert len(pg.consumidos) == 1 and pg.fallos == 0


def test_un_codigo_ya_usado_cuenta_como_intento_fallido() -> None:
    """De dos logins simultáneos con el mismo código, el segundo pierde el UPDATE."""
    pg = _PgLogin(consume=False)
    codigo = mfa.hotp(SEMILLA_RFC, mfa.paso())
    with pytest.raises(HTTPException) as exc:
        asyncio.run(auth_router._segundo_factor(
            pg, _fila_login(mfa_enabled=True, mfa_secret=SEMILLA_RFC), _login(codigo),
            datetime.now(UTC)))
    assert exc.value.status_code == 401
    assert pg.fallos == 1 and "auth.mfa_failed" in pg.acciones


# Doble aprobación
class _Tx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _PgFeedback:
    def __init__(self, *, propuesta: dict | None = None, choca: bool = False) -> None:
        self.propuesta = propuesta
        self.choca = choca
        self.sql: list[str] = []
        self.acciones: list[str] = []

    def transaction(self):
        return _Tx()

    async def fetchrow(self, sql: str, *args):
        self.sql.append(sql)
        if "FROM alerts" in sql:
            return {"id": args[0], "target_edges": "[]", "merged_into_id": None}
        if "FROM verdict_proposals" in sql:
            assert "FOR UPDATE" in sql
            return self.propuesta
        raise AssertionError(sql)

    async def fetchval(self, sql: str, *args):
        self.sql.append(sql)
        if "INSERT INTO verdict_proposals" in sql:
            if self.choca:
                raise type("UniqueViolation", (Exception,), {"sqlstate": "23505"})()
            return 77
        raise AssertionError(sql)

    async def execute(self, sql: str, *args):
        self.sql.append(sql)
        if "INSERT INTO audit_log" in sql:
            self.acciones.append(args[1])
        return "OK"


class _PgDecision(_PgFeedback):
    async def fetch(self, sql: str, *args):
        return []


class _SinGrafo:
    def session(self):
        raise AssertionError("una propuesta no toca el grafo")


_PROPONE = _usuario(id=20, permissions={"feedback:propose"}, party_id=3)
_APRUEBA = _usuario(id=30, username="jefe", permissions={"feedback:approve"})


def test_quien_solo_propone_deja_la_propuesta_sin_tocar_el_grafo_ni_la_alerta() -> None:
    pg = _PgFeedback()
    resp = asyncio.run(feedback.submit_feedback(
        5, feedback.FeedbackIn(verdict="false_positive"), conn=pg, neo4j=_SinGrafo(),
        user=_PROPONE))
    assert resp.status_code == 202
    assert json.loads(resp.body) == {"status": "proposed", "alert_id": 5, "proposal_id": 77,
                                     "verdict": "false_positive"}
    assert not any("alert_resolutions" in q or "UPDATE alerts" in q for q in pg.sql)
    assert pg.acciones == ["feedback.proposed"]


def test_una_segunda_propuesta_pendiente_es_409() -> None:
    with pytest.raises(HTTPException) as exc:
        asyncio.run(feedback.submit_feedback(
            5, feedback.FeedbackIn(verdict="inconclusive"), conn=_PgFeedback(choca=True),
            neo4j=_SinGrafo(), user=_PROPONE))
    assert exc.value.status_code == 409


def _propuesta(**kw) -> dict:
    return {"id": 77, "proposed_by": 20, "verdict": "false_positive", "notes": None,
            "retain": "[]", "state": "pending", "proposer": "tercero", **kw}


def test_nadie_aprueba_su_propia_propuesta() -> None:
    mismo = _usuario(id=20, permissions={"feedback:approve"})
    with pytest.raises(HTTPException) as exc:
        asyncio.run(feedback.approve_proposal(
            5, 77, None, conn=_PgFeedback(propuesta=_propuesta()), neo4j=_SinGrafo(),
            user=mismo))
    assert exc.value.status_code == 403 and "cuatro ojos" in exc.value.detail


def test_un_tercero_no_aprueba_aunque_tenga_el_permiso() -> None:
    otro_tercero = _usuario(id=40, permissions={"feedback:approve"}, party_id=4)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(feedback.approve_proposal(
            5, 77, None, conn=_PgFeedback(propuesta=_propuesta()), neo4j=_SinGrafo(),
            user=otro_tercero))
    assert exc.value.status_code == 403


@pytest.mark.parametrize("estado", ["approved", "rejected"])
def test_una_propuesta_ya_decidida_no_se_decide_otra_vez(estado: str) -> None:
    with pytest.raises(HTTPException) as exc:
        asyncio.run(feedback.approve_proposal(
            5, 77, None, conn=_PgFeedback(propuesta=_propuesta(state=estado)),
            neo4j=_SinGrafo(), user=_APRUEBA))
    assert exc.value.status_code == 409


def test_decidir_una_propuesta_no_muestra_al_personal_en_claro() -> None:
    masker = privacy.Masker(niveles={"personal_soc": "oculto"}, clave=b"k" * 32)
    aprobada = asyncio.run(feedback.approve_proposal(
        5, 77, None, conn=_PgDecision(propuesta=_propuesta()), neo4j=_SinGrafo(),
        user=_APRUEBA, masker=masker))
    rechazada = asyncio.run(feedback.reject_proposal(
        5, 77, feedback.DecisionIn(reason="falta evidencia"),
        conn=_PgDecision(propuesta=_propuesta()), user=_APRUEBA, masker=masker))
    assert aprobada["proposed_by"] == rechazada["proposed_by"] == "t."


def test_rechazar_exige_motivo() -> None:
    with pytest.raises(HTTPException) as exc:
        asyncio.run(feedback.reject_proposal(
            5, 77, feedback.DecisionIn(reason="  "), conn=_PgFeedback(), user=_APRUEBA))
    assert exc.value.status_code == 422


# Altas, movimientos y bajas
def test_el_patch_distingue_null_de_ausente() -> None:
    assert UserPatch.model_validate({}).model_dump(exclude_unset=True) == {}
    assert UserPatch.model_validate({"team_id": None}).model_dump(exclude_unset=True) == {
        "team_id": None
    }


def test_is_active_null_no_es_un_estado() -> None:
    with pytest.raises(ValidationError):
        UserPatch.model_validate({"is_active": None})


def test_el_vencimiento_lleva_zona_horaria() -> None:
    with pytest.raises(ValidationError):
        UserPatch.model_validate({"access_expires_at": "2026-12-31T23:59:59"})
    UserPatch.model_validate({"access_expires_at": "2026-12-31T23:59:59Z"})


def test_un_administrador_no_se_administra_a_si_mismo() -> None:
    with pytest.raises(HTTPException) as exc:
        _no_a_uno_mismo(1, _usuario(id=1), "el estado")
    assert exc.value.status_code == 400
    _no_a_uno_mismo(2, _usuario(id=1), "el estado")


def test_un_alcance_vacio_no_se_acepta() -> None:
    with pytest.raises(ValidationError):
        ScopeIn(name="todo")
    s = ScopeIn(name="sucursales", asset_prefixes=[" 10.20.1. ", "", "10.20.1. "])
    assert s.asset_prefixes == ["10.20.1."]


def test_un_dpa_que_vence_antes_de_empezar_no_se_acepta() -> None:
    with pytest.raises(ValidationError):
        PartyIn(name="MSSP", dpa_ref="DPA-1", dpa_valid_from="2026-10-10",
                dpa_valid_to="2026-10-01")


# La auditoría vista por un auditor externo
def _auditor() -> privacy.Masker:
    niveles = {c: n[-1] for c, n in privacy.NIVELES_POR_CATEGORIA.items()}
    return privacy.Masker(niveles=niveles, clave=b"k" * 32)


def _fila(**kw) -> dict:
    return {
        "id": 1, "ts": "2026-10-10T00:00:00+00:00", "actor": "mtorres", "action": "auth.login",
        "target": "mtorres", "payload": {"remember": True}, "source_ip": "10.0.0.7",
        "forwarded_for": None, "user_agent": "Firefox", "outcome": "success",
        "chain_seq": 4, "prev_hash": "a" * 64, "row_hash": "b" * 64, **kw,
    }


def test_el_auditor_ve_seudonimos_estables_y_sin_origen() -> None:
    m = _auditor()
    a = audit_router.fila_visible(m, _fila())
    b = audit_router.fila_visible(m, _fila(action="alert.feedback", target="12"))
    assert a["actor"] == b["actor"] != "mtorres", "la misma persona, el mismo seudónimo"
    assert a["actor"].startswith("usr-") and a["target"] == a["actor"]
    assert a["source_ip"] is None and a["user_agent"] is None
    assert b["target"] == "12", "un número de alerta no es un dato personal"
    # el eslabón se ve siempre: es lo que se audita
    assert a["row_hash"] == "b" * 64 and a["chain_seq"] == 4


def test_el_payload_es_lista_blanca_tambien_adentro() -> None:
    fila = _fila(action="party.updated", target="MSSP",
                 payload={"antes": {"contact": "Juan Pérez", "active": True},
                          "despues": {"contact": "Ana Gómez", "active": False},
                          "notas": "habló con jperez"})
    vista = audit_router.fila_visible(_auditor(), fila)["payload"]
    assert vista["antes"] == {"contact": privacy.OCULTO, "active": True}
    assert vista["despues"] == {"contact": privacy.OCULTO, "active": False}
    assert vista["notas"] == privacy.OCULTO


def test_la_configuracion_se_ve_entera() -> None:
    fila = _fila(action="settings.updated", payload={"antes": {"x_days": 7}, "despues": {"x_days": 9}})
    assert audit_router.fila_visible(_auditor(), fila)["payload"] == fila["payload"]


def test_un_activo_objetivo_sale_con_el_nivel_del_rol_y_un_par_oculto() -> None:
    m = _auditor()
    activo = audit_router.fila_visible(m, _fila(action="asset.viewed", target="10.20.1.14"))
    assert activo["target"] != "10.20.1.14" and activo["target"].startswith("ip-")
    par = audit_router.fila_visible(m, _fila(action="edge.viewed", target="10.0.0.1-10.0.0.2"))
    assert par["target"] == privacy.OCULTO
    ruta = audit_router.fila_visible(m, _fila(action="authz.denied", target="/graph/node/x/context"))
    assert ruta["target"] == "/graph/node/…"


def test_quien_ve_todo_recibe_la_fila_igual() -> None:
    fila = _fila(payload={"motivo": "x", "notas": "y"})
    assert audit_router.fila_visible(privacy.masker_completo(), fila) == fila


# Terceros y alcances por la API, contra un doble
class _ErrorDeBase(Exception):
    """Como los errores de asyncpg: el router sólo mira el `sqlstate`."""

    def __init__(self, sqlstate: str) -> None:
        super().__init__(sqlstate)
        self.sqlstate = sqlstate


HOY = datetime.now(UTC).date()


class _PgTerceros:
    """`external_parties`, `access_scopes`, `user_scopes` y `audit_log` en memoria."""

    def __init__(self) -> None:
        self.terceros: dict[int, dict] = {
            3: {"id": 3, "name": "Consultora", "dpa_ref": "DPA-7",
                "dpa_valid_from": HOY - timedelta(days=30), "dpa_valid_to": HOY + timedelta(days=30),
                "country": "AR", "contact": None, "active": True, "created_by": "admin",
                "created_at": datetime(2026, 9, 1, tzinfo=UTC)},
        }
        self.alcances: dict[int, dict] = {
            11: {"id": 11, "name": "prod", "environments": ["prod"], "asset_prefixes": [],
                 "min_severity": None, "description": None, "created_by": "admin",
                 "created_at": datetime(2026, 9, 1, tzinfo=UTC)},
            12: {"id": 12, "name": "criticas", "environments": [], "asset_prefixes": [],
                 "min_severity": "high", "description": None, "created_by": "admin",
                 "created_at": datetime(2026, 9, 1, tzinfo=UTC)},
        }
        self.usuarios = {6: {"id": 6, "username": "mssp.ana", "party_id": 3},
                         5: {"id": 5, "username": "mtorres", "party_id": None}}
        self.asignados: dict[int, list[int]] = {6: [11]}
        self.actividad = [
            {"actor": "mssp.ana", "action": "alert.viewed", "outcome": "success", "n": 4,
             "ultima": datetime(2026, 10, 15, 9, tzinfo=UTC)},
        ]
        self.auditoria: list[dict] = []
        self.falla: str | None = None  # sqlstate del próximo INSERT/UPDATE

    def acciones(self) -> list[str]:
        return [a["action"] for a in self.auditoria]

    def transaction(self):
        class _Tx:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *_):
                return False

        return _Tx()

    def _fallar(self) -> None:
        if self.falla is not None:
            sqlstate, self.falla = self.falla, None
            raise _ErrorDeBase(sqlstate)

    def _tercero(self, pid: int) -> dict:
        return {**self.terceros[pid],
                "users": sum(1 for u in self.usuarios.values() if u["party_id"] == pid)}

    def _alcance(self, sid: int) -> dict:
        return {**self.alcances[sid],
                "users": sum(sid in s for s in self.asignados.values())}

    async def fetch(self, sql: str, *args):
        from services.soc_api.routers import parties

        if sql == parties._PARTY_SELECT + " GROUP BY p.id ORDER BY p.name":
            return [self._tercero(p) for p in sorted(self.terceros)]
        if sql == parties._SCOPE_SELECT + " GROUP BY s.id ORDER BY s.name":
            return [self._alcance(s) for s in sorted(self.alcances)]
        if "WHERE u.party_id = $1" in sql:
            return [{**u, "full_name": None, "is_active": True, "last_login_at": None,
                     "access_expires_at": None, "mfa_enabled": True, "locked_until": None,
                     "roles": ["analyst"], "scopes": ["prod"]}
                    for u in self.usuarios.values() if u["party_id"] == args[0]]
        if "FROM audit_log" in sql:
            assert args[1] in (7, 90)
            return [a for a in self.actividad if a["actor"] in args[0]]
        if sql == "SELECT id FROM access_scopes WHERE id = ANY($1::int[])":
            return [{"id": i} for i in args[0] if i in self.alcances]
        if sql.startswith("SELECT scope_id FROM user_scopes"):
            return [{"scope_id": s} for s in sorted(self.asignados.get(args[0], []))]
        raise AssertionError(f"fetch inesperado: {sql[:80]}")

    async def fetchval(self, sql: str, *args):
        self._fallar()
        if "INSERT INTO external_parties" in sql:
            pid = max(self.terceros) + 1
            claves = ("name", "dpa_ref", "dpa_valid_from", "dpa_valid_to", "country", "contact",
                      "created_by")
            self.terceros[pid] = {"id": pid, **dict(zip(claves, args, strict=True)),
                                  "active": True, "created_at": datetime.now(UTC)}
            return pid
        if "INSERT INTO access_scopes" in sql:
            sid = max(self.alcances) + 1
            claves = ("name", "environments", "asset_prefixes", "min_severity", "description",
                      "created_by")
            self.alcances[sid] = {"id": sid, **dict(zip(claves, args, strict=True)),
                                  "created_at": datetime.now(UTC)}
            return sid
        raise AssertionError(f"fetchval inesperado: {sql[:80]}")

    async def fetchrow(self, sql: str, *args):
        from services.soc_api.routers import parties

        if sql == parties._PARTY_SELECT + " WHERE p.id = $1 GROUP BY p.id":
            return self._tercero(args[0]) if args[0] in self.terceros else None
        if sql == parties._SCOPE_SELECT + " WHERE s.id = $1 GROUP BY s.id":
            return self._alcance(args[0])
        if sql.startswith("SELECT * FROM external_parties"):
            return dict(self.terceros[args[0]]) if args[0] in self.terceros else None
        if sql.startswith("SELECT * FROM access_scopes"):
            return dict(self.alcances[args[0]]) if args[0] in self.alcances else None
        if sql.startswith("SELECT s.name, count(us.user_id)"):
            if args[0] not in self.alcances:
                return None
            return {"name": self.alcances[args[0]]["name"], "users": self._alcance(args[0])["users"]}
        if sql == "SELECT id, username, party_id FROM users WHERE id = $1":
            return self.usuarios.get(args[0])
        raise AssertionError(f"fetchrow inesperado: {sql[:80]}")

    async def execute(self, sql: str, *args):
        from services.common.auditoria import SQL_REGISTRO

        if sql == SQL_REGISTRO:
            self.auditoria.append({"actor": args[0], "action": args[1], "target": args[2],
                                   "payload": json.loads(args[3])})
        elif sql.startswith(("UPDATE external_parties SET", "UPDATE access_scopes SET")):
            self._fallar()
            tabla = self.terceros if "external_parties" in sql else self.alcances
            columnas = [c.split(" = ")[0] for c in sql.split(" SET ")[1].split(" WHERE")[0].split(", ")]
            tabla[args[0]].update(zip(columnas, args[1:], strict=True))
        elif sql == "DELETE FROM access_scopes WHERE id = $1":
            del self.alcances[args[0]]
        elif sql == "DELETE FROM user_scopes WHERE user_id = $1":
            self.asignados.pop(args[0], None)
        else:
            raise AssertionError(f"execute inesperado: {sql[:80]}")
        return "OK"

    async def executemany(self, sql: str, filas):
        assert sql == "INSERT INTO user_scopes (user_id, scope_id) VALUES ($1, $2)"
        for uid, sid in filas:
            self.asignados.setdefault(uid, []).append(sid)


_ADMIN_TERCEROS = _usuario(id=1, username="admin", permissions={"parties:admin"})


def _dpa(**kw) -> PartyIn:
    base = {"name": " Nueva SOC ", "dpa_ref": "DPA-9", "dpa_valid_from": HOY,
            "dpa_valid_to": HOY + timedelta(days=365), "country": " ", "contact": "soc@x.y"}
    return PartyIn(**{**base, **kw})


def test_alta_de_un_tercero_con_su_dpa_vigente() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    out = asyncio.run(parties.create_party(_dpa(), conn=pg, actor=_ADMIN_TERCEROS))
    assert (out["name"], out["country"], out["vigente"], out["users"]) == (
        "Nueva SOC", None, True, 0
    )
    assert pg.acciones() == ["party.created"]
    listado = asyncio.run(parties.list_parties(conn=pg, _u=_ADMIN_TERCEROS))
    assert [p["name"] for p in listado["items"]] == ["Consultora", "Nueva SOC"]
    assert listado["items"][0]["users"] == 1


@pytest.mark.parametrize(
    ("sqlstate", "codigo", "texto"),
    [("23505", 409, "ya existe un tercero"), ("23514", 422, "revisá la vigencia"),
     ("23502", 422, "obligatorio")],
)
def test_los_errores_que_el_cliente_puede_corregir_son_legibles(sqlstate, codigo, texto) -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.falla = sqlstate
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.create_party(_dpa(), conn=pg, actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == codigo and texto in exc.value.detail
    assert pg.auditoria == []


def test_un_error_de_base_desconocido_no_se_disfraza() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.falla = "XX000"
    with pytest.raises(_ErrorDeBase):
        asyncio.run(parties.create_party(_dpa(), conn=pg, actor=_ADMIN_TERCEROS))


def test_desactivar_un_tercero_lo_deja_fuera_de_vigencia_y_audita_el_antes() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    out = asyncio.run(parties.update_party(
        3, parties.PartyPatch(active=False, contact=" nuevo@x.y "), conn=pg, actor=_ADMIN_TERCEROS
    ))
    assert out["vigente"] is False and out["contact"] == "nuevo@x.y"
    [registro] = pg.auditoria
    assert registro["payload"]["antes"] == {"active": True, "contact": None}


@pytest.mark.parametrize(
    ("pid", "cambios", "sqlstate", "codigo"),
    [(3, {}, None, 400), (99, {"active": False}, None, 404), (3, {"dpa_ref": "x"}, "23514", 422)],
    ids=["vacio", "inexistente", "check"],
)
def test_ediciones_invalidas_de_un_tercero(pid, cambios, sqlstate, codigo) -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.falla = sqlstate
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.update_party(pid, parties.PartyPatch(**cambios), conn=pg,
                                         actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == codigo


def test_un_error_desconocido_al_editar_un_tercero_no_se_disfraza() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.falla = "XX000"
    with pytest.raises(_ErrorDeBase):
        asyncio.run(parties.update_party(3, parties.PartyPatch(active=False), conn=pg,
                                         actor=_ADMIN_TERCEROS))


def test_la_revision_de_accesos_junta_cuentas_y_actividad_y_queda_auditada() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    out = asyncio.run(parties.access_report(3, days=7, conn=pg, actor=_ADMIN_TERCEROS))
    [cuenta] = out["users"]
    assert cuenta["username"] == "mssp.ana" and cuenta["scopes"] == ["prod"]
    assert cuenta["activity"] == [{"action": "alert.viewed", "outcome": "success", "count": 4,
                                   "last": "2026-10-15T09:00:00+00:00"}]
    assert out["party"]["vigente"] is True and out["days"] == 7
    assert pg.auditoria[-1]["action"] == "party.access_report"
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.access_report(99, days=7, conn=pg, actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == 404


def test_alta_y_listado_de_alcances_sin_vacios_ni_repetidos() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    body = ScopeIn(name=" lab ", environments=["lab", " lab", ""], asset_prefixes=["10.30."],
                   description="  ")
    out = asyncio.run(parties.create_scope(body, conn=pg, actor=_ADMIN_TERCEROS))
    assert (out["name"], out["environments"], out["description"]) == ("lab", ["lab"], None)
    nombres = [s["name"] for s in asyncio.run(parties.list_scopes(conn=pg, _u=_ADMIN_TERCEROS))["items"]]
    assert nombres == ["prod", "criticas", "lab"]
    pg.falla = "23505"
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.create_scope(body, conn=pg, actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == 409
    pg.falla = "XX000"
    with pytest.raises(_ErrorDeBase):
        asyncio.run(parties.create_scope(body, conn=pg, actor=_ADMIN_TERCEROS))


def test_editar_un_alcance_no_puede_dejarlo_sin_restriccion() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.update_scope(11, parties.ScopePatch(environments=[]), conn=pg,
                                         actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == 422 and pg.alcances[11]["environments"] == ["prod"]

    out = asyncio.run(parties.update_scope(
        11, parties.ScopePatch(environments=["prod", "dr"], min_severity="medium"), conn=pg,
        actor=_ADMIN_TERCEROS,
    ))
    assert out["environments"] == ["prod", "dr"] and out["users"] == 1
    assert pg.auditoria[-1]["payload"]["antes"] == {"environments": ["prod"], "min_severity": None}


@pytest.mark.parametrize(
    ("sid", "cambios", "sqlstate", "esperado"),
    [(11, {}, None, 400), (99, {"name": "xx"}, None, 404), (11, {"name": "criticas"}, "23505", 409)],
    ids=["vacio", "inexistente", "nombre_repetido"],
)
def test_ediciones_invalidas_de_un_alcance(sid, cambios, sqlstate, esperado) -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.falla = sqlstate
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.update_scope(sid, parties.ScopePatch(**cambios), conn=pg,
                                         actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == esperado


def test_un_error_desconocido_al_editar_un_alcance_no_se_disfraza() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.falla = "XX000"
    with pytest.raises(_ErrorDeBase):
        asyncio.run(parties.update_scope(11, parties.ScopePatch(name="otro"), conn=pg,
                                         actor=_ADMIN_TERCEROS))


def test_un_alcance_asignado_no_se_borra_y_uno_libre_si() -> None:
    """Quitarle a una cuenta interna su único alcance la dejaría sin restricción."""
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.delete_scope(11, conn=pg, actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == 409 and 11 in pg.alcances
    assert asyncio.run(parties.delete_scope(12, conn=pg, actor=_ADMIN_TERCEROS)) == {
        "status": "ok", "id": 12,
    }
    assert 12 not in pg.alcances and pg.acciones() == ["scope.deleted"]
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.delete_scope(12, conn=pg, actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == 404


def test_reemplazar_los_alcances_de_una_cuenta() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    out = asyncio.run(parties.set_user_scopes(
        6, parties.UserScopesIn(scope_ids=[12, 11, 12]), conn=pg, actor=_ADMIN_TERCEROS
    ))
    assert out == {"id": 6, "username": "mssp.ana", "scope_ids": [11, 12], "restringido": True}
    assert pg.auditoria[-1]["payload"] == {"antes": [11], "despues": [11, 12],
                                           "sin_restriccion": False}


def test_quitarle_los_alcances_a_una_interna_queda_auditado_como_sin_restriccion() -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    pg.asignados[5] = [12]
    out = asyncio.run(parties.set_user_scopes(5, parties.UserScopesIn(), conn=pg,
                                              actor=_ADMIN_TERCEROS))
    assert out["restringido"] is False
    assert pg.auditoria[-1]["payload"]["sin_restriccion"] is True


@pytest.mark.parametrize(
    ("uid", "ids", "codigo", "texto"),
    [(1, [11], 400, "otro administrador"), (99, [11], 404, "no existe"),
     (6, [11, 77], 400, "alcance inexistente: 77")],
    ids=["a_si_mismo", "usuario_inexistente", "alcance_inexistente"],
)
def test_asignaciones_invalidas_de_alcances(uid, ids, codigo, texto) -> None:
    from services.soc_api.routers import parties

    pg = _PgTerceros()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(parties.set_user_scopes(uid, parties.UserScopesIn(scope_ids=ids), conn=pg,
                                            actor=_ADMIN_TERCEROS))
    assert exc.value.status_code == codigo and texto in exc.value.detail
    assert pg.asignados == {6: [11]}


def test_un_dpa_sin_nombre_util_no_se_acepta() -> None:
    with pytest.raises(ValidationError, match="obligatorios"):
        PartyIn(name="   ", dpa_ref="x", dpa_valid_from=HOY, dpa_valid_to=HOY)


# Contra PostgreSQL real: el SQL del alcance y la aprobación
@pytest.mark.integration
def test_alcance_y_cuatro_ojos_contra_postgres_real() -> None:
    asyncio.run(_real())


async def _real() -> None:
    from services.common.clients import connect_postgres
    from services.soc_api.routers import alerts as alerts_router

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    if not await conn.fetchval("SELECT to_regclass('verdict_proposals') IS NOT NULL"):
        await conn.close()
        pytest.skip("falta la migración 0020 (docker compose up -d postgres-init)")
    tx = conn.transaction()
    await tx.start()
    try:
        hoy = datetime.now(UTC).date()
        party = await conn.fetchval(
            "INSERT INTO external_parties (name, dpa_ref, dpa_valid_from, dpa_valid_to) "
            "VALUES ('mssp-test-plan-c', 'DPA-T', $1, $2) RETURNING id",
            hoy - timedelta(days=1), hoy + timedelta(days=30),
        )
        scope = await conn.fetchval(
            "INSERT INTO access_scopes (name, asset_prefixes) "
            "VALUES ('scope-test-plan-c', ARRAY['10.99.1.']) RETURNING id"
        )
        uid_t = await conn.fetchval(
            "INSERT INTO users (username, password_hash, party_id) "
            "VALUES ('tercero-test-plan-c', 'x', $1) RETURNING id", party,
        )
        uid_i = await conn.fetchval(
            "INSERT INTO users (username, password_hash) "
            "VALUES ('interno-test-plan-c', 'x') RETURNING id"
        )
        await conn.execute(
            "INSERT INTO user_roles (user_id, role_id) "
            "SELECT $1, id FROM roles WHERE name = 'analyst'", uid_t,  # rol interno a propósito
        )
        await conn.execute("INSERT INTO user_scopes VALUES ($1, $2)", uid_t, scope)

        async def alerta(nodo: str) -> int:
            return await conn.fetchval(
                "INSERT INTO alerts (window_start, window_end, score, severity, title, "
                "target_nodes) VALUES (now() - interval '5 minutes', now(), 0.9, 'high', "
                "'plan-c', $1::jsonb) RETURNING id",
                json.dumps([nodo]),
            )

        dentro, fuera = await alerta("10.99.1.5"), await alerta("10.88.0.1")

        tercero = await load_user(conn, "tercero-test-plan-c")
        assert tercero.restringido and tercero.party_id == party
        assert tercero.permissions <= PERMISOS_DE_TERCERO and not tercero.can("pii:reveal")

        # alcance: el listado, el detalle, los activos y la ventana
        masker = await privacy.cargar_masker(conn, tercero)
        page = await alerts_router.list_alerts(
            status=None, severity=None, team=None, q=None, analyst=None,
            include_suppressed=True, limit=500, offset=0, conn=conn, _u=tercero, masker=masker,
        )
        ids = {it["id"] for it in page["items"]}
        assert dentro in ids and fuera not in ids and page["total"] == len(ids)
        assert await alcance.alerta_en_alcance(conn, tercero, dentro)
        assert not await alcance.alerta_en_alcance(conn, tercero, fuera)
        with pytest.raises(HTTPException) as exc:
            await alerts_router.get_alert(fuera, conn=conn, _u=tercero, masker=masker)
        assert exc.value.status_code == 404
        assert await alcance.nodo_en_alcance(conn, tercero, "10.99.1.5")
        assert not await alcance.nodo_en_alcance(conn, tercero, "10.88.0.1")
        ventana = await alcance.ventana_de_nodos(conn, tercero, ("10.99.1.5",))
        assert ventana is not None and ventana[1] - ventana[0] >= timedelta(hours=2)
        assert await alcance.ventana_de_nodos(conn, tercero, ("10.99.1.5", "10.88.0.1")) is None

        # cuatro ojos: propone el tercero, aprueba el interno
        resp = await feedback.submit_feedback(
            dentro, feedback.FeedbackIn(verdict="false_positive", notes="backup agendado"),
            conn=conn, neo4j=_SinGrafo(), user=tercero,
        )
        assert resp.status_code == 202
        pid = json.loads(resp.body)["proposal_id"]
        assert await conn.fetchval("SELECT status FROM alerts WHERE id = $1", dentro) == "open"

        interno = _usuario(id=uid_i, username="interno-test-plan-c",
                           permissions={"feedback:approve"})
        # alerta sin aristas: aplicar el veredicto no necesita Neo4j
        out = await feedback.approve_proposal(dentro, pid, None, conn=conn, neo4j=_SinGrafo(),
                                              user=interno)
        assert out["approved_by"] == "interno-test-plan-c"
        res = await conn.fetchrow(
            "SELECT analyst_id, approved_by, verdict::text AS verdict FROM alert_resolutions "
            "WHERE alert_id = $1", dentro,
        )
        assert (res["analyst_id"], res["approved_by"], res["verdict"]) == (
            uid_t, uid_i, "false_positive")
        assert await conn.fetchval(
            "SELECT state FROM verdict_proposals WHERE id = $1", pid) == "approved"
        # el CHECK de la base también impone los cuatro ojos
        with pytest.raises(Exception, match="cuatro_ojos"):
            await conn.execute(
                "UPDATE verdict_proposals SET decided_by = proposed_by WHERE id = $1", pid)
    finally:
        await tx.rollback()
        await conn.close()
