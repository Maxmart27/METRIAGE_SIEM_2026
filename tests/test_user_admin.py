"""Administración de usuarios: alta con clave temporal, bloqueo del primer ingreso, edición,
baja y MFA.

Protege quién puede hacer qué y que cada cambio de acceso cierre las sesiones y quede auditado
sin exponer secretos.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
from datetime import UTC, datetime

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.common.auditoria import SQL_REGISTRO
from services.common.config import settings
from services.soc_api.privacy import Masker
from services.soc_api.rbac import CurrentUser, _block_if_password_expired
from services.soc_api.routers import users as users_router
from services.soc_api.routers.users import (
    PasswordReset,
    UserCreate,
    UserPatch,
    _initials,
)
from services.soc_api.security import MIN_PASSWORD_LENGTH, verify_password


def usuario(**kw) -> CurrentUser:
    base = {
        "id": 1,
        "username": "jperez",
        "segment": None,
        "permissions": {"alerts:read"},
    }
    return CurrentUser(**{**base, **kw})


# Bloqueo mientras la clave sea temporal
@pytest.mark.parametrize(
    "ruta", ["/auth/me", "/auth/change-password", "/auth/logout", "/auth/me/"]
)
def test_con_clave_temporal_se_puede_cambiarla_y_mirarse_a_uno_mismo(ruta):
    _block_if_password_expired(usuario(must_change_password=True), ruta)


@pytest.mark.parametrize(
    "ruta",
    [
        "/alerts",
        "/alerts/1",
        "/alerts/1/feedback",
        "/graph/node/10.20.1.14",
        "/dashboard/summary",
        "/users",
        "/settings",
    ],
)
def test_con_clave_temporal_el_resto_de_la_api_responde_403(ruta):
    """El bloqueo vive en el backend: en el frontend se saltearía con un `curl`."""
    with pytest.raises(HTTPException) as exc:
        _block_if_password_expired(usuario(must_change_password=True), ruta)
    assert exc.value.status_code == 403
    assert "contraseña" in exc.value.detail


def test_sin_clave_temporal_no_se_bloquea_nada():
    _block_if_password_expired(usuario(must_change_password=False), "/alerts")


def test_un_superusuario_con_clave_temporal_tambien_queda_bloqueado():
    """`admin:all` da permisos, no exceptúa del cambio de contraseña."""
    admin = usuario(permissions={"admin:all"}, must_change_password=True)
    assert admin.is_superuser
    with pytest.raises(HTTPException):
        _block_if_password_expired(admin, "/users")


# Validación del alta
def test_el_alta_normaliza_el_usuario_y_el_correo():
    u = UserCreate(
        username="  JPerez  ",
        password="temporal",
        full_name="  J. Pérez ",
        email="  J.Perez@Corp.Local ",
    )
    assert u.username == "jperez"
    assert u.email == "j.perez@corp.local"
    assert u.full_name == "J. Pérez"
    assert u.roles == ["analyst"]


@pytest.mark.parametrize(
    "username",
    [
        "ab",  # muy corto
        "1jperez",  # empieza con número
        "j perez",  # espacio
        "j@perez",  # arroba
        "Jose;DROP",  # puntuación rara
        "",
    ],
)
def test_usuarios_invalidos_se_rechazan(username):
    with pytest.raises(ValidationError):
        UserCreate(username=username, password="temporal")


def test_una_contrasena_mas_corta_que_el_minimo_se_rechaza():
    corta = "x" * (MIN_PASSWORD_LENGTH - 1)
    with pytest.raises(ValidationError):
        UserCreate(username="jperez", password=corta)


def test_el_correo_vacio_queda_en_nulo_no_en_cadena_vacia():
    """`users.email` es UNIQUE: dos altas sin correo guardadas como '' colisionarían."""
    assert UserCreate(username="jperez", password="temporal", email="   ").email is None
    assert UserCreate(username="mlopez", password="temporal").email is None


@pytest.mark.parametrize("email", ["sin-arroba", "@corp.local", "j@", "a b@c.d", "a@b@c"])
def test_correos_invalidos_se_rechazan(email):
    with pytest.raises(ValidationError):
        UserCreate(username="jperez", password="temporal", email=email)


def test_el_alta_exige_al_menos_un_rol():
    with pytest.raises(ValidationError):
        UserCreate(username="jperez", password="temporal", roles=[])


# Iniciales del avatar
@pytest.mark.parametrize(
    ("full_name", "username", "esperado"),
    [
        ("J. Pérez", "jperez", "JP"),
        ("María Fernanda Gómez", "mgomez", "MF"),  # dos, no tres
        ("Jefe de SOC", "jefe", "JD"),
        (None, "jperez", "JP"),
        ("", "ab", "AB"),
        ("   ", "zz", "ZZ"),
    ],
)
def test_iniciales(full_name, username, esperado):
    assert _initials(full_name, username) == esperado


# Postura por defecto
def test_el_fallback_x_user_viene_apagado():
    """Encendido, cualquiera entra sin contraseña con sólo mandar la cabecera."""
    assert settings.soc_allow_header_auth is False


# Los endpoints contra un doble de PostgreSQL
def run(coro):
    return asyncio.run(coro)


class _Unicidad(Exception):
    """Como `asyncpg.UniqueViolationError`: el router sólo mira el `sqlstate`."""

    sqlstate = "23505"


_ROLES = {"analyst": 1, "lead": 2, "admin": 3, "viewer": 4}


class FakePg:
    """`users`, `user_roles`, `teams`, `external_parties` y `user_scopes` en memoria."""

    def __init__(self) -> None:
        self.usuarios: dict[int, dict] = {
            1: self._fila(1, "admin", roles=["admin"]),
            5: self._fila(5, "mtorres", full_name="M. Torres", team_id=1, roles=["analyst"]),
            6: self._fila(6, "mssp.ana", party_id=3, roles=["analyst"], mfa_enabled=True),
            7: self._fila(7, "baja", is_active=False, roles=["viewer"]),
        }
        self.alcances: dict[int, list[int]] = {6: [11, 12]}
        self.auditoria: list[dict] = []
        self.transacciones = 0

    @staticmethod
    def _fila(uid: int, username: str, roles: list[str], **kw) -> dict:
        fila = {
            "id": uid, "username": username, "full_name": None, "initials": username[:2].upper(),
            "email": None, "last_login_at": None, "must_change_password": False,
            "is_active": True, "team_id": None, "party_id": None, "access_expires_at": None,
            "mfa_enabled": False, "mfa_secret": None, "password_hash": None,
            "token_version": 0, "roles": sorted(roles),
        }
        fila.update(kw)
        return fila

    def acciones(self) -> list[str]:
        return [a["action"] for a in self.auditoria]

    def transaction(self):
        pg = self

        class _Tx:
            async def __aenter__(self):
                pg.transacciones += 1
                self.foto = copy.deepcopy((pg.usuarios, pg.alcances, pg.auditoria))

            async def __aexit__(self, exc_type, *_):
                if exc_type is not None:
                    pg.usuarios, pg.alcances, pg.auditoria = self.foto
                return False

        return _Tx()

    def _vista(self, uid: int) -> dict:
        u = self.usuarios[uid]
        return {
            **{k: u[k] for k in ("id", "username", "full_name", "initials", "email",
                                 "last_login_at", "must_change_password", "is_active",
                                 "team_id", "party_id", "access_expires_at", "mfa_enabled",
                                 "roles")},
            "team": {1: "Alpha"}.get(u["team_id"]),
            "party": {3: "Consultora"}.get(u["party_id"]),
        }

    async def fetch(self, sql: str, *args):
        if sql.startswith("SELECT id, name FROM roles WHERE name = ANY"):
            return [{"id": _ROLES[n], "name": n} for n in args[0] if n in _ROLES]
        if "FROM user_roles ur JOIN roles r" in sql:
            return [{"name": n} for n in self.usuarios[args[0]]["roles"]]
        if sql.startswith("DELETE FROM user_scopes"):
            return [{"scope_id": s} for s in self.alcances.pop(args[0], [])]
        if "WHERE u.is_active OR $1::bool" in sql:
            return [
                {**self._vista(u["id"]), "password_changed_at": None, "locked_until": None,
                 "scope_ids": self.alcances.get(u["id"], [])}
                for u in self.usuarios.values() if u["is_active"] or args[0]
            ]
        if "FROM teams t" in sql:
            return [{"id": 1, "name": "Alpha", "members": 1}]
        if "LEFT JOIN role_permissions rp" in sql:
            return [{"name": "analyst", "description": "Analista", "permissions": ["alerts:read"]}]
        raise AssertionError(f"fetch inesperado: {sql[:80]}")

    async def fetchval(self, sql: str, *args):
        if sql == "SELECT 1 FROM teams WHERE id = $1":
            return 1 if args[0] == 1 else None
        if sql == "SELECT 1 FROM external_parties WHERE id = $1":
            return 1 if args[0] == 3 else None
        if "INSERT INTO users" in sql:
            username, email, password_hash, full_name, initials, segment, team_id, por, \
                party_id, vence = args
            if any(u["username"] == username for u in self.usuarios.values()):
                raise _Unicidad("duplicate key value violates unique constraint")
            uid = max(self.usuarios) + 1
            self.usuarios[uid] = self._fila(
                uid, username, roles=[], email=email, password_hash=password_hash,
                full_name=full_name, initials=initials, team_id=team_id, party_id=party_id,
                access_expires_at=vence, must_change_password=True,
            )
            return uid
        raise AssertionError(f"fetchval inesperado: {sql[:80]}")

    async def fetchrow(self, sql: str, *args):
        if "FROM users WHERE id = $1" in sql and sql.startswith("SELECT id, username"):
            u = self.usuarios.get(args[0])
            return None if u is None else dict(u)
        if sql == users_router._USER_SELECT:
            return self._vista(args[0])
        raise AssertionError(f"fetchrow inesperado: {sql[:80]}")

    async def executemany(self, sql: str, filas):
        assert sql == "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)"
        por_id = {v: k for k, v in _ROLES.items()}
        for uid, rid in filas:
            self.usuarios[uid]["roles"] = sorted({*self.usuarios[uid]["roles"], por_id[rid]})

    async def execute(self, sql: str, *args):
        if sql == SQL_REGISTRO:
            self.auditoria.append({"actor": args[0], "action": args[1], "target": args[2],
                                   "payload": json.loads(args[3])})
        elif sql == "DELETE FROM user_roles WHERE user_id = $1":
            self.usuarios[args[0]]["roles"] = []
        elif "SET password_hash = $2" in sql:
            u = self.usuarios[args[0]]
            u.update(password_hash=args[1], must_change_password=args[2])
            u["token_version"] += 1
        elif "SET mfa_secret" in sql:
            u = self.usuarios[args[0]]
            u.update(mfa_secret=args[1] if len(args) > 1 else None, mfa_enabled=len(args) > 1)
            u["token_version"] += 1
        elif sql.startswith("UPDATE users SET"):
            u = self.usuarios[args[0]]
            for columna, n in re.findall(r"(\w+) = \$(\d+)", sql):
                u[columna] = args[int(n) - 1]
            if "token_version = token_version + 1" in sql:
                u["token_version"] += 1
        else:
            raise AssertionError(f"execute inesperado: {sql[:80]}")
        return "OK"


ADMIN = usuario(id=1, username="admin", permissions={"admin:all"})


def _alta(pg: FakePg, **kw) -> dict:
    base = {"username": "Nuevo.Analista", "password": "x" * MIN_PASSWORD_LENGTH,
            "full_name": "Nuevo Analista", "team_id": 1, "roles": ["analyst", "lead"]}
    return run(users_router.create_user(UserCreate(**{**base, **kw}), conn=pg, actor=ADMIN))


def test_el_alta_crea_la_cuenta_con_clave_temporal_y_sus_roles() -> None:
    pg = FakePg()
    out = _alta(pg)
    assert (out["username"], out["initials"], out["roles"]) == (
        "nuevo.analista", "NA", ["analyst", "lead"]
    )
    assert out["must_change_password"] is True and out["team"] == "Alpha"
    creado = pg.usuarios[out["id"]]
    assert verify_password("x" * MIN_PASSWORD_LENGTH, creado["password_hash"])
    [registro] = pg.auditoria
    assert (registro["action"], registro["target"]) == ("user.created", "nuevo.analista")
    assert "password" not in json.dumps(registro["payload"]), "la clave no se audita"
    assert pg.transacciones == 1


@pytest.mark.parametrize(
    ("kw", "codigo", "texto"),
    [
        ({"username": "admin"}, 409, "ya existe"),
        ({"roles": ["superheroe"]}, 400, "rol inexistente: superheroe"),
        ({"roles": ["  "]}, 400, "al menos un rol"),
        ({"team_id": 99}, 400, "el equipo no existe"),
        ({"party_id": 99}, 400, "el tercero no existe"),
    ],
    ids=["duplicado", "rol_inexistente", "rol_vacio", "equipo", "tercero"],
)
def test_un_alta_invalida_no_deja_nada_a_medias(kw, codigo, texto) -> None:
    pg = FakePg()
    with pytest.raises(HTTPException) as exc:
        _alta(pg, **kw)
    assert exc.value.status_code == codigo and texto in exc.value.detail
    assert len(pg.usuarios) == 4 and pg.auditoria == []


def test_un_error_de_base_que_no_es_de_unicidad_no_se_disfraza_de_409() -> None:
    pg = FakePg()
    fetchval = pg.fetchval  # las referencias se validan antes del INSERT

    async def _cae_el_insert(sql, *args):
        if "INSERT INTO users" in sql:
            raise ConnectionError("postgres caído")
        return await fetchval(sql, *args)

    pg.fetchval = _cae_el_insert
    with pytest.raises(ConnectionError):
        _alta(pg)
    assert len(pg.usuarios) == 4


def test_el_reseteo_de_clave_cierra_las_sesiones_y_no_audita_la_clave() -> None:
    pg = FakePg()
    nueva = "y" * MIN_PASSWORD_LENGTH
    out = run(users_router.reset_password(5, PasswordReset(password=nueva), conn=pg, actor=ADMIN))
    assert out == {"status": "ok", "id": 5, "username": "mtorres", "must_change_password": True}
    assert pg.usuarios[5]["token_version"] == 1
    assert verify_password(nueva, pg.usuarios[5]["password_hash"])
    assert pg.auditoria[-1]["payload"] == {"require_change": True}


def test_la_clave_propia_no_se_resetea_por_aca_y_un_inexistente_es_404() -> None:
    pg = FakePg()
    pwd = PasswordReset(password="y" * MIN_PASSWORD_LENGTH)
    with pytest.raises(HTTPException) as exc:
        run(users_router.reset_password(1, pwd, conn=pg, actor=ADMIN))
    assert "/auth/change-password" in exc.value.detail
    with pytest.raises(HTTPException) as exc:
        run(users_router.reset_password(99, pwd, conn=pg, actor=ADMIN))
    assert exc.value.status_code == 404


def _patch(pg: FakePg, uid: int, **cambios) -> dict:
    return run(users_router.update_user(uid, UserPatch(**cambios), conn=pg, actor=ADMIN))


def test_la_baja_es_logica_y_cierra_las_sesiones() -> None:
    pg = FakePg()
    out = _patch(pg, 5, is_active=False)
    assert out["is_active"] is False and out["sesiones_revocadas"] is True
    assert pg.usuarios[5]["token_version"] == 1
    assert pg.auditoria[-1]["action"] == "user.deactivated"
    assert pg.auditoria[-1]["payload"]["antes"] == {"is_active": True}


def test_reactivar_no_revoca_y_queda_como_reactivacion() -> None:
    pg = FakePg()
    out = _patch(pg, 7, is_active=True)
    assert out["sesiones_revocadas"] is False and pg.usuarios[7]["token_version"] == 0
    assert pg.acciones() == ["user.reactivated"]


def test_cambiar_los_roles_reemplaza_la_lista_y_revoca() -> None:
    pg = FakePg()
    out = _patch(pg, 5, roles=["Lead", "analyst"])
    assert out["roles"] == ["analyst", "lead"] and out["sesiones_revocadas"] is True
    payload = pg.auditoria[-1]["payload"]
    assert (payload["antes"]["roles"], payload["despues"]["roles"]) == (
        ["analyst"], ["analyst", "lead"]
    )


def test_cambiar_de_tercero_retira_los_alcances_del_contrato_anterior() -> None:
    pg = FakePg()
    out = _patch(pg, 6, party_id=None)
    assert out["party_id"] is None and out["sesiones_revocadas"] is True
    assert pg.alcances == {}
    assert pg.auditoria[-1]["payload"]["alcances_retirados"] == [11, 12]
    assert pg.auditoria[-1]["action"] == "user.updated"


def test_cambiar_el_equipo_no_revoca_sesiones() -> None:
    pg = FakePg()
    out = _patch(pg, 5, team_id=None)
    assert out["team"] is None and out["sesiones_revocadas"] is False


def test_un_patch_que_no_cambia_nada_no_escribe() -> None:
    pg = FakePg()
    out = _patch(pg, 5, team_id=1, roles=["analyst"])
    assert out["sesiones_revocadas"] is False and pg.auditoria == []


@pytest.mark.parametrize(
    ("uid", "cambios", "codigo"),
    [(1, {"is_active": False}, 400), (5, {}, 400), (99, {"team_id": 1}, 404),
     (5, {"party_id": 42}, 400)],
    ids=["a_si_mismo", "vacio", "inexistente", "tercero_inexistente"],
)
def test_patches_invalidos(uid, cambios, codigo) -> None:
    pg = FakePg()
    with pytest.raises(HTTPException) as exc:
        _patch(pg, uid, **cambios)
    assert exc.value.status_code == codigo and pg.auditoria == []


def test_is_active_nulo_no_es_un_cambio_valido() -> None:
    with pytest.raises(ValidationError):
        UserPatch(is_active=None)


def test_enrolar_el_mfa_de_otro_devuelve_el_secreto_una_vez_y_no_lo_audita() -> None:
    pg = FakePg()
    out = run(users_router.enroll_user_mfa(6, conn=pg, actor=ADMIN))
    assert out["secret"] == pg.usuarios[6]["mfa_secret"] and len(out["secret"]) == 32
    assert out["uri"].startswith("otpauth://totp/METRIAGE%3Amssp.ana?secret=")
    assert pg.usuarios[6]["token_version"] == 1
    [registro] = pg.auditoria
    assert registro["payload"] == {"reemplaza_anterior": True}
    assert out["secret"] not in json.dumps(registro)


def test_quitar_el_mfa_de_otro_cierra_sus_sesiones() -> None:
    pg = FakePg()
    out = run(users_router.reset_user_mfa(6, conn=pg, actor=ADMIN))
    assert out["mfa_enabled"] is False and pg.usuarios[6]["mfa_secret"] is None
    assert pg.usuarios[6]["token_version"] == 1 and pg.acciones() == ["user.mfa_reset"]


def test_el_mfa_propio_lo_cambia_otro_administrador() -> None:
    with pytest.raises(HTTPException) as exc:
        run(users_router.enroll_user_mfa(1, conn=FakePg(), actor=ADMIN))
    assert "otro administrador" in exc.value.detail
    with pytest.raises(HTTPException):
        run(users_router.reset_user_mfa(1, conn=FakePg(), actor=ADMIN))


def test_el_directorio_lista_activos_y_las_bajas_solo_para_el_administrador() -> None:
    pg = FakePg()
    analista = usuario(id=5, permissions={"users:read"})
    activos = run(users_router.list_users(include_inactive=True, conn=pg, _u=analista))
    assert {u["username"] for u in activos["items"]} == {"admin", "mtorres", "mssp.ana"}
    todos = run(users_router.list_users(include_inactive=True, conn=pg, _u=ADMIN))
    assert "baja" in {u["username"] for u in todos["items"]}


@pytest.mark.parametrize(
    ("nivel", "campos"),
    [("parcial", {"id", "username", "full_name", "initials", "team", "roles"}),
     ("oculto", {"id", "initials", "team"})],
)
def test_el_directorio_respeta_el_nivel_de_personal_soc(nivel, campos) -> None:
    masker = Masker(niveles={"personal_soc": nivel}, clave=b"k" * 32)
    out = run(users_router.list_users(include_inactive=False, conn=FakePg(),
                                      _u=usuario(permissions={"users:read"}), masker=masker))
    assert all(set(u) == campos for u in out["items"])


def test_equipos_y_matriz_de_roles() -> None:
    pg = FakePg()
    assert run(users_router.list_teams(conn=pg, _u=ADMIN))["items"][0]["members"] == 1
    assert run(users_router.list_roles(conn=pg, _u=ADMIN))["items"][0]["name"] == "analyst"


def test_un_vencimiento_de_cuenta_viaja_con_zona() -> None:
    pg = FakePg()
    vence = datetime(2027, 3, 31, tzinfo=UTC)
    out = _patch(pg, 6, access_expires_at=vence)
    assert out["access_expires_at"] == vence
    assert pg.auditoria[-1]["payload"]["despues"]["access_expires_at"] == str(vence)
