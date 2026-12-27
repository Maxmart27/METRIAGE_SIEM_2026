"""Router de usuarios: directorio, alta, cambios, baja, contraseñas y segundo factor.

RBAC: el directorio pide `users:read` y toda escritura, `admin:all`. Un administrador no se
administra a sí mismo por acá: así una sesión robada no puede quedarse con la cuenta ni ampliar
sus privilegios (ISO 27001 A.5.3).

La baja, el cambio de roles o de tercero y todo reseteo suben `token_version`: las sesiones
abiertas de esa cuenta dejan de valer en el acto.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import AwareDatetime, BaseModel, Field, field_validator

from services.common.auditoria import registrar
from services.soc_api import mfa
from services.soc_api.deps import get_pg
from services.soc_api.privacy import Masker, efectivo
from services.soc_api.rbac import CurrentUser, masker_del_usuario, require_permission
from services.soc_api.security import MIN_PASSWORD_LENGTH, hash_password

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(tags=["users"])

#: El nombre de usuario viaja en el `sub` del JWT, en la auditoría y en los filtros.
USERNAME_RE = re.compile(r"^[a-z][a-z0-9._-]{2,63}$")

#: SQLSTATE de violación de unicidad (usuario o correo duplicados).
_UNIQUE_VIOLATION = "23505"


# Esquemas
class UserCreate(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    #: contraseña temporal: el usuario la cambia en su primer ingreso
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)
    full_name: str | None = Field(default=None, max_length=120)
    # `str` y no `EmailStr`, que exige `email-validator`: alcanza con validar la forma.
    email: str | None = Field(default=None, max_length=254)
    team_id: int | None = None
    roles: list[str] = Field(default_factory=lambda: ["analyst"], min_length=1)
    segment: str | None = Field(default=None, max_length=64)
    #: tercero al que pertenece (ADR-27); sin él, personal interno
    party_id: int | None = None
    #: vencimiento de la cuenta; sin él, no vence
    access_expires_at: AwareDatetime | None = None

    @field_validator("username")
    @classmethod
    def _username_valido(cls, v: str) -> str:
        v = v.strip().lower()
        if not USERNAME_RE.match(v):
            raise ValueError(
                "el usuario debe empezar con una letra y usar sólo minúsculas, "
                "números, punto, guion o guion bajo"
            )
        return v

    @field_validator("email")
    @classmethod
    def _email_valido(cls, v: str | None) -> str | None:
        if v is None or not v.strip():
            return None
        v = v.strip().lower()
        if v.count("@") != 1 or v.startswith("@") or v.endswith("@") or " " in v:
            raise ValueError("correo inválido")
        return v

    @field_validator("full_name", "segment")
    @classmethod
    def _vacio_es_nulo(cls, v: str | None) -> str | None:
        return v.strip() or None if v else None


class PasswordReset(BaseModel):
    """Reseteo de la contraseña de otra cuenta, hecho por un administrador."""

    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)
    #: por defecto el usuario tiene que elegir la suya en el próximo ingreso
    require_change: bool = True


class UserPatch(BaseModel):
    """Cambios de una cuenta: sólo se modifica lo que viene en el cuerpo.

    Un `null` explícito también es un cambio: `team_id` saca del equipo, `party_id` la vuelve
    personal interno y `access_expires_at` hace que no venza.
    """

    is_active: bool | None = None
    roles: list[str] | None = Field(default=None, min_length=1)
    team_id: int | None = None
    party_id: int | None = None
    access_expires_at: AwareDatetime | None = None

    @field_validator("is_active")
    @classmethod
    def _sin_nulo(cls, v: bool | None) -> bool:
        if v is None:
            raise ValueError("is_active es true o false")
        return v


#: Lista blanca con la que se arma el UPDATE: ningún nombre de columna sale del request.
_COLUMNAS_JML = ("is_active", "team_id", "party_id", "access_expires_at")


# Auxiliares
async def _audit(
    conn: asyncpg.Connection, actor: str, action: str, target: str, payload: dict
) -> None:
    await registrar(conn, actor, action, target, payload)


def _initials(full_name: str | None, username: str) -> str:
    """Iniciales para el avatar de la bandeja (máximo 2 letras)."""
    partes = [p for p in (full_name or "").replace(".", " ").split() if p]
    if partes:
        return "".join(p[0] for p in partes[:2]).upper()
    return username[:2].upper()


async def _resolve_role_ids(conn: asyncpg.Connection, roles: list[str]) -> list[int]:
    """Traduce nombres de rol a ids; 400 si alguno no existe."""
    pedidos = sorted({r.strip().lower() for r in roles if r.strip()})
    if not pedidos:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "hay que asignar al menos un rol")

    filas = await conn.fetch("SELECT id, name FROM roles WHERE name = ANY($1::text[])", pedidos)
    encontrados = {r["name"] for r in filas}
    if faltan := sorted(set(pedidos) - encontrados):
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, f"rol inexistente: {', '.join(faltan)}"
        )
    return [r["id"] for r in filas]


async def _validar_referencias(
    conn: asyncpg.Connection, team_id: int | None, party_id: int | None
) -> None:
    """400 si el equipo o el tercero no existen, en vez del 500 de la FK."""
    if team_id is not None and not await conn.fetchval(
        "SELECT 1 FROM teams WHERE id = $1", team_id
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "el equipo no existe")
    if party_id is not None and not await conn.fetchval(
        "SELECT 1 FROM external_parties WHERE id = $1", party_id
    ):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "el tercero no existe")


def _no_a_uno_mismo(user_id: int, actor: CurrentUser, que: str) -> None:
    if user_id == actor.id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, f"{que} de tu propia cuenta lo cambia otro administrador"
        )


async def _objetivo(conn: asyncpg.Connection, user_id: int) -> asyncpg.Record:
    fila = await conn.fetchrow(
        "SELECT id, username, is_active, team_id, party_id, access_expires_at, mfa_enabled "
        "FROM users WHERE id = $1",
        user_id,
    )
    if fila is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "el usuario no existe")
    return fila


_USER_SELECT = """
    SELECT u.id, u.username, u.full_name, u.initials, u.email,
           u.last_login_at, u.must_change_password, u.is_active,
           t.name AS team, t.id AS team_id,
           u.party_id, p.name AS party, u.access_expires_at, u.mfa_enabled,
           COALESCE(
               array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL),
               ARRAY[]::text[]
           ) AS roles
    FROM users u
    LEFT JOIN teams t ON t.id = u.team_id
    LEFT JOIN external_parties p ON p.id = u.party_id
    LEFT JOIN user_roles ur ON ur.user_id = u.id
    LEFT JOIN roles r ON r.id = ur.role_id
    WHERE u.id = $1
    GROUP BY u.id, t.name, t.id, p.name
"""


# Lectura
#: Campos del directorio según el nivel de `personal_soc`. El correo y los datos de sesión sólo
#: los ve el nivel completo.
_DIRECTORIO_PARCIAL = ("id", "username", "full_name", "initials", "team", "roles")
_DIRECTORIO_OCULTO = ("id", "initials", "team")


def _directorio(fila: dict, nivel: str) -> dict:
    if nivel == "completo":
        return fila
    campos = _DIRECTORIO_PARCIAL if nivel == "parcial" else _DIRECTORIO_OCULTO
    return {k: fila.get(k) for k in campos}


@router.get("/users")
async def list_users(
    include_inactive: bool = Query(
        default=False, description="incluir las cuentas dadas de baja (sólo administradores)"
    ),
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("users:read")),
    masker: Masker = Depends(masker_del_usuario),
) -> dict:
    """Directorio de usuarios activos, con los campos que permite el nivel de `personal_soc`.

    `include_inactive` sólo tiene efecto para un administrador.
    """
    nivel = efectivo(masker).nivel("personal_soc")
    con_bajas = include_inactive and getattr(_u, "is_superuser", False)
    rows = await conn.fetch(
        """
        SELECT u.id, u.username, u.full_name, u.initials, u.email,
               u.last_login_at, u.must_change_password, u.password_changed_at,
               u.locked_until, u.is_active,
               t.name AS team,
               u.party_id, p.name AS party, u.access_expires_at, u.mfa_enabled,
               COALESCE(
                   array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL),
                   ARRAY[]::text[]
               ) AS roles,
               ARRAY(SELECT us.scope_id FROM user_scopes us
                     WHERE us.user_id = u.id ORDER BY us.scope_id) AS scope_ids
        FROM users u
        LEFT JOIN teams t ON t.id = u.team_id
        LEFT JOIN external_parties p ON p.id = u.party_id
        LEFT JOIN user_roles ur ON ur.user_id = u.id
        LEFT JOIN roles r ON r.id = ur.role_id
        WHERE u.is_active OR $1::bool
        GROUP BY u.id, t.name, p.name
        ORDER BY u.is_active DESC, u.full_name NULLS LAST, u.username
        """,
        con_bajas,
    )
    return {"items": [_directorio(dict(r), nivel) for r in rows]}


@router.get("/teams")
async def list_teams(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    """Equipos del SOC con su cantidad de miembros activos."""
    rows = await conn.fetch(
        """
        SELECT t.id, t.name, count(u.id) AS members
        FROM teams t
        LEFT JOIN users u ON u.team_id = t.id AND u.is_active
        GROUP BY t.id, t.name
        ORDER BY t.name
        """
    )
    return {"items": [dict(r) for r in rows]}


@router.get("/roles")
async def list_roles(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("alerts:read")),
) -> dict:
    """Permisos de cada rol."""
    rows = await conn.fetch(
        """
        SELECT r.name, r.description,
               COALESCE(
                   array_agg(p.name ORDER BY p.name) FILTER (WHERE p.name IS NOT NULL),
                   ARRAY[]::text[]
               ) AS permissions
        FROM roles r
        LEFT JOIN role_permissions rp ON rp.role_id = r.id
        LEFT JOIN permissions p ON p.id = rp.permission_id
        GROUP BY r.id, r.name, r.description
        ORDER BY r.name
        """
    )
    return {"items": [dict(r) for r in rows]}


# Administración
@router.post("/users", status_code=status.HTTP_201_CREATED)
async def create_user(
    body: UserCreate,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Da de alta un usuario con una contraseña temporal.

    Hasta que la cambie, la API le responde 403 en todo lo demás. Una cuenta de un tercero
    (`party_id`) tampoco entra hasta que un administrador le enrola el segundo factor
    (`POST /users/{id}/mfa`).
    """
    await _validar_referencias(conn, body.team_id, body.party_id)

    role_ids = await _resolve_role_ids(conn, body.roles)

    # Una sola transacción: no puede quedar un usuario sin roles.
    async with conn.transaction():
        try:
            user_id = await conn.fetchval(
                """
                INSERT INTO users (username, email, password_hash, full_name, initials,
                                   segment, team_id, must_change_password,
                                   password_changed_at, created_by,
                                   party_id, access_expires_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, now(), $8, $9, $10)
                RETURNING id
                """,
                body.username,
                body.email,
                hash_password(body.password),
                body.full_name,
                _initials(body.full_name, body.username),
                body.segment,
                body.team_id,
                actor.username,
                body.party_id,
                body.access_expires_at,
            )
        except Exception as exc:  # noqa: BLE001
            if getattr(exc, "sqlstate", None) == _UNIQUE_VIOLATION:
                raise HTTPException(
                    status.HTTP_409_CONFLICT,
                    "ya existe un usuario con ese nombre o correo",
                ) from exc
            raise

        await conn.executemany(
            "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)",
            [(user_id, rid) for rid in role_ids],
        )
        # La contraseña no se audita, ni en claro ni hasheada.
        await _audit(
            conn,
            actor.username,
            "user.created",
            body.username,
            {
                "roles": body.roles,
                "team_id": body.team_id,
                "party_id": body.party_id,
                "access_expires_at": body.access_expires_at,
            },
        )

    row = await conn.fetchrow(_USER_SELECT, user_id)
    return dict(row)


@router.put("/users/{user_id}/password")
async def reset_password(
    user_id: int,
    body: PasswordReset,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Resetea la contraseña de otro usuario, sin conocer la anterior, y cierra sus sesiones."""
    if user_id == actor.id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST,
            "para tu propia contraseña usá /auth/change-password (pide la actual)",
        )

    objetivo = await _objetivo(conn, user_id)

    await conn.execute(
        """
        UPDATE users
           SET password_hash = $2,
               must_change_password = $3,
               password_changed_at = now(),
               failed_logins = 0,
               -- resetear la clave también levanta el bloqueo por intentos
               locked_until = NULL,
               token_version = token_version + 1
         WHERE id = $1
        """,
        user_id,
        hash_password(body.password),
        body.require_change,
    )
    await _audit(
        conn,
        actor.username,
        "user.password_reset",
        objetivo["username"],
        {"require_change": body.require_change},
    )
    return {
        "status": "ok",
        "id": user_id,
        "username": objetivo["username"],
        "must_change_password": body.require_change,
    }


@router.patch("/users/{user_id}")
async def update_user(
    user_id: int,
    body: UserPatch,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Cambia el estado, los roles, el equipo, el tercero o el vencimiento de una cuenta.

    La baja es lógica: la cuenta sigue firmando lo que firmó. Dar de baja, cambiar los roles o el
    tercero cierra sus sesiones. Cambiar de tercero además le retira los alcances, que eran del
    contrato anterior.
    """
    _no_a_uno_mismo(user_id, actor, "el estado, los roles o el tercero")
    cambios = body.model_dump(exclude_unset=True)
    if not cambios:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "no hay nada que cambiar")

    antes = await _objetivo(conn, user_id)
    await _validar_referencias(conn, cambios.get("team_id"), cambios.get("party_id"))
    roles_antes = sorted(
        r["name"]
        for r in await conn.fetch(
            "SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id "
            "WHERE ur.user_id = $1",
            user_id,
        )
    )
    role_ids: list[int] | None = None
    roles_nuevos = roles_antes
    if "roles" in cambios:
        role_ids = await _resolve_role_ids(conn, cambios["roles"])
        roles_nuevos = sorted({r.strip().lower() for r in cambios["roles"] if r.strip()})

    columnas = {c: cambios[c] for c in _COLUMNAS_JML if c in cambios and cambios[c] != antes[c]}
    roles_cambian = roles_nuevos != roles_antes
    if not columnas and not roles_cambian:
        return {**dict(await conn.fetchrow(_USER_SELECT, user_id)), "sesiones_revocadas": False}

    revoca = columnas.get("is_active") is False or "party_id" in columnas or roles_cambian
    async with conn.transaction():
        sets = [f"{c} = ${i}" for i, c in enumerate(columnas, start=2)]
        if revoca:
            sets.append("token_version = token_version + 1")
        await conn.execute(
            f"UPDATE users SET {', '.join(sets)} WHERE id = $1", user_id, *columnas.values()
        )
        if roles_cambian and role_ids is not None:
            await conn.execute("DELETE FROM user_roles WHERE user_id = $1", user_id)
            await conn.executemany(
                "INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)",
                [(user_id, rid) for rid in role_ids],
            )
        alcances_retirados: list[int] = []
        if "party_id" in columnas:
            alcances_retirados = [
                r["scope_id"]
                for r in await conn.fetch(
                    "DELETE FROM user_scopes WHERE user_id = $1 RETURNING scope_id", user_id
                )
            ]

        if columnas.get("is_active") is False:
            accion = "user.deactivated"
        elif columnas.get("is_active") is True:
            accion = "user.reactivated"
        else:
            accion = "user.updated"
        antes_d = {c: antes[c] for c in columnas}
        despues_d = dict(columnas)
        if roles_cambian:
            antes_d["roles"], despues_d["roles"] = roles_antes, roles_nuevos
        await _audit(
            conn,
            actor.username,
            accion,
            antes["username"],
            {
                "antes": antes_d,
                "despues": despues_d,
                "sesiones_revocadas": revoca,
                "alcances_retirados": alcances_retirados,
            },
        )

    row = await conn.fetchrow(_USER_SELECT, user_id)
    return {**dict(row), "sesiones_revocadas": revoca}


# Segundo factor de otra cuenta
@router.post("/users/{user_id}/mfa")
async def enroll_user_mfa(
    user_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Enrola el segundo factor (TOTP) de otra cuenta y devuelve el secreto, una sola vez.

    Hay que entregarlo en mano, nunca por correo ni chat. Re-enrolar reemplaza el secreto
    anterior y cierra las sesiones. El secreto no se audita.
    """
    _no_a_uno_mismo(user_id, actor, "el segundo factor")
    objetivo = await _objetivo(conn, user_id)
    secreto = mfa.nuevo_secreto()
    await conn.execute(
        "UPDATE users SET mfa_secret = $2, mfa_enabled = TRUE, mfa_last_step = NULL, "
        "token_version = token_version + 1 WHERE id = $1",
        user_id,
        secreto,
    )
    await _audit(
        conn,
        actor.username,
        "user.mfa_enrolled",
        objetivo["username"],
        {"reemplaza_anterior": bool(objetivo["mfa_enabled"])},
    )
    return {
        "id": user_id,
        "username": objetivo["username"],
        "secret": secreto,
        "uri": mfa.uri(secreto, objetivo["username"]),
    }


@router.delete("/users/{user_id}/mfa")
async def reset_user_mfa(
    user_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("admin:all")),
) -> dict:
    """Quita el segundo factor de otra cuenta (dispositivo perdido o robado) y cierra sus sesiones.

    Un tercero no puede entrar hasta que se le enrole uno nuevo; el personal interno entra sólo
    con la clave y puede volver a activarlo.
    """

    _no_a_uno_mismo(user_id, actor, "el segundo factor")
    objetivo = await _objetivo(conn, user_id)
    await conn.execute(
        "UPDATE users SET mfa_secret = NULL, mfa_enabled = FALSE, mfa_last_step = NULL, "
        "token_version = token_version + 1 WHERE id = $1",
        user_id,
    )
    await _audit(conn, actor.username, "user.mfa_reset", objetivo["username"], {})
    return {"status": "ok", "id": user_id, "username": objetivo["username"], "mfa_enabled": False}
