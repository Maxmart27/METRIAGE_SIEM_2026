"""RBAC de la API del SOC: resuelve el usuario y sus permisos desde PostgreSQL.

La identidad sale del JWT (`Authorization: Bearer`). La cabecera `X-User`, sin verificar,
es un fallback de desarrollo apagado por defecto (`SOC_ALLOW_HEADER_AUTH`). Los permisos
se leen de la base en cada request, así que revocar un rol rige de inmediato. `admin:all`
actúa como comodín.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from fastapi import Depends, Header, HTTPException, Request, status

from services.common.auditoria import registrar
from services.common.config import settings
from services.soc_api.deps import get_pg
from services.soc_api.privacy import Masker, cargar_masker
from services.soc_api.security import bearer_token, decode_access_token

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg


@dataclass
class CurrentUser:
    id: int
    username: str
    segment: str | None
    permissions: set[str]
    full_name: str | None = None
    team: str | None = None
    roles: list[str] = field(default_factory=list)
    #: cómo se identificó: "jwt" o "header"
    auth_method: str = "jwt"
    #: clave temporal puesta por un administrador
    must_change_password: bool = False
    #: tercero al que pertenece (ADR-27); `None` = personal interno
    party_id: int | None = None
    #: referencia del DPA vigente del tercero, para la auditoría de sus lecturas
    dpa_ref: str | None = None
    #: ve sólo lo de su alcance (`services.soc_api.alcance`)
    restringido: bool = False
    #: versión vigente de sus JWT; un token con otra versión está revocado
    token_version: int = 0
    mfa_enabled: bool = False

    @property
    def is_superuser(self) -> bool:
        return "admin:all" in self.permissions

    def can(self, permission: str) -> bool:
        return self.is_superuser or permission in self.permissions


_UNAUTHENTICATED = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="credenciales requeridas",
    headers={"WWW-Authenticate": "Bearer"},
)

#: Únicas rutas permitidas con clave temporal. El bloqueo vive en el backend para que no se
#: pueda saltear con un `curl`.
_PASSWORD_CHANGE_ALLOWED = frozenset(
    {"/auth/me", "/auth/change-password", "/auth/logout"}
)

#: Lo único que puede hacer el personal de un tercero, tenga el rol que tenga (ADR-27): un
#: rol interno asignado por error no le amplía los permisos.
PERMISOS_DE_TERCERO = frozenset(
    {
        "alerts:read",
        "graph:read",
        "logs:search",
        "users:read",
        "feedback:propose",
        "audit:read",
        "reports:read",
    }
)


async def load_user(
    conn: asyncpg.Connection, username: str, *, auth_method: str = "jwt"
) -> CurrentUser:
    """Carga un usuario activo con sus roles y permisos efectivos.

    Responde 401 si la cuenta está inactiva o vencida, o si es de un tercero inactivo o fuera
    de la vigencia de su DPA. A un tercero le recorta los permisos a `PERMISOS_DE_TERCERO`.
    """
    row = await conn.fetchrow(
        """
        SELECT u.id, u.username, u.segment, u.is_active, u.full_name,
               u.must_change_password, t.name AS team,
               u.party_id, p.dpa_ref, u.token_version, u.mfa_enabled,
               (u.access_expires_at IS NOT NULL AND u.access_expires_at <= now()) AS vencida,
               (u.party_id IS NOT NULL AND (
                    NOT p.active OR current_date NOT BETWEEN p.dpa_valid_from AND p.dpa_valid_to
               )) AS dpa_invalido,
               (u.party_id IS NOT NULL
                OR EXISTS (SELECT 1 FROM user_scopes us WHERE us.user_id = u.id)) AS restringido
        FROM users u
        LEFT JOIN teams t ON t.id = u.team_id
        LEFT JOIN external_parties p ON p.id = u.party_id
        WHERE u.username = $1
        """,
        username,
    )
    if row is None or not row["is_active"] or row["vencida"] or row["dpa_invalido"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="usuario no válido"
        )

    rows = await conn.fetch(
        """
        SELECT p.name AS permission, r.name AS role
        FROM user_roles ur
        JOIN roles r ON r.id = ur.role_id
        JOIN role_permissions rp ON rp.role_id = ur.role_id
        JOIN permissions p ON p.id = rp.permission_id
        WHERE ur.user_id = $1
        """,
        row["id"],
    )
    permisos = {r["permission"] for r in rows}
    if row["party_id"] is not None:
        permisos &= PERMISOS_DE_TERCERO
    return CurrentUser(
        id=row["id"],
        username=row["username"],
        segment=row["segment"],
        permissions=permisos,
        full_name=row["full_name"],
        team=row["team"],
        roles=sorted({r["role"] for r in rows}),
        auth_method=auth_method,
        must_change_password=bool(row["must_change_password"]),
        party_id=row["party_id"],
        dpa_ref=row["dpa_ref"],
        restringido=bool(row["restringido"]),
        token_version=int(row["token_version"] or 0),
        mfa_enabled=bool(row["mfa_enabled"]),
    )


def _block_if_password_expired(user: CurrentUser, path: str) -> None:
    """403 mientras el usuario tenga la clave temporal.

    `path` llega sin el prefijo `/api`: nginx y Vite lo quitan antes de FastAPI.
    """
    if user.must_change_password and path.rstrip("/") not in _PASSWORD_CHANGE_ALLOWED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="tenés que cambiar tu contraseña temporal antes de usar el sistema",
        )


async def current_user(
    request: Request,
    conn: asyncpg.Connection = Depends(get_pg),
    authorization: str | None = Header(default=None),
    x_user: str | None = Header(default=None, alias="X-User"),
) -> CurrentUser:
    """Resuelve el usuario actuante: primero el JWT, después el fallback de desarrollo."""
    token = bearer_token(authorization)
    if token is not None:
        claims = decode_access_token(token)  # lanza 401 si no valida
        subject = claims.get("sub")
        if not subject:
            raise _UNAUTHENTICATED
        user = await load_user(conn, str(subject), auth_method="jwt")
        # Logout, cambio de clave, de roles o de MFA y baja suben `token_version`. Un token
        # sin `tv` vale como versión 0.
        if int(claims.get("tv", 0)) != user.token_version:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="la sesión fue cerrada o revocada",
                headers={"WWW-Authenticate": "Bearer"},
            )
    elif settings.soc_allow_header_auth:
        user = await load_user(
            conn, x_user or settings.soc_dev_user, auth_method="header"
        )
    else:
        raise _UNAUTHENTICATED

    _block_if_password_expired(user, request.url.path)
    return user


async def masker_del_usuario(
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(current_user),
) -> Masker:
    """El `Masker` con lo que el usuario puede ver de los datos personales."""
    return await cargar_masker(conn, user)


def require_any_permission(*permisos: str) -> Callable:
    """Como `require_permission`, pero alcanza con uno de `permisos`.

    Lo usa el veredicto: `feedback:write` lo aplica y `feedback:propose` lo propone (ADR-27).
    """

    async def _dep(
        request: Request,
        user: CurrentUser = Depends(current_user),
        conn: asyncpg.Connection = Depends(get_pg),
    ) -> CurrentUser:
        if not any(user.can(p) for p in permisos):
            await registrar(
                conn,
                user.username,
                "authz.denied",
                request.url.path,
                {"permission": " | ".join(permisos), "method": request.method},
                resultado="denied",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"falta alguno de los permisos: {', '.join(permisos)}",
            )
        return user

    return _dep


def require_permission(permission: str) -> Callable:
    """Dependencia que responde 403 si el usuario no tiene `permission`.

    El rechazo queda en `audit_log` como `authz.denied` (PCI DSS 10.2.1.4).
    """

    async def _dep(
        request: Request,
        user: CurrentUser = Depends(current_user),
        conn: asyncpg.Connection = Depends(get_pg),
    ) -> CurrentUser:
        if not user.can(permission):
            await registrar(
                conn,
                user.username,
                "authz.denied",
                request.url.path,
                {"permission": permission, "method": request.method},
                resultado="denied",
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"falta el permiso: {permission}",
            )
        return user

    return _dep
