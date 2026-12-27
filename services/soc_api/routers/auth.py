"""Router de sesión: login, logout, identidad, contraseña propia y segundo factor.

El login es local: valida la contraseña contra el hash PBKDF2 de `users.password_hash` y
emite un JWT firmado con `SOC_JWT_SECRET`, sin IdP externo. La administración de cuentas
está en `services.soc_api.routers.users`.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field

from services.common.auditoria import Resultado, registrar
from services.common.config import settings
from services.soc_api import mfa
from services.soc_api.bloqueo import INTENTOS_FANTASMA, segundos_de_bloqueo
from services.soc_api.deps import get_pg
from services.soc_api.rbac import CurrentUser, current_user, load_user
from services.soc_api.security import (
    MIN_PASSWORD_LENGTH,
    create_access_token,
    hash_password,
    verify_password,
    verify_password_parejo,
)

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(tags=["auth"])


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)
    #: «Recordarme»: usa `SOC_JWT_REMEMBER_TTL_MIN` (7 días) en vez de `SOC_JWT_TTL_MIN` (8 h).
    remember: bool = False
    #: Código de un solo uso (TOTP), si la cuenta tiene MFA activo.
    otp: str | None = Field(default=None, max_length=10)


class OtpIn(BaseModel):
    otp: str = Field(min_length=6, max_length=10)


class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: dict


class PasswordChange(BaseModel):
    """Cambio de la contraseña propia: exige la actual."""

    current_password: str = Field(min_length=1, max_length=256)
    new_password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)


def _me_payload(user: CurrentUser) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "full_name": user.full_name,
        "team": user.team,
        "segment": user.segment,
        "roles": user.roles,
        "permissions": sorted(user.permissions),
        "is_superuser": user.is_superuser,
        # sólo para mostrar la pantalla: el bloqueo real está en `rbac.current_user`
        "must_change_password": user.must_change_password,
        # condiciones de una cuenta de tercero o con alcance (ADR-27)
        "party_id": user.party_id,
        "restricted": user.restringido,
        "mfa_enabled": user.mfa_enabled,
    }


def _ttl_min(user: CurrentUser, remember: bool) -> int:
    """Vida del token en minutos. La de un tercero es corta e ignora «Recordarme» (ADR-27)."""
    if user.party_id is not None:
        return settings.soc_jwt_external_ttl_min
    return settings.soc_jwt_remember_ttl_min if remember else settings.soc_jwt_ttl_min


#: Acciones de sesión que no se auditan como `success` en `audit_log.outcome`.
_RESULTADO: dict[str, Resultado] = {
    "auth.login_failed": "failure",
    "auth.account_locked": "failure",
    "auth.password_change_failed": "failure",
    "auth.mfa_failed": "failure",
    "auth.login_locked": "denied",
    "auth.mfa_missing": "denied",
}


async def _audit(
    conn: asyncpg.Connection, actor: str, action: str, payload: dict | None = None
) -> None:
    await registrar(
        conn, actor, action, actor, payload, resultado=_RESULTADO.get(action, "success")
    )


def _credenciales_invalidas() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="usuario o contraseña incorrectos",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _cuenta_bloqueada(segundos: int) -> HTTPException:
    """429 del bloqueo por intentos fallidos, igual para una cuenta real y una inexistente."""
    minutos = -(-segundos // 60)  # techo: «1 min» y no «0 min» para los últimos segundos
    return HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail=(
            "demasiados intentos fallidos: la cuenta queda bloqueada por un tiempo; "
            f"probá de nuevo en {minutos} min"
        ),
        headers={"Retry-After": str(segundos)},
    )


async def _registrar_fallo(
    conn: asyncpg.Connection, row, usuario: str, ahora: datetime
) -> datetime | None:
    """Suma un fallo y, al llegar al máximo, bloquea. Devuelve hasta cuándo, si bloqueó.

    Es una sola sentencia para que dos fallos simultáneos no pierdan un incremento. Al
    bloquear, el contador vuelve a 0.
    """
    maximo, minutos = settings.soc_login_max_failures, settings.soc_login_lockout_min
    if row is None:
        return INTENTOS_FANTASMA.registrar_fallo(usuario, ahora, maximo=maximo, minutos=minutos)
    nuevo = await conn.fetchrow(
        """
        UPDATE users
           SET failed_logins = CASE WHEN failed_logins + 1 >= $2 THEN 0
                                    ELSE failed_logins + 1 END,
               locked_until  = CASE WHEN failed_logins + 1 >= $2
                                    THEN now() + make_interval(mins => $3)
                                    ELSE locked_until END
         WHERE id = $1
     RETURNING locked_until
        """,
        row["id"],
        maximo,
        minutos,
    )
    hasta = nuevo["locked_until"] if nuevo is not None else None
    return hasta if hasta is not None and hasta > ahora else None


async def _segundo_factor(conn: asyncpg.Connection, row, body: LoginIn, ahora: datetime) -> None:
    """Segundo factor (ADR-27), con la contraseña ya verificada.

    Un tercero sin MFA activo no entra. Con MFA activo y sin código responde 401
    `mfa_requerido`. Un código inválido o ya usado cuenta como intento fallido.
    """
    if row.get("party_id") is not None and not row.get("mfa_enabled"):
        await _audit(conn, row["username"], "auth.mfa_missing", {})
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="el acceso de un tercero exige MFA: pedile al administrador que lo active",
        )
    if not row.get("mfa_enabled"):
        return
    if not body.otp:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="mfa_requerido",
            headers={"WWW-Authenticate": "Bearer"},
        )
    paso = mfa.verificar(row["mfa_secret"] or "", body.otp, row.get("mfa_last_step"))
    # Condicional: dos logins simultáneos no pueden usar el mismo código.
    if paso is None or not await conn.fetchval(
        "UPDATE users SET mfa_last_step = $2 WHERE id = $1 "
        "AND (mfa_last_step IS NULL OR mfa_last_step < $2) RETURNING 1",
        row["id"],
        paso,
    ):
        await _audit(conn, row["username"], "auth.mfa_failed", {})
        bloqueada_hasta = await _registrar_fallo(conn, row, row["username"], ahora)
        if bloqueada_hasta is not None:
            await _audit(
                conn, row["username"], "auth.account_locked",
                {"until": bloqueada_hasta.isoformat(),
                 "max_failures": settings.soc_login_max_failures},
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="código de un solo uso inválido o ya usado",
            headers={"WWW-Authenticate": "Bearer"},
        )


@router.post("/auth/login", response_model=LoginOut)
async def login(body: LoginIn, conn: asyncpg.Connection = Depends(get_pg)) -> LoginOut:
    """Autentica y devuelve un JWT.

    Usuario inexistente, cuenta inactiva y contraseña incorrecta dan el mismo 401 y tardan lo
    mismo, para no revelar qué cuentas existen. Tras `SOC_LOGIN_MAX_FAILURES` fallos seguidos
    responde 429 durante `SOC_LOGIN_LOCKOUT_MIN` minutos, aun con la clave correcta (PCI DSS
    8.3.4). Una cuenta con clave temporal recibe un token que sólo sirve para cambiarla.
    """
    ahora = datetime.now(UTC)
    row = await conn.fetchrow(
        "SELECT id, username, password_hash, is_active, locked_until, "
        "party_id, mfa_enabled, mfa_secret, mfa_last_step "
        "FROM users WHERE username = $1",
        body.username,
    )

    restante = (
        segundos_de_bloqueo(row["locked_until"], ahora)
        if row is not None
        else INTENTOS_FANTASMA.segundos_de_bloqueo(body.username, ahora)
    )
    if restante:
        await _audit(conn, body.username, "auth.login_locked", {"retry_after_s": restante})
        raise _cuenta_bloqueada(restante)

    hash_vigente = row["password_hash"] if row is not None and row["is_active"] else None
    if not verify_password_parejo(body.password, hash_vigente):
        # Se audita aunque el usuario no exista.
        await _audit(
            conn,
            body.username,
            "auth.login_failed",
            {"reason": "credenciales inválidas"},
        )
        bloqueada_hasta = await _registrar_fallo(conn, row, body.username, ahora)
        if bloqueada_hasta is not None:
            await _audit(
                conn,
                body.username,
                "auth.account_locked",
                {
                    "until": bloqueada_hasta.isoformat(),
                    "max_failures": settings.soc_login_max_failures,
                },
            )
        raise _credenciales_invalidas()

    await _segundo_factor(conn, row, body, ahora)

    user = await load_user(conn, row["username"])
    token, expires_in = create_access_token(
        sub=user.username,
        uid=user.id,
        ttl_min=_ttl_min(user, body.remember),
        tv=user.token_version,
    )

    await conn.execute(
        "UPDATE users SET last_login_at = now(), failed_logins = 0, locked_until = NULL "
        "WHERE id = $1",
        user.id,
    )
    await _audit(
        conn,
        user.username,
        "auth.login",
        {"remember": body.remember, "must_change_password": user.must_change_password},
    )

    return LoginOut(access_token=token, expires_in=expires_in, user=_me_payload(user))


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(current_user),
) -> Response:
    """Cierra la sesión: revoca todos los tokens de la cuenta, en todos sus dispositivos."""
    await conn.execute(
        "UPDATE users SET token_version = token_version + 1 WHERE id = $1", user.id
    )
    await _audit(conn, user.username, "auth.logout", {})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/auth/me")
async def me(user: CurrentUser = Depends(current_user)) -> dict:
    """Usuario actuante, equipo, roles y permisos efectivos."""
    return _me_payload(user)


@router.post("/auth/change-password")
async def change_password(
    body: PasswordChange,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(current_user),
) -> dict:
    """Cambia la contraseña propia, verificando la actual.

    Es la única salida de una cuenta con clave temporal. Revoca las demás sesiones y devuelve
    un token nuevo. Exige haber entrado con contraseña: con `X-User` responde 403. Una clave
    actual incorrecta cuenta para el bloqueo de la cuenta, igual que en el login (429).
    """
    if user.auth_method != "jwt":
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "hay que iniciar sesión con contraseña para poder cambiarla",
        )

    ahora = datetime.now(UTC)
    row = await conn.fetchrow(
        "SELECT id, password_hash, locked_until FROM users WHERE id = $1", user.id
    )
    restante = segundos_de_bloqueo(row["locked_until"], ahora) if row is not None else 0
    if restante:
        await _audit(conn, user.username, "auth.login_locked", {"retry_after_s": restante})
        raise _cuenta_bloqueada(restante)
    if row is None or not verify_password(body.current_password, row["password_hash"]):
        await _audit(conn, user.username, "auth.password_change_failed", {})
        bloqueada_hasta = await _registrar_fallo(conn, row, user.username, ahora)
        if bloqueada_hasta is not None:
            await _audit(
                conn, user.username, "auth.account_locked",
                {"until": bloqueada_hasta.isoformat(),
                 "max_failures": settings.soc_login_max_failures},
            )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "la contraseña actual no coincide")

    if body.new_password == body.current_password:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "la contraseña nueva tiene que ser distinta"
        )

    version = await conn.fetchval(
        """
        UPDATE users
           SET password_hash = $2,
               must_change_password = FALSE,
               password_changed_at = now(),
               failed_logins = 0,
               locked_until = NULL,
               token_version = token_version + 1
         WHERE id = $1
     RETURNING token_version
        """,
        user.id,
        hash_password(body.new_password),
    )
    await _audit(conn, user.username, "auth.password_changed", {})

    # El cambio revocó todos los tokens: esta sesión sigue con uno nuevo.
    token, expires_in = create_access_token(
        sub=user.username, uid=user.id, ttl_min=_ttl_min(user, False), tv=int(version or 0)
    )
    return {"status": "ok", "username": user.username, "must_change_password": False,
            "access_token": token, "expires_in": expires_in}


# MFA propio (ADR-27)
@router.post("/auth/mfa/enroll")
async def mfa_enroll(
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(current_user),
) -> dict:
    """Genera el secreto TOTP de la cuenta propia; se activa al confirmar un código.

    Con MFA ya activo responde 409: si no, una sesión robada podría reemplazar el segundo
    factor. Lo restablece un administrador.
    """
    if user.auth_method != "jwt":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "hay que iniciar sesión con contraseña")
    if user.mfa_enabled:
        raise HTTPException(
            status.HTTP_409_CONFLICT, "ya tenés MFA activo: lo restablece un administrador"
        )
    secreto = mfa.nuevo_secreto()
    await conn.execute(
        "UPDATE users SET mfa_secret = $2, mfa_enabled = FALSE, mfa_last_step = NULL "
        "WHERE id = $1",
        user.id,
        secreto,
    )
    await _audit(conn, user.username, "auth.mfa_enroll_started", {})
    return {"secret": secreto, "uri": mfa.uri(secreto, user.username)}


@router.post("/auth/mfa/confirm")
async def mfa_confirm(
    body: OtpIn,
    conn: asyncpg.Connection = Depends(get_pg),
    user: CurrentUser = Depends(current_user),
) -> dict:
    """Activa el MFA propio con un código válido. Revoca las demás sesiones."""
    row = await conn.fetchrow(
        "SELECT mfa_secret, mfa_enabled, mfa_last_step FROM users WHERE id = $1", user.id
    )
    if row is None or not row["mfa_secret"] or row["mfa_enabled"]:
        raise HTTPException(status.HTTP_409_CONFLICT, "no hay un enrolamiento de MFA pendiente")
    paso = mfa.verificar(row["mfa_secret"], body.otp, row["mfa_last_step"])
    if paso is None:
        await _audit(conn, user.username, "auth.mfa_failed", {"etapa": "confirmación"})
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "el código no coincide")
    version = await conn.fetchval(
        "UPDATE users SET mfa_enabled = TRUE, mfa_last_step = $2, "
        "token_version = token_version + 1 WHERE id = $1 RETURNING token_version",
        user.id,
        paso,
    )
    await _audit(conn, user.username, "auth.mfa_enabled", {"por": "el propio usuario"})
    token, expires_in = create_access_token(
        sub=user.username, uid=user.id, ttl_min=_ttl_min(user, False), tv=int(version or 0)
    )
    return {"status": "ok", "access_token": token, "expires_in": expires_in}
