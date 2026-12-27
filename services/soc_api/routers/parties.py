"""Router de terceros: sus DPA, los alcances y la revisión periódica de accesos (ADR-27).

Fuera de la vigencia del DPA, o con el tercero inactivo, ninguna de sus cuentas entra: lo
decide `rbac.load_user` en cada request. Un alcance define qué alertas ve una cuenta: entornos,
prefijos de activo y severidad mínima.

RBAC: `parties:admin`. Todo cambio queda en `audit_log`.
"""

from __future__ import annotations

from datetime import UTC, date, datetime
from typing import TYPE_CHECKING, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator, model_validator

from services.common.auditoria import registrar
from services.soc_api.deps import get_pg
from services.soc_api.rbac import CurrentUser, require_permission

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

router = APIRouter(tags=["parties"])

#: SQLSTATE que el cliente puede corregir: valor repetido, CHECK violado o `null` en una
#: columna obligatoria.
_UNIQUE_VIOLATION = "23505"
_CHECK_VIOLATION = "23514"
_NOT_NULL_VIOLATION = "23502"

Severidad = Literal["low", "medium", "high", "critical"]


# Esquemas
def _texto(v: str | None) -> str | None:
    return (v.strip() or None) if isinstance(v, str) else v


class PartyIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    #: número o referencia del contrato de encargo de tratamiento
    dpa_ref: str = Field(min_length=1, max_length=120)
    dpa_valid_from: date
    dpa_valid_to: date
    #: desde dónde opera: fuera del país es transferencia internacional (Ley 25.326, art. 12)
    country: str | None = Field(default=None, max_length=64)
    contact: str | None = Field(default=None, max_length=200)

    @field_validator("name", "dpa_ref", "country", "contact")
    @classmethod
    def _limpio(cls, v: str | None) -> str | None:
        return _texto(v)

    @model_validator(mode="after")
    def _vigencia(self) -> PartyIn:
        if not self.name or not self.dpa_ref:
            raise ValueError("el nombre y la referencia del DPA son obligatorios")
        if self.dpa_valid_to < self.dpa_valid_from:
            raise ValueError("el DPA vence antes de empezar")
        return self


class PartyPatch(BaseModel):
    dpa_ref: str | None = Field(default=None, min_length=1, max_length=120)
    dpa_valid_from: date | None = None
    dpa_valid_to: date | None = None
    country: str | None = Field(default=None, max_length=64)
    contact: str | None = Field(default=None, max_length=200)
    active: bool | None = None

    @field_validator("dpa_ref", "country", "contact")
    @classmethod
    def _limpio(cls, v: str | None) -> str | None:
        return _texto(v)


def _lista(valores: list[str]) -> list[str]:
    """Quita vacíos y repetidos, y conserva el orden."""
    return list(dict.fromkeys(v.strip() for v in valores if v and v.strip()))


class ScopeIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    environments: list[str] = Field(default_factory=list, max_length=50)
    asset_prefixes: list[str] = Field(default_factory=list, max_length=200)
    min_severity: Severidad | None = None
    description: str | None = Field(default=None, max_length=500)

    @field_validator("environments", "asset_prefixes")
    @classmethod
    def _listas(cls, v: list[str]) -> list[str]:
        return _lista(v)

    @model_validator(mode="after")
    def _restringe_algo(self) -> ScopeIn:
        # No restringir nada tiene que ser una decisión explícita.
        if not (self.environments or self.asset_prefixes or self.min_severity):
            raise ValueError(
                "un alcance sin entornos, prefijos ni severidad mínima no restringe nada; "
                "si es lo que querés, poné severidad mínima «low»"
            )
        return self


class ScopePatch(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    environments: list[str] | None = Field(default=None, max_length=50)
    asset_prefixes: list[str] | None = Field(default=None, max_length=200)
    min_severity: Severidad | None = None
    description: str | None = Field(default=None, max_length=500)

    @field_validator("environments", "asset_prefixes")
    @classmethod
    def _listas(cls, v: list[str] | None) -> list[str] | None:
        return None if v is None else _lista(v)


class UserScopesIn(BaseModel):
    scope_ids: list[int] = Field(default_factory=list, max_length=100)


# Auxiliares
def _error_de_datos(exc: Exception, que: str) -> HTTPException | None:
    """El 409/422 legible de un error de la base que el cliente puede corregir, o `None`."""
    sqlstate = getattr(exc, "sqlstate", None)
    if sqlstate == _UNIQUE_VIOLATION:
        return HTTPException(status.HTTP_409_CONFLICT, f"ya existe {que} con ese nombre")
    if sqlstate == _CHECK_VIOLATION:
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "datos inválidos: revisá la vigencia y los valores"
        )
    if sqlstate == _NOT_NULL_VIOLATION:
        return HTTPException(
            status.HTTP_422_UNPROCESSABLE_ENTITY, "falta un dato obligatorio: no puede quedar vacío"
        )
    return None


async def _update(
    conn: asyncpg.Connection, tabla: str, columnas: tuple[str, ...], fila_id: int, cambios: dict
) -> None:
    """`UPDATE` con columnas de una lista blanca, nunca tomadas del cuerpo del request."""
    sets = {c: cambios[c] for c in columnas if c in cambios}
    if not sets:
        return
    asignaciones = ", ".join(f"{c} = ${i}" for i, c in enumerate(sets, start=2))
    await conn.execute(f"UPDATE {tabla} SET {asignaciones} WHERE id = $1", fila_id, *sets.values())


def _vigente(fila, hoy: date) -> bool:
    return bool(fila["active"]) and fila["dpa_valid_from"] <= hoy <= fila["dpa_valid_to"]


# Terceros
_PARTY_SELECT = """
    SELECT p.id, p.name, p.dpa_ref, p.dpa_valid_from, p.dpa_valid_to, p.country,
           p.contact, p.active, p.created_by, p.created_at,
           count(u.id) FILTER (WHERE u.is_active) AS users
    FROM external_parties p
    LEFT JOIN users u ON u.party_id = p.id
"""


def _party(fila, hoy: date) -> dict:
    return {**dict(fila), "vigente": _vigente(fila, hoy)}


@router.get("/parties")
async def list_parties(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Terceros con su DPA, si está vigente hoy y cuántas cuentas activas tienen."""
    hoy = datetime.now(UTC).date()
    filas = await conn.fetch(_PARTY_SELECT + " GROUP BY p.id ORDER BY p.name")
    return {"items": [_party(f, hoy) for f in filas]}


@router.post("/parties", status_code=status.HTTP_201_CREATED)
async def create_party(
    body: PartyIn,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Da de alta un tercero con su DPA. Sus cuentas se crean en `POST /users`."""
    async with conn.transaction():
        try:
            party_id = await conn.fetchval(
                """
                INSERT INTO external_parties
                    (name, dpa_ref, dpa_valid_from, dpa_valid_to, country, contact, created_by)
                VALUES ($1, $2, $3, $4, $5, $6, $7)
                RETURNING id
                """,
                body.name,
                body.dpa_ref,
                body.dpa_valid_from,
                body.dpa_valid_to,
                body.country,
                body.contact,
                actor.username,
            )
        except Exception as exc:  # noqa: BLE001
            if (http := _error_de_datos(exc, "un tercero")) is not None:
                raise http from exc
            raise
        await registrar(conn, actor.username, "party.created", body.name, body.model_dump())
    fila = await conn.fetchrow(_PARTY_SELECT + " WHERE p.id = $1 GROUP BY p.id", party_id)
    return _party(fila, datetime.now(UTC).date())


@router.patch("/parties/{party_id}")
async def update_party(
    party_id: int,
    body: PartyPatch,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Renueva, corrige o da de baja el DPA de un tercero.

    Desactivarlo o dejar vencer su DPA corta el acceso de todas sus cuentas en el request
    siguiente.
    """
    cambios = body.model_dump(exclude_unset=True)
    if not cambios:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "no hay nada que cambiar")
    columnas = ("dpa_ref", "dpa_valid_from", "dpa_valid_to", "country", "contact", "active")
    async with conn.transaction():
        antes = await conn.fetchrow(
            "SELECT * FROM external_parties WHERE id = $1 FOR UPDATE", party_id
        )
        if antes is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "el tercero no existe")
        try:
            await _update(conn, "external_parties", columnas, party_id, cambios)
        except Exception as exc:  # noqa: BLE001
            if (http := _error_de_datos(exc, "un tercero")) is not None:
                raise http from exc
            raise
        await registrar(
            conn,
            actor.username,
            "party.updated",
            antes["name"],
            {
                "antes": {c: antes[c] for c in cambios},
                "despues": cambios,
            },
        )
    fila = await conn.fetchrow(_PARTY_SELECT + " WHERE p.id = $1 GROUP BY p.id", party_id)
    return _party(fila, datetime.now(UTC).date())


@router.get("/parties/{party_id}/access-report")
async def access_report(
    party_id: int,
    days: int = Query(default=90, ge=1, le=365),
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Revisión de accesos del tercero: cuentas, MFA, vencimiento, alcances y actividad.

    La actividad sale de `audit_log`, por acción (ISO 27001 A.5.18, PCI DSS 7.2.4). Generar el
    informe también queda auditado.
    """
    hoy = datetime.now(UTC).date()
    party = await conn.fetchrow(_PARTY_SELECT + " WHERE p.id = $1 GROUP BY p.id", party_id)
    if party is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "el tercero no existe")
    cuentas = await conn.fetch(
        """
        SELECT u.id, u.username, u.full_name, u.is_active, u.last_login_at,
               u.access_expires_at, u.mfa_enabled, u.locked_until,
               ARRAY(SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
                     WHERE ur.user_id = u.id ORDER BY r.name) AS roles,
               ARRAY(SELECT s.name FROM user_scopes us JOIN access_scopes s ON s.id = us.scope_id
                     WHERE us.user_id = u.id ORDER BY s.name) AS scopes
        FROM users u
        WHERE u.party_id = $1
        ORDER BY u.username
        """,
        party_id,
    )
    nombres = [c["username"] for c in cuentas]
    actividad = await conn.fetch(
        """
        SELECT actor, action, outcome, count(*) AS n, max(ts) AS ultima
        FROM audit_log
        WHERE actor = ANY($1::text[]) AND ts > now() - make_interval(days => $2)
        GROUP BY actor, action, outcome
        ORDER BY actor, action, outcome
        """,
        nombres,
        days,
    )
    por_cuenta: dict[str, list[dict]] = {}
    for a in actividad:
        por_cuenta.setdefault(a["actor"], []).append(
            {"action": a["action"], "outcome": a["outcome"], "count": a["n"],
             "last": a["ultima"].isoformat()}
        )
    await registrar(
        conn, actor.username, "party.access_report", party["name"], {"days": days}
    )
    return {
        "party": _party(party, hoy),
        "days": days,
        "generated_at": datetime.now(UTC).isoformat(),
        "users": [
            {**dict(c), "activity": por_cuenta.get(c["username"], [])} for c in cuentas
        ],
    }


# Alcances
_SCOPE_SELECT = """
    SELECT s.id, s.name, s.environments, s.asset_prefixes, s.min_severity, s.description,
           s.created_by, s.created_at, count(us.user_id) AS users
    FROM access_scopes s
    LEFT JOIN user_scopes us ON us.scope_id = s.id
"""


@router.get("/scopes")
async def list_scopes(
    conn: asyncpg.Connection = Depends(get_pg),
    _u: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    filas = await conn.fetch(_SCOPE_SELECT + " GROUP BY s.id ORDER BY s.name")
    return {"items": [dict(f) for f in filas]}


@router.post("/scopes", status_code=status.HTTP_201_CREATED)
async def create_scope(
    body: ScopeIn,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    async with conn.transaction():
        try:
            scope_id = await conn.fetchval(
                """
                INSERT INTO access_scopes
                    (name, environments, asset_prefixes, min_severity, description, created_by)
                VALUES ($1, $2, $3, $4, $5, $6)
                RETURNING id
                """,
                body.name.strip(),
                body.environments,
                body.asset_prefixes,
                body.min_severity,
                _texto(body.description),
                actor.username,
            )
        except Exception as exc:  # noqa: BLE001
            if (http := _error_de_datos(exc, "un alcance")) is not None:
                raise http from exc
            raise
        await registrar(conn, actor.username, "scope.created", body.name, body.model_dump())
    return dict(await conn.fetchrow(_SCOPE_SELECT + " WHERE s.id = $1 GROUP BY s.id", scope_id))


@router.patch("/scopes/{scope_id}")
async def update_scope(
    scope_id: int,
    body: ScopePatch,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Cambia un alcance. Rige en el request siguiente de cada cuenta que lo tiene."""
    cambios = body.model_dump(exclude_unset=True)
    if not cambios:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "no hay nada que cambiar")
    columnas = ("name", "environments", "asset_prefixes", "min_severity", "description")
    async with conn.transaction():
        antes = await conn.fetchrow("SELECT * FROM access_scopes WHERE id = $1 FOR UPDATE", scope_id)
        if antes is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "el alcance no existe")
        despues = {**dict(antes), **cambios}
        if not (despues["environments"] or despues["asset_prefixes"] or despues["min_severity"]):
            raise HTTPException(
                status.HTTP_422_UNPROCESSABLE_ENTITY,
                "el alcance quedaría sin restricción: poné al menos un entorno, un prefijo "
                "o una severidad mínima",
            )
        try:
            await _update(conn, "access_scopes", columnas, scope_id, cambios)
        except Exception as exc:  # noqa: BLE001
            if (http := _error_de_datos(exc, "un alcance")) is not None:
                raise http from exc
            raise
        await registrar(
            conn,
            actor.username,
            "scope.updated",
            antes["name"],
            {"antes": {c: antes[c] for c in cambios}, "despues": cambios},
        )
    return dict(await conn.fetchrow(_SCOPE_SELECT + " WHERE s.id = $1 GROUP BY s.id", scope_id))


@router.delete("/scopes/{scope_id}")
async def delete_scope(
    scope_id: int,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Borra un alcance que nadie tiene asignado; con cuentas asignadas, 409.

    Una cuenta interna que pierde su único alcance queda sin restricción: borrar no puede
    ampliar accesos.
    """
    async with conn.transaction():
        fila = await conn.fetchrow(
            "SELECT s.name, count(us.user_id) AS users FROM access_scopes s "
            "LEFT JOIN user_scopes us ON us.scope_id = s.id WHERE s.id = $1 GROUP BY s.id",
            scope_id,
        )
        if fila is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "el alcance no existe")
        if fila["users"]:
            raise HTTPException(
                status.HTTP_409_CONFLICT,
                f"el alcance está asignado a {fila['users']} cuenta(s): cambiáselo antes de borrarlo",
            )
        await conn.execute("DELETE FROM access_scopes WHERE id = $1", scope_id)
        await registrar(conn, actor.username, "scope.deleted", fila["name"], {})
    return {"status": "ok", "id": scope_id}


@router.put("/users/{user_id}/scopes")
async def set_user_scopes(
    user_id: int,
    body: UserScopesIn,
    conn: asyncpg.Connection = Depends(get_pg),
    actor: CurrentUser = Depends(require_permission("parties:admin")),
) -> dict:
    """Reemplaza los alcances de una cuenta.

    Sin alcances, una cuenta de un tercero no ve nada y una interna no tiene restricción; esto
    último queda señalado en la auditoría.
    """
    if user_id == actor.id:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, "tus propios alcances los cambia otro administrador"
        )
    usuario = await conn.fetchrow("SELECT id, username, party_id FROM users WHERE id = $1", user_id)
    if usuario is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "el usuario no existe")
    ids = sorted(set(body.scope_ids))
    existentes = {
        r["id"] for r in await conn.fetch(
            "SELECT id FROM access_scopes WHERE id = ANY($1::int[])", ids
        )
    }
    if faltan := [i for i in ids if i not in existentes]:
        raise HTTPException(
            status.HTTP_400_BAD_REQUEST, f"alcance inexistente: {', '.join(map(str, faltan))}"
        )

    async with conn.transaction():
        antes = [
            r["scope_id"] for r in await conn.fetch(
                "SELECT scope_id FROM user_scopes WHERE user_id = $1 ORDER BY scope_id", user_id
            )
        ]
        await conn.execute("DELETE FROM user_scopes WHERE user_id = $1", user_id)
        await conn.executemany(
            "INSERT INTO user_scopes (user_id, scope_id) VALUES ($1, $2)",
            [(user_id, sid) for sid in ids],
        )
        interna_sin_alcance = usuario["party_id"] is None and not ids
        await registrar(
            conn,
            actor.username,
            "user.scopes_set",
            usuario["username"],
            {"antes": antes, "despues": ids, "sin_restriccion": interna_sin_alcance},
        )
    return {
        "id": user_id,
        "username": usuario["username"],
        "scope_ids": ids,
        "restringido": usuario["party_id"] is not None or bool(ids),
    }
