"""Registro en `audit_log`, con origen y resultado de cada acción.

`MiddlewareDeOrigen` anota el origen del request en una variable de contexto y
`registrar` lo lee, sin pasarlo por parámetro. Quien escribe fuera de un request
(inferencia, mantenimiento) registra sin origen. Es ASGI puro, sin FastAPI.
"""

from __future__ import annotations

import json
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from services.common.http_security import ASGIApp, Receive, Scope, Send

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

Resultado = Literal["success", "failure", "denied"]

#: Recorte del User-Agent: lo elige el cliente y la tabla es de sólo agregar.
MAX_USER_AGENT = 256

#: `actor, action, target, payload` van primero: los tests los leen por posición.
SQL_REGISTRO = (
    "INSERT INTO audit_log (actor, action, target, payload, source_ip, forwarded_for, "
    "user_agent, outcome) VALUES ($1, $2, $3, $4::jsonb, $5, $6, $7, $8)"
)


@dataclass(frozen=True)
class Origen:
    """De dónde vino un request.

    `ip` es quien abrió la conexión (detrás de nginx, el proxy). `reenviada` es lo que
    declara `X-Real-IP`: no es confiable, porque quien llega directo a la API puede
    mandar cualquier valor.
    """

    ip: str | None = None
    reenviada: str | None = None
    agente: str | None = None


_ORIGEN: ContextVar[Origen | None] = ContextVar("origen_del_request", default=None)


def origen_actual() -> Origen | None:
    """El origen del request en curso, o `None` fuera de un request."""
    return _ORIGEN.get()


def _cabecera(scope: Scope, nombre: bytes) -> str | None:
    for clave, valor in scope.get("headers") or ():
        if clave.lower() == nombre:
            return valor.decode("latin-1").strip() or None
    return None


def origen_de_scope(scope: Scope) -> Origen:
    """Arma el `Origen` de un scope HTTP de ASGI."""
    cliente = scope.get("client")
    agente = _cabecera(scope, b"user-agent")
    return Origen(
        ip=cliente[0] if cliente else None,
        reenviada=_cabecera(scope, b"x-real-ip"),
        agente=agente[:MAX_USER_AGENT] if agente else None,
    )


class MiddlewareDeOrigen:
    """Anota el origen de cada request HTTP para `registrar`."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        token = _ORIGEN.set(origen_de_scope(scope))
        try:
            await self.app(scope, receive, send)
        finally:
            _ORIGEN.reset(token)


async def registrar(
    conn: asyncpg.Connection,
    actor: str | None,
    accion: str,
    objetivo: str | None = None,
    payload: dict[str, Any] | None = None,
    *,
    resultado: Resultado | None = "success",
) -> None:
    """Escribe una fila de auditoría con el origen del request en curso.

    `resultado=None` es para un emisor que no lo conoce. La huella de la cadena la pone
    un trigger de la base (migración 0017), no este código.
    """
    origen = origen_actual() or Origen()
    await conn.execute(
        SQL_REGISTRO,
        actor,
        accion,
        objetivo,
        json.dumps(payload or {}, default=str),
        origen.ip,
        origen.reenviada,
        origen.agente,
        resultado,
    )
