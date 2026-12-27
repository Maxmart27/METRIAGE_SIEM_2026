"""Endurecimiento HTTP compartido por las dos APIs, en ASGI puro (sin FastAPI).

Apaga la documentación interactiva por defecto: publica el contrato sin autenticación y la
UI de Swagger carga JavaScript de un CDN externo en el mismo origen que la SPA. Agrega
`nosniff` y `no-store` a cada respuesta, porque llevan datos personales y evidencia que no
deben quedar en un caché.
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]
ASGIApp = Callable[[Scope, Receive, Send], Awaitable[None]]

#: Cabeceras que se agregan si la respuesta no las trae. Las de la SPA (CSP,
#: `X-Frame-Options`, `Referrer-Policy`) las pone nginx.
CABECERAS_DE_SEGURIDAD: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"cache-control", b"no-store"),
)


def opciones_de_documentacion(habilitada: bool) -> dict[str, Any]:
    """Argumentos de `FastAPI(...)` que apagan `/docs`, `/redoc` y `/openapi.json`."""
    if habilitada:
        return {}
    return {"docs_url": None, "redoc_url": None, "openapi_url": None}


class CabecerasDeSeguridad:
    """Middleware ASGI que agrega `CABECERAS_DE_SEGURIDAD` a cada respuesta HTTP.

    No pisa una cabecera que el endpoint ya haya puesto.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def enviar(message: Message) -> None:
            if message["type"] == "http.response.start":
                cabeceras = list(message.get("headers", []))
                presentes = {nombre.lower() for nombre, _ in cabeceras}
                cabeceras += [
                    (nombre, valor)
                    for nombre, valor in CABECERAS_DE_SEGURIDAD
                    if nombre not in presentes
                ]
                message = {**message, "headers": cabeceras}
            await send(message)

        await self.app(scope, receive, enviar)
