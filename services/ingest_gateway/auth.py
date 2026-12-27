"""Autenticación del gateway de ingesta por clave en la cabecera `X-Ingest-Key`.

Quien puede inyectar eventos puede fabricar alertas y contaminar el grafo, así que el
gateway no arranca sin alguna clave configurada (`INGEST_API_KEY` o `INGEST_AGENT_KEYS`).
Se usa una clave y no JWT porque los emisores son procesos desatendidos, no usuarios.

Es el lado servidor. El contrato que comparte con los emisores está en
`services.common.ingest_auth`, sin FastAPI, y se re-exporta acá.
"""

from __future__ import annotations

from fastapi import Header, HTTPException, status

from services.common.ingest_auth import (
    INGEST_HEADER,
    Emisor,
    assert_ingest_key_configured,
    identificar_emisor,
    ingest_headers,
    ingest_key_valid,
)

__all__ = [
    "INGEST_HEADER",
    "Emisor",
    "assert_ingest_key_configured",
    "emisor_autenticado",
    "ingest_headers",
    "ingest_key_valid",
]


async def emisor_autenticado(
    x_ingest_key: str | None = Header(default=None, alias=INGEST_HEADER),
) -> Emisor:
    """Dependencia de FastAPI: quién envía (clave compartida o de agente), o 401.

    El 401 es el mismo con clave ausente o equivocada, para no darle pistas a quien prueba.
    """
    emisor = identificar_emisor(x_ingest_key)
    if emisor is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="clave de ingesta inválida o ausente",
            headers={"WWW-Authenticate": INGEST_HEADER},
        )
    return emisor
