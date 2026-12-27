"""Gateway de ingesta (FastAPI #1): valida telemetría, la encola en Redis Streams y responde 202.

No procesa: eso lo hacen los workers. Es una superficie separada de la API del SOC (ADR-6),
sin usuarios ni RBAC, pero con clave: los endpoints de eventos exigen `X-Ingest-Key`.

Cada evento se encola en un sobre con quién lo envió, cuándo llegó y su huella SHA-256
(`services.common.streams`). Si la cola no da abasto responde 503 en vez de recortar eventos
sin procesar, y el agente reintenta desde su buffer.

    GET  /health        estado del servicio y de Redis (sin clave)
    POST /events        un evento
    POST /events/batch  un lote, en una sola transacción
"""

from __future__ import annotations

import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime

from fastapi import Depends, FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from services.common.clients import get_async_redis
from services.common.config import settings
from services.common.http_security import CabecerasDeSeguridad, opciones_de_documentacion
from services.common.ingest_auth import claves_de_agentes
from services.common.logging import get_logger
from services.common.schemas import EventoEntrante
from services.common.streams import atraso, publicar_lote
from services.ingest_gateway.auth import Emisor, assert_ingest_key_configured, emisor_autenticado

log = get_logger("ingest-gateway")

#: Lo que sólo declara el cargador de datasets: procedencia y verdad de terreno.
CAMPOS_DE_CARGADOR = ("dataset", "label", "attack")

#: Cada cuántos segundos se mide el atraso de la cola. Entre mediciones se suma lo encolado,
#: así se evita una consulta a Redis por request.
_ATRASO_TTL_S = 1.0
_atraso_medido: dict[str, float] = {"valor": 0.0, "hasta": 0.0}


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Valida las claves de ingesta y abre el cliente async de Redis."""
    # Bloqueante: sin clave, el gateway admitiría telemetría de cualquiera.
    assert_ingest_key_configured()
    if settings.ingest_api_key.strip() and claves_de_agentes():
        log.warning(
            "hay claves por agente y además INGEST_API_KEY: la compartida conserva "
            "permisos de cargador (declara dataset/label/attack). No la repartas a "
            "los agentes; dejala sólo para el cargador de datasets o vaciala."
        )

    app.state.redis = get_async_redis()
    try:
        await app.state.redis.ping()
        # `redis_url` lleva la contraseña: no va al log
        log.info("ingest-gateway conectado a Redis (%s:%s)", settings.redis_host, settings.redis_port)
    except Exception as exc:  # noqa: BLE001 — arranca igual; /health lo reporta
        log.warning("Redis no disponible al arrancar: %s", exc)
    yield
    await app.state.redis.aclose()


app = FastAPI(
    title="SIEM Cognitivo — Ingest Gateway",
    version="0.3.0",
    lifespan=lifespan,
    # Sin `/docs` ni `/openapi.json` salvo API_DOCS_ENABLED=true.
    **opciones_de_documentacion(settings.api_docs_enabled),
)
app.add_middleware(CabecerasDeSeguridad)


class BatchIn(BaseModel):
    events: list[EventoEntrante] = Field(max_length=settings.ingest_max_batch)


class AcceptedOut(BaseModel):
    status: str = "accepted"
    stream: str
    count: int


@app.get("/health")
async def health() -> dict[str, str]:
    redis_ok = False
    try:
        redis_ok = bool(await app.state.redis.ping())
    except Exception:  # noqa: BLE001
        redis_ok = False
    return {
        "status": "ok" if redis_ok else "degraded",
        "service": "ingest-gateway",
        "redis": "up" if redis_ok else "down",
    }


def rechazar_procedencia_ajena(emisor: Emisor, eventos: list[EventoEntrante]) -> None:
    """403 si una clave de agente declara `dataset`, `label` o `attack`.

    `dataset` saca al evento del TTL y de la búsqueda en vivo; `label` y `attack` son verdad de
    terreno del entrenamiento. Se rechaza en vez de limpiar: un agente legítimo no los manda.
    """
    if emisor.puede_declarar_procedencia:
        return
    for ev in eventos:
        declarados = [campo for campo in CAMPOS_DE_CARGADOR if getattr(ev, campo)]
        if declarados:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"una clave de agente no puede declarar {', '.join(declarados)}: "
                    "la procedencia y las etiquetas sólo las fija el cargador de datasets"
                ),
            )


async def frenar_si_la_cola_no_da_abasto(redis, nuevos: int) -> None:
    """503 si encolar `nuevos` pasaría el tope de eventos sin procesar, o si no se puede medir."""
    ahora = time.monotonic()
    if ahora >= _atraso_medido["hasta"]:
        try:
            _atraso_medido["valor"] = float(await atraso(redis))
        except Exception as exc:  # noqa: BLE001
            log.error("no se pudo medir el atraso de la cola: %s", exc)
            raise HTTPException(status_code=503, detail="cola no disponible") from exc
        _atraso_medido["hasta"] = ahora + _ATRASO_TTL_S
    if _atraso_medido["valor"] + nuevos > settings.ingest_stream_maxlen:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="la cola de ingesta no da abasto: reintentá en unos segundos",
            headers={"Retry-After": "5"},
        )
    _atraso_medido["valor"] += nuevos


async def _encolar(emisor: Emisor, eventos: list[EventoEntrante]) -> None:
    rechazar_procedencia_ajena(emisor, eventos)
    await frenar_si_la_cola_no_da_abasto(app.state.redis, len(eventos))
    recibido = datetime.now(UTC)
    try:
        # Una transacción: con 202 entró todo y con 503 no entró nada, así el reintento del
        # agente no duplica eventos.
        await publicar_lote(
            app.state.redis, eventos, agente=emisor.agente, rol=emisor.rol, recibido=recibido
        )
    except Exception as exc:  # noqa: BLE001
        log.error("fallo al encolar %d evento(s) de %s: %s", len(eventos), emisor.agente, exc)
        raise HTTPException(status_code=503, detail="cola no disponible") from exc


@app.post("/events", status_code=status.HTTP_202_ACCEPTED, response_model=AcceptedOut)
async def ingest_event(
    event: EventoEntrante, emisor: Emisor = Depends(emisor_autenticado)
) -> AcceptedOut:
    """Admite un evento y lo encola. Responde 202 sin esperar a que se procese."""
    await _encolar(emisor, [event])
    return AcceptedOut(stream=settings.ingest_stream, count=1)


@app.post("/events/batch", status_code=status.HTTP_202_ACCEPTED, response_model=AcceptedOut)
async def ingest_batch(
    batch: BatchIn, emisor: Emisor = Depends(emisor_autenticado)
) -> AcceptedOut:
    """Admite un lote de eventos y lo encola en una transacción: entra entero o no entra."""
    await _encolar(emisor, batch.events)
    return AcceptedOut(stream=settings.ingest_stream, count=len(batch.events))
