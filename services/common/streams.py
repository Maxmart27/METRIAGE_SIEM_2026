"""Cola de ingesta durable sobre Redis Streams, entre el gateway y los workers (ADR-32).

Cada mensaje lleva `sobre` (JSON determinista con el evento admitido, el agente, su rol y la
hora de recepción) y `huella` (SHA-256 de esos bytes). El worker verifica la huella y guarda
los dos en ClickHouse: prueban qué se recibió, de quién y cuándo. Un mensaje con el campo
único `data` también se lee, sin procedencia.

Nada se pierde en silencio: el gateway frena con 503 cuando hay demasiado sin procesar
(`atraso`), el worker recorta sólo lo confirmado (`recortar_procesados`) y lo que no se puede
procesar va a la cuarentena con su motivo (`enviar_a_descartes`).

El productor es el gateway, asíncrono; el consumidor, el worker, síncrono.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from services.common.config import settings
from services.common.schemas import Event

if TYPE_CHECKING:  # pragma: no cover
    import redis
    import redis.asyncio as aioredis

#: Campo del formato sin sobre (sólo el `Event`).
FIELD = b"data"
CAMPO_SOBRE = b"sobre"
CAMPO_HUELLA = b"huella"

#: Versión del sobre, para que el verificador sepa cómo leer cada uno.
VERSION_SOBRE = 1

#: Tope aproximado de la cuarentena en Redis; la copia durable está en ClickHouse.
MAXLEN_DESCARTES = 100_000


# Sobre
@dataclass(frozen=True)
class Procedencia:
    """De dónde salió un evento que llegó por la cola (lo que se persiste)."""

    stream_id: str
    agente: str = ""
    rol: str = ""
    recibido: datetime | None = None
    huella: str = ""
    sobre: bytes = b""


def armar_sobre(
    event: Event, *, agente: str, rol: str, recibido: datetime
) -> tuple[bytes, str]:
    """`(bytes del sobre, SHA-256 hex)`. Determinista: mismas entradas, mismos bytes."""
    sobre = {
        "v": VERSION_SOBRE,
        "agente": agente,
        "rol": rol,
        "recibido": recibido.astimezone(UTC).isoformat(),
        "evento": event.model_dump(mode="json"),
    }
    crudo = json.dumps(sobre, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return crudo, hashlib.sha256(crudo).hexdigest()


def campos_del_sobre(
    event: Event, *, agente: str, rol: str, recibido: datetime
) -> dict[bytes, bytes]:
    """Los dos campos de la entrada del stream: el sobre y su huella."""
    crudo, huella = armar_sobre(event, agente=agente, rol=rol, recibido=recibido)
    return {CAMPO_SOBRE: crudo, CAMPO_HUELLA: huella.encode("ascii")}


def campos_originales(procedencia: Procedencia, event: Event) -> dict[bytes, bytes]:
    """Los campos con que un mensaje entró a la cola, para llevarlo a la cuarentena.

    Un mensaje sin sobre se reconstruye como `data` desde el evento.
    """
    if procedencia.sobre:
        return {CAMPO_SOBRE: procedencia.sobre, CAMPO_HUELLA: procedencia.huella.encode("ascii")}
    return {FIELD: event.model_dump_json().encode("utf-8")}


def _id_de_entrada(msg_id: bytes | str) -> str:
    return msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)


# Productor (async), usado por el gateway
async def publicar_lote(
    client: aioredis.Redis,
    eventos: list[Event],
    *,
    agente: str = "",
    rol: str = "cargador",
    recibido: datetime | None = None,
) -> list[str]:
    """Encola los sobres de un request en una transacción: entran todos o ninguno.

    Así el reintento del agente tras un 503 no duplica media tanda. Queda un caso sin
    cubrir: que `EXEC` se aplique y la respuesta se pierda en el camino.
    """
    recibido = recibido or datetime.now(UTC)
    async with client.pipeline(transaction=True) as pipe:
        for event in eventos:
            pipe.xadd(
                settings.ingest_stream,
                campos_del_sobre(event, agente=agente, rol=rol, recibido=recibido),
            )
        ids = await pipe.execute()
    return [_id_de_entrada(i) for i in ids]


async def atraso(client: aioredis.Redis) -> int:
    """Mensajes sin procesar: entregados sin confirmar más los todavía sin entregar.

    Sin el grupo de consumidores, todo el stream está sin procesar; sin stream, 0. Cualquier
    otro error se propaga: un 0 apagaría la contrapresión en silencio.
    """
    import redis as _redis

    try:
        grupos = await client.xinfo_groups(settings.ingest_stream)
    except _redis.ResponseError as exc:
        if "no such key" not in str(exc).lower():
            raise
        return 0
    for grupo in grupos:
        nombre = grupo.get("name")
        nombre = nombre.decode() if isinstance(nombre, bytes) else nombre
        if nombre == settings.ingest_group:
            lag = grupo.get("lag")
            if lag is None:  # Redis no lo puede calcular: se cuenta todo
                return int(await client.xlen(settings.ingest_stream))
            return int(grupo.get("pending") or 0) + int(lag)
    return int(await client.xlen(settings.ingest_stream))


# Consumidor (sync), usado por los workers
@dataclass
class Descarte:
    """Un mensaje que no se pudo procesar y va a la cuarentena con su motivo.

    `etapa`: `decodificacion` (ilegible o con la huella rota) o `persistencia` (una base lo
    rechazó `intentos` veces).
    """

    stream_id: str
    motivo: str
    campos: dict = field(default_factory=dict)
    etapa: str = "decodificacion"
    intentos: int = 0
    agente: str = ""


@dataclass
class Lote:
    """Lo que devolvió una lectura del stream, ya decodificado.

    `cursor` es dónde sigue el próximo `XAUTOCLAIM` (`0-0` = recorrió todo lo pendiente).
    """

    validos: list[tuple[str, Event, Procedencia]] = field(default_factory=list)
    descartes: list[Descarte] = field(default_factory=list)
    cursor: str = "0-0"

    def __bool__(self) -> bool:
        return bool(self.validos or self.descartes)


def ensure_group(client: redis.Redis) -> None:
    """Crea el grupo de consumidores, y el stream si no existe (idempotente)."""
    import redis as _redis

    try:
        client.xgroup_create(
            name=settings.ingest_stream,
            groupname=settings.ingest_group,
            id="0",
            mkstream=True,
        )
    except _redis.ResponseError as exc:  # BUSYGROUP: ya existe
        if "BUSYGROUP" not in str(exc):
            raise


def read_group(
    client: redis.Redis,
    consumer: str,
    count: int = 64,
    block_ms: int = 5000,
) -> Lote:
    """Lee un lote de mensajes nuevos del grupo; bloquea hasta `block_ms`.

    Quedan pendientes hasta que se confirman con `ack`.
    """
    resp = client.xreadgroup(
        groupname=settings.ingest_group,
        consumername=consumer,
        streams={settings.ingest_stream: ">"},
        count=count,
        block=block_ms,
    )
    lote = Lote()
    for _stream, entries in resp or ():
        parcial = decodificar_entradas(entries)
        lote.validos.extend(parcial.validos)
        lote.descartes.extend(parcial.descartes)
    return lote


def claim_stale(
    client: redis.Redis,
    consumer: str,
    min_idle_ms: int = 60_000,
    count: int = 64,
    start_id: str = "0-0",
) -> Lote:
    """Reclama los mensajes pendientes por más de `min_idle_ms` (worker caído).

    Usa `XAUTOCLAIM` (Redis ≥ 6.2) desde `start_id`; el `cursor` del lote dice dónde seguir.
    """
    cursor, entries, _deleted = client.xautoclaim(
        name=settings.ingest_stream,
        groupname=settings.ingest_group,
        consumername=consumer,
        min_idle_time=min_idle_ms,
        start_id=start_id,
        count=count,
    )
    lote = decodificar_entradas(entries)
    lote.cursor = _id_de_entrada(cursor) if cursor else "0-0"
    return lote


def ack(client: redis.Redis, msg_ids: list[str]) -> None:
    """Confirma los mensajes procesados y olvida sus intentos, en una transacción."""
    if not msg_ids:
        return
    pipe = client.pipeline(transaction=True)
    pipe.xack(settings.ingest_stream, settings.ingest_group, *msg_ids)
    pipe.hdel(settings.ingest_intentos_key, *msg_ids)
    pipe.execute()


def contar_intento(client: redis.Redis, stream_id: str) -> int:
    """Suma un intento fallido de a uno al mensaje y devuelve cuántos lleva."""
    return int(client.hincrby(settings.ingest_intentos_key, stream_id, 1))


def enviar_a_descartes(
    client: redis.Redis, descartes: list[Descarte], *, worker: str = ""
) -> None:
    """Copia los mensajes a la cuarentena y los confirma, todo en una transacción.

    Así un mensaje no sale de los pendientes sin quedar en la cuarentena, y no se vuelve a
    reclamar.
    """
    if not descartes:
        return
    pipe = client.pipeline(transaction=True)
    ahora = datetime.now(UTC).isoformat().encode("ascii")
    for d in descartes:
        # los campos del mensaje van primero, para que no pisen los de la cuarentena
        campos = {
            **{k: v for k, v in d.campos.items() if isinstance(k, bytes)},
            b"id_original": d.stream_id.encode("ascii"),
            b"motivo": d.motivo.encode("utf-8"),
            b"descartado": ahora,
            b"etapa": d.etapa.encode("ascii"),
            b"intentos": str(d.intentos).encode("ascii"),
            b"worker": worker.encode("utf-8"),
        }
        pipe.xadd(settings.ingest_dlq_stream, campos, maxlen=MAXLEN_DESCARTES, approximate=True)
    ids = [d.stream_id for d in descartes]
    pipe.xack(settings.ingest_stream, settings.ingest_group, *ids)
    pipe.hdel(settings.ingest_intentos_key, *ids)
    pipe.execute()


def orden_de_cola(stream_id: str) -> tuple[int, int]:
    """`1728561600000-3` → `(1728561600000, 3)`: el orden numérico de la cola.

    El lexicográfico no sirve (`9-0` quedaría después de `10-0`). También ordena las hojas del
    árbol de Merkle de cada lote.
    """
    ms, _, seq = stream_id.partition("-")
    return int(ms or 0), int(seq or 0)


def punto_de_recorte(ultimo_entregado: str | None, pendiente_mas_viejo: str | None) -> str | None:
    """Id mínimo que se conserva: todo lo anterior ya está procesado y confirmado.

    Lo entregado sin confirmar no se recorta, porque otro worker puede reclamarlo.
    """
    if not ultimo_entregado or ultimo_entregado == "0-0":
        return None
    if pendiente_mas_viejo is None:
        return ultimo_entregado
    return min(ultimo_entregado, pendiente_mas_viejo, key=orden_de_cola)


def recortar_procesados(client: redis.Redis) -> int:
    """`XTRIM MINID` hasta el punto de recorte. Devuelve cuántas entradas sacó."""
    grupo = next(
        (
            g
            for g in client.xinfo_groups(settings.ingest_stream)
            if (g.get("name").decode() if isinstance(g.get("name"), bytes) else g.get("name"))
            == settings.ingest_group
        ),
        None,
    )
    if grupo is None:
        return 0
    ultimo = grupo.get("last-delivered-id")
    ultimo = ultimo.decode() if isinstance(ultimo, bytes) else ultimo
    resumen = client.xpending(settings.ingest_stream, settings.ingest_group)
    viejo = resumen.get("min")
    viejo = viejo.decode() if isinstance(viejo, bytes) else viejo
    minimo = punto_de_recorte(ultimo, viejo)
    if minimo is None:
        return 0
    return int(client.xtrim(settings.ingest_stream, minid=minimo, approximate=True) or 0)


# Decodificación
def _decodificar_uno(mid: str, fields: dict) -> tuple[Event, Procedencia] | Descarte:
    sobre = fields.get(CAMPO_SOBRE)
    if sobre is not None:
        huella = fields.get(CAMPO_HUELLA, b"")
        huella = huella.decode("ascii", "replace") if isinstance(huella, bytes) else str(huella)
        if hashlib.sha256(sobre).hexdigest() != huella:
            return Descarte(mid, "la huella del sobre no coincide con su contenido", fields)
        try:
            datos = json.loads(sobre)
            event = Event.model_validate(datos["evento"])
            recibido = datetime.fromisoformat(datos["recibido"])
        except Exception as exc:  # noqa: BLE001 — sobre corrupto
            return Descarte(mid, f"sobre ilegible: {type(exc).__name__}", fields)
        return event, Procedencia(
            stream_id=mid,
            agente=str(datos.get("agente", "")),
            rol=str(datos.get("rol", "")),
            recibido=recibido,
            huella=huella,
            sobre=bytes(sobre),
        )

    raw = fields.get(FIELD)
    if raw is None:
        return Descarte(mid, "mensaje sin `sobre` ni `data`", fields)
    try:
        return Event.model_validate_json(raw), Procedencia(stream_id=mid)
    except Exception as exc:  # noqa: BLE001 — entrada corrupta
        return Descarte(mid, f"evento ilegible: {type(exc).__name__}", fields)


def decodificar_entradas(entries) -> Lote:
    """`[(id, {campo: valor})]` de XREADGROUP/XAUTOCLAIM → `Lote`."""
    lote = Lote()
    for msg_id, fields in entries or ():
        mid = msg_id.decode() if isinstance(msg_id, bytes) else str(msg_id)
        if fields is None:  # entrada borrada del stream mientras estaba pendiente
            continue
        resultado = _decodificar_uno(mid, fields)
        if isinstance(resultado, Descarte):
            lote.descartes.append(resultado)
        else:
            event, procedencia = resultado
            lote.validos.append((mid, event, procedencia))
    return lote
