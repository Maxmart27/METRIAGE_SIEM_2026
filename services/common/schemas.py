"""Esquemas de datos compartidos: `Entity`, `Event` y el mapeo de los datasets NF-*.

`Event` es el contrato normalizado (tipo ECS) que envían los agentes y consume el resto del
pipeline. Expresa entidades tipadas y el pilar al que pertenece (ADR-10, ADR-11).
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal, get_args

from pydantic import BaseModel, Field, field_validator, model_validator

# Identidad de nodo (ADR-10)
EntityType = Literal[
    "ip", "host", "usuario", "proceso", "archivo", "url", "objeto_db", "cuenta"
]

#: Los mismos ocho tipos, iterables.
ENTITY_TYPES: tuple[str, ...] = get_args(EntityType)


# `id` tapa el builtin a propósito: es el nombre del ADR-10.
def node_key(tipo: str, namespace: str, id: str) -> str:
    """Clave canónica de un nodo del grafo: `f"{tipo}:{namespace}:{id}"`.

    El tipo entra en la clave: un usuario `admin` y un host `admin` son nodos distintos. El
    namespace es vacío en la telemetría viva (`ip::10.20.0.30`); los datasets lo usan para
    que rangos RFC 1918 solapados no se fusionen. La clave se parte con `split(":", 2)`
    aunque el id tenga `:`, como una IPv6.
    """
    return f"{tipo}:{namespace}:{id}"


class Entity(BaseModel):
    """Un extremo tipado de una arista del grafo (ADR-10)."""

    type: EntityType = "ip"
    id: str = ""
    #: Procedencia lógica del id; vacía = telemetría viva.
    namespace: str = ""

    @field_validator("type", "namespace")
    @classmethod
    def _sin_dos_puntos(cls, v: str, info) -> str:
        # `:` es el separador de `node_key`; sólo el `id` puede llevarlo (IPv6)
        if ":" in v:
            raise ValueError(
                f"`{info.field_name}` no puede contener ':' "
                f"(es el separador de `node_key`): {v!r}"
            )
        return v

    @property
    def key(self) -> str:
        """Clave canónica de nodo, `f"{tipo}:{namespace}:{id}"`."""
        return node_key(self.type, self.namespace, self.id)


class Event(BaseModel):
    """Evento normalizado (esquema común tipo ECS)."""

    event_time: datetime = Field(default_factory=lambda: datetime.now(UTC))
    host: str = ""
    user: str = ""
    src_ip: str = ""
    dst_ip: str = ""
    src_port: int = 0
    dst_port: int = 0
    proto: str = ""
    event_type: str = "flow"
    raw_message: str = ""
    # métricas del flujo
    in_bytes: int = 0
    out_bytes: int = 0
    # verdad de terreno de los datasets
    label: int = 0
    attack: str = ""
    # dataset de origen; vacío = telemetría viva
    dataset: str = ""

    # Entidades tipadas y pilar (ADR-10, ADR-11), opcionales. El default es `network`: un
    # productor de otro pilar que no lo declare entra como red, sin aviso.
    pillar: Literal["identity", "host", "network", "appdb"] = "network"
    #: Extremos tipados. Se derivan de `src_ip`/`dst_ip` si no vienen explícitos.
    src_entity: Entity = Field(default_factory=Entity)
    dst_entity: Entity = Field(default_factory=Entity)
    #: Qué pasó: `logon`, `process_create`, `http_request`, `flow`, …
    action: str = ""
    outcome: Literal["success", "failure", "unknown"] = "unknown"
    mitre_technique: str | None = None

    @model_validator(mode="after")
    def _derivar_entidades_de_ip(self) -> Event:
        """Completa la entidad que falta desde `src_ip`/`dst_ip`, como tipo `ip`.

        Una entidad explícita no se pisa y nunca se rellena `src_ip` desde ella. El
        namespace queda vacío: no se puede deducir de la cadena sin confundirlo con una IPv6.
        """
        if not self.src_entity.id and self.src_ip:
            self.src_entity = Entity(type="ip", id=self.src_ip)
        if not self.dst_entity.id and self.dst_ip:
            self.dst_entity = Entity(type="ip", id=self.dst_ip)
        return self


# Lo que admite el gateway

#: Tope de la línea cruda, en caracteres (un evento de Windows en XML ronda decenas de KB).
MAX_LINEA_CRUDA = 65_536
#: Tope de cualquier otro texto del evento, en caracteres.
MAX_CAMPO = 2_048
#: Tope de los bytes de un flujo: las columnas de ClickHouse son `UInt64`.
MAX_BYTES = 2**64 - 1
_CAMPOS_ACOTADOS = (
    "host", "user", "src_ip", "dst_ip", "proto", "event_type", "action", "attack",
    "dataset", "mitre_technique",
)


class EventoEntrante(Event):
    """`Event` como lo admite el gateway: con topes de largo y de rango.

    Los puertos van de 0 a 65535 y los bytes de 0 a 2^64 − 1. Los loaders de
    datasets construyen `Event` dentro del proceso y no pasan por estos topes.
    """

    src_port: int = Field(default=0, ge=0, le=65_535)
    dst_port: int = Field(default=0, ge=0, le=65_535)
    in_bytes: int = Field(default=0, ge=0, le=MAX_BYTES)
    out_bytes: int = Field(default=0, ge=0, le=MAX_BYTES)
    label: int = Field(default=0, ge=0, le=1)

    @model_validator(mode="after")
    def _topes(self) -> EventoEntrante:
        if len(self.raw_message) > MAX_LINEA_CRUDA:
            raise ValueError(f"`raw_message` supera {MAX_LINEA_CRUDA} caracteres")
        for campo in _CAMPOS_ACOTADOS:
            if len(getattr(self, campo) or "") > MAX_CAMPO:
                raise ValueError(f"`{campo}` supera {MAX_CAMPO} caracteres")
        for lado in (self.src_entity, self.dst_entity):
            if len(lado.id) > MAX_CAMPO or len(lado.namespace) > 64:
                raise ValueError("una entidad supera el largo admitido")
        return self


# Mapeo NF-* → Event. Usa la primera columna presente de cada lista.
_NF_FIELD_ALIASES: dict[str, list[str]] = {
    "src_ip": ["IPV4_SRC_ADDR"],
    "dst_ip": ["IPV4_DST_ADDR"],
    "src_port": ["L4_SRC_PORT"],
    "dst_port": ["L4_DST_PORT"],
    "proto": ["PROTOCOL"],
    "l7_proto": ["L7_PROTO"],
    "in_bytes": ["IN_BYTES"],
    "out_bytes": ["OUT_BYTES"],
    "label": ["Label"],
    "attack": ["Attack"],
    # los NF-*-v2 no traen marca temporal
    "flow_start": ["FLOW_START_MILLISECONDS", "FIRST_SWITCHED"],
}

# Números de protocolo IANA más comunes en NF-*
_PROTO_NAMES = {"6": "TCP", "17": "UDP", "1": "ICMP", "0": "HOPOPT"}


def _first(row: dict[str, Any], keys: list[str]) -> Any | None:
    for k in keys:
        if k in row and row[k] not in (None, ""):
            return row[k]
    return None


def _to_int(value: Any, default: int = 0) -> int:
    try:
        return int(float(value))
    except (TypeError, ValueError):
        return default


def nf_row_time(row: dict[str, Any]) -> datetime | None:
    """Instante de inicio del flujo, o `None` si el dataset no lo trae.

    Los NF-\\*-v2 no tienen columna temporal; los v3 sí (`FLOW_START_MILLISECONDS`).
    """
    ts_raw = _first(row, _NF_FIELD_ALIASES["flow_start"])
    if ts_raw is None:
        return None
    try:
        return datetime.fromtimestamp(float(ts_raw) / 1000.0, tz=UTC)
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def nf_row_to_event(
    row: dict[str, Any], namespace: str = "", dataset: str = ""
) -> Event:
    """Convierte una fila NF-* (dict de columnas) a un `Event`.

    `namespace` evita que dos datasets con rangos RFC 1918 solapados se fusionen: en la
    entidad va en su propio segmento (`ip:unsw:10.0.0.1`) y en `src_ip`/`dst_ip` como
    prefijo (`unsw:10.0.0.1`), que es el id del nodo en Neo4j. `dataset` etiqueta la
    procedencia en ClickHouse. Sin columna temporal, usa la hora actual.
    """
    proto_raw = _first(row, _NF_FIELD_ALIASES["proto"])
    proto = _PROTO_NAMES.get(str(proto_raw), str(proto_raw or ""))

    prefix = f"{namespace}:" if namespace else ""
    src_id = str(_first(row, _NF_FIELD_ALIASES["src_ip"]) or "")
    dst_id = str(_first(row, _NF_FIELD_ALIASES["dst_ip"]) or "")
    src_ip = f"{prefix}{src_id}" if (prefix and src_id) else src_id
    dst_ip = f"{prefix}{dst_id}" if (prefix and dst_id) else dst_id
    src_port = _to_int(_first(row, _NF_FIELD_ALIASES["src_port"]))
    dst_port = _to_int(_first(row, _NF_FIELD_ALIASES["dst_port"]))
    in_bytes = _to_int(_first(row, _NF_FIELD_ALIASES["in_bytes"]))
    out_bytes = _to_int(_first(row, _NF_FIELD_ALIASES["out_bytes"]))
    label = _to_int(_first(row, _NF_FIELD_ALIASES["label"]))
    attack = str(_first(row, _NF_FIELD_ALIASES["attack"]) or "")

    event_time = nf_row_time(row) or datetime.now(UTC)

    # NetFlow no trae línea de log: se arma una determinista, para que Drain3 dé una
    # plantilla estable
    raw_message = (
        f"netflow proto={proto} sport={src_port} dport={dst_port} "
        f"in_bytes={in_bytes} out_bytes={out_bytes}"
    )

    return Event(
        event_time=event_time,
        host=src_ip,  # en NF-* el "host" emisor es la IP origen
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        proto=proto,
        event_type="netflow",
        raw_message=raw_message,
        in_bytes=in_bytes,
        out_bytes=out_bytes,
        label=label,
        attack=attack,
        dataset=dataset,
        pillar="network",
        action="flow",
        src_entity=Entity(type="ip", id=src_id, namespace=namespace),
        dst_entity=Entity(type="ip", id=dst_id, namespace=namespace),
    )