"""Normalización única de identidades de la telemetría viva (ADR-29).

El directorio LDAP/AD y los agentes tienen que producir la misma clave para la misma
persona y el mismo equipo; si no, el par sembrado desde el directorio nunca coincide con
el observado. La comparten el worker, el conector y el seudónimo de la búsqueda de logs.

- usuario = `sAMAccountName` en minúsculas, sin dominio. Dos cuentas homónimas de dominios
  distintos se fusionan: es el límite de una regla única.
- host = nombre corto en minúsculas. Una IP queda como está.

Sólo se tocan claves de `usuario` y `host` con namespace vacío, no las de datasets ni las
de la demo. El sobre sellado y las columnas `host` y `user` conservan lo que mandó el
agente.
"""

from __future__ import annotations

import ipaddress

from services.common.graph import parse_node_key
from services.common.schemas import Entity, Event, node_key

#: Tipos de entidad a los que se aplica la regla.
TIPOS_NORMALIZADOS: frozenset[str] = frozenset({"usuario", "host"})


def normalizar_usuario(valor: str) -> str:
    """`CORP\\JDoe`, `jdoe@corp.local`, ` JDOE ` → `jdoe`."""
    v = valor.strip()
    if "\\" in v:
        v = v.rsplit("\\", 1)[1]
    if "@" in v:
        v = v.split("@", 1)[0]
    return v.lower()


def _es_ip(valor: str) -> bool:
    try:
        ipaddress.ip_address(valor)
    except ValueError:
        return False
    return True


def normalizar_host(valor: str) -> str:
    """`WS01.corp.local.`, `WS01` → `ws01`. Una IP no se corta."""
    v = valor.strip().rstrip(".")
    if _es_ip(v):
        return v
    return v.split(".", 1)[0].lower()


def normalizar_id(tipo: str, valor: str) -> str:
    """El id normalizado; sólo cambia para `usuario` y `host`."""
    if tipo == "usuario":
        return normalizar_usuario(valor)
    if tipo == "host":
        return normalizar_host(valor)
    return valor


def normalizar_clave(clave: str) -> str:
    """Normaliza una clave viva (`usuario::X`, `host::X`).

    Una clave con namespace, de otro tipo o un id que no es clave del ADR-10 vuelve igual.
    """
    partes = parse_node_key(clave)
    if partes is None:
        return clave
    tipo, namespace, ident = partes
    if namespace or tipo not in TIPOS_NORMALIZADOS:
        return clave
    return node_key(tipo, namespace, normalizar_id(tipo, ident))


def _entidad(e: Entity) -> Entity:
    if e.namespace or e.type not in TIPOS_NORMALIZADOS or not e.id:
        return e
    nuevo = normalizar_id(e.type, e.id)
    return e if nuevo == e.id else e.model_copy(update={"id": nuevo})


def normalizar_evento(ev: Event) -> Event:
    """El evento con sus claves de usuario y host normalizadas.

    Cambia la entidad y también `src_ip`/`dst_ip`, la cadena con la que el nodo entra al
    grafo y a ClickHouse. Si nada cambia, devuelve el mismo objeto.
    """
    cambios: dict[str, object] = {}
    for lado in ("src", "dst"):
        entidad = getattr(ev, f"{lado}_entity")
        nueva = _entidad(entidad)
        if nueva is not entidad:
            cambios[f"{lado}_entity"] = nueva
        legacy = getattr(ev, f"{lado}_ip")
        if legacy:
            clave = normalizar_clave(legacy)
            if clave != legacy:
                cambios[f"{lado}_ip"] = clave
    return ev.model_copy(update=cambios) if cambios else ev


def es_clave_viva(nodo: str) -> bool:
    """¿El nodo es de la telemetría viva?

    Lo es una clave con namespace vacío (`usuario::jdoe`) o una IP sin prefijo de dataset.
    Las IPs de la demo (`10.20.x.x`) no se distinguen de una real y cuentan como vivas.
    """
    partes = parse_node_key(nodo)
    if partes is not None:
        return partes[1] == ""
    return _es_ip(nodo)
