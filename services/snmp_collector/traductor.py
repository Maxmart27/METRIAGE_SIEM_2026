"""Traduce notificaciones y muestras SNMP a `EventoEntrante`, sin red ni reloj.

Todo evento tiene como destino el equipo, `host::<nombre del inventario>`. El origen depende
del caso:

| caso | pilar | origen | arista |
|---|---|---|---|
| estado (reinicio, enlace, hardware, genérico) | network | IP de gestión | `CONECTO` |
| falla de autenticación con `authAddr` | identity | esa IP | `AUTENTICO_EN` |
| falla de autenticación sin origen, saltos de `usmStats` | identity | IP de gestión | `AUTENTICO_EN` |
| cambio de configuración con usuario | identity | `usuario::<u>` | `AUTENTICO_EN` |
| cambio de configuración sin usuario | network | IP de gestión | `CONECTO` |

`raw_message` lleva los mismos campos en el mismo orden por clase de notificación, para que
Drain3 arme una plantilla estable. Incluye lo que el sobre del gateway no registra: IP de
origen, `contextEngineID`, usuario USM y nivel de seguridad.

Nunca declara `dataset`, `label` ni `attack`: el gateway los rechaza en una clave de agente.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime

from services.common.schemas import MAX_LINEA_CRUDA, Entity, EventoEntrante
from services.snmp_collector.catalogo import (
    CISCO_AUTH_ADDR,
    COLUMNAS_CON_NOMBRE,
    COLUMNAS_DE_USUARIO,
    ESCALARES_CON_NOMBRE,
    ESTADOS_DE_INTERFAZ,
    IF_ADMIN_STATUS,
    IF_OPER_STATUS,
    IF_UP,
    SNMP_TRAP_OID,
    USM_DESCUBRIMIENTO,
    USM_FALLAS,
    Definicion,
    columna_de,
    generica,
)
from services.snmp_collector.inventario import Equipo, Inventario

#: `proto` de todo evento SNMP. Es parte de la clave de la arista: las de SNMP no se funden
#: con las de sshd o NetFlow.
PROTO = "SNMP"
TIPO_TRAP = "snmp_trap"
TIPO_POLL = "snmp_poll"
#: El único nivel de seguridad que acepta el colector.
NIVEL = "authPriv"
#: Tope de cada valor en `raw_message` (caracteres).
MAX_VALOR = 256
#: `TimeTicks` es un entero de 32 bits en centésimas: da la vuelta a los ~497 días.
TICKS_MAX = 2**32

_ESTADOS = frozenset({IF_ADMIN_STATUS, IF_OPER_STATUS})


# --- Entradas ---
@dataclass(frozen=True)
class Notificacion:
    """Un TRAP o INFORM ya autenticado y decodificado por el receptor."""

    #: IP de origen del datagrama.
    origen: str
    #: INFORM (con acuse) o TRAP.
    confirmada: bool
    usuario_usm: str
    #: `contextEngineID` en hex.
    motor: str
    #: `(OID numérico, valor como texto)`, en el orden en que llegaron.
    varbinds: tuple[tuple[str, str], ...]
    recibida: datetime


@dataclass(frozen=True)
class Enlace:
    """Una interfaz en una muestra del poller."""

    estado: int
    nombre: str = ""


@dataclass(frozen=True)
class Muestra:
    """Lo que devolvió un poll de un equipo; `uptime` es `None` si no lo expone."""

    uptime: int | None = None
    usm: Mapping[str, int] = field(default_factory=dict)
    enlaces: Mapping[int, Enlace] = field(default_factory=dict)


# --- Piezas ---
def limpio(valor: object) -> str:
    """Un valor apto para `raw_message`: sin controles y acotado, con `_` en lugar de espacios.

    Así un `ifDescr` con espacios no cambia la cantidad de tokens que ve Drain3.
    """
    texto = "".join(c if c.isprintable() else " " for c in str(valor))
    return "_".join(texto.split())[:MAX_VALOR] or "-"


def _linea(pares: Iterable[tuple[str, object]]) -> str:
    linea = "snmp " + " ".join(f"{k}={limpio(v)}" for k, v in pares)
    return linea[:MAX_LINEA_CRUDA]


def ip_valida(valor: str) -> str | None:
    """`valor` como IP normalizada; `None` si no lo es o es la no especificada."""
    try:
        ip = ipaddress.ip_address(valor.strip())
    except ValueError:
        return None
    return None if ip.is_unspecified else str(ip)


def _nombre_de_estado(valor: str) -> str:
    try:
        return ESTADOS_DE_INTERFAZ.get(int(valor), valor)
    except ValueError:
        return valor


def campos_de(varbinds: Iterable[tuple[str, str]]) -> list[tuple[str, str]]:
    """Los varbinds como `(nombre corto, valor)`, sin `snmpTrapOID`.

    Un OID que el catálogo no nombra queda con su OID numérico.
    """
    campos: list[tuple[str, str]] = []
    for oid, valor in varbinds:
        if oid == SNMP_TRAP_OID:
            continue
        if oid in ESCALARES_CON_NOMBRE:
            campos.append((ESCALARES_CON_NOMBRE[oid], valor))
        elif columna := columna_de(oid, COLUMNAS_CON_NOMBRE):
            nombre = COLUMNAS_CON_NOMBRE[columna[0]]
            campos.append((nombre, _nombre_de_estado(valor) if columna[0] in _ESTADOS else valor))
        else:
            campos.append((oid, valor))
    return campos


def _evento(
    equipo: Equipo,
    *,
    pillar: str,
    origen: Entity,
    cuando: datetime,
    event_type: str,
    definicion: Definicion,
    raw: str,
    user: str = "",
) -> EventoEntrante:
    destino = Entity(type="host", id=equipo.nombre)
    return EventoEntrante(
        event_time=cuando,
        host=equipo.nombre,
        user=user,
        # Es el `id` del nodo en el grafo (`graph.graph_node_id`): una IP va sola, igual que
        # en NetFlow; el resto, con su clave (ADR-10).
        src_ip=origen.id if origen.type == "ip" else origen.key,
        dst_ip=destino.key,
        proto=PROTO,
        event_type=event_type,
        raw_message=raw,
        pillar=pillar,  # type: ignore[arg-type]
        src_entity=origen,
        dst_entity=destino,
        action=definicion.action,
        outcome=definicion.outcome,
    )


def _gestion(equipo: Equipo) -> Entity:
    return Entity(type="ip", id=equipo.direccion)


# --- Notificaciones ---
def oid_de_la_notificacion(varbinds: Iterable[tuple[str, str]]) -> str:
    """El valor de `snmpTrapOID.0`. Levanta `ValueError` si falta."""
    for oid, valor in varbinds:
        if oid == SNMP_TRAP_OID:
            return valor.strip()
    raise ValueError("la notificación no trae snmpTrapOID.0")


def notificacion_a_evento(
    notificacion: Notificacion, equipo: Equipo, inventario: Inventario
) -> EventoEntrante:
    """Un TRAP o INFORM de un equipo del inventario, como `EventoEntrante`.

    Raises:
        ValueError: no se puede leer (incluye la `ValidationError` de pydantic).
    """
    oid = oid_de_la_notificacion(notificacion.varbinds)
    definicion = inventario.definicion(oid) or generica(oid)
    campos = campos_de(notificacion.varbinds)
    raw = _linea([
        ("inform" if notificacion.confirmada else "trap", definicion.nombre),
        ("equipo", equipo.nombre),
        ("origen", notificacion.origen),
        *campos,
        ("motor", notificacion.motor),
        ("usm", notificacion.usuario_usm),
        ("nivel", NIVEL),
    ])
    comunes = {
        "cuando": notificacion.recibida, "event_type": TIPO_TRAP,
        "definicion": definicion, "raw": raw,
    }

    if definicion.clase == "autenticacion":
        quien = next(
            (ip for o, v in notificacion.varbinds if o == CISCO_AUTH_ADDR and (ip := ip_valida(v))),
            None,
        )
        origen = Entity(type="ip", id=quien) if quien else _gestion(equipo)
        return _evento(equipo, pillar="identity", origen=origen, **comunes)

    if definicion.clase == "configuracion":
        usuario = next(
            (
                v.strip()[:MAX_VALOR]
                for o, v in notificacion.varbinds
                if columna_de(o, COLUMNAS_DE_USUARIO) and v.strip()
            ),
            "",
        )
        if usuario:
            return _evento(
                equipo, pillar="identity", origen=Entity(type="usuario", id=usuario),
                user=usuario, **comunes,
            )

    return _evento(equipo, pillar="network", origen=_gestion(equipo), **comunes)


# --- Polling: sólo lo que cambió ---
_REINICIO = Definicion("SNMPv2-MIB::sysUpTime", "estado", "device_restart", "unknown")
_ENLACE_ARRIBA = Definicion("IF-MIB::ifOperStatus", "estado", "link_up", "unknown")
_ENLACE_ABAJO = Definicion("IF-MIB::ifOperStatus", "estado", "link_down", "unknown")


def _falla_usm(contador: str) -> Definicion:
    return Definicion(
        f"SNMP-USER-BASED-SM-MIB::{contador}", "autenticacion", "snmp_auth_failure", "failure"
    )


def dio_la_vuelta(anterior: int, intervalo_s: int) -> bool:
    """¿Un `sysUpTime` que bajó desde `anterior` es la vuelta del contador y no un reinicio?

    Lo es si `anterior` estaba a menos de dos intervalos del tope de 32 bits.
    """
    return anterior + 2 * intervalo_s * 100 >= TICKS_MAX


def diferencias(
    anterior: Muestra | None,
    actual: Muestra,
    equipo: Equipo,
    *,
    cuando: datetime,
    intervalo_s: int,
    usuario_usm: str = "",
) -> list[EventoEntrante]:
    """Los eventos que separan dos muestras del mismo equipo; sin cambios, ninguno.

    La primera muestra es la línea de base y no emite nada. Después:

    - `sysUpTime` que baja → `device_restart`;
    - cada contador de `USM_FALLAS` que sube → un `snmp_auth_failure` con su `delta`. Si baja, se
      reinició con el equipo y no es una falla;
    - `ifOperStatus` que entra o sale de `up` → `link_up` / `link_down`.
    """
    if anterior is None:
        return []
    cola = (("usm", usuario_usm), ("nivel", NIVEL))
    eventos: list[EventoEntrante] = []

    def _agregar(definicion: Definicion, pillar: str, pares: list[tuple[str, object]]) -> None:
        raw = _linea([("poll", definicion.nombre), ("equipo", equipo.nombre), *pares, *cola])
        eventos.append(
            _evento(
                equipo, pillar=pillar, origen=_gestion(equipo), cuando=cuando,
                event_type=TIPO_POLL, definicion=definicion, raw=raw,
            )
        )

    if (
        anterior.uptime is not None
        and actual.uptime is not None
        and actual.uptime < anterior.uptime
        and not dio_la_vuelta(anterior.uptime, intervalo_s)
    ):
        _agregar(_REINICIO, "network",
                 [("uptime_anterior", anterior.uptime), ("uptime", actual.uptime)])

    descubrimiento = [(c, actual.usm[c]) for c in USM_DESCUBRIMIENTO if c in actual.usm]
    for contador in sorted(USM_FALLAS):
        if contador not in anterior.usm or contador not in actual.usm:
            continue
        delta = actual.usm[contador] - anterior.usm[contador]
        if delta > 0:
            _agregar(_falla_usm(contador), "identity",
                     [("delta", delta), ("valor", actual.usm[contador]), *descubrimiento])

    for indice in sorted(set(anterior.enlaces) & set(actual.enlaces)):
        antes, ahora = anterior.enlaces[indice], actual.enlaces[indice]
        if (antes.estado == IF_UP) == (ahora.estado == IF_UP):
            continue
        _agregar(
            _ENLACE_ARRIBA if ahora.estado == IF_UP else _ENLACE_ABAJO,
            "network",
            [
                ("ifIndex", indice),
                ("ifName", ahora.nombre or antes.nombre),
                ("anterior", ESTADOS_DE_INTERFAZ.get(antes.estado, antes.estado)),
                ("ifOperStatus", ESTADOS_DE_INTERFAZ.get(ahora.estado, ahora.estado)),
            ],
        )
    return eventos
