"""Catálogo de OIDs: qué significa cada notificación SNMP y qué se consulta por polling.

Los OIDs son texto numérico, como los entrega el receptor: no hace falta compilar MIBs. Cada
notificación tiene una clase, que decide su arista (`traductor`):

- `estado`: algo le pasó al equipo (reinicio, enlace, temperatura);
- `autenticacion`: alguien falló al autenticarse contra el equipo;
- `configuracion`: alguien cambió la configuración.

Los OIDs de Cisco y Juniper salen de sus MIBs públicas y no se probaron contra un equipo real.
Otros fabricantes se declaran en la tabla `[[alarma]]` del inventario.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

Clase = Literal["estado", "autenticacion", "configuracion"]
Outcome = Literal["success", "failure", "unknown"]

# --- OIDs que el traductor lee de los varbinds ---

#: SNMPv2-MIB::snmpTrapOID.0 — qué notificación es (RFC 3416 §4.2.6).
SNMP_TRAP_OID = "1.3.6.1.6.3.1.1.4.1.0"
#: SNMPv2-MIB::sysUpTime.0 — centésimas de segundo desde el arranque del agente.
SYS_UPTIME = "1.3.6.1.2.1.1.3.0"

#: OLD-CISCO-SYSTEM-MIB::authAddr.0 — origen de la autenticación fallida.
CISCO_AUTH_ADDR = "1.3.6.1.4.1.9.2.1.5.0"

#: Columnas de IF-MIB (RFC 2863) que llegan con un `.ifIndex` al final.
IF_INDEX = "1.3.6.1.2.1.2.2.1.1"
IF_DESCR = "1.3.6.1.2.1.2.2.1.2"
IF_ADMIN_STATUS = "1.3.6.1.2.1.2.2.1.7"
IF_OPER_STATUS = "1.3.6.1.2.1.2.2.1.8"
IF_NAME = "1.3.6.1.31.1.1.1.1"

#: Columnas con el usuario de un cambio de configuración, seguidas de un índice de tabla. En
#: Cisco es opcional: sólo llega si el equipo la incluye en `ciscoConfigManEvent`.
COLUMNAS_DE_USUARIO: tuple[str, ...] = (
    "1.3.6.1.4.1.2636.3.18.1.7.1.5",  # JUNIPER-CFGMGMT-MIB::jnxCmCfgChgEventUser
    "1.3.6.1.4.1.9.9.43.1.1.6.1.8",   # CISCO-CONFIG-MAN-MIB::ccmHistoryEventTerminalUser
)

#: Columna (sin el `.ifIndex`) → nombre corto en `raw_message`.
COLUMNAS_CON_NOMBRE: dict[str, str] = {
    IF_INDEX: "ifIndex",
    IF_DESCR: "ifDescr",
    IF_ADMIN_STATUS: "ifAdminStatus",
    IF_OPER_STATUS: "ifOperStatus",
    IF_NAME: "ifName",
    COLUMNAS_DE_USUARIO[0]: "usuario",
    COLUMNAS_DE_USUARIO[1]: "usuario",
}

#: Escalares (con su `.0`) → nombre corto.
ESCALARES_CON_NOMBRE: dict[str, str] = {
    SYS_UPTIME: "uptime",
    CISCO_AUTH_ADDR: "authAddr",
}

#: IF-MIB `ifAdminStatus` / `ifOperStatus` → su nombre (RFC 2863).
ESTADOS_DE_INTERFAZ: dict[int, str] = {
    1: "up", 2: "down", 3: "testing", 4: "unknown", 5: "dormant", 6: "notPresent",
    7: "lowerLayerDown",
}
IF_UP = 1

# --- Lo que se consulta (polling) ---

#: SNMP-USER-BASED-SM-MIB::usmStats (RFC 3414 §5): los cuenta cada equipo sobre los mensajes
#: SNMPv3 que recibe.
USM_STATS: dict[str, str] = {
    "1.3.6.1.6.3.15.1.1.1.0": "usmStatsUnsupportedSecLevels",
    "1.3.6.1.6.3.15.1.1.2.0": "usmStatsNotInTimeWindows",
    "1.3.6.1.6.3.15.1.1.3.0": "usmStatsUnknownUserNames",
    "1.3.6.1.6.3.15.1.1.4.0": "usmStatsUnknownEngineIDs",
    "1.3.6.1.6.3.15.1.1.5.0": "usmStatsWrongDigests",
    "1.3.6.1.6.3.15.1.1.6.0": "usmStatsDecryptionErrors",
}

#: Los que cuentan como falla de autenticación. Los de `USM_DESCUBRIMIENTO` suben con el
#: descubrimiento normal de SNMPv3 (RFC 3414 §4), incluido el de este poller: contarlos
#: daría una falla cada vez que un gestor abre sesión.
USM_FALLAS: frozenset[str] = frozenset({
    "usmStatsUnsupportedSecLevels",
    "usmStatsUnknownUserNames",
    "usmStatsWrongDigests",
    "usmStatsDecryptionErrors",
})
USM_DESCUBRIMIENTO: tuple[str, ...] = ("usmStatsUnknownEngineIDs", "usmStatsNotInTimeWindows")


# --- Notificaciones ---
@dataclass(frozen=True)
class Definicion:
    """Cómo se lee una notificación."""

    nombre: str
    clase: Clase
    action: str
    outcome: Outcome


#: Notificaciones conocidas de fábrica. Un OID que no está acá ni en el inventario entra con la
#: definición `generica`.
NOTIFICACIONES: dict[str, Definicion] = {
    # SNMPv2-MIB (RFC 3418) e IF-MIB (RFC 2863)
    "1.3.6.1.6.3.1.1.5.1": Definicion("SNMPv2-MIB::coldStart", "estado", "device_restart", "unknown"),
    "1.3.6.1.6.3.1.1.5.2": Definicion("SNMPv2-MIB::warmStart", "estado", "device_restart", "unknown"),
    "1.3.6.1.6.3.1.1.5.3": Definicion("IF-MIB::linkDown", "estado", "link_down", "unknown"),
    "1.3.6.1.6.3.1.1.5.4": Definicion("IF-MIB::linkUp", "estado", "link_up", "unknown"),
    "1.3.6.1.6.3.1.1.5.5": Definicion(
        "SNMPv2-MIB::authenticationFailure", "autenticacion", "snmp_auth_failure", "failure"
    ),
    # Cambios de configuración
    "1.3.6.1.2.1.47.2.0.1": Definicion(
        "ENTITY-MIB::entConfigChange", "configuracion", "config_change", "success"
    ),
    "1.3.6.1.4.1.9.9.43.2.0.1": Definicion(
        "CISCO-CONFIG-MAN-MIB::ciscoConfigManEvent", "configuracion", "config_change", "success"
    ),
    "1.3.6.1.4.1.2636.4.5.0.1": Definicion(
        "JUNIPER-CFGMGMT-MIB::jnxCmCfgChange", "configuracion", "config_change", "success"
    ),
    # Hardware: CISCO-ENVMON-MIB, ciscoEnvMonMIBNotifications
    "1.3.6.1.4.1.9.9.13.3.0.1": Definicion(
        "CISCO-ENVMON-MIB::ciscoEnvMonShutdownNotification", "estado", "hardware_alarm", "failure"
    ),
    "1.3.6.1.4.1.9.9.13.3.0.2": Definicion(
        "CISCO-ENVMON-MIB::ciscoEnvMonVoltageNotification", "estado", "hardware_alarm", "failure"
    ),
    "1.3.6.1.4.1.9.9.13.3.0.3": Definicion(
        "CISCO-ENVMON-MIB::ciscoEnvMonTemperatureNotification", "estado", "hardware_alarm",
        "failure",
    ),
    "1.3.6.1.4.1.9.9.13.3.0.4": Definicion(
        "CISCO-ENVMON-MIB::ciscoEnvMonFanNotification", "estado", "hardware_alarm", "failure"
    ),
    "1.3.6.1.4.1.9.9.13.3.0.5": Definicion(
        "CISCO-ENVMON-MIB::ciscoEnvMonRedundantSupplyNotification", "estado", "hardware_alarm",
        "failure",
    ),
}

#: Acción de una notificación sin definición: entra como evento de estado.
ACCION_GENERICA = "snmp_trap"


def generica(oid: str) -> Definicion:
    """La definición de un OID desconocido: su nombre es el OID."""
    return Definicion(oid, "estado", ACCION_GENERICA, "unknown")


def columna_de(oid: str, columnas) -> tuple[str, str] | None:
    """`(columna, índice)` si `oid` es una instancia de alguna de `columnas`."""
    for columna in columnas:
        if oid.startswith(columna + "."):
            return columna, oid[len(columna) + 1 :]
    return None
