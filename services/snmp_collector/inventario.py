"""Inventario del colector: qué equipos se aceptan y qué alarmas extra se traducen.

Es un archivo TOML:

    [[equipo]]
    nombre = "sw-core-01"       # → host::sw-core-01
    direccion = "10.20.0.2"     # IP de gestión: origen de sus traps, destino del polling
    puerto = 161                # opcional
    engine_id = "800000090300c0ffee0001"   # opcional: sólo para recibir TRAP

    [[alarma]]                  # opcional: OIDs que el catálogo no trae
    oid = "1.3.6.1.4.1.6876.4.3.0.203"
    nombre = "VMWARE-VC-EVENT-MIB::vpxdAlarm"
    accion = "hardware_alarm"   # opcional (default)
    outcome = "failure"         # opcional (default)

Un equipo que no está acá se rechaza. El `engine_id` sólo hace falta para los TRAP: ahí el
motor autoritativo es el equipo, y el receptor tiene que conocerlo para validar la firma.

Un error de forma aborta la carga: descartar un equipo en silencio sería perder sus traps.
"""

from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from services.snmp_collector.catalogo import NOTIFICACIONES, Definicion

#: Va en la clave de nodo (`host::<nombre>`): sin espacios ni `:`.
NOMBRE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
OID_RE = re.compile(r"^[0-2](\.(0|[1-9][0-9]*))+$")
ACCION_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
#: SnmpEngineID: 5 a 32 octetos (RFC 3411 §5).
ENGINE_ID_RE = re.compile(r"^([0-9a-fA-F]{2}){5,32}$")
OUTCOMES = ("success", "failure", "unknown")

_CLAVES_EQUIPO = {"nombre", "direccion", "puerto", "engine_id"}
_CLAVES_ALARMA = {"oid", "nombre", "accion", "outcome"}


class InventarioInvalido(ValueError):
    """El inventario no se puede usar tal como está escrito."""


@dataclass(frozen=True)
class Equipo:
    nombre: str
    #: IP de gestión normalizada, para compararla con el origen de un trap.
    direccion: str
    puerto: int = 161
    #: `snmpEngineID` en hex, en minúsculas; vacío si el equipo sólo manda INFORM.
    engine_id: str = ""


@dataclass(frozen=True)
class Inventario:
    equipos: tuple[Equipo, ...]
    #: OID → definición de las alarmas declaradas (siempre de clase `estado`).
    alarmas: dict[str, Definicion]

    def por_direccion(self, direccion: str) -> Equipo | None:
        """El equipo cuya IP de gestión es `direccion`, o `None`."""
        try:
            buscada = str(ipaddress.ip_address(direccion))
        except ValueError:
            return None
        return next((e for e in self.equipos if e.direccion == buscada), None)

    def definicion(self, oid: str) -> Definicion | None:
        """La definición de `oid`: la del catálogo o la de una alarma declarada."""
        return NOTIFICACIONES.get(oid) or self.alarmas.get(oid)


def _texto(entrada: dict, clave: str, donde: str) -> str:
    valor = entrada.get(clave)
    if not isinstance(valor, str) or not valor.strip():
        raise InventarioInvalido(f"{donde}: falta `{clave}` (texto)")
    return valor.strip()


def _sobrantes(entrada: dict, admitidas: set[str], donde: str) -> None:
    # Un error de tipeo en una clave (`engineid`) se ignoraría en silencio.
    if sobrantes := sorted(set(entrada) - admitidas):
        raise InventarioInvalido(f"{donde}: claves desconocidas {sobrantes}")


def _equipo(entrada: object, i: int) -> Equipo:
    donde = f"equipo #{i + 1}"
    if not isinstance(entrada, dict):
        raise InventarioInvalido(f"{donde}: se espera una tabla `[[equipo]]`")
    _sobrantes(entrada, _CLAVES_EQUIPO, donde)
    nombre = _texto(entrada, "nombre", donde)
    if not NOMBRE_RE.match(nombre):
        raise InventarioInvalido(f"{donde}: nombre inválido {nombre!r}")
    try:
        direccion = str(ipaddress.ip_address(_texto(entrada, "direccion", donde)))
    except ValueError:
        raise InventarioInvalido(f"{donde} ({nombre}): `direccion` no es una IP") from None
    puerto = entrada.get("puerto", 161)
    if not isinstance(puerto, int) or isinstance(puerto, bool) or not 1 <= puerto <= 65_535:
        raise InventarioInvalido(f"{donde} ({nombre}): puerto inválido {puerto!r}")
    engine_id = str(entrada.get("engine_id", "")).strip()
    if engine_id and not ENGINE_ID_RE.match(engine_id):
        raise InventarioInvalido(
            f"{donde} ({nombre}): `engine_id` debe ser hex de 5 a 32 octetos"
        )
    return Equipo(nombre, direccion, puerto, engine_id.lower())


def _alarma(entrada: object, i: int) -> tuple[str, Definicion]:
    donde = f"alarma #{i + 1}"
    if not isinstance(entrada, dict):
        raise InventarioInvalido(f"{donde}: se espera una tabla `[[alarma]]`")
    _sobrantes(entrada, _CLAVES_ALARMA, donde)
    oid = _texto(entrada, "oid", donde)
    if not OID_RE.match(oid):
        raise InventarioInvalido(f"{donde}: OID inválido {oid!r}")
    if oid in NOTIFICACIONES:
        raise InventarioInvalido(
            f"{donde}: {oid} ya está en el catálogo como {NOTIFICACIONES[oid].nombre}"
        )
    nombre = _texto(entrada, "nombre", donde)
    if any(c.isspace() for c in nombre):
        raise InventarioInvalido(f"{donde}: el nombre no lleva espacios ({nombre!r})")
    accion = str(entrada.get("accion", "hardware_alarm"))
    if not ACCION_RE.match(accion):
        raise InventarioInvalido(f"{donde}: acción inválida {accion!r}")
    outcome = str(entrada.get("outcome", "failure"))
    if outcome not in OUTCOMES:
        raise InventarioInvalido(f"{donde}: outcome debe ser uno de {OUTCOMES}")
    return oid, Definicion(nombre, "estado", accion, outcome)  # type: ignore[arg-type]


def leer(texto: str) -> Inventario:
    """El inventario desde el texto TOML."""
    try:
        datos = tomllib.loads(texto)
    except tomllib.TOMLDecodeError as exc:
        raise InventarioInvalido(f"TOML inválido: {exc}") from None
    if sobrantes := sorted(set(datos) - {"equipo", "alarma"}):
        raise InventarioInvalido(f"secciones desconocidas {sobrantes}")
    equipos = tuple(_equipo(e, i) for i, e in enumerate(datos.get("equipo", [])))
    if not equipos:
        raise InventarioInvalido(
            "el inventario no declara ningún `[[equipo]]`: el colector rechazaría todo"
        )
    for campo in ("nombre", "direccion"):
        valores = [getattr(e, campo) for e in equipos]
        if repetidos := sorted({v for v in valores if valores.count(v) > 1}):
            raise InventarioInvalido(f"`{campo}` repetido en el inventario: {repetidos}")
    alarmas: dict[str, Definicion] = {}
    for i, entrada in enumerate(datos.get("alarma", [])):
        oid, definicion = _alarma(entrada, i)
        if oid in alarmas:
            raise InventarioInvalido(f"alarma #{i + 1}: {oid} declarado dos veces")
        alarmas[oid] = definicion
    return Inventario(equipos, alarmas)


def cargar(ruta: str) -> Inventario:
    """El inventario desde el archivo `ruta`."""
    if not ruta:
        raise InventarioInvalido("SNMP_INVENTORY_FILE no está definido")
    archivo = Path(ruta)
    if not archivo.is_file():
        raise InventarioInvalido(f"el inventario {ruta} no existe o no es un archivo")
    return leer(archivo.read_text(encoding="utf-8"))
