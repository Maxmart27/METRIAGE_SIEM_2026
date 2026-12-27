"""Receptor de notificaciones SNMPv3 (TRAP e INFORM) sobre pysnmp.

pysnmp autentica y descifra (USM). En lugar de su `NotificationReceiver`, este receptor:

- exige authPriv: USM también acepta mensajes `authNoPriv`, que viajan en claro. Se descartan
  sin acuse;
- exige que el origen sea la IP de gestión de un equipo del inventario;
- confirma el INFORM después de dejar el evento en el buffer, y no antes;
- reconoce los reintentos de un INFORM por su `request-id`: los confirma sin duplicar el evento;
- aplica el tope de tasa por equipo (`emisor.Limitador`).

No se configura ninguna *community*, así que pysnmp descarta v1 y v2c.
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from pysnmp.proto import error as snmp_error
from pysnmp.proto import rfc3411
from pysnmp.proto.api import v2c

from services.common.logging import get_logger
from services.common.schemas import EventoEntrante
from services.snmp_collector.configuracion import (
    PROTOCOLOS_AUTH,
    PROTOCOLOS_PRIV,
    CredencialesUsm,
)
from services.snmp_collector.emisor import Limitador
from services.snmp_collector.inventario import Inventario
from services.snmp_collector.traductor import Notificacion, notificacion_a_evento

if TYPE_CHECKING:  # pragma: no cover
    import socket

    from pysnmp.entity.engine import SnmpEngine

log = get_logger("snmp-collector.receptor")

#: PDUs de notificación de SNMPv2c/v3.
TIPOS_DE_PDU = (v2c.SNMPv2TrapPDU.tagSet, v2c.InformRequestPDU.tagSet)
#: USM (RFC 3411 §5, `SnmpSecurityModel`).
MODELO_USM = 3
#: `authPriv` (RFC 3411 §5, `SnmpSecurityLevel`).
NIVEL_AUTH_PRIV = 3
#: Cuánto se recuerda un INFORM ya confirmado, para reconocer sus reintentos.
VENTANA_DE_DUPLICADOS_S = 120.0
MAX_RECORDADOS = 50_000
#: Cada cuántos descartes del mismo motivo se repite el aviso.
AVISO_CADA = 1_000


def protocolos(credenciales: CredencialesUsm) -> tuple[Any, Any]:
    """Los identificadores de pysnmp de los protocolos configurados."""
    from pysnmp.entity import config

    return (
        getattr(config, PROTOCOLOS_AUTH[credenciales.auth_protocolo]),
        getattr(config, PROTOCOLOS_PRIV[credenciales.priv_protocolo]),
    )


def armar_motor(
    credenciales: CredencialesUsm,
    inventario: Inventario,
    *,
    puerto: int,
    direccion: str = "0.0.0.0",
    sock: socket.socket | None = None,
) -> SnmpEngine:
    """El motor SNMP que escucha en UDP `direccion:puerto`, o en `sock` si se pasa uno.

    Hay que llamarlo con el loop de asyncio corriendo. La clave USM se localiza con el
    `snmpEngineID` del motor autoritativo (RFC 3414 §2.6), y por eso el usuario se da de alta:

    - con el engineID propio, para los INFORM: el autoritativo es este receptor;
    - con el `engine_id` de cada equipo que lo declara, para los TRAP: el autoritativo es el
      equipo. Sin ese dato, sus TRAP no se pueden validar.
    """
    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.entity import config, engine

    motor = engine.SnmpEngine()
    transporte = udp.UdpTransport()
    transporte = (
        transporte.open_server_mode(sock=sock)
        if sock is not None
        else transporte.open_server_mode((direccion, puerto))
    )
    config.add_transport(motor, udp.DOMAIN_NAME, transporte)
    auth, priv = protocolos(credenciales)
    alta = {
        "authProtocol": auth, "authKey": credenciales.auth_frase,
        "privProtocol": priv, "privKey": credenciales.priv_frase,
    }
    config.add_v3_user(motor, credenciales.usuario, **alta)
    for equipo in inventario.equipos:
        if equipo.engine_id:
            config.add_v3_user(
                motor, credenciales.usuario, **alta,
                securityEngineId=v2c.OctetString(hexValue=equipo.engine_id),
            )
    return motor


@dataclass
class Contadores:
    """Qué pasó con cada notificación recibida."""

    recibidas: int = 0
    aceptadas: int = 0
    nivel_insuficiente: int = 0
    equipo_desconocido: int = 0
    por_tasa: int = 0
    ilegibles: int = 0
    duplicadas: int = 0


class Receptor:
    """Se registra en el despachador del motor para los PDUs de notificación."""

    def __init__(
        self,
        motor: SnmpEngine,
        inventario: Inventario,
        *,
        entregar: Callable[[EventoEntrante], None],
        limitador: Limitador,
        reloj: Callable[[], datetime] = lambda: datetime.now(UTC),
        monotono: Callable[[], float] = time.monotonic,
    ) -> None:
        self.inventario = inventario
        self.contadores = Contadores()
        self._entregar = entregar
        self._limitador = limitador
        self._reloj = reloj
        self._monotono = monotono
        self._confirmados: OrderedDict[tuple[str, int], float] = OrderedDict()
        motor.message_dispatcher.register_context_engine_id(b"", TIPOS_DE_PDU, self.process_pdu)

    def _avisar(self, motivo: str, n: int, detalle: str) -> None:
        if n == 1 or n % AVISO_CADA == 0:
            log.warning("notificación descartada (%s, %d desde el arranque): %s", motivo, n, detalle)

    def _ya_confirmado(self, clave: tuple[str, int]) -> bool:
        ahora = self._monotono()
        while self._confirmados and (
            len(self._confirmados) > MAX_RECORDADOS
            or next(iter(self._confirmados.values())) < ahora - VENTANA_DE_DUPLICADOS_S
        ):
            self._confirmados.popitem(last=False)
        return clave in self._confirmados

    # La firma la fija pysnmp (`MsgAndPduDispatcher.register_context_engine_id`).
    def process_pdu(
        self,
        snmpEngine,
        messageProcessingModel,
        securityModel,
        securityName,
        securityLevel,
        contextEngineId,
        contextName,
        pduVersion,
        PDU,
        maxSizeResponseScopedPDU,
        stateReference,
    ) -> None:
        c = self.contadores
        c.recibidas += 1
        confirmada = PDU.tagSet in rfc3411.CONFIRMED_CLASS_PDUS
        _dominio, direccion = snmpEngine.message_dispatcher.get_transport_info(stateReference)
        origen = str(direccion[0])
        clave = (origen, int(v2c.apiPDU.get_request_id(PDU)))

        def responder() -> None:
            if confirmada:
                # Se recuerda recién acá: si traducir o encolar falla, el reintento se procesa.
                self._confirmados.setdefault(clave, self._monotono())
                self._responder(
                    snmpEngine, messageProcessingModel, securityModel, securityName,
                    securityLevel, contextEngineId, contextName, pduVersion, PDU,
                    maxSizeResponseScopedPDU, stateReference,
                )

        if int(securityModel) != MODELO_USM or int(securityLevel) != NIVEL_AUTH_PRIV:
            c.nivel_insuficiente += 1
            self._avisar("no es authPriv", c.nivel_insuficiente,
                         f"{origen} con modelo {int(securityModel)}, nivel {int(securityLevel)}")
            return  # sin acuse

        equipo = self.inventario.por_direccion(origen)
        if equipo is None:
            c.equipo_desconocido += 1
            self._avisar("equipo fuera del inventario", c.equipo_desconocido, origen)
            return

        if confirmada and self._ya_confirmado(clave):
            c.duplicadas += 1
            responder()  # se repite el acuse, no el evento
            return

        if not self._limitador.permitir(equipo.nombre):
            c.por_tasa += 1
            responder()
            return

        notificacion = Notificacion(
            origen=origen,
            confirmada=confirmada,
            usuario_usm=str(securityName),
            motor=bytes(contextEngineId).hex(),
            varbinds=tuple(
                (str(oid), valor.prettyPrint()) for oid, valor in v2c.apiPDU.get_varbinds(PDU)
            ),
            recibida=self._reloj(),
        )
        try:
            evento = notificacion_a_evento(notificacion, equipo, self.inventario)
        except ValueError as exc:  # incluye la ValidationError de pydantic
            c.ilegibles += 1
            log.error("notificación de %s ilegible (%s): %s", equipo.nombre, exc,
                      notificacion.varbinds[:6])
            responder()  # con acuse: reenviarla no la arregla
            return
        self._entregar(evento)
        c.aceptadas += 1
        responder()

    @staticmethod
    def _responder(
        motor, mpm, sm, nombre, nivel, ceid, cnombre, version, pdu, tope, ref
    ) -> None:
        """Responde un INFORM con su `Response-PDU` (RFC 3413 §3.4)."""
        rsp = v2c.apiPDU.get_response(pdu)
        v2c.apiPDU.set_error_status(rsp, "noError")
        v2c.apiPDU.set_error_index(rsp, 0)
        v2c.apiPDU.set_varbinds(rsp, v2c.apiPDU.get_varbinds(pdu))
        try:
            motor.message_dispatcher.return_response_pdu(
                motor, mpm, sm, nombre, nivel, ceid, cnombre, version, rsp, tope, ref, {}
            )
        except snmp_error.StatusInformation as exc:
            log.warning("no se pudo confirmar un INFORM: %s", exc)
