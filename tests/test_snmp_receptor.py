"""Receptor y poller SNMPv3 contra pysnmp real, por UDP en 127.0.0.1.

Sólo entra lo authPriv de un equipo del inventario; un INFORM se confirma después de dejar el
evento en el buffer. Un TRAP exige además el `engine_id` del equipo, porque el motor
autoritativo es el emisor (RFC 3414 §3.1.1). Sin `pysnmp` instalado, el módulo se saltea.
"""

from __future__ import annotations

import asyncio
import socket
from datetime import UTC, datetime

import pytest

pytest.importorskip("pysnmp")

from pysnmp.carrier.asyncio.dgram import udp  # noqa: E402
from pysnmp.entity import config as snmp_config  # noqa: E402
from pysnmp.entity import engine  # noqa: E402
from pysnmp.entity.rfc3413 import cmdrsp, context  # noqa: E402
from pysnmp.hlapi.v3arch.asyncio import (  # noqa: E402
    ContextData,
    NotificationType,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    send_notification,
)
from pysnmp.proto.api import v2c  # noqa: E402
from pysnmp.proto.rfc1902 import Integer32, OctetString  # noqa: E402
from services.common.graph import relationship_type  # noqa: E402
from services.snmp_collector import inventario  # noqa: E402
from services.snmp_collector.configuracion import CredencialesUsm  # noqa: E402
from services.snmp_collector.emisor import Limitador  # noqa: E402
from services.snmp_collector.inventario import Equipo  # noqa: E402
from services.snmp_collector.poller import ConsultorSnmp, Poller  # noqa: E402
from services.snmp_collector.receptor import Receptor, armar_motor  # noqa: E402
from services.snmp_collector.traductor import Muestra  # noqa: E402

CRED = CredencialesUsm("siem-v3", "SHA-256", "AES-128", "frase-de-auth-123", "frase-de-priv-456")
MOTOR_DEL_EQUIPO = "800000090300c0ffee000001"
CUANDO = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)


def _inventario(direccion: str = "127.0.0.1", engine_id: str = MOTOR_DEL_EQUIPO):
    texto = f'[[equipo]]\nnombre = "sw-lab"\ndireccion = "{direccion}"\n'
    return inventario.leer(texto + (f'engine_id = "{engine_id}"\n' if engine_id else ""))


def _usm(priv: bool = True) -> UsmUserData:
    if not priv:
        return UsmUserData("siem-v3", "frase-de-auth-123",
                           authProtocol=snmp_config.USM_AUTH_HMAC192_SHA256)
    return UsmUserData("siem-v3", "frase-de-auth-123", "frase-de-priv-456",
                       authProtocol=snmp_config.USM_AUTH_HMAC192_SHA256,
                       privProtocol=snmp_config.USM_PRIV_CFB128_AES)


def _link_down() -> NotificationType:
    return NotificationType(ObjectIdentity("1.3.6.1.6.3.1.1.5.3")).add_varbinds(
        ObjectType(ObjectIdentity("1.3.6.1.2.1.2.2.1.1.3"), Integer32(3)),
        ObjectType(ObjectIdentity("1.3.6.1.2.1.2.2.1.8.3"), Integer32(2)),
    )


def _socket() -> tuple[socket.socket, int]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    return s, s.getsockname()[1]


def _enviar(inv, tipo: str, *, usm: UsmUserData | None = None):
    """Un equipo manda una notificación. Devuelve (indicación, entregados, contadores)."""

    async def _escena():
        sock, puerto = _socket()
        motor = armar_motor(CRED, inv, puerto=0, sock=sock)
        entregados: list = []
        receptor = Receptor(motor, inv, entregar=entregados.append, limitador=Limitador(100, 100))
        equipo = SnmpEngine(OctetString(hexValue=MOTOR_DEL_EQUIPO))
        destino = await UdpTransportTarget.create(("127.0.0.1", puerto), timeout=0.5, retries=0)
        try:
            indicacion, *_ = await send_notification(
                equipo, usm or _usm(), destino, ContextData(), tipo, _link_down()
            )
            await asyncio.sleep(0.2)  # un TRAP no tiene acuse: hay que darle tiempo a llegar
        finally:
            motor.close_dispatcher()
            equipo.close_dispatcher()
        return indicacion, entregados, receptor.contadores

    return asyncio.run(_escena())


# Por la red
def test_un_inform_authpriv_llega_al_buffer_y_recibe_acuse() -> None:
    indicacion, [ev], c = _enviar(_inventario(), "inform")
    assert indicacion is None, "el equipo recibió el acuse"
    assert (c.recibidas, c.aceptadas) == (1, 1)
    assert (ev.action, ev.pillar, ev.src_ip, ev.dst_ip) == (
        "link_down", "network", "127.0.0.1", "host::sw-lab")
    assert relationship_type(ev) == "CONECTO"
    assert ev.raw_message.startswith("snmp inform=IF-MIB::linkDown equipo=sw-lab origen=127.0.0.1 ")
    assert "ifIndex=3 ifOperStatus=down" in ev.raw_message
    assert ev.raw_message.endswith("usm=siem-v3 nivel=authPriv")


def test_un_trap_authpriv_con_el_engine_id_del_equipo_llega() -> None:
    _, [ev], _ = _enviar(_inventario(), "trap")
    assert ev.raw_message.startswith("snmp trap=IF-MIB::linkDown ")


def test_sin_el_engine_id_del_equipo_su_trap_no_se_valida() -> None:
    _, entregados, c = _enviar(_inventario(engine_id=""), "trap")
    assert entregados == [] and c.recibidas == 0, "USM lo descarta antes de llegar al receptor"


def test_un_equipo_fuera_del_inventario_no_recibe_acuse() -> None:
    indicacion, entregados, c = _enviar(_inventario(direccion="10.9.9.9"), "inform")
    assert indicacion is not None, "sin acuse: el equipo lo ve como timeout"
    assert entregados == [] and c.equipo_desconocido >= 1


def test_authnopriv_no_entra() -> None:
    _, entregados, c = _enviar(_inventario(), "inform", usm=_usm(priv=False))
    assert entregados == [] and c.aceptadas == 0


# Las reglas del receptor, una por una
class _Despachador:
    def __init__(self, bitacora: list) -> None:
        self.bitacora = bitacora

    def register_context_engine_id(self, ceid, tipos, procesar) -> None:
        self.procesar = procesar

    def get_transport_info(self, referencia):
        return (udp.DOMAIN_NAME, ("10.20.0.2", 50_000))

    def return_response_pdu(self, *args) -> None:
        self.bitacora.append("acuse")


class _Motor:
    def __init__(self, bitacora: list) -> None:
        self.message_dispatcher = _Despachador(bitacora)


def _pdu(request_id: int = 7, trap_oid: str | None = "1.3.6.1.6.3.1.1.5.3"):
    pdu = v2c.InformRequestPDU()
    v2c.apiPDU.set_defaults(pdu)
    v2c.apiPDU.set_request_id(pdu, request_id)
    varbinds = [((1, 3, 6, 1, 2, 1, 1, 3, 0), v2c.TimeTicks(5))]
    if trap_oid:
        varbinds.append(((1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0), v2c.ObjectIdentifier(trap_oid)))
    v2c.apiPDU.set_varbinds(pdu, varbinds)
    return pdu


def _receptor(limitador: Limitador | None = None):
    bitacora: list = []
    motor = _Motor(bitacora)
    inv = inventario.leer('[[equipo]]\nnombre = "sw-core-01"\ndireccion = "10.20.0.2"\n')
    receptor = Receptor(
        motor, inv, entregar=lambda ev: bitacora.append(("evento", ev)),
        limitador=limitador or Limitador(100, 100), reloj=lambda: CUANDO,
    )
    return receptor, motor, bitacora


def _llegar(receptor, motor, pdu, *, nivel: int = 3, modelo: int = 3) -> None:
    receptor.process_pdu(motor, 3, modelo, "siem-v3", nivel, v2c.OctetString(hexValue="80004fb805"),
                         b"", 1, pdu, 65_507, 1)


def test_el_acuse_va_despues_de_dejar_el_evento_en_el_buffer() -> None:
    receptor, motor, bitacora = _receptor()
    _llegar(receptor, motor, _pdu())
    assert [b if isinstance(b, str) else b[0] for b in bitacora] == ["evento", "acuse"]
    assert bitacora[0][1].event_time == CUANDO and bitacora[0][1].host == "sw-core-01"


@pytest.mark.parametrize("nivel,modelo", [(2, 3), (1, 3), (3, 2)])
def test_sin_authpriv_ni_evento_ni_acuse(nivel, modelo) -> None:
    receptor, motor, bitacora = _receptor()
    _llegar(receptor, motor, _pdu(), nivel=nivel, modelo=modelo)
    assert bitacora == [] and receptor.contadores.nivel_insuficiente == 1


def test_un_reintento_de_inform_se_confirma_otra_vez_sin_duplicar_el_evento() -> None:
    receptor, motor, bitacora = _receptor()
    _llegar(receptor, motor, _pdu(request_id=41))
    _llegar(receptor, motor, _pdu(request_id=41))
    _llegar(receptor, motor, _pdu(request_id=42))
    assert [b if isinstance(b, str) else b[0] for b in bitacora] == [
        "evento", "acuse", "acuse", "evento", "acuse"]
    assert receptor.contadores.duplicadas == 1


def test_si_entregar_falla_no_hay_acuse_y_el_reintento_se_procesa() -> None:
    receptor, motor, bitacora = _receptor()
    entregar = receptor._entregar

    def _falla(_ev) -> None:
        raise RuntimeError("no se pudo encolar")

    receptor._entregar = _falla
    with pytest.raises(RuntimeError):
        _llegar(receptor, motor, _pdu(request_id=41))
    assert bitacora == [], "sin acuse: el equipo reintenta"
    receptor._entregar = entregar
    _llegar(receptor, motor, _pdu(request_id=41))
    assert [b if isinstance(b, str) else b[0] for b in bitacora] == ["evento", "acuse"]
    assert (receptor.contadores.duplicadas, receptor.contadores.aceptadas) == (0, 1)


def test_lo_que_pasa_el_tope_del_equipo_se_confirma_y_se_cuenta() -> None:
    receptor, motor, bitacora = _receptor(Limitador(tasa=0.001, rafaga=2))
    for i in range(4):
        _llegar(receptor, motor, _pdu(request_id=100 + i))
    assert sum(1 for b in bitacora if b != "acuse") == 2
    assert bitacora.count("acuse") == 4
    assert receptor.contadores.por_tasa == 2


def test_una_notificacion_ilegible_se_cuenta_y_se_confirma() -> None:
    receptor, motor, bitacora = _receptor()
    _llegar(receptor, motor, _pdu(trap_oid=None))
    assert bitacora == ["acuse"] and receptor.contadores.ilegibles == 1


# Poller contra un agente SNMPv3
def _agente(motor_del_agente) -> int:
    sock, puerto = _socket()
    snmp_config.add_transport(motor_del_agente, udp.DOMAIN_NAME,
                              udp.UdpTransport().open_server_mode(sock=sock))
    snmp_config.add_v3_user(
        motor_del_agente, "siem-v3", snmp_config.USM_AUTH_HMAC192_SHA256, "frase-de-auth-123",
        snmp_config.USM_PRIV_CFB128_AES, "frase-de-priv-456",
    )
    snmp_config.add_vacm_user(motor_del_agente, 3, "siem-v3", "authPriv", (1, 3, 6), (1, 3, 6))
    contexto = context.SnmpContext(motor_del_agente)
    cmdrsp.GetCommandResponder(motor_del_agente, contexto)
    cmdrsp.NextCommandResponder(motor_del_agente, contexto)
    cmdrsp.BulkCommandResponder(motor_del_agente, contexto)
    return puerto


def _inventario_con(equipo: Equipo):
    return inventario.Inventario((equipo,), {})


def test_el_poller_lee_uptime_y_usmstats_de_un_agente_real() -> None:
    async def _escena():
        agente = engine.SnmpEngine()
        puerto = _agente(agente)
        consultor = ConsultorSnmp(CRED, timeout=1.0, reintentos=0)
        equipo = Equipo("sw-lab", "127.0.0.1", puerto)
        try:
            muestra = await consultor(equipo)
            entregados: list = []
            poller = Poller(_inventario_con(equipo), consultor, entregar=entregados.append,
                            intervalo_s=300, usuario_usm="siem-v3")
            pasadas = [await poller.una_pasada(), await poller.una_pasada()]
        finally:
            agente.close_dispatcher()
            consultor.cerrar()
        return muestra, pasadas, entregados

    muestra, pasadas, entregados = asyncio.run(_escena())
    assert muestra is not None and muestra.uptime is not None
    assert set(muestra.usm) == {
        "usmStatsUnsupportedSecLevels", "usmStatsNotInTimeWindows", "usmStatsUnknownUserNames",
        "usmStatsUnknownEngineIDs", "usmStatsWrongDigests", "usmStatsDecryptionErrors"}
    assert muestra.usm["usmStatsUnknownEngineIDs"] >= 1, "nuestro propio descubrimiento"
    assert muestra.enlaces == {}, "el agente de prueba no tiene IF-MIB"
    assert pasadas == [0, 0] and entregados == [], "nada cambió: nada se emite"


def test_un_equipo_que_no_responde_no_pisa_su_ultima_muestra() -> None:
    respuestas = [Muestra(uptime=900_000), None, RuntimeError("timeout"), Muestra(uptime=50)]

    async def _consultor(_equipo):
        r = respuestas.pop(0)
        if isinstance(r, Exception):
            raise r
        return r

    entregados: list = []
    poller = Poller(_inventario(), _consultor, entregar=entregados.append, intervalo_s=300,
                    usuario_usm="siem-v3", reloj=lambda: CUANDO)

    async def _cuatro():
        return [await poller.una_pasada() for _ in range(4)]

    assert asyncio.run(_cuatro()) == [0, 0, 0, 1]
    assert poller.sin_respuesta == 2
    [ev] = entregados
    assert ev.action == "device_restart" and "uptime_anterior=900000 uptime=50" in ev.raw_message
