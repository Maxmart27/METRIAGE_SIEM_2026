"""Traductor SNMP → `Event` (ADR-30).

Cada notificación del catálogo debe salir como un evento que el gateway admite, con el pilar y
la clase de arista que le tocan. Un OID desconocido entra como `snmp_trap` genérico, y el
polling sólo emite lo que cambió.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from services.common.config import settings
from services.common.graph import event_endpoints, relationship_type
from services.common.identidad import normalizar_evento
from services.common.schemas import MAX_LINEA_CRUDA, EventoEntrante
from services.snmp_collector import inventario
from services.snmp_collector.catalogo import (
    CISCO_AUTH_ADDR,
    NOTIFICACIONES,
    SNMP_TRAP_OID,
    SYS_UPTIME,
)
from services.snmp_collector.traductor import (
    PROTO,
    TICKS_MAX,
    Enlace,
    Muestra,
    Notificacion,
    diferencias,
    dio_la_vuelta,
    notificacion_a_evento,
)
from services.workers import templating

CUANDO = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)
ALARMA_DE_PRUEBA = "1.3.6.1.4.1.99999.1.0.1"
INV = inventario.leer(
    f"""
[[equipo]]
nombre = "SW-Core-01"
direccion = "10.20.0.2"
engine_id = "800000090300c0ffee000001"

[[alarma]]
oid = "{ALARMA_DE_PRUEBA}"
nombre = "PRUEBA-MIB::alarmaDePrueba"
"""
)
EQUIPO = INV.equipos[0]
DESTINO = "host::SW-Core-01"


def _noti(trap_oid: str, *extra: tuple[str, str], confirmada: bool = True) -> Notificacion:
    return Notificacion(
        origen="10.20.0.2",
        confirmada=confirmada,
        usuario_usm="siem-v3",
        motor="80004fb805",
        varbinds=((SYS_UPTIME, "8812345"), (SNMP_TRAP_OID, trap_oid), *extra),
        recibida=CUANDO,
    )


def _como_el_gateway(ev: EventoEntrante) -> EventoEntrante:
    """Lo que el gateway reconstruye del JSON que manda el emisor."""
    return EventoEntrante.model_validate(ev.model_dump(mode="json"))


# El catálogo entero pasa por el gateway
@pytest.mark.parametrize("oid", sorted(NOTIFICACIONES))
def test_cada_notificacion_del_catalogo_la_admite_el_gateway(oid) -> None:
    definicion = NOTIFICACIONES[oid]
    ev = _como_el_gateway(notificacion_a_evento(_noti(oid), EQUIPO, INV))
    assert (ev.action, ev.outcome) == (definicion.action, definicion.outcome)
    assert (ev.event_type, ev.proto, ev.host) == ("snmp_trap", PROTO, "SW-Core-01")
    assert ev.dst_ip == DESTINO and ev.dst_entity.type == "host"
    assert ev.event_time == CUANDO, "la hora de recepción, no el uptime relativo"
    assert (ev.dataset, ev.label, ev.attack) == ("", 0, ""), "un agente no los declara (403)"
    assert ev.raw_message.startswith(f"snmp inform={definicion.nombre} equipo=SW-Core-01 ")
    assert ev.raw_message.endswith("usm=siem-v3 nivel=authPriv")


# Aristas
def test_un_evento_de_estado_va_de_la_ip_de_gestion_al_equipo_por_conecto() -> None:
    ev = notificacion_a_evento(_noti("1.3.6.1.6.3.1.1.5.1"), EQUIPO, INV)  # coldStart
    assert ev.pillar == "network" and relationship_type(ev) == "CONECTO"
    assert (ev.src_ip, ev.src_entity.type) == ("10.20.0.2", "ip"), "el mismo nodo que en NetFlow"
    assert event_endpoints(normalizar_evento(ev)) == ("10.20.0.2", "host::sw-core-01")


def test_link_down_lleva_la_interfaz_legible() -> None:
    ev = notificacion_a_evento(
        _noti(
            "1.3.6.1.6.3.1.1.5.3",
            ("1.3.6.1.2.1.2.2.1.1.3", "3"),
            ("1.3.6.1.31.1.1.1.1.3", "Gi1/0/3"),
            ("1.3.6.1.2.1.2.2.1.7.3", "1"),
            ("1.3.6.1.2.1.2.2.1.8.3", "2"),
        ),
        EQUIPO, INV,
    )
    assert ev.action == "link_down" and relationship_type(ev) == "CONECTO"
    assert (
        "origen=10.20.0.2 uptime=8812345 ifIndex=3 ifName=Gi1/0/3 ifAdminStatus=up "
        "ifOperStatus=down motor=80004fb805" in ev.raw_message
    )


def test_un_trap_se_distingue_de_un_inform() -> None:
    ev = notificacion_a_evento(_noti("1.3.6.1.6.3.1.1.5.4", confirmada=False), EQUIPO, INV)
    assert ev.raw_message.startswith("snmp trap=IF-MIB::linkUp ")


def test_la_falla_de_autenticacion_con_authaddr_sale_de_esa_ip() -> None:
    ev = notificacion_a_evento(
        _noti("1.3.6.1.6.3.1.1.5.5", (CISCO_AUTH_ADDR, "10.20.1.77")), EQUIPO, INV
    )
    assert ev.pillar == "identity" and relationship_type(ev) == "AUTENTICO_EN"
    assert (ev.src_ip, ev.outcome, ev.action) == ("10.20.1.77", "failure", "snmp_auth_failure")
    assert "authAddr=10.20.1.77" in ev.raw_message


@pytest.mark.parametrize("extra", [(), ((CISCO_AUTH_ADDR, "0.0.0.0"),),
                                   ((CISCO_AUTH_ADDR, "no-es-ip"),)])
def test_la_falla_de_autenticacion_sin_origen_sale_de_la_ip_de_gestion(extra) -> None:
    ev = notificacion_a_evento(_noti("1.3.6.1.6.3.1.1.5.5", *extra), EQUIPO, INV)
    assert ev.pillar == "identity" and relationship_type(ev) == "AUTENTICO_EN"
    assert ev.src_ip == "10.20.0.2" and ev.outcome == "failure"


def test_un_cambio_de_configuracion_con_usuario_es_identidad() -> None:
    usuario = ("1.3.6.1.4.1.2636.3.18.1.7.1.5.12", "CORP\\JDoe")
    ev = notificacion_a_evento(_noti("1.3.6.1.4.1.2636.4.5.0.1", usuario), EQUIPO, INV)
    assert ev.pillar == "identity" and relationship_type(ev) == "AUTENTICO_EN"
    assert (ev.src_entity.type, ev.user, ev.action) == ("usuario", "CORP\\JDoe", "config_change")
    # la misma clave que arman el directorio y los agentes
    assert event_endpoints(normalizar_evento(ev)) == ("usuario::jdoe", "host::sw-core-01")


def test_un_cambio_de_configuracion_sin_usuario_es_estado() -> None:
    ev = notificacion_a_evento(
        _noti("1.3.6.1.4.1.9.9.43.2.0.1", ("1.3.6.1.4.1.9.9.43.1.1.6.1.3.5", "1")), EQUIPO, INV
    )
    assert ev.pillar == "network" and relationship_type(ev) == "CONECTO"
    assert (ev.src_ip, ev.action, ev.outcome) == ("10.20.0.2", "config_change", "success")


def test_una_alarma_declarada_en_el_inventario_se_traduce() -> None:
    ev = notificacion_a_evento(_noti(ALARMA_DE_PRUEBA), EQUIPO, INV)
    assert (ev.action, ev.outcome, ev.pillar) == ("hardware_alarm", "failure", "network")
    assert "inform=PRUEBA-MIB::alarmaDePrueba" in ev.raw_message


def test_un_oid_desconocido_entra_como_trap_generico_sin_perder_nada() -> None:
    ev = notificacion_a_evento(
        _noti("1.3.6.1.4.1.12345.0.7", ("1.3.6.1.4.1.12345.9.9", "valor raro")), EQUIPO, INV
    )
    assert (ev.action, ev.outcome, ev.pillar) == ("snmp_trap", "unknown", "network")
    assert "inform=1.3.6.1.4.1.12345.0.7" in ev.raw_message
    assert "1.3.6.1.4.1.12345.9.9=valor_raro" in ev.raw_message


def test_sin_snmptrapoid_no_se_puede_leer() -> None:
    noti = Notificacion("10.20.0.2", True, "siem-v3", "80", ((SYS_UPTIME, "1"),), CUANDO)
    with pytest.raises(ValueError, match="snmpTrapOID"):
        notificacion_a_evento(noti, EQUIPO, INV)


# raw_message: topes y Drain3
def test_un_valor_enorme_o_con_espacios_no_rompe_los_topes() -> None:
    largo = "Gigabit Ethernet\n" * 2_000
    extras = tuple((f"1.3.6.1.4.1.12345.9.{i}", largo) for i in range(400))
    ev = _como_el_gateway(notificacion_a_evento(_noti("1.3.6.1.4.1.12345.0.7", *extras), EQUIPO, INV))
    assert len(ev.raw_message) <= MAX_LINEA_CRUDA
    assert "\n" not in ev.raw_message
    # el índice 5 es el primer valor largo, tras snmp, inform=, equipo=, origen= y uptime=
    oid, valor = ev.raw_message.split(" ")[5].split("=", 1)
    assert oid == "1.3.6.1.4.1.12345.9.0"
    assert len(valor) == 256 and valor.startswith("Gigabit_Ethernet_Gigabit"), (
        "cada valor se acota y los espacios pasan a `_`"
    )


@pytest.fixture
def drain_en_memoria(monkeypatch, tmp_path):
    monkeypatch.setattr(templating, "_miner", None)
    monkeypatch.setattr(settings, "drain3_state_path", str(tmp_path / "no-existe" / "drain3.bin"))


def test_la_misma_notificacion_cae_en_la_misma_plantilla_de_drain3(drain_en_memoria) -> None:
    def _link_down(indice: int, nombre: str) -> str:
        return notificacion_a_evento(
            _noti("1.3.6.1.6.3.1.1.5.3", (f"1.3.6.1.2.1.2.2.1.1.{indice}", str(indice)),
                  (f"1.3.6.1.31.1.1.1.1.{indice}", nombre)),
            EQUIPO, INV,
        ).raw_message

    lineas = [_link_down(3, "Gi1/0/3"), _link_down(17, "Te1/1/17"), _link_down(48, "Gi2/0/48")]
    for linea in lineas:  # aprende
        templating.extract_template(linea)
    plantillas = {templating.extract_template(linea)[0] for linea in lineas}
    assert len(plantillas) == 1
    assert "linkDown" in plantillas.pop()


# Polling: sólo lo que cambió
def _diferencias(anterior: Muestra | None, actual: Muestra) -> list[EventoEntrante]:
    return diferencias(anterior, actual, EQUIPO, cuando=CUANDO, intervalo_s=300,
                       usuario_usm="siem-v3")


def test_la_primera_muestra_es_la_linea_de_base() -> None:
    assert _diferencias(None, Muestra(uptime=5, usm={"usmStatsWrongDigests": 900})) == []


def test_un_uptime_que_baja_es_un_reinicio() -> None:
    [ev] = _diferencias(Muestra(uptime=500_000), Muestra(uptime=1_200))
    ev = _como_el_gateway(ev)
    assert (ev.action, ev.pillar, ev.event_type) == ("device_restart", "network", "snmp_poll")
    assert relationship_type(ev) == "CONECTO" and ev.event_time == CUANDO
    assert "poll=SNMPv2-MIB::sysUpTime equipo=SW-Core-01 uptime_anterior=500000 uptime=1200" in (
        ev.raw_message
    )


def test_la_vuelta_del_contador_de_32_bits_no_es_un_reinicio() -> None:
    assert dio_la_vuelta(TICKS_MAX - 1_000, 300)
    assert not dio_la_vuelta(300_000_000, 300)
    assert _diferencias(Muestra(uptime=TICKS_MAX - 1_000), Muestra(uptime=500)) == []
    assert _diferencias(Muestra(uptime=1_000), Muestra(uptime=31_000)) == [], "subir es lo normal"


def test_un_contador_de_falla_usm_que_sube_es_un_evento_con_su_delta() -> None:
    antes = Muestra(usm={"usmStatsWrongDigests": 5, "usmStatsUnknownEngineIDs": 2,
                         "usmStatsUnknownUserNames": 0})
    ahora = Muestra(usm={"usmStatsWrongDigests": 505, "usmStatsUnknownEngineIDs": 9,
                         "usmStatsUnknownUserNames": 0})
    [ev] = _diferencias(antes, ahora)
    assert (ev.pillar, ev.outcome, ev.action) == ("identity", "failure", "snmp_auth_failure")
    assert relationship_type(ev) == "AUTENTICO_EN" and ev.src_ip == "10.20.0.2"
    assert "poll=SNMP-USER-BASED-SM-MIB::usmStatsWrongDigests" in ev.raw_message
    assert "delta=500 valor=505 usmStatsUnknownEngineIDs=9" in ev.raw_message


def test_los_contadores_del_descubrimiento_no_son_fallas() -> None:
    """Cada gestor que descubre al equipo suma un UnknownEngineIDs (RFC 3414 §4)."""
    antes = Muestra(usm={"usmStatsUnknownEngineIDs": 2, "usmStatsNotInTimeWindows": 1})
    ahora = Muestra(usm={"usmStatsUnknownEngineIDs": 40, "usmStatsNotInTimeWindows": 30})
    assert _diferencias(antes, ahora) == []


def test_un_contador_que_baja_se_reinicio_con_el_equipo() -> None:
    assert _diferencias(Muestra(usm={"usmStatsWrongDigests": 50}),
                        Muestra(usm={"usmStatsWrongDigests": 0})) == []


def test_los_enlaces_emiten_al_entrar_o_salir_de_up() -> None:
    antes = Muestra(enlaces={1: Enlace(1, "Gi1/0/1"), 2: Enlace(1, "Gi1/0/2"),
                             3: Enlace(2, "Gi1/0/3"), 5: Enlace(2, "Gi1/0/5")})
    ahora = Muestra(enlaces={1: Enlace(2, "Gi1/0/1"), 2: Enlace(1, "Gi1/0/2"),
                             3: Enlace(1, "Gi1/0/3"), 4: Enlace(1, "nueva"),
                             5: Enlace(6, "Gi1/0/5")})
    eventos = _diferencias(antes, ahora)
    assert [(e.action, e.raw_message.split()[3]) for e in eventos] == [
        ("link_down", "ifIndex=1"), ("link_up", "ifIndex=3"),
    ], "una interfaz nueva es línea de base; down → notPresent no cambia de `up`"
    assert "anterior=up ifOperStatus=down" in eventos[0].raw_message
    assert all(relationship_type(e) == "CONECTO" for e in eventos)


def test_todo_lo_del_poll_lo_admite_el_gateway() -> None:
    antes = Muestra(uptime=900_000, usm={c: 0 for c in ("usmStatsUnsupportedSecLevels",
                    "usmStatsUnknownUserNames", "usmStatsWrongDigests", "usmStatsDecryptionErrors")},
                    enlaces={1: Enlace(1)})
    ahora = Muestra(uptime=10, usm={c: 3 for c in antes.usm}, enlaces={1: Enlace(7)})
    eventos = [_como_el_gateway(e) for e in _diferencias(antes, ahora)]
    assert len(eventos) == 1 + 4 + 1
    assert all((e.dataset, e.label, e.attack) == ("", 0, "") for e in eventos)
