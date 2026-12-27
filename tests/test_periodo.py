"""Alcance de un período de observación y qué direcciones y nodos son internos (ADR-29)."""

from __future__ import annotations

import ipaddress

import pytest
from services.common.periodo import Alcance, es_interno, ip_de, normalizar_cidrs


def test_global_contiene_todo():
    a = Alcance.de()
    assert a.es_global and a.contiene("usuario::jdoe") and a.contiene("8.8.8.8")


def test_un_rango_contiene_ips_y_no_usuarios():
    a = Alcance.de(["10.30.0.0/16"])
    assert a.contiene("10.30.4.5") and a.contiene("ip::10.30.4.5")
    assert not a.contiene("10.20.0.10")
    assert not a.contiene("usuario::jdoe"), "un rango no alcanza a un usuario: va en la lista"


def test_la_lista_contiene_claves_exactas():
    a = Alcance.de(activos=["host::ws01"])
    assert a.contiene("host::ws01") and not a.contiene("host::ws02")


def test_un_par_toca_el_alcance_con_un_extremo():
    """El tráfico sucursal ↔ DC entra aunque el DC esté fuera del alcance."""
    a = Alcance.de(["10.30.0.0/16"])
    assert a.toca("10.30.0.7", "10.20.0.10")
    assert not a.toca("10.20.0.9", "10.20.0.10")


@pytest.mark.parametrize(
    ("uno", "otro", "chocan"),
    [
        (Alcance.de(), Alcance.de(["10.0.0.0/8"]), True),
        (Alcance.de(["10.30.0.0/16"]), Alcance.de(["10.30.4.0/24"]), True),
        (Alcance.de(["10.30.0.0/16"]), Alcance.de(["10.31.0.0/16"]), False),
        (Alcance.de(["10.30.0.0/16"]), Alcance.de(activos=["10.30.0.7"]), True),
        (Alcance.de(activos=["host::ws01"]), Alcance.de(activos=["host::ws01"]), True),
        (Alcance.de(activos=["host::ws01"]), Alcance.de(["10.0.0.0/8"]), False),
        (Alcance.de(["fd00::/8"]), Alcance.de(["10.0.0.0/8"]), False),
    ],
)
def test_superposicion(uno, otro, chocan):
    assert uno.se_superpone(otro) is chocan
    assert otro.se_superpone(uno) is chocan


def test_interno_por_defecto_es_rfc1918():
    assert es_interno("10.1.2.3") and es_interno("172.16.0.1") and es_interno("192.168.1.1")
    assert not es_interno("8.8.8.8")
    assert not es_interno("ip::200.1.1.1")


def test_los_rangos_propios_se_suman():
    dmz = (ipaddress.ip_network("200.1.1.0/24"),)
    assert es_interno("200.1.1.10", dmz)


def test_los_nodos_que_no_son_ip_son_internos_y_los_de_un_dataset_no():
    for nodo in ("usuario::jdoe", "host::ws01", "proceso::cmd.exe", "url::/login"):
        assert es_interno(nodo)
    for nodo in ("unsw:10.0.0.1", "host:lanl:C17"):
        assert not es_interno(nodo)


def test_ip_de():
    assert str(ip_de("ip::10.0.0.1")) == "10.0.0.1"
    assert ip_de("ip:unsw:10.0.0.1") is None
    assert ip_de("unsw:10.0.0.1") is None
    assert ip_de("host::ws01") is None


def test_normalizar_cidrs():
    assert normalizar_cidrs(["10.30.0.7/16", " ", "10.30.0.0/16"]) == ["10.30.0.0/16"]
    with pytest.raises(ValueError, match="no es un rango"):
        normalizar_cidrs(["10.300.0.0/16"])
