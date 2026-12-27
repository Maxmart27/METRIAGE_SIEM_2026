"""Entidades, pilar y clave de nodo en `Event` (ADR-10, ADR-11).

Protege que un `Event` sin los campos de entidad siga validando, que la clave
`(tipo, namespace, id)` no colisione y que cada fila NetFlow se traduzca al evento esperado.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pydantic import ValidationError
from services.common.schemas import (
    ENTITY_TYPES,
    Entity,
    Event,
    nf_row_to_event,
    node_key,
)

# Un Event sin campos de entidad sigue validando


def test_event_vacio_valida_con_los_defaults_declarados() -> None:
    ev = Event()

    assert ev.pillar == "network"
    assert ev.action == ""
    assert ev.outcome == "unknown"
    assert ev.mitre_technique is None
    # entidades siempre presentes: quien arma la arista no chequea nulos
    assert isinstance(ev.src_entity, Entity) and isinstance(ev.dst_entity, Entity)
    assert ev.src_entity.type == "ip" and ev.src_entity.id == ""


def test_los_kwargs_de_la_demo_siguen_validando() -> None:
    """Los mismos kwargs que arma el escenario de la demo."""
    ev = Event(
        event_time=datetime.now(UTC) - timedelta(seconds=30),
        host="PC-VENTAS-14",
        src_ip="10.20.1.14",
        dst_ip="10.20.0.30",
        src_port=51234,
        dst_port=445,
        proto="TCP",
        event_type="netflow",
        raw_message="netflow proto=TCP sport=51234 dport=445 in_bytes=100 out_bytes=900",
        in_bytes=100,
        out_bytes=900,
    )

    assert ev.src_ip == "10.20.1.14" and ev.dst_ip == "10.20.0.30"
    assert ev.src_entity.key == "ip::10.20.1.14"
    assert ev.dst_entity.key == "ip::10.20.0.30"


def test_json_viejo_sin_campos_nuevos_valida_y_deriva() -> None:
    """Un mensaje sin los campos de entidad, como puede quedar en Redis, valida y los deriva."""
    crudo = (
        '{"event_time":"2026-08-01T10:00:00Z","host":"h1","user":"","src_ip":"1.1.1.1",'
        '"dst_ip":"2.2.2.2","src_port":443,"dst_port":51000,"proto":"TCP",'
        '"event_type":"netflow","raw_message":"netflow proto=TCP","in_bytes":1,'
        '"out_bytes":2,"label":0,"attack":"","dataset":""}'
    )
    ev = Event.model_validate_json(crudo)

    assert ev.src_ip == "1.1.1.1"
    assert ev.src_entity.key == "ip::1.1.1.1"
    assert ev.dst_entity.key == "ip::2.2.2.2"
    assert ev.pillar == "network"


def test_roundtrip_json_preserva_pilar_y_entidades() -> None:
    """Es la ida y vuelta que hace `streams.py`."""
    ida = Event(
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        pillar="identity",
        action="logon",
        outcome="failure",
        mitre_technique="T1078",
        src_entity=Entity(type="usuario", id="U748@DOM1", namespace="lanl"),
        dst_entity=Entity(type="host", id="C17693", namespace="lanl"),
    )
    vuelta = Event.model_validate_json(ida.model_dump_json())

    assert vuelta.pillar == "identity"
    assert vuelta.action == "logon"
    assert vuelta.outcome == "failure"
    assert vuelta.mitre_technique == "T1078"
    assert vuelta.src_entity.key == "usuario:lanl:U748@DOM1"
    assert vuelta.dst_entity.key == "host:lanl:C17693"


# La clave de nodo (ADR-10)


def test_la_clave_no_colisiona_entre_tipos() -> None:
    """Sin el tipo en la clave, el usuario `admin` y el host `admin` se fusionarían en silencio."""
    usuario = Entity(type="usuario", id="admin")
    host = Entity(type="host", id="admin")

    assert usuario.key != host.key
    assert usuario.key == "usuario::admin"
    assert host.key == "host::admin"
    # tampoco colisionan con namespace
    con_ns_u = Entity(type="usuario", id="admin", namespace="cert")
    con_ns_h = Entity(type="host", id="admin", namespace="cert")
    assert con_ns_u.key != con_ns_h.key


def test_la_clave_no_colisiona_entre_namespaces() -> None:
    """Dos redes con la misma IP RFC 1918 no pueden ser el mismo nodo."""
    a = Entity(type="ip", id="10.0.0.1", namespace="unsw")
    b = Entity(type="ip", id="10.0.0.1", namespace="ton-iot")

    assert a.key != b.key
    assert a.key == "ip:unsw:10.0.0.1"


def test_entity_key_delega_en_node_key() -> None:
    """`node_key` permite armar la clave sin un `Event`."""
    e = Entity(type="host", id="C17693", namespace="lanl")

    assert e.key == node_key("host", "lanl", "C17693") == "host:lanl:C17693"
    assert node_key("ip", "", "10.20.0.30") == "ip::10.20.0.30"


def test_entity_types_coincide_con_el_literal() -> None:
    """La tupla se deriva del `Literal`: si se agrega un tipo, hay que declararlo acá."""
    assert set(ENTITY_TYPES) == {
        "ip",
        "host",
        "usuario",
        "proceso",
        "archivo",
        "url",
        "objeto_db",
        "cuenta",
    }
    for tipo in ENTITY_TYPES:
        assert Entity(type=tipo, id="x").type == tipo


def test_tipo_desconocido_se_rechaza() -> None:
    with pytest.raises(ValidationError):
        Entity(type="servidor", id="x")  # type: ignore[arg-type]


@pytest.mark.parametrize("campo", ["type", "namespace"])
def test_dos_puntos_en_tipo_o_namespace_se_rechaza(campo: str) -> None:
    """El separador de `node_key` volvería ambigua la clave al partirla en tres campos."""
    kwargs = {"type": "host", "id": "x", "namespace": ""}
    kwargs[campo] = "ma:lo"
    with pytest.raises(ValidationError):
        Entity(**kwargs)  # type: ignore[arg-type]


def test_un_id_ipv6_con_colones_es_valido_y_la_clave_se_parte_bien() -> None:
    """El `id` sí puede llevar `:`: es el último segmento."""
    e = Entity(type="ip", id="2001:db8::1")

    assert e.key == "ip::2001:db8::1"
    tipo, ns, ident = e.key.split(":", 2)
    assert (tipo, ns, ident) == ("ip", "", "2001:db8::1")


# Derivación desde src_ip/dst_ip


def test_src_ip_se_deriva_a_entidad_de_tipo_ip() -> None:
    ev = Event(src_ip="10.20.1.14", dst_ip="10.20.0.30")

    assert ev.src_entity == Entity(type="ip", id="10.20.1.14", namespace="")
    assert ev.dst_entity == Entity(type="ip", id="10.20.0.30", namespace="")


def test_una_entidad_explicita_no_se_pisa() -> None:
    """La derivación sólo rellena lo que falta."""
    ev = Event(
        src_ip="1.2.3.4",
        src_entity=Entity(type="usuario", id="jperez", namespace="acme"),
        dst_ip="5.6.7.8",
    )

    assert ev.src_entity.key == "usuario:acme:jperez"
    assert ev.src_ip == "1.2.3.4"  # la columna legacy queda intacta
    assert ev.dst_entity.key == "ip::5.6.7.8"  # el otro extremo sí se deriva


def test_la_derivacion_es_de_una_sola_direccion() -> None:
    """Una entidad de tipo `ip` no rellena `src_ip` hacia atrás."""
    ev = Event(src_entity=Entity(type="ip", id="9.9.9.9"))

    assert ev.src_ip == ""
    assert ev.src_entity.id == "9.9.9.9"


def test_sin_ip_no_inventa_entidad() -> None:
    ev = Event(host="C17693")

    assert ev.src_entity.id == "" and ev.dst_entity.id == ""


# Fila cruda → Event esperado, por dataset (NF v2 y v3)

_FILA_V2 = {
    "IPV4_SRC_ADDR": "10.0.0.1",
    "L4_SRC_PORT": "443",
    "IPV4_DST_ADDR": "10.0.0.2",
    "L4_DST_PORT": "51000",
    "PROTOCOL": "6",
    "IN_BYTES": "1200",
    "OUT_BYTES": "800",
    "Label": "1",
    "Attack": "Exploits",
}
# v3 = v2 + la marca temporal (`entrenamiento/datasets.md`)
_FILA_V3 = {**_FILA_V2, "FLOW_START_MILLISECONDS": "1690000000000"}


@pytest.mark.parametrize("fila", [_FILA_V2, _FILA_V3], ids=["nf-v2", "nf-v3"])
def test_fila_nf_cae_en_el_pilar_de_red(fila: dict[str, str]) -> None:
    """Con o sin columna temporal, una fila NF-* es del pilar de red y sus extremos son IPs."""
    ev = nf_row_to_event(fila)

    assert ev.pillar == "network"
    assert ev.action == "flow"
    assert ev.outcome == "unknown"
    assert ev.mitre_technique is None
    assert ev.src_entity.key == "ip::10.0.0.1"
    assert ev.dst_entity.key == "ip::10.0.0.2"


def test_namespace_va_en_su_segmento_y_src_ip_queda_como_antes() -> None:
    """`src_ip` lleva el namespace como prefijo (`unsw:10.0.0.1`), que es la forma guardada en
    ClickHouse y Neo4j; la clave del ADR-10 lo pone en su propio segmento."""
    a = nf_row_to_event(_FILA_V2, namespace="unsw", dataset="unsw")
    b = nf_row_to_event(_FILA_V2, namespace="ton-iot", dataset="ton-iot")

    assert a.src_ip == "unsw:10.0.0.1"  # la columna legacy
    assert a.src_entity.key == "ip:unsw:10.0.0.1"
    assert a.src_entity.id == "10.0.0.1"  # el id va desnudo
    assert a.src_entity.namespace == "unsw"
    assert a.src_entity.key != b.src_entity.key


def test_fila_sin_ips_no_produce_entidades_fantasma() -> None:
    """Una fila sin columnas de dirección no debe fabricar un nodo `ip::`."""
    ev = nf_row_to_event({"PROTOCOL": "6"}, namespace="unsw")

    assert ev.src_ip == "" and ev.dst_ip == ""
    assert ev.src_entity.id == "" and ev.dst_entity.id == ""


def test_el_raw_message_no_cambio() -> None:
    """Si `raw_message` incorporara la entidad, Drain3 crearía una plantilla por IP."""
    a = nf_row_to_event({**_FILA_V2, "IPV4_SRC_ADDR": "10.9.9.9"})
    b = nf_row_to_event({**_FILA_V2, "IPV4_SRC_ADDR": "10.0.0.1"})

    assert a.raw_message == b.raw_message
    assert a.src_entity.key != b.src_entity.key
