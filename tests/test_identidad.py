"""Normalización única de identidades de la telemetría viva (ADR-29).

El mismo usuario o host con otra capitalización, dominio o FQDN da la misma clave; una clave
con namespace no cambia; el worker normaliza antes de escribir y no toca el sobre.
"""

from __future__ import annotations

from services.common.identidad import (
    es_clave_viva,
    normalizar_clave,
    normalizar_evento,
    normalizar_host,
    normalizar_usuario,
)
from services.common.schemas import Entity, Event


def test_el_mismo_usuario_con_dominio_o_mayusculas_da_la_misma_clave():
    for crudo in ("JDoe", "CORP\\JDoe", "jdoe@corp.local", " JDOE ", "corp.local\\jdoe"):
        assert normalizar_usuario(crudo) == "jdoe"
        assert normalizar_clave(f"usuario::{crudo}") == "usuario::jdoe"


def test_el_mismo_host_con_fqdn_o_mayusculas_da_la_misma_clave():
    for crudo in ("WS01", "ws01.corp.local", "WS01.CORP.LOCAL.", " Ws01 "):
        assert normalizar_host(crudo) == "ws01"
        assert normalizar_clave(f"host::{crudo}") == "host::ws01"


def test_una_ip_escrita_como_host_no_se_corta_por_el_punto():
    assert normalizar_host("10.20.1.14") == "10.20.1.14"
    assert normalizar_host("fe80::1") == "fe80::1"


def test_una_clave_con_namespace_no_cambia():
    """Las claves de la demo y de los datasets quedan como están."""
    for clave in ("host:demo:SRV-DC-01", "usuario:lanl:U748@DOM1", "usuario:demo:u.soporte"):
        assert normalizar_clave(clave) == clave


def test_otros_tipos_e_ids_legacy_no_cambian():
    for clave in ("proceso::C:\\Windows\\CMD.EXE", "url::/Login", "10.0.0.1", "unsw:10.0.0.1"):
        assert normalizar_clave(clave) == clave


def _evento(**kw) -> Event:
    base = dict(
        src_ip="usuario::CORP\\JDoe", dst_ip="host::WS01.corp.local", user="CORP\\JDoe",
        host="WS01.corp.local", pillar="identity",
        src_entity=Entity(type="usuario", id="CORP\\JDoe"),
        dst_entity=Entity(type="host", id="WS01.corp.local"),
    )
    base.update(kw)
    return Event(**base)


def test_el_evento_vivo_normaliza_entidad_y_cadena_legacy():
    ev = normalizar_evento(_evento())
    assert (ev.src_ip, ev.dst_ip) == ("usuario::jdoe", "host::ws01")
    assert (ev.src_entity.id, ev.dst_entity.id) == ("jdoe", "ws01")


def test_las_columnas_host_y_user_quedan_como_llegaron():
    """Sólo cambian las claves del grafo y de las features."""
    ev = normalizar_evento(_evento())
    assert (ev.user, ev.host) == ("CORP\\JDoe", "WS01.corp.local")


def test_un_evento_con_namespace_vuelve_intacto():
    ev = _evento(
        src_ip="usuario:demo:U.Soporte", dst_ip="host:demo:WS-CONTA-014",
        src_entity=Entity(type="usuario", id="U.Soporte", namespace="demo"),
        dst_entity=Entity(type="host", id="WS-CONTA-014", namespace="demo"),
    )
    assert normalizar_evento(ev) is ev


def test_un_flujo_de_red_vuelve_intacto():
    ev = Event(src_ip="10.0.0.1", dst_ip="10.0.0.2")
    assert normalizar_evento(ev) is ev


def test_el_worker_normaliza_antes_de_escribir_y_el_sobre_no_cambia(monkeypatch):
    """`pipeline.process_batch` escribe claves normalizadas; la procedencia pasa intacta."""
    from services.workers import pipeline

    escritos: dict = {}

    def write_events(_ch, eventos, _hashes, procedencias=None):
        escritos["eventos"], escritos["procedencias"] = eventos, procedencias
        return len(eventos)

    monkeypatch.setattr(pipeline, "write_events", write_events)
    monkeypatch.setattr(pipeline, "upsert_templates", lambda _ch, t: len(t))
    monkeypatch.setattr(pipeline, "merge_activity", lambda _n, e: len(e))
    sobre = object()
    pipeline.process_batch([_evento()], pipeline.Sinks(None, None), [sobre])
    ev = escritos["eventos"][0]
    assert (ev.src_ip, ev.dst_ip) == ("usuario::jdoe", "host::ws01")
    assert escritos["procedencias"] == [sobre]


def test_clave_viva():
    assert es_clave_viva("usuario::jdoe")
    assert es_clave_viva("10.20.1.14")
    assert es_clave_viva("ip::10.0.0.1")
    assert not es_clave_viva("host:demo:SRV-DC-01")
    assert not es_clave_viva("host:lanl:C17")
    assert not es_clave_viva("unsw:10.0.0.1")


def test_el_seudonimo_de_la_columna_user_coincide_con_el_del_nodo_normalizado():
    """Las columnas de un log usan la misma regla que el nodo: buscar por ellas sigue
    filtrando el grafo."""
    from services.soc_api.privacy import canonico, canonico_de_columna

    assert canonico_de_columna("CORP\\JDoe", "usuario") == "usuario::jdoe"
    assert canonico_de_columna("WS01.corp.local", "host") == "host::ws01"
    assert canonico_de_columna("10.20.1.14", "host") == "10.20.1.14"
    # el nombre visible de un activo no es un identificador: no se normaliza
    assert canonico("Juan Pérez", "host") == "host::Juan Pérez"
