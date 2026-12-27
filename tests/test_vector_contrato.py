"""Lo que produce el agente de referencia (`deploy/vector/vector.toml`) es un `Event` válido.

`SALIDAS` son las salidas que verifican los tests propios de Vector (`deploy/vector/tests.toml`),
completadas con los campos que esos tests no miran. Un cambio incompatible en `Event` falla acá
y no como un 422 en producción.
"""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import pytest
from services.common.graph import is_subject
from services.common.schemas import Event

RAIZ = Path(__file__).resolve().parents[1]

SALIDAS = {
    "p1": {
        "event_time": "2026-10-03T09:15:02+00:00", "host": "srv-db01", "user": "jperez",
        "src_ip": "usuario::jperez", "dst_ip": "host::srv-db01", "event_type": "auth",
        "raw_message": "Oct  3 09:15:02 srv-db01 sshd[2211]: Accepted publickey for jperez "
                       "from 10.20.1.15 port 52114 ssh2",
        "pillar": "identity",
        "src_entity": {"type": "usuario", "id": "jperez", "namespace": ""},
        "dst_entity": {"type": "host", "id": "srv-db01", "namespace": ""},
        "action": "logon", "outcome": "success",
    },
    "p2": {
        "event_time": "2026-10-03T09:20:00.123+00:00", "host": "WS-CORP-017", "user": "CORP\\ana",
        "src_ip": "host::WS-CORP-017", "dst_ip": "proceso::C:\\Users\\Public\\x.exe",
        "event_type": "process", "raw_message": '{"EventID": 1}', "pillar": "host",
        "src_entity": {"type": "host", "id": "WS-CORP-017", "namespace": ""},
        "dst_entity": {"type": "proceso", "id": "C:\\Users\\Public\\x.exe", "namespace": ""},
        "action": "process_create", "outcome": "success",
    },
    "p3": {
        "event_time": "2025-10-03T09:20:00.500+00:00", "src_ip": "10.20.1.14",
        "dst_ip": "10.20.0.10", "src_port": 50123, "dst_port": 445, "proto": "TCP",
        "out_bytes": 1200, "in_bytes": 300, "event_type": "flow", "raw_message": "{}",
        "pillar": "network", "action": "flow", "outcome": "unknown",
    },
    "p4": {
        "event_time": "2026-10-03T09:25:00+00:00", "src_ip": "10.20.1.12",
        "dst_ip": "url::/admin/config", "out_bytes": 512, "event_type": "http",
        "raw_message": '10.20.1.12 - - [03/Oct/2026:09:25:00 +0000] "GET /admin/config?x=1 HTTP/1.1"',
        "pillar": "appdb",
        "src_entity": {"type": "ip", "id": "10.20.1.12", "namespace": ""},
        "dst_entity": {"type": "url", "id": "/admin/config", "namespace": ""},
        "action": "http_request", "outcome": "failure",
    },
}


@pytest.mark.parametrize("pilar", sorted(SALIDAS))
def test_la_salida_del_agente_es_un_event_valido(pilar) -> None:
    ev = Event.model_validate(SALIDAS[pilar])
    assert ev.event_time.utcoffset() is not None
    # el sujeto (origen) puede recibir alertas; el objeto de P2 y P4 no
    assert is_subject(ev.src_entity.key)
    if pilar in ("p2", "p4"):
        assert not is_subject(ev.dst_entity.key)


def _valor(salida: dict, ruta: str):
    for parte in ruta.split("."):
        salida = salida[parte]
    return salida


@pytest.mark.parametrize("pilar", sorted(SALIDAS))
def test_las_salidas_coinciden_con_las_que_verifica_vector(pilar) -> None:
    texto = (RAIZ / "deploy" / "vector" / "tests.toml").read_text(encoding="utf-8")
    caso = next(t for t in tomllib.loads(texto)["tests"] if t["name"].startswith(pilar.upper()))
    fuente = caso["outputs"][0]["conditions"][0]["source"]
    esperados = re.findall(r"^assert_eq!\(\.([\w.]+), (.+)\)$", fuente, re.MULTILINE)
    assert len(esperados) == fuente.count("assert_eq!") > 0
    for ruta, literal in esperados:
        assert _valor(SALIDAS[pilar], ruta) == json.loads(literal), ruta


def test_las_claves_de_src_y_dst_coinciden_con_las_entidades() -> None:
    """La clave ADR-10 en `src_ip`/`dst_ip` es la de la entidad (namespace vacío)."""
    for pilar in ("p1", "p2", "p4"):
        ev = Event.model_validate(SALIDAS[pilar])
        if ev.dst_entity.type != "ip":
            assert ev.dst_ip == ev.dst_entity.key, pilar
        if ev.src_entity.type != "ip":
            assert ev.src_ip == ev.src_entity.key, pilar


def test_la_config_no_trae_un_secreto_escrito() -> None:
    """La clave de ingesta viene del entorno."""
    texto = (RAIZ / "deploy" / "vector" / "vector.toml").read_text(encoding="utf-8")
    assert 'X-Ingest-Key = "${INGEST_API_KEY}"' in texto
    assert texto.count("${") == 1, "Vector interpola TODO el archivo: una sola variable"


def test_la_config_sigue_cubriendo_los_cuatro_pilares() -> None:
    texto = (RAIZ / "deploy" / "vector" / "vector.toml").read_text(encoding="utf-8")
    for pilar in ("identity", "host", "network", "appdb"):
        assert f'"pillar": "{pilar}"' in texto, pilar
