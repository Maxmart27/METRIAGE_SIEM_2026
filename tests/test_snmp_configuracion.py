"""Configuración del colector SNMPv3 (ADR-30).

El colector no debe arrancar con una pieza faltante, un protocolo débil, una frase corta o un
inventario mal formado, y sus secretos no deben tener default ni aparecer en un `repr`. También
se comprueban `.env.example`, el compose, los requirements y el `.gitignore`.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from services.common.config import Settings
from services.snmp_collector import inventario
from services.snmp_collector.configuracion import (
    ConfiguracionInvalida,
    validar_clave_de_ingesta,
    validar_configuracion,
)
from services.snmp_collector.inventario import InventarioInvalido

RAIZ = Path(__file__).resolve().parents[1]
CLAVE = "snmp-collector.secreto-de-prueba-0123456789"
COMPARTIDA = "clave-compartida-del-cargador"
INVENTARIO = """
[[equipo]]
nombre = "sw-core-01"
direccion = "10.20.0.2"
engine_id = "800000090300C0FFEE000001"

[[equipo]]
nombre = "fw-perimetro"
direccion = "10.20.0.1"
puerto = 1161
"""


@pytest.fixture
def archivos(tmp_path):
    (tmp_path / "auth_key").write_text("frase-de-auth-123\n", encoding="utf-8")
    (tmp_path / "priv_key").write_text("frase-de-priv-456\r\n", encoding="utf-8")
    (tmp_path / "inventario.toml").write_text(INVENTARIO, encoding="utf-8")
    return tmp_path


def _cfg(archivos: Path, **cambios) -> Settings:
    base = {
        "snmp_ingest_key": CLAVE,
        "ingest_api_key": COMPARTIDA,
        "snmp_usm_user": "siem-v3",
        "snmp_usm_auth_key_file": str(archivos / "auth_key"),
        "snmp_usm_priv_key_file": str(archivos / "priv_key"),
        "snmp_inventory_file": str(archivos / "inventario.toml"),
    }
    base.update(cambios)
    # sin el `.env` de la máquina
    return Settings(_env_file=None, **base)


# Lo que hace falta para arrancar
def test_con_todo_configurado_arranca(archivos) -> None:
    cfg = validar_configuracion(_cfg(archivos))
    assert cfg.agente == "snmp-collector"
    cred = cfg.credenciales
    assert (cred.usuario, cred.auth_protocolo, cred.priv_protocolo) == ("siem-v3", "SHA-256", "AES-128")
    assert (cred.auth_frase, cred.priv_frase) == ("frase-de-auth-123", "frase-de-priv-456"), (
        "sin el fin de línea que deja un editor"
    )
    assert [e.nombre for e in cfg.inventario.equipos] == ["sw-core-01", "fw-perimetro"]
    assert (cfg.puerto_de_traps, cfg.intervalo_s, cfg.buffer_max) == (1162, 300, 10_000)
    assert (cfg.traps_por_seg, cfg.rafaga, cfg.lote_max) == (20.0, 100, 500)


def test_las_frases_y_la_clave_no_salen_en_un_repr(archivos) -> None:
    cfg = validar_configuracion(_cfg(archivos))
    texto = repr(cfg)
    for secreto in ("frase-de-auth-123", "frase-de-priv-456", CLAVE):
        assert secreto not in texto


def test_los_defaults_del_repo_vienen_vacios() -> None:
    campos = Settings.model_fields
    for nombre in ("snmp_ingest_key", "snmp_usm_user", "snmp_usm_auth_key_file",
                   "snmp_usm_priv_key_file", "snmp_inventory_file"):
        assert campos[nombre].default == "", f"{nombre}: un default es un secreto publicado"


@pytest.mark.parametrize("campo", ["snmp_ingest_key", "snmp_usm_user", "snmp_usm_auth_key_file",
                                   "snmp_usm_priv_key_file", "snmp_inventory_file"])
def test_sin_cada_pieza_no_arranca(archivos, campo) -> None:
    with pytest.raises(ConfiguracionInvalida):
        validar_configuracion(_cfg(archivos, **{campo: ""}))


def test_la_clave_compartida_del_cargador_no_es_la_del_colector() -> None:
    with pytest.raises(ConfiguracionInvalida, match="cargador"):
        validar_clave_de_ingesta(COMPARTIDA, COMPARTIDA)


@pytest.mark.parametrize("clave", ["sin-punto", ".secreto", "snmp-collector.",
                                   "compartida.secreto", "con espacio.secreto"])
def test_la_clave_tiene_que_ser_de_agente(clave) -> None:
    with pytest.raises(ConfiguracionInvalida, match="--nuevo-agente"):
        validar_clave_de_ingesta(clave, COMPARTIDA)


def test_el_usuario_usm_tiene_tope_de_32(archivos) -> None:
    with pytest.raises(ConfiguracionInvalida, match="32"):
        validar_configuracion(_cfg(archivos, snmp_usm_user="u" * 33))


@pytest.mark.parametrize("auth", ["MD5", "SHA", "SHA-1", "SHA1", "HMAC-MD5"])
def test_ni_md5_ni_sha1(archivos, auth) -> None:
    with pytest.raises(ConfiguracionInvalida, match="SNMP_USM_AUTH_PROTOCOL"):
        validar_configuracion(_cfg(archivos, snmp_usm_auth_protocol=auth))


@pytest.mark.parametrize("priv", ["DES", "3DES", "AES-192", "AES-256", "AES"])
def test_ni_des_ni_aes_no_estandar(archivos, priv) -> None:
    with pytest.raises(ConfiguracionInvalida, match="SNMP_USM_PRIV_PROTOCOL"):
        validar_configuracion(_cfg(archivos, snmp_usm_priv_protocol=priv))


@pytest.mark.parametrize("auth", ["sha-224", "SHA-384", "sha-512"])
def test_los_sha2_se_aceptan_sin_importar_mayusculas(archivos, auth) -> None:
    assert validar_configuracion(_cfg(archivos, snmp_usm_auth_protocol=auth)).credenciales.auth_protocolo == auth.upper()


def test_una_frase_corta_o_un_archivo_que_no_existe_no_arrancan(archivos) -> None:
    (archivos / "corta").write_text("1234567\n", encoding="utf-8")
    with pytest.raises(ConfiguracionInvalida, match="8 caracteres"):
        validar_configuracion(_cfg(archivos, snmp_usm_priv_key_file=str(archivos / "corta")))
    with pytest.raises(ConfiguracionInvalida, match="no existe"):
        validar_configuracion(_cfg(archivos, snmp_usm_auth_key_file=str(archivos / "no-esta")))


def test_el_lote_no_puede_pasar_el_tope_del_gateway(archivos) -> None:
    with pytest.raises(ConfiguracionInvalida, match="INGEST_MAX_BATCH"):
        validar_configuracion(_cfg(archivos, snmp_lote_max=5_000))
    with pytest.raises(ConfiguracionInvalida, match="positivo"):
        validar_configuracion(_cfg(archivos, snmp_poll_interval_sec=0))


@pytest.mark.parametrize("url", ["http://gw:puerto", "gw:8000", "ftp://gw", "http://", ""])
def test_una_url_del_gateway_invalida_no_arranca(archivos, url) -> None:
    with pytest.raises(ConfiguracionInvalida, match="INGEST_GATEWAY_URL"):
        validar_configuracion(_cfg(archivos, ingest_gateway_url=url))


def test_un_inventario_roto_no_arranca(archivos) -> None:
    (archivos / "roto.toml").write_text("[[equipo]]\nnombre = 'x'\n", encoding="utf-8")
    with pytest.raises(ConfiguracionInvalida, match="inventario"):
        validar_configuracion(_cfg(archivos, snmp_inventory_file=str(archivos / "roto.toml")))


# Inventario
def test_el_inventario_normaliza_la_ip_y_el_engine_id() -> None:
    inv = inventario.leer(
        '[[equipo]]\nnombre = "r1"\ndireccion = "2001:DB8:0:0::1"\nengine_id = "80000009ABCDEF"\n'
    )
    assert inv.equipos[0].direccion == "2001:db8::1"
    assert inv.equipos[0].engine_id == "80000009abcdef"
    assert inv.por_direccion("2001:db8::0:1") is inv.equipos[0]
    assert inv.por_direccion("10.0.0.1") is None and inv.por_direccion("basura") is None


@pytest.mark.parametrize(
    "texto,motivo",
    [
        ("", "ningún"),
        ("no es = toml = valido", "TOML"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\n'
         '[[equipo]]\nnombre = "b"\ndireccion = "10.0.0.1"\n', "repetido"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\n'
         '[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.2"\n', "repetido"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "sw-01.corp"\n', "no es una IP"),
        ('[[equipo]]\nnombre = "con espacio"\ndireccion = "10.0.0.1"\n', "nombre inválido"),
        ('[[equipo]]\nnombre = "host:a"\ndireccion = "10.0.0.1"\n', "nombre inválido"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\nengine_id = "zz"\n', "engine_id"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\nengineid = "8000000901"\n',
         "desconocidas"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\npuerto = 70000\n', "puerto"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\n[[otra]]\nx = 1\n', "secciones"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\n'
         '[[alarma]]\noid = "1.3.6.1.6.3.1.1.5.3"\nnombre = "X::y"\n', "ya está en el catálogo"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\n'
         '[[alarma]]\noid = "1.3.6.x"\nnombre = "X::y"\n', "OID inválido"),
        ('[[equipo]]\nnombre = "a"\ndireccion = "10.0.0.1"\n'
         '[[alarma]]\noid = "1.3.6.1.4.1.9.9"\nnombre = "X::y"\noutcome = "bien"\n', "outcome"),
    ],
)
def test_lo_mal_formado_se_rechaza_en_vez_de_ignorarse(texto, motivo) -> None:
    with pytest.raises(InventarioInvalido, match=motivo):
        inventario.leer(texto)


def test_el_inventario_de_ejemplo_del_repo_se_puede_leer() -> None:
    inv = inventario.cargar(str(RAIZ / "deploy" / "snmp" / "inventario.example.toml"))
    assert len(inv.equipos) == 2 and not inv.alarmas


# Despliegue
def test_env_example_trae_las_credenciales_snmp_sin_valor() -> None:
    texto = (RAIZ / ".env.example").read_text(encoding="utf-8")
    for clave in ("SNMP_INGEST_KEY", "SNMP_USM_USER", "SNMP_USM_AUTH_KEY_FILE",
                  "SNMP_USM_PRIV_KEY_FILE"):
        assert f"\n{clave}=\n" in texto, f"{clave} tiene que venir vacía"
    assert "\nSNMP_TRAP_PORT=162\n" in texto


def test_el_compose_publica_162_y_no_le_da_la_clave_del_cargador() -> None:
    texto = (RAIZ / "docker-compose.yml").read_text(encoding="utf-8")
    bloque = texto.split("\n  snmp-collector:\n", 1)[1].split("\n  # -----", 1)[0]
    assert 'profiles: ["snmp"]' in bloque, "opcional: no entra al `up` por defecto"
    assert '"${SNMP_TRAP_PORT:-162}:1162/udp"' in bloque
    assert 'INGEST_API_KEY: ""' in bloque
    assert "./secrets/snmp:/run/secrets/snmp:ro" in bloque
    assert "SNMP_USM_AUTH_KEY_FILE: /run/secrets/snmp/auth_key" in bloque


def test_los_requirements_declaran_cryptography_aunque_pysnmp_no_lo_haga() -> None:
    req = (RAIZ / "services" / "snmp_collector" / "requirements.txt").read_text(encoding="utf-8")
    assert re.search(r"^pysnmp==\d+\.\d+\.\d+$", req, re.MULTILINE), "fijada"
    assert re.search(r"^cryptography>=", req, re.MULTILINE), "sin ella authPriv falla al ejecutar"
    assert re.search(r"^httpx>=", req, re.MULTILINE)


def test_el_inventario_real_no_se_versiona() -> None:
    assert "deploy/snmp/inventario.toml" in (RAIZ / ".gitignore").read_text(encoding="utf-8")
