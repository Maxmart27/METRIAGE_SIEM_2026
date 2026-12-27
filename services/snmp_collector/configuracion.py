"""Configuración del colector: credenciales USM, clave de ingesta e inventario.

Todo lo que protege algo viene vacío en el repositorio, y sin ello el colector no arranca:

- `SNMP_INGEST_KEY`: su clave de agente. Nunca la `INGEST_API_KEY` compartida, que puede
  declarar etiquetas y no lo identificaría en la evidencia;
- `SNMP_USM_USER` y las dos frases USM, que se leen de archivos montados: en variables de
  entorno se verían con `docker inspect`.

Sólo admite SNMPv3 authPriv con HMAC-SHA-2 (RFC 7860) y AES-128 (RFC 3826). AES-192/256 quedan
afuera porque no son estándar y los fabricantes los implementan distinto.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from services.common.config import Settings, settings
from services.common.ingest_auth import AGENTE_COMPARTIDO, AGENTE_RE
from services.snmp_collector.inventario import Inventario, InventarioInvalido, cargar

#: Nombre en la configuración → constante de `pysnmp.entity.config`. Este módulo no importa pysnmp.
PROTOCOLOS_AUTH: dict[str, str] = {
    "SHA-224": "USM_AUTH_HMAC128_SHA224",
    "SHA-256": "USM_AUTH_HMAC192_SHA256",
    "SHA-384": "USM_AUTH_HMAC256_SHA384",
    "SHA-512": "USM_AUTH_HMAC384_SHA512",
}
PROTOCOLOS_PRIV: dict[str, str] = {"AES-128": "USM_PRIV_CFB128_AES"}

#: Largo mínimo de una frase USM (RFC 3414 §11.2).
MIN_FRASE = 8
#: `usmUserName` es un `SnmpAdminString (SIZE(1..32))` (RFC 3414 §5).
MAX_USUARIO = 32

_COMO_GENERAR_LA_CLAVE = (
    "python -m services.common.ingest_auth --nuevo-agente snmp-collector"
    "   # la clave va en SNMP_INGEST_KEY; la huella, en INGEST_AGENT_KEYS del gateway"
)


class ConfiguracionInvalida(RuntimeError):
    """El colector está mal configurado: no arranca."""


@dataclass(frozen=True)
class CredencialesUsm:
    """El usuario USM global. Las frases no salen en el `repr`."""

    usuario: str
    auth_protocolo: str
    priv_protocolo: str
    auth_frase: str = field(repr=False)
    priv_frase: str = field(repr=False)


@dataclass(frozen=True)
class ConfiguracionSnmp:
    credenciales: CredencialesUsm
    #: Lo que viaja en `X-Ingest-Key`: `snmp-collector.<secreto>`.
    clave_de_ingesta: str = field(repr=False)
    #: El id de agente con que queda atribuido en la evidencia.
    agente: str
    inventario: Inventario
    url_del_gateway: str
    puerto_de_traps: int
    intervalo_s: int
    buffer_max: int
    traps_por_seg: float
    rafaga: int
    lote_max: int


def leer_frase(ruta: str, variable: str) -> str:
    """La frase del archivo `ruta`, sin el fin de línea."""
    if not ruta:
        raise ConfiguracionInvalida(
            f"{variable} no está definida: el colector no autentica SNMPv3 sin su frase"
        )
    archivo = Path(ruta)
    if not archivo.is_file():
        raise ConfiguracionInvalida(f"{variable}: {ruta} no existe o no es un archivo")
    frase = archivo.read_text(encoding="utf-8").rstrip("\r\n")
    if len(frase) < MIN_FRASE:
        raise ConfiguracionInvalida(
            f"{variable}: la frase tiene menos de {MIN_FRASE} caracteres (RFC 3414 §11.2)"
        )
    return frase


def validar_clave_de_ingesta(clave: str, compartida: str) -> str:
    """El id de agente de `clave`; `ConfiguracionInvalida` si no es una clave de agente."""
    if not clave:
        raise ConfiguracionInvalida(
            "SNMP_INGEST_KEY no está definida: el colector entra al gateway con su propia "
            "clave de agente. Generala con:\n  " + _COMO_GENERAR_LA_CLAVE
        )
    if compartida and clave == compartida:
        raise ConfiguracionInvalida(
            "SNMP_INGEST_KEY es la INGEST_API_KEY compartida: ésa es la del cargador de "
            "datasets (declara etiquetas). El colector necesita una clave de agente propia:\n  "
            + _COMO_GENERAR_LA_CLAVE
        )
    agente, punto, secreto = clave.rpartition(".")
    if not punto or not secreto or not AGENTE_RE.match(agente) or agente == AGENTE_COMPARTIDO:
        raise ConfiguracionInvalida(
            "SNMP_INGEST_KEY no tiene la forma `agente.secreto` de una clave de agente:\n  "
            + _COMO_GENERAR_LA_CLAVE
        )
    return agente


def validar_url_del_gateway(url: str) -> str:
    """`url` sin la barra final; `ConfiguracionInvalida` si no es `http(s)://host[:puerto]`."""
    try:
        partes = urlsplit(url)
        valida = partes.scheme in ("http", "https") and bool(partes.hostname)
        _ = partes.port  # un puerto que no es un número lanza ValueError
    except ValueError:
        valida = False
    if not valida:
        raise ConfiguracionInvalida(
            f"INGEST_GATEWAY_URL={url!r} no es una URL http(s) válida del gateway"
        )
    return url.rstrip("/")


def validar_configuracion(cfg: Settings | None = None) -> ConfiguracionSnmp:
    """La configuración validada; `ConfiguracionInvalida` si falta o sobra algo."""
    cfg = cfg or settings
    agente = validar_clave_de_ingesta(cfg.snmp_ingest_key.strip(), cfg.ingest_api_key.strip())

    usuario = cfg.snmp_usm_user.strip()
    if not usuario:
        raise ConfiguracionInvalida("SNMP_USM_USER no está definido")
    if len(usuario) > MAX_USUARIO:
        raise ConfiguracionInvalida(f"SNMP_USM_USER pasa de {MAX_USUARIO} caracteres")
    auth = cfg.snmp_usm_auth_protocol.strip().upper()
    if auth not in PROTOCOLOS_AUTH:
        raise ConfiguracionInvalida(
            f"SNMP_USM_AUTH_PROTOCOL={cfg.snmp_usm_auth_protocol!r}: se admite "
            f"{sorted(PROTOCOLOS_AUTH)} (HMAC-SHA-2, RFC 7860); MD5 y SHA-1 no"
        )
    priv = cfg.snmp_usm_priv_protocol.strip().upper()
    if priv not in PROTOCOLOS_PRIV:
        raise ConfiguracionInvalida(
            f"SNMP_USM_PRIV_PROTOCOL={cfg.snmp_usm_priv_protocol!r}: se admite "
            f"{sorted(PROTOCOLOS_PRIV)} (RFC 3826); DES y AES-192/256 no"
        )
    credenciales = CredencialesUsm(
        usuario=usuario,
        auth_protocolo=auth,
        priv_protocolo=priv,
        auth_frase=leer_frase(cfg.snmp_usm_auth_key_file, "SNMP_USM_AUTH_KEY_FILE"),
        priv_frase=leer_frase(cfg.snmp_usm_priv_key_file, "SNMP_USM_PRIV_KEY_FILE"),
    )

    try:
        inventario = cargar(cfg.snmp_inventory_file)
    except InventarioInvalido as exc:
        raise ConfiguracionInvalida(f"inventario: {exc}") from None

    if not 1 <= cfg.snmp_lote_max <= cfg.ingest_max_batch:
        raise ConfiguracionInvalida(
            f"SNMP_LOTE_MAX={cfg.snmp_lote_max} tiene que estar entre 1 e "
            f"INGEST_MAX_BATCH={cfg.ingest_max_batch} (el gateway rechaza lotes más grandes)"
        )
    for nombre, valor in (
        ("SNMP_POLL_INTERVAL_SEC", cfg.snmp_poll_interval_sec),
        ("SNMP_BUFFER_MAX", cfg.snmp_buffer_max),
        ("SNMP_RAFAGA", cfg.snmp_rafaga),
        ("SNMP_TRAPS_POR_SEG", cfg.snmp_traps_por_seg),
    ):
        if valor <= 0:
            raise ConfiguracionInvalida(f"{nombre} tiene que ser positivo")

    return ConfiguracionSnmp(
        credenciales=credenciales,
        clave_de_ingesta=cfg.snmp_ingest_key.strip(),
        agente=agente,
        inventario=inventario,
        url_del_gateway=validar_url_del_gateway(cfg.ingest_gateway_url),
        puerto_de_traps=cfg.snmp_trap_listen_port,
        intervalo_s=cfg.snmp_poll_interval_sec,
        buffer_max=cfg.snmp_buffer_max,
        traps_por_seg=cfg.snmp_traps_por_seg,
        rafaga=cfg.snmp_rafaga,
        lote_max=cfg.snmp_lote_max,
    )
