"""Claves de la ingesta y cabecera `X-Ingest-Key`, sin depender de FastAPI.

Lo usan el gateway, que verifica (`services.ingest_gateway.auth`), y los emisores que sólo
necesitan mandar la cabecera. Hay dos clases de clave:

- de agente (`INGEST_AGENT_KEYS`), presentada como `agente.secreto`: lo enviado queda
  atribuido a ese agente, que no puede declarar `dataset`, `label` ni `attack`;
- compartida (`INGEST_API_KEY`): la del cargador de datasets y la demo, que sí declaran
  etiquetas. No hay que repartirla a los agentes.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass
from typing import Literal

from services.common.config import settings

#: Cabecera que llevan los agentes.
INGEST_HEADER = "X-Ingest-Key"

_COMO_GENERARLA = (
    'python -c "import secrets; print(secrets.token_urlsafe(32))"'
    "   # y pegalo en .env como INGEST_API_KEY="
)

Rol = Literal["agente", "cargador"]

#: Identidad del emisor que corresponde a la clave compartida.
AGENTE_COMPARTIDO = "compartida"

#: Id de agente: sin «:» ni «,», que separan la configuración. El secreto no lleva «.», así
#: que `agente.secreto` se parte por el último punto.
AGENTE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


@dataclass(frozen=True)
class Emisor:
    """Quién presentó la clave: el agente al que se le atribuye el evento y su rol."""

    agente: str
    rol: Rol

    @property
    def puede_declarar_procedencia(self) -> bool:
        """`dataset`, `label` y `attack` sólo los declara el cargador de datasets."""
        return self.rol == "cargador"


def huella_de_secreto(secreto: str) -> str:
    """Lo que se guarda en `INGEST_AGENT_KEYS`: nunca el secreto, sólo su SHA-256."""
    return hashlib.sha256(secreto.encode("utf-8")).hexdigest()


def claves_de_agentes(config: str | None = None) -> dict[str, str]:
    """`{agente: sha256(secreto)}` desde `INGEST_AGENT_KEYS` (`agente:hash,agente:hash`).

    Una entrada mal formada aborta: descartarla en silencio dejaría a un agente sin poder
    enviar.
    """
    texto = settings.ingest_agent_keys if config is None else config
    claves: dict[str, str] = {}
    for entrada in (e.strip() for e in texto.split(",")):
        if not entrada:
            continue
        agente, sep, huella = entrada.partition(":")
        agente, huella = agente.strip(), huella.strip().lower()
        if not sep or not AGENTE_RE.match(agente) or not re.fullmatch(r"[0-9a-f]{64}", huella):
            raise ValueError(
                f"INGEST_AGENT_KEYS mal formada en {entrada[:40]!r}: se espera "
                "`agente:<sha256 hex>` (generala con "
                "`python -m services.common.ingest_auth --nuevo-agente <id>`)"
            )
        if agente == AGENTE_COMPARTIDO:
            raise ValueError(f"`{AGENTE_COMPARTIDO}` está reservado para la clave compartida")
        claves[agente] = huella
    return claves


def assert_ingest_key_configured(key: str | None = None, agentes: str | None = None) -> None:
    """Aborta el arranque si no hay ninguna clave de ingesta, compartida o de agente."""
    compartida = settings.ingest_api_key if key is None else key
    de_agentes = claves_de_agentes(agentes)  # también valida el formato
    if not compartida.strip() and not de_agentes:
        raise RuntimeError(
            "INGEST_API_KEY no está definida (ni INGEST_AGENT_KEYS): el gateway "
            "aceptaría telemetría de cualquiera que alcance el puerto, y con eso se "
            "fabrican alertas y se contamina el grafo.\nGeneralá con:\n  " + _COMO_GENERARLA
        )


def ingest_key_valid(presented: str | None, expected: str | None = None) -> bool:
    """Compara la clave presentada con la compartida, en tiempo constante."""
    esperada = settings.ingest_api_key if expected is None else expected
    if not presented or not esperada:
        return False
    return hmac.compare_digest(presented.encode("utf-8"), esperada.encode("utf-8"))


def identificar_emisor(
    presentada: str | None,
    *,
    compartida: str | None = None,
    agentes: dict[str, str] | None = None,
) -> Emisor | None:
    """Quién manda: la clave compartida (cargador), una de agente, o nadie (`None`)."""
    if not presentada:
        return None
    if ingest_key_valid(presentada, compartida):
        return Emisor(AGENTE_COMPARTIDO, "cargador")
    agente, punto, secreto = presentada.rpartition(".")
    if not punto or not agente or not secreto:
        return None
    esperada = (claves_de_agentes() if agentes is None else agentes).get(agente)
    if esperada is None:
        # mismo costo que una comparación real, para no delatar qué agentes existen
        hmac.compare_digest(huella_de_secreto(secreto), "0" * 64)
        return None
    if hmac.compare_digest(huella_de_secreto(secreto), esperada):
        return Emisor(agente, "agente")
    return None


def nueva_clave_de_agente(agente: str) -> tuple[str, str]:
    """`(clave para el agente, entrada para INGEST_AGENT_KEYS)` de un agente nuevo."""
    if not AGENTE_RE.match(agente) or agente == AGENTE_COMPARTIDO:
        raise ValueError(f"id de agente inválido: {agente!r}")
    secreto = secrets.token_urlsafe(32)
    return f"{agente}.{secreto}", f"{agente}:{huella_de_secreto(secreto)}"


def ingest_headers(key: str | None = None) -> dict[str, str]:
    """Cabeceras que debe mandar un cliente de la ingesta."""
    return {INGEST_HEADER: settings.ingest_api_key if key is None else key}


if __name__ == "__main__":  # pragma: no cover - CLI
    import argparse

    parser = argparse.ArgumentParser(description="Claves de ingesta por agente")
    parser.add_argument("--nuevo-agente", required=True, metavar="ID")
    args = parser.parse_args()
    clave, entrada = nueva_clave_de_agente(args.nuevo_agente)
    print("Clave para el agente (va en su INGEST_API_KEY; se muestra UNA vez):")
    print(f"  {clave}")
    print("Entrada para INGEST_AGENT_KEYS del gateway (sólo la huella, no el secreto):")
    print(f"  {entrada}")
