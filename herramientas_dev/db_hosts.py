"""Redirección de las bases a localhost para las herramientas que corren en el host.

**Sólo desarrollo**: ninguna imagen copia esta carpeta y `services/` no la importa. El `.env`
apunta a los hostnames de la red de Docker (`neo4j`, `postgres`, `clickhouse`), que desde el
host no resuelven.

La redirección ocurre **sólo si** el host configurado no acepta conexiones **y** el loopback
sí. El destino se valida como loopback: no puede apuntar una base a un host arbitrario.

Se sondea abriendo el socket y no con `getaddrinfo`, porque hay resolutores corporativos que
devuelven una IP cualquiera para nombres cortos como `postgres`.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT_DIR = Path(__file__).resolve().parents[1]
ENV_FILE = ROOT_DIR / ".env"

#: (variable, default, puerto publicado en 127.0.0.1 por `docker-compose.yml`, si es una URI).
_ENDPOINTS: tuple[tuple[str, str, int, bool], ...] = (
    ("NEO4J_URI", "bolt://neo4j:7687", 7687, True),
    ("POSTGRES_HOST", "postgres", 5432, False),
    ("CLICKHOUSE_HOST", "clickhouse", 8123, False),
    ("REDIS_HOST", "redis", 6379, False),
)

#: Destino alternativo, siempre de loopback. Vacío, `none`, `no` o `0` desactivan todo.
ENV_OVERRIDE = "SIEM_DEMO_DB_HOST"

_TIMEOUT = 0.75


@dataclass(frozen=True)
class Endpoint:
    var: str
    antes: str
    despues: str
    redirigido: bool
    #: Se pudo abrir un socket contra el destino final.
    alcanzable: bool

    def __str__(self) -> str:
        flecha = f"{self.antes} -> {self.despues}" if self.redirigido else self.antes
        estado = "ok" if self.alcanzable else "NO RESPONDE"
        return f"{self.var:16} {flecha}  [{estado}]"


_cache: dict[str, Endpoint] | None = None


def _alcanzable(host: str, port: int) -> bool:
    try:
        with socket.create_connection((host, port), timeout=_TIMEOUT):
            return True
    except OSError:
        return False


def _host_de(valor: str, es_uri: bool) -> str:
    return urlsplit(valor).hostname or valor if es_uri else valor


def reescribir_uri(uri: str, destino: str) -> str:
    """Cambia el host de una URI conservando esquema, credenciales y puerto.

    Se parsea porque un `str.replace` rompería `bolt://neo4j:neo4j@neo4j:7687`: el usuario
    se llama igual que el host.
    """
    partes = urlsplit(uri)
    userinfo = ""
    if partes.username:
        userinfo = partes.username
        if partes.password:
            userinfo += f":{partes.password}"
        userinfo += "@"
    puerto = f":{partes.port}" if partes.port else ""
    return urlunsplit(
        (partes.scheme, f"{userinfo}{destino}{puerto}", partes.path, partes.query, partes.fragment)
    )


def _valor_configurado(var: str, default: str) -> str:
    """Valor efectivo de `var` sin importar `services.common.config`.

    Misma precedencia que pydantic-settings: entorno > `.env` > default. Se reimplementa
    porque importar `config` construye `settings` y congela los hostnames.
    """
    if (desde_entorno := os.environ.get(var)) is not None:
        return desde_entorno
    try:
        for linea in ENV_FILE.read_text(encoding="utf-8").splitlines():
            linea = linea.strip()
            if not linea or linea.startswith("#") or "=" not in linea:
                continue
            clave, _, valor = linea.partition("=")
            if clave.strip() == var:
                return valor.strip().strip("\"'")
    except OSError:
        pass
    return default


def redirigir_bases_a_localhost(destino: str = "127.0.0.1") -> dict[str, Endpoint]:
    """Apunta a `destino` las bases que sólo responden por el puerto publicado.

    Devuelve el estado de cada endpoint, también los que no se tocaron. El resultado se
    cachea.
    """
    global _cache
    if _cache is not None:
        return _cache

    # Va ANTES del guardia de abajo: si está desactivado, el orden de imports no importa.
    override = os.environ.get(ENV_OVERRIDE)
    if override is not None and override.strip().lower() in ("", "none", "no", "0"):
        _cache = {}
        return _cache

    # Con `settings` ya construido, escribir os.environ no tendría efecto: se falla con el
    # motivo en vez de dejar un ServiceUnavailable para después.
    if "services.common.config" in sys.modules:
        raise RuntimeError(
            "redirigir_bases_a_localhost() se llamó DESPUÉS de importar "
            "services.common.config: el singleton `settings` ya congeló los "
            "hostnames del .env y la redirección no tendría efecto. Movela "
            "arriba del primer import del proyecto (ver el bloque de "
            "comentarios en demo/demo_defensa.py)."
        )

    if override is not None:
        destino = override.strip()

    try:
        if not ipaddress.ip_address(socket.gethostbyname(destino)).is_loopback:
            raise ValueError(destino)
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"{ENV_OVERRIDE}={destino!r} no es una dirección de loopback; "
            "este atajo es sólo para bases publicadas en la máquina local."
        ) from exc

    resultado: dict[str, Endpoint] = {}
    for var, default, puerto, es_uri in _ENDPOINTS:
        actual = _valor_configurado(var, default)
        host_actual = _host_de(actual, es_uri)

        if _alcanzable(host_actual, puerto):
            resultado[var] = Endpoint(var, actual, actual, False, True)
            continue

        if not _alcanzable(destino, puerto):
            # No responde ninguno de los dos: la base está caída y se informa así.
            resultado[var] = Endpoint(var, actual, actual, False, False)
            continue

        nuevo = reescribir_uri(actual, destino) if es_uri else destino
        os.environ[var] = nuevo
        resultado[var] = Endpoint(var, actual, nuevo, True, True)

    _cache = resultado
    return resultado


def resumen(estado: dict[str, Endpoint]) -> list[str]:
    """Líneas para el preflight: sólo lo que cambió o lo que no responde."""
    lineas: list[str] = []
    redirigidas = [e.var for e in estado.values() if e.redirigido]
    caidas = [e.var for e in estado.values() if not e.alcanzable]
    if redirigidas:
        lineas.append(
            f"bases    {', '.join(redirigidas)} -> localhost "
            "(los hostnames de Docker no resuelven desde el host; es lo normal)"
        )
    if caidas:
        lineas.append(f"bases    sin respuesta: {', '.join(caidas)}")
    return lineas


if __name__ == "__main__":  # pragma: no cover
    for endpoint in redirigir_bases_a_localhost().values():
        print(endpoint)
