"""Loader de AIT-LDS v2 (Landauer et al., 2022): los cuatro pilares con las mismas identidades.

`AIT Log Data Set V2.0`, AIT Austrian Institute of Technology. Logs: Zenodo 5789064
(CC BY-NC-SA 4.0). Netflows de Tstat con etiqueta por flujo: Zenodo 13168643 (CC BY 4.0). Se
cita a Landauer et al. (IEEE TDSC 2022; IEEE Trans. Reliability 2021) y a Tstat (Trevisan et
al., IEEE Commun. Mag. 55(3), 2017), que lo pide el README del registro de netflows.

Cada *testbed* es una organización simulada de ~22 equipos durante cuatro días, con una cadena
de ataque de varios pasos. El corpus se evaluó y no se adoptó: el modelo entregado se entrenó
sin él (`docs/design-decisions.md`, «Alternativas evaluadas y no incorporadas»).

| `--source` | qué lee | pilar | arista | origen → destino |
|---|---|---|---|---|
| `auth`  | `auth.log*` (sshd, su, sudo, CRON) | identity | `AUTENTICO_EN` | `usuario` → `host` |
| `vpn`   | `openvpn.log*` (`VERIFY OK: depth=0`) | identity | `AUTENTICO_EN` | `usuario` → `host:vpn` |
| `audit` | `audit/audit.log*` | host | `EJECUTO` | `host` → `proceso` |
| `flows` | netflows `tcp_complete`, `tcp_nocomplete`, `udp_complete` | network | `CONECTO` | `host`/`ip` → `host`/`ip` |
| `http`  | `apache2/*access*.log*` | appdb | `PIDIO` | `host`/`ip` → `url:<fqdn><path>` |
| `dns`   | `dnsmasq.log*` del firewall (sólo `query[...]`) | appdb | `PIDIO` | `host`/`ip` → `url:dns/<dominio>` |

Los archivos salen de `processing/config/servers.yaml` (tipo de log por host) cruzado con el
`index` (`<tipo>-<host>`) de `rules/*.yaml`. **Una fuente sin regla no se carga**: una línea que
ninguna regla mira no es benigna, es una línea que nadie revisó. `--mode mapping` las lista.

## Decisiones

**Identidad por inventario** (`servers.yaml`):

1. **Host** = clave de `servers.yaml`. Resuelven a ella el hostname de syslog, todas las IPs
   del host y el loopback dentro de su propio log.
2. **Usuario.** Las cuentas de la organización van sin calificar (`usuario:…:jhall`); las
   locales, con el host (`usuario:…:www-data@intranet_server`). Sin eso, `root` sería un único
   nodo colgado de todos los hosts.
3. **IP sin inventario en una red propia** (las /16 de los grupos `intranet` y `dmz`) → un
   centinela por red, `ip:…:sin-inventario/10.143.0.0-16`. `host_discover_local` barre 32.766
   direcciones en 20 minutos: sin el centinela, una ventana llega a 9.033 nodos.
4. **IP externa** → `ip:…:<ip>`.
5. **Pedido HTTP respondido 4xx** → un centinela por servidor, `url:…:<fqdn>/<4xx>`: un path
   inexistente no es una entidad acotada, y el `dirb` crearía 7.600 nodos en una ventana.
6. **Dominio registrado** = las dos últimas etiquetas (`kennedy-mendoza.info`). No distingue
   sufijos públicos de dos niveles (`co.uk`); `--mode mapping` lista los casos dudosos.
   `tldextract` no sirve: baja su lista de internet.

**`su` y `sudo` toman como sujeto a quien los invoca**; la cuenta destino va en `Event.user`.

**Las etiquetas se copian, no se interpretan.** Logs: una línea está etiquetada si figura en
`labels/<host>/<ruta>` (JSON por línea, `line` contado desde 1), y `Event.attack` es la familia:
sus etiquetas sin las de fase (`foothold`, `escalate`, `attacker`, `attacker_http`). Netflows:
`label = 1` si la columna `label` está entre las maliciosas de `label_info.txt`, y `attack` es
esa etiqueta. Los huecos de etiquetado se informan, no se corrigen. **La etiqueta nunca entra
al `raw_message`**: llegaría a la plantilla de Drain3 y de ahí al modelo.

**El período sale de los datos.** `dataset.yaml` da `[start, end)`; el baseline es `[start,
00:00 del día anterior al primer paso de attacks.log)`, **sólo con eventos sin etiqueta**: la
exfiltración por DNS arranca antes, y en el backbone quedaría legítima para siempre. La carga es
el resto. Con menos de un día de baseline, `seed` y `mapping` avisan que el testbed no cumple.

**El tiempo se rebasea** con un desplazamiento constante. Las seis fuentes de un testbed
llevan el mismo `--rebase-end` porque forman ventanas conjuntas (ADR-23); por eso `load` lo exige.

**`fox` exige `--abrir-test`**: es el tramo de prueba y se lee una sola vez (ADR-22).

**Asimetría con el servicio.** Los centinelas de las reglas 3 y 5 sólo existen en este loader:
el worker no los aplica a la telemetría viva.

## Modos

- `seed`: siembra `[:VALIDADO]` con los pares sin etiqueta del baseline.
- `load`: carga el tramo por el pipeline de los workers (sin aristas de actividad en Neo4j
  salvo `--graph-activity`, ADR-19).
- `report`: ventanas con novedad estructural.
- `reset`: borra del grafo los nodos del namespace.
- `mapping`: verifica el mapeo sin escribir nada: pasos de `attacks.log` por fuente, conteos
  traducidos y descartados, huecos, nodos por ventana, positivos y familias de P4.

Ejemplos:

    python -m entrenamiento.datos.loaders.ait --testbed russellmitchell --mode mapping
    python -m entrenamiento.datos.loaders.ait --testbed russellmitchell --mode seed --reset-namespace
    python -m entrenamiento.datos.loaders.ait --testbed russellmitchell --mode load \\
        --rebase-end 2026-10-08T00:00:00+00:00
    python -m entrenamiento.datos.loaders.ait --testbed russellmitchell --mode report

Todo se lee del zip en streaming, sin extraer nada a disco.
"""

from __future__ import annotations

# La redirección va ANTES de importar `services.*`: `services.common.config` congela los
# hosts del .env, que desde el host no resuelven. Sólo bajo `__main__`, para no afectar a
# quien importa el módulo.
if __name__ == "__main__":  # pragma: no cover
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parents[3]))

    from herramientas_dev.db_hosts import redirigir_bases_a_localhost

    redirigir_bases_a_localhost()

    import contextlib as _contextlib

    with _contextlib.suppress(AttributeError, OSError, ValueError):
        _sys.stdout.reconfigure(encoding="utf-8")

import argparse  # noqa: E402  (ver el bloque de arriba)
import bisect  # noqa: E402
import csv  # noqa: E402
import fnmatch  # noqa: E402
import io  # noqa: E402
import ipaddress  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import statistics  # noqa: E402
import zipfile  # noqa: E402
from collections import Counter, defaultdict  # noqa: E402
from collections.abc import Iterator  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402
from pathlib import Path  # noqa: E402
from typing import Any, NamedTuple  # noqa: E402
from urllib.parse import urlsplit  # noqa: E402

import yaml  # noqa: E402  (PyYAML, ADR-21: declarado en entrenamiento/requirements.txt)
from services.common.graph import backbone_cypher, group_pairs_by_type, is_subject  # noqa: E402
from services.common.schemas import ENTITY_TYPES, Entity, Event  # noqa: E402

from entrenamiento.datos.loaders.lanl import reset_namespace  # noqa: E402

# --- Constantes del dataset ---
#: Directorio de los zips (fuera de git).
DEFAULT_RAW = Path("entrenamiento/datos/raw/ait-lds-v2")

#: Testbeds que exigen `--abrir-test`: fox es el tramo de prueba de split-v3.
TESTBEDS_RESERVADOS: frozenset[str] = frozenset({"fox"})

#: Etiquetas de **fase** de las reglas de AIT: nombran la etapa de la cadena, no el ataque.
#: Se sacan de `Event.attack` (si no queda nada, se dejan).
FASES: frozenset[str] = frozenset({"foothold", "escalate", "attacker", "attacker_http"})

#: Grupos de `servers.yaml` cuyas redes son de la organización (regla 3).
GRUPOS_DE_RED_PROPIA: tuple[str, ...] = ("intranet", "dmz")
PREFIJO_RED_PROPIA = 16
GRUPO_ATACANTE = "attacker"
GRUPO_INTERNET = "internet"

LOOPBACK: frozenset[str] = frozenset({"127.0.0.1", "::1"})

#: El path del centinela de 4xx. Con `<` y `>` no se confunde con un path real.
CENTINELA_4XX = "<4xx>"

#: Las tres salidas de Tstat que publica el registro de netflows.
NETFLOW_ARCHIVOS: tuple[str, ...] = ("tcp_complete.csv", "tcp_nocomplete.csv", "udp_complete.csv")

#: Ventana de las mediciones de `mapping` (la de evaluación del ADR-22).
VENTANA_S = 300

_MESES = {
    m: i
    for i, m in enumerate(
        ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"),
        start=1,
    )
}


# --- Las seis fuentes ---
@dataclass(frozen=True)
class Source:
    """Una fuente del testbed: su pilar, su tipo de log y los tipos de sus extremos."""

    name: str
    #: Pilar del ADR-11. Determina la clase de arista vía `relationship_type`.
    pillar: str
    #: Tipo de log en `servers.yaml` y en el `index` de las reglas; `None` = netflows.
    log_type: str | None
    #: Tipos de `Entity` posibles en cada extremo.
    src_types: frozenset[str]
    dst_types: frozenset[str]
    event_type: str


_SUJETO_DE_RED = frozenset({"host", "ip"})

SOURCES: dict[str, Source] = {
    "auth": Source("auth", "identity", "auth", frozenset({"usuario"}), frozenset({"host"}), "auth"),
    "vpn": Source("vpn", "identity", "openvpn", frozenset({"usuario"}), frozenset({"host"}), "auth"),
    "audit": Source("audit", "host", "audit", frozenset({"host"}), frozenset({"proceso"}), "process"),
    "flows": Source("flows", "network", None, _SUJETO_DE_RED, _SUJETO_DE_RED, "netflow"),
    "http": Source("http", "appdb", "apache_access", _SUJETO_DE_RED, frozenset({"url"}), "http"),
    "dns": Source("dns", "appdb", "dnsmasq", _SUJETO_DE_RED, frozenset({"url"}), "dns"),
}

for _s in SOURCES.values():
    if _s.pillar not in ("identity", "host", "network", "appdb"):  # pragma: no cover
        raise ValueError(f"pilar desconocido para --source {_s.name}: {_s.pillar!r}")
    for _t in _s.src_types | _s.dst_types:
        if _t not in ENTITY_TYPES:  # pragma: no cover
            raise ValueError(f"tipo de entidad desconocido en --source {_s.name}: {_t!r}")


def dataset_de(testbed: str, fuente: str) -> str:
    """Etiqueta de procedencia en `siem.events`: `ait-<testbed>-<fuente>`."""
    return f"ait-{testbed}-{fuente}"


def familia(etiquetas: tuple[str, ...] | None) -> str:
    """Las etiquetas de una línea sin las de fase, unidas con `+` (`dirb`, `webshell_cmd`)."""
    if not etiquetas:
        return ""
    propias = sorted(set(etiquetas) - FASES)
    return "+".join(propias or sorted(set(etiquetas)))


def es_de_fondo(attack: str) -> bool:
    """¿El evento es de la exfiltración por DNS, que corre de fondo todo el período?"""
    partes = attack.split("+")
    return attack == "data exfiltration" or any(p.startswith("dnsteal") for p in partes)


def dominio_registrado(nombre: str) -> str:
    """Las dos últimas etiquetas del nombre consultado (regla 6)."""
    partes = [p for p in nombre.strip().rstrip(".").lower().split(".") if p]
    return ".".join(partes[-2:]) if partes else ""


# --- Inventario: servers.yaml → identidades ---
@dataclass(frozen=True)
class Inventario:
    """Las reglas de identidad del módulo (docstring, «Identidad por inventario»)."""

    namespace: str
    grupos: dict[str, frozenset[str]]
    ip_a_host: dict[str, str]
    hostname_a_host: dict[str, str]
    cuentas_org: frozenset[str]
    redes_propias: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    fqdns: dict[str, tuple[str, ...]]
    logs: dict[str, tuple[tuple[str, str], ...]]

    @classmethod
    def desde_servers(cls, servers: dict[str, Any], namespace: str) -> Inventario:
        grupos: dict[str, frozenset[str]] = {}
        ip_a_host: dict[str, str] = {}
        hostname_a_host: dict[str, str] = {}
        cuentas: set[str] = set()
        redes: set[ipaddress.IPv4Network | ipaddress.IPv6Network] = set()
        fqdns: dict[str, tuple[str, ...]] = {}
        logs: dict[str, tuple[tuple[str, str], ...]] = {}
        for clave, datos in servers.items():
            datos = datos or {}
            grupos[clave] = frozenset(datos.get("groups") or [])
            hostname_a_host[clave] = clave
            if datos.get("hostname"):
                hostname_a_host[str(datos["hostname"])] = clave
            ips = list(datos.get("ipv4_addresses") or []) + list(datos.get("ipv6_addresses") or [])
            if datos.get("default_ipv4_address"):
                ips.append(datos["default_ipv4_address"])
            for ip in ips:
                ip = str(ip)
                if ip_a_host.get(ip, clave) != clave:
                    raise ValueError(f"la IP {ip} figura en dos hosts: {ip_a_host[ip]} y {clave}")
                ip_a_host[ip] = clave
            for campo in ("username", "openvpn_user"):
                if datos.get(campo):
                    cuentas.add(str(datos[campo]))
            if grupos[clave] & set(GRUPOS_DE_RED_PROPIA):
                for ip in datos.get("ipv4_addresses") or []:
                    redes.add(
                        ipaddress.ip_network(f"{ip}/{PREFIJO_RED_PROPIA}", strict=False)
                    )
            fqdns[clave] = tuple(str(f) for f in datos.get("fqdns") or [])
            logs[clave] = tuple(
                (str(entrada.get("path", "")), str(entrada.get("type", "")))
                for entrada in datos.get("logs") or []
            )
        return cls(
            namespace=namespace,
            grupos=grupos,
            ip_a_host=ip_a_host,
            hostname_a_host=hostname_a_host,
            cuentas_org=frozenset(cuentas),
            redes_propias=tuple(sorted(redes, key=str)),
            fqdns=fqdns,
            logs=logs,
        )

    def host(self, clave: str) -> Entity:
        return Entity(type="host", id=clave, namespace=self.namespace)

    def usuario(self, cuenta: str, host: str) -> Entity:
        """Cuenta de la organización sin calificar; cuenta local, con `@host`."""
        cuenta = cuenta.strip()
        ident = cuenta if cuenta in self.cuentas_org else f"{cuenta}@{host}"
        return Entity(type="usuario", id=ident, namespace=self.namespace)

    def centinela(self, red: ipaddress.IPv4Network | ipaddress.IPv6Network) -> str:
        return f"sin-inventario/{red.network_address}-{red.prefixlen}"

    def extremo_ip(self, ip: str, host_del_log: str | None = None) -> Entity:
        """Una dirección → host del inventario, centinela de red propia o `ip` externa."""
        ip = ip.strip()
        if host_del_log and ip in LOOPBACK:
            return self.host(host_del_log)
        if ip in self.ip_a_host:
            return self.host(self.ip_a_host[ip])
        try:
            direccion = ipaddress.ip_address(ip)
        except ValueError:
            return Entity(type="ip", id=ip, namespace=self.namespace)
        for red in self.redes_propias:
            if direccion.version == red.version and direccion in red:
                return Entity(type="ip", id=self.centinela(red), namespace=self.namespace)
        return Entity(type="ip", id=ip, namespace=self.namespace)

    def extremo_rol(self, rol: str, ip: str) -> Entity:
        """Extremo de un netflow: el `role_*` de Tstat si es un host del inventario."""
        rol = rol.strip()
        return self.host(rol) if rol in self.grupos else self.extremo_ip(ip)

    @property
    def atacantes(self) -> frozenset[str]:
        return frozenset(k for k, g in self.grupos.items() if GRUPO_ATACANTE in g)

    @property
    def de_la_organizacion(self) -> frozenset[str]:
        return frozenset(k for k, g in self.grupos.items() if GRUPO_INTERNET not in g)

    def ips_de(self, hosts: frozenset[str]) -> frozenset[str]:
        return frozenset(ip for ip, k in self.ip_a_host.items() if k in hosts)


# --- Período: dataset.yaml + attacks.log → baseline y carga ---
def _utc(valor: Any) -> datetime:
    """`'2022-01-21T00:00:00'` (o el `datetime` que da YAML sin comillas) → UTC."""
    dt = valor if isinstance(valor, datetime) else datetime.fromisoformat(str(valor))
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


@dataclass(frozen=True)
class Periodo:
    inicio: datetime
    fin: datetime
    #: Fin del baseline e inicio de la carga.
    corte: datetime
    #: `attacks.log`, en orden de archivo.
    pasos: tuple[tuple[datetime, str], ...]

    @property
    def cumple(self) -> bool:
        """Un baseline de menos de un día no alcanza."""
        return self.corte - self.inicio >= timedelta(days=1)

    def tramo(self, cual: str) -> tuple[datetime, datetime]:
        return {
            "baseline": (self.inicio, self.corte),
            "carga": (self.corte, self.fin),
            "periodo": (self.inicio, self.fin),
        }[cual]


def periodo_desde(meta: dict[str, Any], attacks_log: str) -> Periodo:
    """Baseline y carga, a partir de `dataset.yaml` y `attacks.log`."""
    inicio, fin = _utc(meta["start"]), _utc(meta["end"])
    pasos: list[tuple[datetime, str]] = []
    for linea in attacks_log.splitlines():
        linea = linea.strip()
        if not linea:
            continue
        ts, _, nombre = linea.rpartition(" ")
        pasos.append((_utc(ts), nombre))
    if not pasos:
        raise ValueError("attacks.log vacío: sin primer paso no hay regla de baseline")
    primero = min(t for t, _ in pasos)
    corte = datetime(primero.year, primero.month, primero.day, tzinfo=UTC) - timedelta(days=1)
    return Periodo(inicio=inicio, fin=fin, corte=min(max(corte, inicio), fin), pasos=tuple(pasos))


def _ts_syslog(mes: str, dia: str, hora: str, periodo: Periodo) -> datetime | None:
    """Syslog no trae año: se toma el de `dataset.yaml` (el de `start` o el de `end`)."""
    if mes not in _MESES:
        return None
    h, m, s = (int(x) for x in hora.split(":"))
    candidatos = []
    for anio in sorted({periodo.inicio.year, periodo.fin.year}):
        try:
            candidatos.append(datetime(anio, _MESES[mes], int(dia), h, m, s, tzinfo=UTC))
        except ValueError:
            continue
    if not candidatos:
        return None
    holgura = timedelta(days=1)
    for dt in candidatos:
        if periodo.inicio - holgura <= dt < periodo.fin + holgura:
            return dt
    return candidatos[0]


# --- Vocabulario de los netflows ---
@dataclass(frozen=True)
class Vocabulario:
    benignas: frozenset[str]
    maliciosas: frozenset[str]


def leer_label_info(texto: str) -> Vocabulario:
    """`label_info.txt` → las etiquetas benignas y maliciosas de Tstat (TCP y UDP)."""
    benignas: set[str] = set()
    maliciosas: set[str] = set()
    destino: set[str] | None = None
    for linea in texto.splitlines():
        linea = linea.strip()
        if not linea:
            continue
        if linea.endswith(":") and "labels in" in linea:
            destino = maliciosas if linea.lower().startswith("malicious") else benignas
            continue
        if destino is not None:
            destino.add(linea)
    if benignas & maliciosas:
        raise ValueError(f"etiquetas benignas y maliciosas a la vez: {sorted(benignas & maliciosas)}")
    return Vocabulario(frozenset(benignas), frozenset(maliciosas))


def nombre_de_columna(cabecera: str) -> str:
    """`#15#c_ip:1` → `c_ip` (la cabecera de Tstat numera las columnas)."""
    return cabecera.split(":")[0].lstrip("#").split("#")[-1].strip()


# --- El testbed: lectura desde el zip ---
@dataclass(frozen=True)
class Archivo:
    ruta: str
    #: Clave del host dueño del log ("" en netflows).
    host: str = ""
    #: FQDN del vhost (sólo http).
    fqdn: str = ""


class Registro(NamedTuple):
    """Una línea (o fila de netflow) cruda, con su etiqueta copiada."""

    archivo: str
    linea: int
    texto: str
    fila: list[str] | None
    columnas: dict[str, int] | None
    etiquetas: tuple[str, ...] | None
    host: str
    fqdn: str


class Descarte(NamedTuple):
    """Por qué una línea no produce evento."""

    motivo: str


@dataclass
class Stats:
    """Contadores de una pasada."""

    leidas: int = 0
    etiquetadas: int = 0
    emitidos: int = 0
    positivos: int = 0
    fuera_del_tramo: int = 0
    positivos_fuera_del_tramo: int = 0
    descartes: Counter = field(default_factory=Counter)
    etiquetadas_sin_traducir: Counter = field(default_factory=Counter)
    #: Etiquetas cuyo `line` no existe en el archivo de `gather/`.
    etiquetas_fuera_de_rango: int = 0
    #: Netflows con una etiqueta que `label_info.txt` no declara.
    etiquetas_desconocidas: Counter = field(default_factory=Counter)


def _orden_de_rotacion(ruta: str) -> tuple[str, int]:
    """`x.log.4` antes que `x.log.1` y que `x.log`: el más viejo primero."""
    m = re.search(r"\.(\d+)$", ruta)
    base = ruta[: m.start()] if m else ruta
    return base, -(int(m.group(1)) if m else 0)


def _fqdn_de_archivo(ruta: str) -> str:
    m = re.match(r"^(.+\..+)-access\.log", ruta.rsplit("/", 1)[-1])
    return m.group(1) if m else ""


class Testbed:
    """Un testbed de AIT abierto desde sus zips, sin extraer nada."""

    def __init__(
        self,
        nombre: str,
        zip_path: str | Path | None = None,
        netflows_path: str | Path | None = None,
        label_info_path: str | Path | None = None,
        *,
        namespace: str | None = None,
        permitir_reservado: bool = False,
    ) -> None:
        if nombre in TESTBEDS_RESERVADOS and not permitir_reservado:
            raise PermissionError(
                f"'{nombre}' es test-3: no se abre hasta su única lectura. "
                "Si es esa lectura, pasá --abrir-test."
            )
        self.nombre = nombre
        self.namespace = namespace or f"ait-{nombre}"
        self.zip_path = Path(zip_path) if zip_path else DEFAULT_RAW / f"{nombre}.zip"
        self.netflows_path = (
            Path(netflows_path) if netflows_path else DEFAULT_RAW / f"{nombre}_netflows.zip"
        )
        self.label_info_path = (
            Path(label_info_path) if label_info_path else self.netflows_path.parent / "label_info.txt"
        )
        self.zip = zipfile.ZipFile(self.zip_path)
        self.nombres = frozenset(self.zip.namelist())

        meta = yaml.safe_load(self.zip.read("dataset.yaml")) or {}
        if nombre not in str(meta.get("name", "")):
            raise ValueError(
                f"{self.zip_path} es el dataset {meta.get('name')!r}, no el testbed {nombre!r}"
            )
        ataques = sorted(n for n in self.nombres if fnmatch.fnmatch(n, "gather/*/logs/attacks.log"))
        if not ataques:
            raise ValueError(f"{self.zip_path} no trae gather/*/logs/attacks.log")
        self.periodo = periodo_desde(meta, self.zip.read(ataques[0]).decode("utf-8"))
        servers = yaml.safe_load(self.zip.read("processing/config/servers.yaml")) or {}
        self.inventario = Inventario.desde_servers(servers, self.namespace)
        self.cobertura = self._leer_cobertura()
        self._netflows: zipfile.ZipFile | None = None
        self._vocabulario: Vocabulario | None = None

    # --- reglas y archivos ---
    def _leer_cobertura(self) -> frozenset[str]:
        indices: set[str] = set()
        for ruta in sorted(n for n in self.nombres if fnmatch.fnmatch(n, "rules/*.yaml")):
            for regla in yaml.safe_load(self.zip.read(ruta)) or []:
                if isinstance(regla, dict):
                    indices.update(str(i) for i in regla.get("index") or [])
        return frozenset(indices)

    def cubierto(self, log_type: str, host: str) -> bool:
        """¿Alguna regla de etiquetado mira los logs `log_type` de `host`?"""
        nombres = {host} | {h for h, k in self.inventario.hostname_a_host.items() if k == host}
        return any(f"{log_type}-{n}" in self.cobertura for n in nombres)

    def _entradas(self, fuente: str) -> list[tuple[str, str]]:
        """`(host, glob)` de los logs de ese tipo en `servers.yaml`."""
        tipo = SOURCES[fuente].log_type
        return [
            (host, glob)
            for host, logs in self.inventario.logs.items()
            for glob, t in logs
            if t == tipo
        ]

    def archivos(self, fuente: str) -> list[Archivo]:
        if SOURCES[fuente].log_type is None:
            return [Archivo(ruta=m) for m in NETFLOW_ARCHIVOS]
        tipo = SOURCES[fuente].log_type
        salida: list[Archivo] = []
        for host, glob in self._entradas(fuente):
            if not self.cubierto(tipo, host):
                continue
            rutas = sorted(
                (n for n in self.nombres if fnmatch.fnmatch(n, f"gather/{host}/logs/{glob}")
                 and not n.endswith("/")),
                key=_orden_de_rotacion,
            )
            fqdns = self.inventario.fqdns.get(host) or ()
            for ruta in rutas:
                fqdn = (_fqdn_de_archivo(ruta) or (fqdns[0] if fqdns else host)) if fuente == "http" else ""
                salida.append(Archivo(ruta=ruta, host=host, fqdn=fqdn))
        return salida

    def excluidas(self, fuente: str) -> list[tuple[str, str]]:
        """`(host, tipo)` con logs de esta fuente que ninguna regla cubre."""
        tipo = SOURCES[fuente].log_type
        if tipo is None:
            return []
        return sorted({(h, tipo) for h, _ in self._entradas(fuente) if not self.cubierto(tipo, h)})

    def ruta_de_etiquetas(self, ruta: str) -> str:
        return "labels/" + ruta[len("gather/"):]

    def etiquetas(self, ruta: str) -> dict[int, tuple[str, ...]]:
        """`labels/<host>/<ruta>` → `{línea (desde 1): etiquetas}`; vacío si no hay archivo."""
        ruta_l = self.ruta_de_etiquetas(ruta)
        if ruta_l not in self.nombres:
            return {}
        salida: dict[int, tuple[str, ...]] = {}
        for cruda in self.zip.open(ruta_l):
            if not cruda.strip():
                continue
            d = json.loads(cruda)
            salida[int(d["line"])] = tuple(d.get("labels") or ())
        return salida

    def etiquetas_por_archivo(self) -> dict[str, int]:
        """Líneas etiquetadas de cada archivo de `labels/` (los cargados y los que no)."""
        salida = {}
        for ruta in sorted(n for n in self.nombres if n.startswith("labels/") and not n.endswith("/")):
            salida["gather/" + ruta[len("labels/"):]] = sum(1 for b in self.zip.open(ruta) if b.strip())
        return salida

    # --- netflows ---
    def netflows(self) -> zipfile.ZipFile:
        if self._netflows is None:
            self._netflows = zipfile.ZipFile(self.netflows_path)
        return self._netflows

    def vocabulario(self) -> Vocabulario:
        if self._vocabulario is None:
            self._vocabulario = leer_label_info(self.label_info_path.read_text(encoding="utf-8"))
        return self._vocabulario

    def etiquetas_no_declaradas(self) -> Counter:
        """Etiquetas de los netflows que `label_info.txt` no declara (deberían ser 0).

        Si no, una etiqueta desconocida entraría como benigna sin aviso. `load` se niega.
        """
        stats = Stats()
        for _ in self._registros_netflow(stats):
            pass
        return stats.etiquetas_desconocidas

    # --- registros ---
    def registros(self, fuente: str, stats: Stats) -> Iterator[Registro]:
        if SOURCES[fuente].log_type is None:
            yield from self._registros_netflow(stats)
            return
        for arch in self.archivos(fuente):
            etiquetas = self.etiquetas(arch.ruta)
            n = 0
            for n, cruda in enumerate(self.zip.open(arch.ruta), start=1):
                texto = cruda.decode("utf-8", "replace").rstrip("\r\n")
                yield Registro(arch.ruta, n, texto, None, None, etiquetas.get(n), arch.host, arch.fqdn)
            stats.etiquetas_fuera_de_rango += sum(1 for k in etiquetas if not 1 <= k <= n)

    def _registros_netflow(self, stats: Stats) -> Iterator[Registro]:
        vocab = self.vocabulario()
        zn = self.netflows()
        for miembro in NETFLOW_ARCHIVOS:
            with zn.open(miembro) as fh:
                lector = csv.reader(io.TextIOWrapper(fh, encoding="utf-8", errors="replace", newline=""))
                cabecera = next(lector, None)
                if cabecera is None:
                    continue
                columnas = {nombre_de_columna(h): i for i, h in enumerate(cabecera)}
                for n, fila in enumerate(lector, start=2):
                    etiqueta = fila[columnas["label"]].strip() if len(fila) > columnas["label"] else ""
                    if etiqueta in vocab.maliciosas:
                        etiquetas: tuple[str, ...] | None = (etiqueta,)
                    else:
                        etiquetas = None
                        if etiqueta not in vocab.benignas:
                            stats.etiquetas_desconocidas[etiqueta] += 1
                    yield Registro(miembro, n, "", fila, columnas, etiquetas, "", "")


# --- Traductores: línea cruda → Event ---
@dataclass(frozen=True)
class Contexto:
    inventario: Inventario
    periodo: Periodo
    dataset: str = ""
    #: `event_time = instante nativo + desplazamiento` (el rebase).
    desplazamiento: timedelta = timedelta(0)


def _evento(
    fuente: str,
    src: Entity,
    dst: Entity,
    ts: datetime,
    reg: Registro,
    ctx: Contexto,
    **kwargs: Any,
) -> Event:
    """El `Event` con la clave del ADR-10 también en `src_ip`/`dst_ip` (como LANL)."""
    return Event(
        src_entity=src,
        dst_entity=dst,
        src_ip=src.key,
        dst_ip=dst.key,
        event_time=ts + ctx.desplazamiento,
        label=1 if reg.etiquetas else 0,
        attack=familia(reg.etiquetas),
        dataset=ctx.dataset,
        pillar=SOURCES[fuente].pillar,
        event_type=SOURCES[fuente].event_type,
        **kwargs,
    )


# --- P1: auth.log ---
_RX_SYSLOG = re.compile(r"^(\w{3}) +(\d+) (\d\d:\d\d:\d\d) (\S+) ([\w\-.\/]+)(?:\[\d+\])?: (.*)$")
_RX_SSH = re.compile(r"^(Accepted|Failed) (\S+) for (?:invalid user )?(\S+) from (\S+) port \d+")
_RX_SU = re.compile(r"^(Successful|FAILED) su for (\S+) by (\S+)")
_RX_SUDO = re.compile(r"^\s*(\S+) : (.*?)USER=(\S+) ; COMMAND=(.*)$")
_RX_CRON = re.compile(r"^pam_unix\(cron:session\): session opened for user (\S+)")
_NO_AUTENTICA = "no es un acto de autenticación"


def auth_to_event(reg: Registro, ctx: Contexto) -> Event | Descarte:
    """`auth.log` → P1. Entran sshd `Accepted/Failed`, `su`, `sudo` y la apertura de CRON.

    El destino es el host dueño del log. La IP de origen de sshd no es un nodo: viaja en
    `Event.host`.
    """
    m = _RX_SYSLOG.match(reg.texto)
    if not m:
        return Descarte("no parsea")
    ts = _ts_syslog(m.group(1), m.group(2), m.group(3), ctx.periodo)
    if ts is None:
        return Descarte("no parsea")
    programa, mensaje = m.group(5), m.group(6)
    inv, host = ctx.inventario, reg.host
    destino = inv.host(host)

    def _ev(sujeto: str, *, user: str, action: str, outcome: str, origen: str, raw: str) -> Event:
        return _evento(
            "auth", inv.usuario(sujeto, host), destino, ts, reg, ctx,
            host=origen, user=user, action=action, outcome=outcome, raw_message=raw,
        )

    if programa == "sshd" and (s := _RX_SSH.match(mensaje)):
        resultado = "success" if s.group(1) == "Accepted" else "failure"
        return _ev(
            s.group(3), user=s.group(3), action="ssh_login", outcome=resultado, origen=s.group(4),
            raw=f"ait auth sshd method={s.group(2)} outcome={resultado}",
        )
    if programa == "su" and (s := _RX_SU.match(mensaje)):
        resultado = "success" if s.group(1) == "Successful" else "failure"
        return _ev(
            s.group(3), user=s.group(2), action="su", outcome=resultado, origen="",
            raw=f"ait auth su target={s.group(2)} outcome={resultado}",
        )
    if programa == "sudo" and (s := _RX_SUDO.match(mensaje)):
        fallo = "incorrect password" in s.group(2) or "NOT in sudoers" in s.group(2)
        resultado = "failure" if fallo else "success"
        return _ev(
            s.group(1), user=s.group(3), action="sudo", outcome=resultado, origen="",
            raw=f"ait auth sudo runas={s.group(3)} command={s.group(4).strip()} outcome={resultado}",
        )
    if programa == "CRON" and (s := _RX_CRON.match(mensaje)):
        return _ev(
            s.group(1), user=s.group(1), action="cron_session", outcome="success", origen="",
            raw="ait auth cron session opened",
        )
    return Descarte(_NO_AUTENTICA)


# --- P1: openvpn.log ---
_RX_VPN = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?:([^\s/]+)/)?(\S+):(\d+) (.*)$")
_RX_VPN_OK = re.compile(r"^VERIFY OK: depth=0, CN=(\S+)")


def vpn_to_event(reg: Registro, ctx: Contexto) -> Event | Descarte:
    """`openvpn.log` → P1: el certificado de cliente verificado (`VERIFY OK: depth=0`).

    El resto del protocolo (renegociación, `peer info`, `PUSH`) no es un acto de
    autenticación. La IP remota viaja en `Event.host`.
    """
    m = _RX_VPN.match(reg.texto)
    if not m:
        return Descarte(_NO_AUTENTICA)
    v = _RX_VPN_OK.match(m.group(5))
    if not v:
        return Descarte(_NO_AUTENTICA)
    ts = _utc(m.group(1))
    inv = ctx.inventario
    return _evento(
        "vpn", inv.usuario(v.group(1), reg.host), inv.host(reg.host), ts, reg, ctx,
        host=m.group(3), user=v.group(1), action="vpn_login", outcome="success",
        raw_message="ait vpn verify depth=0 outcome=success",
    )


# --- P2: audit.log ---
_RX_AUDIT = re.compile(r"^type=(\S+) msg=audit\((\d+)\.(\d+):\d+\): (.*)$")
_RX_EXE = re.compile(r'\bexe="([^"]+)"')
_RX_UNIT = re.compile(r"\bunit=(\S+)")
_RX_CMD = re.compile(r'\bcmd=("[^"]*"|\S+)')
_RX_ACCT = re.compile(r'\bacct="([^"]*)"')
_RX_RES = re.compile(r"\bres=(\w+)")


def binario_de_cmd(cmd: str) -> str:
    """El `cmd=` de `USER_CMD` (hex o entre comillas) → su primer token."""
    cmd = cmd.strip()
    if cmd.startswith('"') and cmd.endswith('"'):
        texto = cmd[1:-1]
    else:
        try:
            texto = bytes.fromhex(cmd).decode("utf-8", "replace")
        except ValueError:
            texto = cmd
    partes = texto.split()
    return partes[0] if partes else ""


def audit_to_event(reg: Registro, ctx: Contexto) -> Event | Descarte:
    """`audit.log` → P2: `host --EJECUTO--> proceso`.

    El audit de AIT **no registra `execve`**: `proceso` es el ejecutable de los
    registros que traen `exe=` (PAM, AppArmor), la unidad de systemd de los
    `SERVICE_*` (`unit/<unidad>`) y el binario del comando de `USER_CMD`. Los
    registros sin binario (`LOGIN`, `AVC`, `PROCTITLE`) se descartan y se cuentan.
    """
    m = _RX_AUDIT.match(reg.texto)
    if not m:
        return Descarte("no parsea")
    tipo, resto = m.group(1), m.group(4)
    ts = datetime.fromtimestamp(int(m.group(2)), UTC) + timedelta(milliseconds=int(m.group(3)[:3].ljust(3, "0")))
    unidad, exe, cmd = _RX_UNIT.search(resto), _RX_EXE.search(resto), _RX_CMD.search(resto)
    if tipo in ("SERVICE_START", "SERVICE_STOP") and unidad:
        objeto = f"unit/{unidad.group(1)}"
    elif tipo == "USER_CMD" and cmd and binario_de_cmd(cmd.group(1)):
        objeto = binario_de_cmd(cmd.group(1))
    elif exe:
        objeto = exe.group(1)
    else:
        return Descarte("registro sin binario")
    acct, res = _RX_ACCT.search(resto), _RX_RES.search(resto)
    resultado = {"success": "success", "failed": "failure"}.get(res.group(1) if res else "", "unknown")
    inv = ctx.inventario
    return _evento(
        "audit", inv.host(reg.host), Entity(type="proceso", id=objeto, namespace=inv.namespace),
        ts, reg, ctx,
        host=reg.host, user=acct.group(1) if acct else "", action=f"audit_{tipo.lower()}",
        outcome=resultado, raw_message=f"ait audit type={tipo} res={res.group(1) if res else 'unknown'}",
    )


# --- P3: netflows ---
def _entero(valor: str) -> int:
    try:
        return int(float(valor))
    except (TypeError, ValueError):
        return 0


def flows_to_event(reg: Registro, ctx: Contexto) -> Event | Descarte:
    """Netflow de Tstat → P3. Tstat trae los dos sentidos: `out_bytes` es lo del
    cliente (`c_bytes_all`) y `in_bytes`, lo del servidor (`s_bytes_all`)."""
    fila, col = reg.fila, reg.columnas
    if fila is None or col is None:
        return Descarte("no parsea")
    try:
        ts = _utc(fila[col["timestamp"]].strip()[:26])
        inv = ctx.inventario
        src = inv.extremo_rol(fila[col["role_cli"]], fila[col["c_ip"]])
        dst = inv.extremo_rol(fila[col["role_serv"]], fila[col["s_ip"]])
        sport, dport = _entero(fila[col["c_port"]]), _entero(fila[col["s_port"]])
        cbytes, sbytes = _entero(fila[col["c_bytes_all"]]), _entero(fila[col["s_bytes_all"]])
        paquetes = _entero(fila[col["c_pkts_all"]]) + _entero(fila[col["s_pkts_all"]])
        c_ip = fila[col["c_ip"]].strip()
    except (IndexError, KeyError, ValueError):
        return Descarte("fila incompleta")
    proto = "UDP" if reg.archivo.startswith("udp") else "TCP"
    return _evento(
        "flows", src, dst, ts, reg, ctx,
        host=c_ip, src_port=sport, dst_port=dport, proto=proto, out_bytes=cbytes, in_bytes=sbytes,
        action="flow", outcome="unknown",
        raw_message=(
            f"ait flow proto={proto} sport={sport} dport={dport} packets={paquetes} "
            f"bytes={cbytes + sbytes}"
        ),
    )


# --- P4: access log de Apache ---
_RX_APACHE = re.compile(
    r'^(?:(\S+):\d+ )?(\S+) \S+ (\S+) \[(\d{2})/(\w{3})/(\d{4}):(\d\d):(\d\d):(\d\d) ([+-]\d{4})\] '
    r'"([^"]*)" (\d{3}) (\S+)(.*)$'
)


def http_to_event(reg: Registro, ctx: Contexto) -> Event | Descarte:
    """Access log → P4: `cliente --PIDIO--> url:<fqdn><path>`.

    El path va sin query; query, user-agent y status van al `raw_message`. **Una respuesta
    4xx va al centinela del servidor** (`<fqdn>/<4xx>`, regla 5 del módulo).
    """
    m = _RX_APACHE.match(reg.texto)
    if not m:
        return Descarte("no parsea")
    vhost, ip, authuser = m.group(1), m.group(2), m.group(3)
    dia, mes, anio, hh, mm, ss, tz = (m.group(i) for i in range(4, 11))
    if mes not in _MESES:
        return Descarte("no parsea")
    signo = 1 if tz[0] == "+" else -1
    offset = timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5])) * signo
    ts = datetime(int(anio), _MESES[mes], int(dia), int(hh), int(mm), int(ss), tzinfo=UTC) - offset
    pedido, status = m.group(11), int(m.group(12))
    tamano = _entero(m.group(13))
    citas = re.findall(r'"([^"]*)"', m.group(14))
    agente = citas[1] if len(citas) > 1 else ""
    partes = pedido.split(" ")
    metodo, objetivo = (partes[0], partes[1]) if len(partes) >= 2 else (pedido or "-", "")
    fqdn = vhost or reg.fqdn
    if objetivo.startswith(("http://", "https://")):
        partida = urlsplit(objetivo)
        path, query = partida.path or "/", partida.query
    else:
        path, _, query = objetivo.partition("?")
        path = path.split("#", 1)[0]
    if 400 <= status < 500:
        url = f"{fqdn}/{CENTINELA_4XX}"
    elif not objetivo:
        return Descarte("pedido sin línea de request")
    else:
        url = fqdn + (path if path.startswith("/") else "/" + path)
    inv = ctx.inventario
    return _evento(
        "http", inv.extremo_ip(ip, host_del_log=reg.host),
        Entity(type="url", id=url, namespace=inv.namespace), ts, reg, ctx,
        host=ip, user="" if authuser == "-" else authuser, proto="",
        in_bytes=tamano, action="http_request", outcome="success" if status < 400 else "failure",
        raw_message=f'ait http {metodo} status={status} path={path} query={query} ua="{agente}"',
    )


# --- P4: dnsmasq del firewall ---
_RX_DNS = re.compile(
    r"^(\w{3}) +(\d+) (\d\d:\d\d:\d\d) dnsmasq\[\d+\]: (?:\d+ )?(?:\S+/\d+ )?"
    r"(query|forwarded|reply|cached|config|/etc/hosts)(?:\[(\w+)\])? (\S+)(?: (from|to|is) (\S+))?"
)


def dns_to_event(reg: Registro, ctx: Contexto) -> Event | Descarte:
    """dnsmasq → P4: `cliente --PIDIO--> url:dns/<dominio registrado>`.

    El nombre completo (donde viaja la exfiltración) va al `raw_message`. Sólo entran las
    `query[...]`; el resto se cuenta por tipo.
    """
    m = _RX_DNS.match(reg.texto)
    if not m:
        return Descarte("no es una consulta (otra línea de dnsmasq)")
    if m.group(4) != "query" or m.group(7) != "from":
        return Descarte(f"no es una consulta ({m.group(4)})")
    ts = _ts_syslog(m.group(1), m.group(2), m.group(3), ctx.periodo)
    if ts is None:
        return Descarte("no parsea")
    nombre = m.group(6).rstrip(".").lower()
    inv = ctx.inventario
    return _evento(
        "dns", inv.extremo_ip(m.group(8), host_del_log=reg.host),
        Entity(type="url", id=f"dns/{dominio_registrado(nombre)}", namespace=inv.namespace),
        ts, reg, ctx,
        host=m.group(8), action="dns_query", outcome="unknown",
        raw_message=f"ait dns query type={m.group(5) or 'unknown'} name={nombre}",
    )


#: Traductor por fuente. Las firmas son idénticas.
BUILDERS = {
    "auth": auth_to_event,
    "vpn": vpn_to_event,
    "audit": audit_to_event,
    "flows": flows_to_event,
    "http": http_to_event,
    "dns": dns_to_event,
}

if set(BUILDERS) != set(SOURCES):  # pragma: no cover - guarda de import
    raise KeyError(f"BUILDERS y SOURCES no coinciden: {set(BUILDERS) ^ set(SOURCES)}")


def contexto(testbed: Testbed, fuente: str, desplazamiento: timedelta = timedelta(0)) -> Contexto:
    return Contexto(
        inventario=testbed.inventario,
        periodo=testbed.periodo,
        dataset=dataset_de(testbed.nombre, fuente),
        desplazamiento=desplazamiento,
    )


def iter_eventos(
    testbed: Testbed,
    fuente: str,
    ctx: Contexto,
    *,
    desde: datetime,
    hasta: datetime,
    stats: Stats,
) -> Iterator[Event]:
    """Los `Event` de la fuente cuyo instante **nativo** cae en `[desde, hasta)`.

    Lo que cae fuera del período de `dataset.yaml` cuenta como descarte; lo que cae en el
    otro tramo, no.
    """
    build = BUILDERS[fuente]
    periodo = testbed.periodo
    for reg in testbed.registros(fuente, stats):
        stats.leidas += 1
        if reg.etiquetas:
            stats.etiquetadas += 1
        evento = build(reg, ctx)
        if isinstance(evento, Event):
            nativo = evento.event_time - ctx.desplazamiento
            if not periodo.inicio <= nativo < periodo.fin:
                evento = Descarte("fuera del período")
        if isinstance(evento, Descarte):
            stats.descartes[evento.motivo] += 1
            if reg.etiquetas:
                stats.etiquetadas_sin_traducir[evento.motivo] += 1
            continue
        if not desde <= nativo < hasta:
            stats.fuera_del_tramo += 1
            stats.positivos_fuera_del_tramo += evento.label
            continue
        stats.emitidos += 1
        stats.positivos += evento.label
        yield evento


def elegir_fuentes(texto: str) -> list[str]:
    if texto in ("", "all", "todas"):
        return list(SOURCES)
    fuentes = [f.strip() for f in texto.split(",") if f.strip()]
    desconocidas = [f for f in fuentes if f not in SOURCES]
    if desconocidas:
        raise ValueError(f"--source desconocida: {desconocidas}. Válidas: {list(SOURCES)}")
    return fuentes


# --- Modos ---
_ON_CREATE_SEED = "r.since = datetime(), r.source = $source"


def pares_del_baseline(testbed: Testbed, fuente: str, stats: Stats) -> set[tuple[str, str]]:
    """Pares `(src, dst)` **sin etiqueta** del baseline: lo que la organización ya conocía."""
    desde, hasta = testbed.periodo.tramo("baseline")
    return {
        (ev.src_ip, ev.dst_ip)
        for ev in iter_eventos(testbed, fuente, contexto(testbed, fuente), desde=desde, hasta=hasta, stats=stats)
        if not ev.label
    }


def run_seed(
    testbed: Testbed, fuentes: list[str], *, batch: int, dry_run: bool, reset: bool
) -> dict[str, int]:
    """Siembra `[:VALIDADO]` con los pares sin etiqueta del baseline, fuente por fuente."""
    p = testbed.periodo
    print(
        f"testbed {testbed.nombre}: baseline [{p.inicio.isoformat()}, {p.corte.isoformat()}) "
        f"· namespace {testbed.namespace}"
    )
    if not p.cumple:
        print("AVISO: el baseline dura menos de un día. El testbed NO CUMPLE el mínimo del protocolo de partición.")
    sembrados: dict[str, int] = {}
    driver = None
    if not dry_run:
        from services.common.clients import get_neo4j_driver

        driver = get_neo4j_driver()
    try:
        if reset and driver is not None:
            borrados = reset_namespace(driver, testbed.namespace)
            print(f"namespace '{testbed.namespace}': {borrados} nodos borrados de Neo4j")
        for fuente in fuentes:
            stats = Stats()
            pares = pares_del_baseline(testbed, fuente, stats)
            sembrados[fuente] = len(pares)
            print(f"  [{fuente}] {stats.leidas} líneas leídas, {len(pares)} pares sin etiqueta")
            if driver is None:
                continue
            origen = f"seed:{dataset_de(testbed.nombre, fuente)}:{testbed.namespace}"
            filas = [{"src": s, "dst": d} for s, d in sorted(pares)]
            with driver.session() as session:
                for (st, dt), grupo in sorted(group_pairs_by_type(filas).items()):
                    cypher = backbone_cypher("VALIDADO", st, dt, on_create=_ON_CREATE_SEED)
                    for i in range(0, len(grupo), batch):
                        session.run(cypher, edges=grupo[i : i + batch], source=origen)
                    print(f"    {len(grupo)} aristas [:VALIDADO] ({st} -> {dt})")
    finally:
        if driver is not None:
            driver.close()
    if dry_run:
        print("(--dry-run: no se escribió nada en Neo4j)")
    return sembrados


def run_load(
    testbed: Testbed,
    fuentes: list[str],
    *,
    rebase_end: datetime,
    batch: int,
    dry_run: bool,
    graph_activity: bool = False,
) -> dict[str, Stats]:
    """Carga el tramo `[corte, fin)` de cada fuente por el pipeline de los workers."""
    p = testbed.periodo
    desplazamiento = rebase_end - p.fin
    desde, hasta = p.tramo("carga")
    if "flows" in fuentes and (desconocidas := testbed.etiquetas_no_declaradas()):
        raise ValueError(
            f"los netflows traen etiquetas que label_info.txt no declara: {dict(desconocidas)}. "
            "No se carga nada."
        )
    print(
        f"testbed {testbed.nombre}: carga [{desde.isoformat()}, {hasta.isoformat()}) → "
        f"[{(desde + desplazamiento).isoformat()}, {(hasta + desplazamiento).isoformat()})"
    )
    sinks = None
    if not dry_run:
        from services.common.clients import get_clickhouse_client, get_neo4j_driver
        from services.workers.pipeline import Sinks

        sinks = Sinks(
            clickhouse=get_clickhouse_client(), neo4j=get_neo4j_driver(), graph_activity=graph_activity
        )
    salida: dict[str, Stats] = {}
    for fuente in fuentes:
        stats = Stats()
        eventos = iter_eventos(
            testbed, fuente, contexto(testbed, fuente, desplazamiento), desde=desde, hasta=hasta, stats=stats
        )
        if sinks is None:
            for _ in eventos:
                pass
        else:
            from services.workers.pipeline import process_batch

            lote: list[Event] = []
            for evento in eventos:
                lote.append(evento)
                if len(lote) >= batch:
                    process_batch(lote, sinks)
                    lote = []
            if lote:
                process_batch(lote, sinks)
        salida[fuente] = stats
        resumen(fuente, stats, dataset_de(testbed.nombre, fuente))
    if sinks is not None:
        sinks.neo4j.close()
        print(
            "actividad en Neo4j: "
            + ("sí (--graph-activity)" if graph_activity else "no (ADR-19: sólo ClickHouse)")
        )
    else:
        print("(--dry-run: no se escribió nada en ClickHouse ni en Neo4j)")
    return salida


def resumen(fuente: str, stats: Stats, dataset: str) -> None:
    tasa = (100.0 * stats.positivos / stats.emitidos) if stats.emitidos else 0.0
    print(
        f"[{fuente}] dataset={dataset!r}: {stats.leidas} líneas, {stats.emitidos} eventos, "
        f"{stats.positivos} etiquetados ({tasa:.4f} %), {stats.fuera_del_tramo} del otro tramo"
    )
    if stats.etiquetadas_sin_traducir:
        print(f"    etiquetadas sin traducir: {dict(stats.etiquetadas_sin_traducir)}")


def run_report(
    datasets: list[str], window_seconds: int, stride_seconds: int
) -> int:
    """Ventanas con novedad estructural, por el mismo camino que el entrenamiento.

    Devuelve 0 si el porcentaje es > 0 y 1 si no. Mismo criterio que el de LANL.
    """
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.inference.loader import feature_index

    from entrenamiento import dataset as ds

    idx = feature_index()["novel_edges"]
    clickhouse = get_clickhouse_client()
    neo4j = get_neo4j_driver()
    try:
        rango = ds.data_time_range(clickhouse, datasets)
        if rango is None:
            print("no hay eventos en ClickHouse para esos datasets")
            return 1
        start, end = rango
        print(f"rango: {start.isoformat()} … {end.isoformat()}  datasets={datasets}")
        ventanas = novedosas = positivos = nodos = 0
        for muestra in ds.build_samples(
            neo4j, clickhouse, start, end, window_seconds, stride_seconds, datasets=datasets
        ):
            ventanas += 1
            nodos += len(muestra.node_ids)
            positivos += muestra.num_positives
            if float(muestra.features[:, :, idx].max()) > 0:
                novedosas += 1
    finally:
        neo4j.close()
    pct = (100.0 * novedosas / ventanas) if ventanas else 0.0
    print(
        f"\nventanas con actividad     {ventanas}\n"
        f"con novedad estructural    {novedosas}   ({pct:.1f} %)\n"
        f"nodos por ventana (media)  {(nodos / ventanas) if ventanas else 0:.1f}\n"
        f"nodos-ventana positivos    {positivos}"
    )
    if pct <= 0.0:
        print(
            "\nFALLA: ninguna ventana tiene aristas novedosas. ¿Se sembró el baseline del "
            "mismo testbed (--mode seed) antes de cargar?"
        )
        return 1
    print("\nOK: hay novedad estructural que aprender.")
    return 0


# --- Modo mapping: verificación del mapeo ---
class Huella(NamedTuple):
    """Lo que `mapping` necesita de un evento."""

    ts: datetime
    fuente: str
    src: str
    dst: str
    label: int
    attack: str
    origen: str


@dataclass
class Mapeo:
    testbed: str
    periodo: Periodo
    archivos: dict[str, list[str]]
    excluidas: dict[str, list[tuple[str, str]]]
    etiquetas_por_archivo: dict[str, int]
    stats: dict[str, Stats]
    #: `(instante, paso, eventos etiquetados por fuente)`, sin la exfiltración de fondo.
    pasos: list[tuple[datetime, str, Counter]]
    antes_del_primer_paso: Counter
    fondo: Counter
    huecos: dict[str, list[Huella]]
    #: `(máximo, mediana, ventanas)` de nodos por ventana de 5 min.
    nodos_por_ventana: dict[str, tuple[int, float, int]]
    #: Nodos-ventana positivos (sujetos, 5 min disjuntas) del tramo de carga.
    positivos: dict[str, int]
    sujetos_positivos: dict[str, Counter]
    #: `(fuente, familia) → {lineas, estructural, volumetrica, solo_payload}`.
    familias_p4: dict[tuple[str, str], Counter]
    dominios: int
    dominios_dudosos: list[str]


#: Segundo nivel de dominios con sufijo público de dos etiquetas (`co.uk`, `com.ar`).
_SEGUNDO_NIVEL_PUBLICO = frozenset({"co", "com", "net", "org", "gov", "gob", "edu", "ac", "or", "ne", "go"})


def _ventana(ts: datetime, t0: datetime) -> int:
    return int((ts - t0).total_seconds() // VENTANA_S)


def _nodos_por_ventana(huellas: list[Huella], t0: datetime) -> tuple[int, float, int]:
    por_ventana: dict[int, set[str]] = defaultdict(set)
    for h in huellas:
        por_ventana[_ventana(h.ts, t0)].update((h.src, h.dst))
    if not por_ventana:
        return 0, 0.0, 0
    tamanos = [len(v) for v in por_ventana.values()]
    return max(tamanos), float(statistics.median(tamanos)), len(tamanos)


def clases_p4(
    huellas: dict[str, list[Huella]], inicio: datetime, corte: datetime
) -> list[tuple[Huella, str]]:
    """Cada línea etiquetada de P4 (http, dns) del tramo de carga, con su clase de evidencia.

    - **estructural:** el par no está en el baseline (sólo líneas sin etiqueta);
    - **volumétrica:** par conocido cuyo `count` en la ventana de 5 min supera el
      máximo de ese par en cualquier ventana del baseline;
    - **sólo payload:** par conocido sin ese exceso.

    Las ventanas del baseline van alineadas a `inicio` y las de la carga, a `corte`.
    """
    p4 = [f for f in ("http", "dns") if f in huellas]
    backbone: set[tuple[str, str]] = set()
    cuenta_base: Counter = Counter()
    cuenta_carga: Counter = Counter()
    for fuente in p4:
        for h in huellas[fuente]:
            par = (h.src, h.dst)
            if h.ts < corte:
                if not h.label:
                    backbone.add(par)
                    cuenta_base[(par, _ventana(h.ts, inicio))] += 1
            else:
                cuenta_carga[(par, _ventana(h.ts, corte))] += 1
    maximo_base: dict[tuple[str, str], int] = defaultdict(int)
    for (par, _w), n in cuenta_base.items():
        maximo_base[par] = max(maximo_base[par], n)
    out: list[tuple[Huella, str]] = []
    for fuente in p4:
        for h in huellas[fuente]:
            if h.ts < corte or not h.label:
                continue
            par = (h.src, h.dst)
            if par not in backbone:
                clase = "estructural"
            elif cuenta_carga[(par, _ventana(h.ts, corte))] > maximo_base[par]:
                clase = "volumetrica"
            else:
                clase = "solo_payload"
            out.append((h, clase))
    return out


def huellas_de(
    testbed: Testbed, fuentes: list[str], desplazamiento: timedelta = timedelta(0)
) -> tuple[dict[str, list[Huella]], dict[str, Stats]]:
    """Las huellas del período entero de cada fuente. Con `desplazamiento`, en el
    reloj de la carga (el `ts` es el `event_time` que quedó en ClickHouse)."""
    inicio, fin = testbed.periodo.tramo("periodo")
    huellas: dict[str, list[Huella]] = {}
    stats: dict[str, Stats] = {}
    for fuente in fuentes:
        st = Stats()
        ctx = contexto(testbed, fuente, desplazamiento)
        huellas[fuente] = [
            Huella(ev.event_time, fuente, ev.src_ip, ev.dst_ip, ev.label, ev.attack, ev.host)
            for ev in iter_eventos(testbed, fuente, ctx, desde=inicio, hasta=fin, stats=st)
        ]
        stats[fuente] = st
    return huellas, stats


def mapear(testbed: Testbed, fuentes: list[str] | None = None) -> Mapeo:
    """Una pasada por el período entero, sin escribir nada."""
    fuentes = fuentes or list(SOURCES)
    p = testbed.periodo
    inicio, _fin = p.tramo("periodo")
    corte = p.corte
    huellas, stats = huellas_de(testbed, fuentes)

    en_carga = {f: [h for h in hs if h.ts >= corte] for f, hs in huellas.items()}

    # --- paso de attacks.log → fuentes que lo ven etiquetado ---
    # Al segundo, la precisión de los logs. El orden es estable: entre dos pasos del mismo
    # segundo, el último de attacks.log se lleva el intervalo.
    pasos = sorted(((t.replace(microsecond=0), nombre) for t, nombre in p.pasos), key=lambda x: x[0])
    instantes = [t for t, _ in pasos]
    por_paso: list[Counter] = [Counter() for _ in pasos]
    antes: Counter = Counter()
    fondo: Counter = Counter()
    for fuente, hs in huellas.items():
        for h in hs:
            if not h.label:
                continue
            if es_de_fondo(h.attack):
                fondo[fuente] += 1
                continue
            i = bisect.bisect_right(instantes, h.ts) - 1
            (antes if i < 0 else por_paso[i])[fuente] += 1

    # --- huecos de etiquetado ---
    # vpn: autenticación sin etiqueta desde una IP del atacante.
    # http: pedido sin etiqueta sobre un par que aparece etiquetado y que el baseline no
    # conocía. Se mira el par y no el sujeto: detrás del NAT también hay empleados remotos.
    # flows: flujo sin etiqueta entre un host del atacante y uno de la organización.
    inv = testbed.inventario
    ips_atacante = inv.ips_de(inv.atacantes)
    claves_atacante = {inv.host(k).key for k in inv.atacantes}
    claves_org = {inv.host(k).key for k in inv.de_la_organizacion}
    conocidos = {(h.src, h.dst) for hs in huellas.values() for h in hs if h.ts < corte and not h.label}
    huecos: dict[str, list[Huella]] = {}
    if "vpn" in huellas:
        huecos["vpn"] = [h for h in huellas["vpn"] if not h.label and h.origen in ips_atacante]
    if "http" in huellas:
        del_ataque = {(h.src, h.dst) for h in huellas["http"] if h.label} - conocidos
        huecos["http"] = [
            h for h in huellas["http"] if not h.label and (h.src, h.dst) in del_ataque
        ]
    if "flows" in huellas:
        huecos["flows"] = [
            h for h in huellas["flows"]
            if not h.label and {h.src, h.dst} & claves_atacante and {h.src, h.dst} & claves_org
        ]

    # --- nodos por ventana ---
    nodos = {f: _nodos_por_ventana(hs, corte) for f, hs in en_carga.items()}
    nodos["grupo"] = _nodos_por_ventana([h for hs in en_carga.values() for h in hs], corte)
    if "flows" in huellas:
        nodos["flows (período entero)"] = _nodos_por_ventana(huellas["flows"], inicio)

    # --- nodos-ventana positivos del tramo de carga ---
    pos_por: dict[str, set[tuple[int, str]]] = defaultdict(set)
    for fuente, hs in en_carga.items():
        pilar = SOURCES[fuente].pillar
        for h in hs:
            if not h.label:
                continue
            w = _ventana(h.ts, corte)
            for nodo in (h.src, h.dst):
                if is_subject(nodo):
                    for clave in (fuente, f"pilar:{pilar}", "grupo"):
                        pos_por[clave].add((w, nodo))
    positivos = {k: len(v) for k, v in pos_por.items()}
    sujetos_positivos = {k: Counter(n for _, n in v) for k, v in pos_por.items()}

    # --- familias de P4: estructural / volumétrica / sólo payload ---
    familias: dict[tuple[str, str], Counter] = defaultdict(Counter)
    for h, clase in clases_p4(huellas, inicio, corte):
        familias[(h.fuente, h.attack)]["lineas"] += 1
        familias[(h.fuente, h.attack)][clase] += 1

    # --- dominios registrados ---
    dominios = {h.dst.split(":", 2)[2].removeprefix("dns/") for h in huellas.get("dns", [])}
    dudosos = sorted(
        d for d in dominios
        if len(d.split(".")) == 2 and d.split(".")[0] in _SEGUNDO_NIVEL_PUBLICO and len(d.split(".")[1]) == 2
    )

    return Mapeo(
        testbed=testbed.nombre,
        periodo=p,
        archivos={f: [a.ruta for a in testbed.archivos(f)] for f in fuentes},
        excluidas={f: testbed.excluidas(f) for f in fuentes},
        etiquetas_por_archivo=testbed.etiquetas_por_archivo(),
        stats=stats,
        pasos=[(t, nombre, c) for (t, nombre), c in zip(pasos, por_paso, strict=True)],
        antes_del_primer_paso=antes,
        fondo=fondo,
        huecos=huecos,
        nodos_por_ventana=nodos,
        positivos=positivos,
        sujetos_positivos=sujetos_positivos,
        familias_p4=dict(familias),
        dominios=len(dominios),
        dominios_dudosos=dudosos,
    )


def _corto(clave: str) -> str:
    partes = clave.split(":", 2)
    return f"{partes[0]}:{partes[2]}" if len(partes) == 3 else clave


def imprimir_mapeo(m: Mapeo) -> None:
    p = m.periodo
    print(f"=== AIT-LDS v2 · {m.testbed} ===")
    print(
        f"período  [{p.inicio.isoformat()}, {p.fin.isoformat()})\n"
        f"baseline [{p.inicio.isoformat()}, {p.corte.isoformat()})  "
        f"({(p.corte - p.inicio).total_seconds() / 86400:.1f} días · "
        f"{'cumple' if p.cumple else 'NO CUMPLE'})\n"
        f"carga    [{p.corte.isoformat()}, {p.fin.isoformat()})"
    )

    print("\n--- Fuentes ---")
    for fuente, rutas in m.archivos.items():
        print(f"[{fuente}] {SOURCES[fuente].pillar}: {len(rutas)} archivos")
        for r in rutas:
            print(f"      {r}")
        if m.excluidas.get(fuente):
            print(f"      sin regla (no se cargan): {m.excluidas[fuente]}")

    print("\n--- Etiquetas por archivo de labels/ (líneas) ---")
    cargados = {r for rs in m.archivos.values() for r in rs}
    for ruta, n in m.etiquetas_por_archivo.items():
        print(f"  {n:7d}  {ruta}" + ("" if ruta in cargados else "   (no se carga)"))

    print("\n--- Traducción, por fuente (período entero) ---")
    for fuente, st in m.stats.items():
        print(
            f"[{fuente}] leídas {st.leidas} · eventos {st.emitidos} · etiquetadas {st.etiquetadas} "
            f"→ traducidas {st.positivos} · etiquetas fuera de rango {st.etiquetas_fuera_de_rango}"
        )
        if st.etiquetadas_sin_traducir:
            print(f"      etiquetadas sin traducir: {dict(st.etiquetadas_sin_traducir)}")
        print(f"      descartes: {dict(st.descartes.most_common())}")
        if st.etiquetas_desconocidas:
            print(f"      ETIQUETAS NO DECLARADAS: {dict(st.etiquetas_desconocidas)}")

    print("\n--- Paso de attacks.log → eventos etiquetados por fuente (sin la exfiltración) ---")
    if m.antes_del_primer_paso:
        print(f"  (antes del primer paso)            {dict(m.antes_del_primer_paso)}")
    for t, nombre, c in m.pasos:
        print(f"  {t.strftime('%d %H:%M:%S')} {nombre:28s} {dict(c) if c else '—'}")
    print(f"  exfiltración DNS de fondo (período entero): {dict(m.fondo)}")

    print("\n--- Huecos de etiquetado (se copian igual) ---")
    for fuente, hs in m.huecos.items():
        print(f"[{fuente}] {len(hs)}")
        for h in hs[:10]:
            print(f"      {h.ts.isoformat()} {_corto(h.src)} -> {_corto(h.dst)} origen={h.origen}")

    print("\n--- Nodos por ventana de 5 min (máximo / mediana / ventanas) ---")
    for k, (mx, med, n) in m.nodos_por_ventana.items():
        print(f"  {k:24s} {mx:6d} {med:8.1f} {n:6d}")

    print("\n--- Nodos-ventana positivos del tramo de carga (sujetos, 5 min disjuntas) ---")
    for k in sorted(m.positivos):
        top = ", ".join(f"{_corto(n)}×{c}" for n, c in m.sujetos_positivos[k].most_common(6))
        print(f"  {k:16s} {m.positivos[k]:6d}   {top}")

    print("\n--- Familias de P4 en el tramo de carga (centinela 4xx; contra el backbone) ---")
    print(f"  {'fuente':6s} {'familia':34s} {'líneas':>7s} {'estruct.':>9s} {'volum.':>7s} {'payload':>8s}")
    for (fuente, fam), c in sorted(m.familias_p4.items(), key=lambda x: (x[0][0], -x[1]["lineas"])):
        print(
            f"  {fuente:6s} {fam:34s} {c['lineas']:7d} {c['estructural']:9d} "
            f"{c['volumetrica']:7d} {c['solo_payload']:8d}"
        )

    print(f"\n--- Dominios registrados: {m.dominios}; con sufijo público dudoso: {m.dominios_dudosos}")


# --- CLI ---
def _duracion(texto: str) -> int:
    texto = texto.strip().lower()
    if texto.endswith("m"):
        return int(float(texto[:-1]) * 60)
    if texto.endswith("s"):
        return int(float(texto[:-1]))
    return int(float(texto))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Loader de AIT-LDS v2 → ClickHouse/Neo4j. Cuatro pilares, las mismas "
        "identidades. Lee desde el zip, sin extraer."
    )
    parser.add_argument(
        "--mode", choices=("seed", "load", "report", "reset", "mapping"), default="mapping",
        help="seed = backbone del baseline · load = tramo de carga · report = ventanas con "
        "novedad estructural · reset = borra el namespace del grafo · mapping = test de mapeo",
    )
    parser.add_argument("--testbed", help="russellmitchell, santos, … (fox exige --abrir-test)")
    parser.add_argument("--zip", help="default: entrenamiento/datos/raw/ait-lds-v2/<testbed>.zip")
    parser.add_argument("--netflows-zip", help="default: …/<testbed>_netflows.zip")
    parser.add_argument("--label-info", help="default: label_info.txt junto al zip de netflows")
    parser.add_argument("--source", default="all", help="auth,vpn,audit,flows,http,dns o all")
    parser.add_argument("--namespace", default=None, help="default: ait-<testbed>")
    parser.add_argument(
        "--rebase-end", default=None,
        help="load: ISO datetime donde cae el `end` de dataset.yaml. El mismo para las seis "
        "fuentes del testbed (ventanas conjuntas, ADR-23)",
    )
    parser.add_argument("--batch", type=int, default=4000, help="tamaño de lote")
    parser.add_argument(
        "--reset-namespace", dest="reset", action="store_true",
        help="seed: borra los nodos del namespace antes de sembrar",
    )
    parser.add_argument("--dry-run", action="store_true", help="parsea y cuenta, sin escribir")
    parser.add_argument(
        "--graph-activity", action="store_true",
        help="load: escribir también aristas de actividad en Neo4j (apagado por el ADR-19)",
    )
    parser.add_argument("--abrir-test", action="store_true", help="permite abrir un testbed de test")
    parser.add_argument("--window", default="5m", help="report: ventana (default 5m)")
    parser.add_argument("--stride", default="5m", help="report: paso (default 5m)")
    parser.add_argument("--datasets", default=None, help="report: coma-separados")
    args = parser.parse_args()

    if args.mode == "report" and args.datasets:
        return run_report(args.datasets.split(","), _duracion(args.window), _duracion(args.stride))
    if not args.testbed:
        parser.error("--testbed es obligatorio (salvo report con --datasets)")
    try:
        fuentes = elegir_fuentes(args.source)
    except ValueError as exc:
        parser.error(str(exc))

    if args.mode == "report":
        datasets = [dataset_de(args.testbed, f) for f in fuentes]
        return run_report(datasets, _duracion(args.window), _duracion(args.stride))

    if args.mode == "reset":
        from services.common.clients import get_neo4j_driver

        namespace = args.namespace or f"ait-{args.testbed}"
        driver = get_neo4j_driver()
        try:
            borrados = reset_namespace(driver, namespace, args.batch)
        finally:
            driver.close()
        print(f"namespace '{namespace}': {borrados} nodos borrados de Neo4j")
        return 0

    testbed = Testbed(
        args.testbed, args.zip, args.netflows_zip, args.label_info,
        namespace=args.namespace, permitir_reservado=args.abrir_test,
    )
    if args.mode == "mapping":
        imprimir_mapeo(mapear(testbed, fuentes))
        return 0
    if args.mode == "seed":
        run_seed(testbed, fuentes, batch=args.batch, dry_run=args.dry_run, reset=args.reset)
        return 0
    if not args.rebase_end:
        parser.error(
            "load exige --rebase-end: las seis fuentes de un testbed llevan el MISMO ancla, "
            "o sus identidades dejan de coincidir en la ventana"
        )
    fin = datetime.fromisoformat(args.rebase_end)
    fin = fin.replace(tzinfo=UTC) if fin.tzinfo is None else fin.astimezone(UTC)
    run_load(
        testbed, fuentes, rebase_end=fin, batch=args.batch, dry_run=args.dry_run,
        graph_activity=args.graph_activity,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
