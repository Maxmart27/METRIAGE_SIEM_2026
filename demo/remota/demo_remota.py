#!/usr/bin/env python3
"""Demo remota multipilar de METRIAGE: sólo HTTP, sin el repositorio.

Corre un falso positivo y una amenaza por cada clase de arista de los cuatro pilares
(`[:PIDIO]` y `[:CONSULTO]` por separado), más el caso de la regla determinista de
supresión, contra un SIEM desplegado y usando sólo sus dos superficies públicas:

    Ingest Gateway  (`POST /events/batch`, cabecera `X-Ingest-Key`)
    SOC API         (`Authorization: Bearer <jwt>` tras `POST /auth/login`)

Se copia este archivo a cualquier máquina con Python 3.11 y `httpx`. La detección, la
severidad y la explicación las decide el SIEM: el script inyecta telemetría, mira la
bandeja y, en el ensayo `ciclo`, firma los veredictos por el endpoint del frontend.
No valida niveles de severidad: en el replay verifica que la escalada haya actuado
(`severity_reason`), porque un activo que ya nace `critical` no puede subir.

Requisito del servidor
----------------------
El reset y la siembra (`POST /admin/demo/reset|seed`) exigen
`SOC_DEMO_SANDBOX_ENABLED=true` en el `.env` del despliegue (apagado, responden 404) y
un usuario con `admin:all`. El sandbox sólo toca claves del namespace `demo`, ninguna IP
ni activo real. No borra eventos de ClickHouse, porque están sellados en la cadena de
custodia: salen solos de la ventana de inferencia.

Conexión (argumento o variable de entorno)
------------------------------------------
    --ingest-url   METRIAGE_INGEST_URL    p. ej. https://siem.ejemplo:8000
    --soc-url      METRIAGE_SOC_URL       p. ej. https://siem.ejemplo:8001
    --ingest-key   METRIAGE_INGEST_KEY
    --user         METRIAGE_USER
    --password     METRIAGE_PASSWORD      (si falta y hay terminal, se pide)
    --otp          METRIAGE_OTP           (sólo si la cuenta tiene MFA)
    --ca-cert RUTA / --insecure           TLS con certificado propio

Escenas (`--escena`, alias `--scene`)
-------------------------------------
    preflight   salud de las dos APIs, login, ventana/umbral/motor y sandbox
    reset       limpia el namespace `demo` (`--dry-run` sólo cuenta;
                `--esperar-ventana` espera a que la corrida anterior salga
                de la ventana de inferencia)
    seed        siembra 79 activos con ficha (rol, criticidad, dueño) y 100
                relaciones ya autorizadas `[:VALIDADO]`
    baseline    tráfico normal de los cuatro pilares
    p1 p2 p3 p4-web p4-db
                una clase de arista: su falso positivo y su amenaza (p3, en dos
                ventanas). Imprime la ficha de cada caso, espera las dos alertas
                y las narra. Con `--veredictos manual` (el default acá) espera a
                que el analista las resuelva; con `auto` las firma el script
    supresion   tras el FP de p4-web: el mismo activo vuelve a cruzar el umbral
                sin ninguna relación nueva y la regla determinista lo cierra
    replay      `--pilar p1..p4-db|todos`: el mismo tráfico tras los veredictos.
                El falso positivo ya no molesta y la amenaza vuelve escalada
    ciclo       ensayo completo: reset → seed → baseline → cada escena con sus
                veredictos y su replay → supresión → reset final. Termina con la
                tabla PASA/FALLA (86 criterios). Dura ~37 min: va una escena por
                ventana de inferencia, porque varios incidentes juntos bajan el
                z-score de los más chicos

Ejemplos
--------
    export METRIAGE_INGEST_URL=https://siem.ejemplo:8000
    export METRIAGE_SOC_URL=https://siem.ejemplo:8001
    export METRIAGE_INGEST_KEY=…  METRIAGE_USER=…  METRIAGE_PASSWORD=…

    python demo_remota.py --escena preflight
    python demo_remota.py --escena ciclo --reporte-json reporte.json

    # en vivo, con el analista resolviendo en el frontend
    python demo_remota.py --escena reset --esperar-ventana
    python demo_remota.py --escena seed
    python demo_remota.py --escena p3
    python demo_remota.py --escena replay --pilar p3

Códigos de salida: 0 todo cumplido · 1 algún criterio sin cumplir · 2 problema de
entorno (no responde, credenciales, sandbox apagado) · 130 interrumpido.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import random
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

try:
    import httpx
except ModuleNotFoundError:  # pragma: no cover
    print(
        "\n  Falta `httpx` en este intérprete:\n"
        f'    "{sys.executable}" -m pip install "httpx>=0.27"\n',
        file=sys.stderr,
    )
    raise SystemExit(2) from None

# --- Escenario: topología corporativa en el namespace `demo` ---
# Todo activo es una clave del ADR-10 `tipo:demo:id`, también los de red: borrar por un
# prefijo de IP podría alcanzar una red real.
NS = "demo"

#: Clase de arista de actividad → pilar (ADR-11). Copiado y no importado: el script no
#: depende del repositorio.
PILAR_DE_REL = {
    "AUTENTICO_EN": "identity",
    "EJECUTO": "host",
    "CONECTO": "network",
    "PIDIO": "appdb",
    "CONSULTO": "appdb",
}

#: Tipos que pueden ser el activo de una alerta; los demás son evidencia.
TIPOS_SUJETO = frozenset({"ip", "host", "usuario", "cuenta"})


def k(tipo: str, ident: str) -> str:
    """Clave `tipo:demo:ident`."""
    return f"{tipo}:{NS}:{ident}"


def partes(clave: str) -> tuple[str, str, str] | None:
    """`(tipo, namespace, id)` de una clave; `None` si no tiene esa forma."""
    trozos = clave.split(":", 2)
    if len(trozos) != 3 or not trozos[2]:
        return None
    return trozos[0], trozos[1], trozos[2]


def del_escenario(clave: str) -> bool:
    p = partes(str(clave))
    return p is not None and p[1] == NS


def es_sujeto(clave: str) -> bool:
    p = partes(str(clave))
    return p is not None and p[0] in TIPOS_SUJETO


@dataclass(frozen=True)
class Activo:
    id: str
    name: str
    role: str
    criticality: str  # alta | media | baja: el impacto de negocio que usa la matriz del SIEM
    owner: str | None = None


def _host(nombre: str, rol: str, crit: str, dueno: str) -> Activo:
    return Activo(k("host", nombre), nombre, rol, crit, dueno)


# --- infraestructura ---
# La criticidad es el eje de impacto de la matriz de severidad del SIEM (score × criticidad).
# El modelo no la ve: no cambia ningún score.
DC = k("host", "SRV-DC-01")
FILE_SRV = k("host", "SRV-FILE-01")
DB_SRV = k("host", "SRV-DB-01")
BACKUP = k("host", "SRV-BACKUP-02")
WSUS = k("host", "SRV-WSUS-01")
REPORTES = k("host", "SRV-REPORTES-01")
ETL = k("host", "SRV-ETL-01")
ERP = k("host", "SRV-ERP-01")
TESORERIA = k("host", "SRV-TESORERIA-01")
RRHH_SRV = k("host", "SRV-RRHH-01")
ADMIN_WS = k("host", "WS-ADMIN-01")

SERVIDORES = [
    _host("SRV-DC-01", "Domain Controller", "alta", "Infraestructura"),
    _host("SRV-FILE-01", "File Server", "alta", "Infraestructura"),
    _host("SRV-DB-01", "Servidor de base de datos", "alta", "Datos"),
    _host("SRV-BACKUP-02", "Backup Server", "media", "Infraestructura"),
    _host("SRV-WSUS-01", "Update Server", "baja", "Infraestructura"),
    _host("SRV-REPORTES-01", "Servidor de reportes de ventas", "baja",
          "Inteligencia de negocio"),
    _host("SRV-ETL-01", "Servidor de integración de datos", "media", "Inteligencia de negocio"),
    _host("SRV-ERP-01", "ERP", "alta", "Finanzas"),
    _host("SRV-TESORERIA-01", "Servidor de tesorería", "alta", "Finanzas"),
    _host("SRV-RRHH-01", "Servidor de legajos", "alta", "Recursos Humanos"),
    _host("WS-ADMIN-01", "Estación de administración", "media", "Mesa de Ayuda TI"),
]
SERVIDORES_SENSIBLES = [ERP, TESORERIA, RRHH_SRV]

# 10 puestos: WS-CORP-010 … WS-CORP-019, con el de contaduría en el 014
PUESTOS = [
    k("host", "WS-CONTA-014" if n == 14 else f"WS-CORP-{n:03d}") for n in range(10, 20)
]
COMPROMETIDO = k("host", "WS-CONTA-014")   # P3, amenaza
HOST_P2 = k("host", "WS-CORP-017")         # P2, amenaza
CLIENTE_P4 = k("host", "WS-CORP-012")      # P4 web, amenaza

#: Puestos que protagonizan un caso, con su criticidad y su dueño. Ningún otro caso los usa
#: como destino: un activo que recibe una relación nueva también puede alertar, y esa alerta
#: absorbería la del caso propio.
_PUESTOS_SUJETO = {COMPROMETIDO: ("alta", "Contaduría"),
                   HOST_P2: ("media", "Compras"),
                   CLIENTE_P4: ("media", "Recursos Humanos")}
PUESTOS_LIBRES = [ws for ws in PUESTOS if ws not in _PUESTOS_SUJETO]

ESTACIONES = [
    Activo(ws, ws.split(":", 2)[2], "Workstation",
           *_PUESTOS_SUJETO.get(ws, ("baja", "Administración")))
    for ws in PUESTOS
]

# --- identidades ---
USUARIO_DE = {ws: k("usuario", f"u.corp{ws[-3:]}") for ws in PUESTOS}
SOPORTE = k("usuario", "u.soporte")                   # P1, falso positivo
ADMIN_TI = k("usuario", "u.admin01")
USUARIO_P1_TP = USUARIO_DE[k("host", "WS-CORP-016")]  # P1, amenaza
SVC_BI = k("cuenta", "svc_bi")                        # P4 base de datos, amenaza

IDENTIDADES = [
    *(Activo(u, u.split(":", 2)[2], "Cuenta de usuario", "baja", "Administración")
      for u in USUARIO_DE.values()),
    Activo(SOPORTE, "u.soporte", "Cuenta de soporte técnico", "media", "Mesa de Ayuda TI"),
    Activo(ADMIN_TI, "u.admin01", "Cuenta de administración TI", "media", "Mesa de Ayuda TI"),
    Activo(SVC_BI, "svc_bi", "Cuenta de servicio del data warehouse", "alta",
           "Inteligencia de negocio"),
]

# --- binarios (pilar 2) ---
BIN_OFICINA = [k("proceso", b) for b in ("svchost.exe", "outlook.exe")]
BIN_DESPLIEGUE = [
    k("proceso", b)
    for b in (
        "deploy-agent.exe", "inventario-ti.exe", "auditoria-cfg.exe",
        "sccm-client.exe", "patch-scan.exe", "backup-verify.exe",
    )
]
BIN_OFENSIVOS = [
    k("proceso", b)
    for b in (
        "procdump.exe", "psexec.exe", "mimikatz.exe", "rclone.exe",
        "nc.exe", "wmic.exe", "certutil.exe", "bitsadmin.exe",
    )
]

# --- endpoints y tablas (pilar 4) ---
URL_HOME = k("url", "/intranet/home")
URL_REPORTES_V1 = [k("url", p) for p in ("/api/v1/reportes/ventas", "/api/v1/reportes/stock")]
URL_REPORTES_V2 = [
    k("url", f"/api/v2/reportes/{x}")
    for x in ("ventas", "stock", "clientes", "kpi", "margenes", "cobranzas")
]
URL_ADMIN = [
    k("url", p)
    for p in (
        "/admin/users", "/admin/export", "/admin/config",
        "/rrhh/export", "/finanzas/export", "/api/v1/dump",
    )
]
# Las dos tablas que el ETL y la cuenta de BI ya consultan.
TABLA_PEDIDOS = k("objeto_db", "ventas.pedidos")
TABLA_BI = k("objeto_db", "bi.ventas_diarias")
TABLAS_CIERRE = [
    k("objeto_db", t)
    for t in (
        "contabilidad.asientos", "contabilidad.balances", "ventas.facturas",
        "compras.ordenes", "tesoreria.conciliaciones", "stock.movimientos",
    )
]
TABLAS_SENSIBLES = [
    k("objeto_db", t)
    for t in (
        "rrhh.salarios", "rrhh.legajos", "finanzas.pagos",
        "finanzas.cuentas_bancarias", "clientes.tarjetas", "clientes.datos_personales",
    )
]


def _objeto(clave: str, rol: str, crit: str) -> Activo:
    return Activo(clave, clave.split(":", 2)[2], rol, crit, None)


OBJETOS = [
    *(_objeto(b, "Binario", "baja") for b in BIN_OFICINA),
    *(_objeto(b, "Binario de despliegue", "media") for b in BIN_DESPLIEGUE),
    *(_objeto(b, "Binario", "alta") for b in BIN_OFENSIVOS),
    _objeto(URL_HOME, "Endpoint", "baja"),
    *(_objeto(u, "Endpoint", "media") for u in URL_REPORTES_V1 + URL_REPORTES_V2),
    *(_objeto(u, "Endpoint", "alta") for u in URL_ADMIN),
    _objeto(TABLA_PEDIDOS, "Tabla", "media"),
    _objeto(TABLA_BI, "Tabla", "media"),
    *(_objeto(t, "Tabla contable", "media") for t in TABLAS_CIERRE),
    *(_objeto(t, "Tabla con datos personales", "alta") for t in TABLAS_SENSIBLES),
]

ACTIVOS: list[Activo] = [*SERVIDORES, *ESTACIONES, *IDENTIDADES, *OBJETOS]
NOMBRES: dict[str, str] = {a.id: a.name for a in ACTIVOS}


def nombre(clave: str) -> str:
    return NOMBRES.get(clave) or clave.split(":", 2)[-1]


# --- Tráfico ---
@dataclass(frozen=True)
class Flujo:
    """Un par de red (pilar 3): `n` flujos de `bytes_` bytes cada uno."""

    src: str
    dst: str
    puerto: int
    proto: str
    n: int
    bytes_: int


@dataclass(frozen=True)
class Accion:
    """Un par de identidad, host o app/DB: `n` eventos de `accion`.

    `bytes_` (sólo app/DB): tamaño típico de la respuesta; 0 = el de un pedido
    común (2–20 kB).
    """

    src: str
    dst: str
    pilar: str
    accion: str
    n: int
    resultado: str = "success"
    bytes_: int = 0


Spec = Flujo | Accion

CON_SESION = [*PUESTOS, ADMIN_WS]
USUARIOS_CON_PUESTO = [*USUARIO_DE.items(), (ADMIN_WS, ADMIN_TI)]


def trafico_normal() -> list[Spec]:
    """Lo normal de una oficina, todo sobre relaciones ya autorizadas."""
    specs: list[Spec] = []
    for ws in CON_SESION:
        specs += [
            Flujo(ws, DC, 88, "TCP", 6, 1_400),          # Kerberos
            Flujo(ws, FILE_SRV, 445, "TCP", 5, 24_000),  # SMB de oficina
            Flujo(WSUS, ws, 8530, "TCP", 3, 60_000),     # parches
        ]
    specs.append(Flujo(REPORTES, DB_SRV, 5432, "TCP", 4, 80_000))
    specs.append(Flujo(ETL, DB_SRV, 5432, "TCP", 4, 120_000))
    # la administración de los servidores de negocio, desde su estación y su cuenta
    specs += [Flujo(ADMIN_WS, s, 3389, "TCP", 2, 300_000) for s in SERVIDORES_SENSIBLES]
    for ws, u in USUARIOS_CON_PUESTO:
        specs += [
            Accion(u, ws, "identity", "logon", 4),
            Accion(u, DC, "identity", "kerberos_tgt", 6),
        ]
    specs += [Accion(ADMIN_TI, s, "identity", "logon", 2) for s in SERVIDORES_SENSIBLES]
    for ws in CON_SESION:
        specs += [Accion(ws, b, "host", "process_create", 5) for b in BIN_OFICINA]
    specs += [Accion(ws, URL_HOME, "appdb", "http_request", 8) for ws in PUESTOS]
    specs += [Accion(REPORTES, u, "appdb", "http_request", 6) for u in URL_REPORTES_V1]
    specs.append(Accion(REPORTES, TABLA_PEDIDOS, "appdb", "db_query", 6))
    specs.append(Accion(ETL, TABLA_PEDIDOS, "appdb", "db_query", 6))
    specs.append(Accion(SVC_BI, TABLA_BI, "appdb", "db_query", 8))
    return specs


def _pares(specs: Iterable[Spec]) -> list[tuple[str, str]]:
    vistos: dict[tuple[str, str], None] = {}
    for s in specs:
        vistos.setdefault((s.src, s.dst), None)
    return list(vistos)


#: Lo que la organización ya autorizó: exactamente los pares del tráfico normal.
BACKBONE: list[tuple[str, str]] = _pares(trafico_normal())

# --- los diez casos ---
# Reglas del escenario:
# - Ningún destino de un caso es el sujeto de otro: un activo que recibe una relación nueva
#   también puede alertar, y la deduplicación absorbería la alerta del caso propio
#   (`test_ningun_destino_es_sujeto_de_otro_caso`).
# - La ronda no pasa por el puesto de u.corp016, vecino validado del sujeto de la amenaza de la
#   misma ventana (`test_en_una_ventana_ningun_destino_es_vecino_del_otro_sujeto`).
RONDA_SOPORTE = [ws for ws in PUESTOS_LIBRES if ws != k("host", "WS-CORP-016")]
# Servidores donde u.corp016 nunca había entrado. El DC no sirve: su Kerberos ya está en el
# backbone.
DESTINOS_P1_TP = [FILE_SRV, DB_SRV, WSUS, ERP, TESORERIA, RRHH_SRV]
# Nueve pares: con 7, el score medido quedaba al borde del umbral (0,82 contra 0,80); con 10 o
# más, el SIEM lo leería como barrido (T1046).
RESPALDADOS = [*PUESTOS_LIBRES, FILE_SRV, ERP]
# Con las dos listas, diez pares nuevos: el fan-out que el SIEM lee como barrido (T1046).
BARRIDO_SMB = [*PUESTOS_LIBRES, DB_SRV]
BARRIDO_RDP = [TESORERIA, ERP]


def _p1_fp() -> list[Spec]:
    return [Accion(SOPORTE, ws, "identity", "logon", 6) for ws in RONDA_SOPORTE]


def _p1_tp() -> list[Spec]:
    specs: list[Spec] = []
    for d in DESTINOS_P1_TP:
        specs.append(Accion(USUARIO_P1_TP, d, "identity", "logon", 3, "failure"))
        specs.append(Accion(USUARIO_P1_TP, d, "identity", "logon", 2, "success"))
    return specs


def _p2_fp() -> list[Spec]:
    return [Accion(ADMIN_WS, b, "host", "process_create", 3) for b in BIN_DESPLIEGUE]


def _p2_tp() -> list[Spec]:
    return [Accion(HOST_P2, b, "host", "process_create", 3) for b in BIN_OFENSIVOS]


def _p3_fp() -> list[Spec]:
    return [Flujo(BACKUP, d, 445, "TCP", 40, 5_200_000) for d in RESPALDADOS]


def _p3_tp() -> list[Spec]:
    specs: list[Spec] = [Flujo(COMPROMETIDO, d, 445, "TCP", 12, 180_000) for d in BARRIDO_SMB]
    specs += [Flujo(COMPROMETIDO, d, 3389, "TCP", 20, 900_000) for d in BARRIDO_RDP]
    specs.append(Flujo(COMPROMETIDO, DC, 3389, "TCP", 20, 900_000))         # RDP al DC
    specs.append(Flujo(COMPROMETIDO, FILE_SRV, 445, "TCP", 18, 2_400_000))  # exfiltración
    return specs


def _p4web_fp() -> list[Spec]:
    return [Accion(REPORTES, u, "appdb", "http_request", 10) for u in URL_REPORTES_V2]


def _p4web_tp() -> list[Spec]:
    return [Accion(CLIENTE_P4, u, "appdb", "http_request", 12) for u in URL_ADMIN]


def _p4db_fp() -> list[Spec]:
    return [Accion(ETL, t, "appdb", "db_query", 8) for t in TABLAS_CIERRE]


def _p4db_tp() -> list[Spec]:
    return [Accion(SVC_BI, t, "appdb", "db_query", 10) for t in TABLAS_SENSIBLES]


@dataclass(frozen=True)
class Caso:
    """Un incidente del escenario y su ficha para el presentador.

    `negocio` es lo que pasa en la empresa; `observar`, qué mirar cuando aparece.
    """

    sujeto: str
    veredicto: str  # false_positive | true_positive
    titulo: str
    specs: Callable[[], list[Spec]]
    notas: str
    negocio: str = ""
    observar: str = ""

    @property
    def es_fp(self) -> bool:
        return self.veredicto == "false_positive"


@dataclass(frozen=True)
class Pilar:
    """Una escena: el falso positivo y la amenaza de una clase de arista.

    Con `ventanas_separadas`, el FP y la amenaza van en ventanas distintas: en red, el
    barrido hunde el z-score del backup y su alerta no sale.
    """

    clave: str
    pilar: str  # identity | host | network | appdb
    rel: str    # la clase de arista que tiene que dominar la evidencia
    titulo: str
    fp: Caso
    tp: Caso
    ventanas_separadas: bool = False


PILARES: dict[str, Pilar] = {
    "p1": Pilar(
        "p1", "identity", "AUTENTICO_EN", "identidad",
        Caso(SOPORTE, "false_positive",
             "u.soporte inicia sesión en 6 puestos donde nunca había entrado",
             _p1_fp, "Demo: ronda de mantenimiento de Mesa de Ayuda, validada.",
             negocio="Mesa de Ayuda estrena una ronda de mantenimiento preventivo: la "
                     "cuenta de soporte entra a 6 puestos de Administración a actualizar "
                     "el antivirus.",
             observar="Bandeja: «Autenticación inusual — u.soporte → …». Grafo: 6 aristas "
                      "AUTENTICO_EN nuevas que salen de la cuenta. XAI: pesan las "
                      "autenticaciones nunca vistas."),
        Caso(USUARIO_P1_TP, "true_positive",
             "u.corp016 falla y entra en 6 servidores donde nunca había entrado",
             _p1_tp, "Demo: credencial comprometida, cuenta deshabilitada.",
             negocio="La cuenta de un empleado de Administración, que sólo usa su puesto, "
                     "aparece intentando entrar al ERP, a tesorería, a legajos y a la base: "
                     "tres fallos y después éxito en cada servidor.",
             observar="Bandeja: «Autenticación inusual — u.corp016 → …», más severa que la "
                      "de soporte. XAI: autenticaciones fallidas y nunca vistas. MITRE T1078."),
    ),
    "p2": Pilar(
        "p2", "host", "EJECUTO", "endpoints",
        Caso(ADMIN_WS, "false_positive",
             "WS-ADMIN-01 ejecuta 6 herramientas nuevas de despliegue e inventario",
             _p2_fp, "Demo: herramientas de despliegue aprobadas por TI.",
             negocio="TI empaqueta el agente de inventario nuevo desde la estación de "
                     "administración: deploy-agent, sccm-client, patch-scan…, aprobados por "
                     "el comité de cambios.",
             observar="Bandeja: «Ejecución inusual — WS-ADMIN-01 → …». Grafo: 6 aristas "
                      "EJECUTO hacia binarios de despliegue. XAI: binarios nunca ejecutados."),
        Caso(HOST_P2, "true_positive",
             "WS-CORP-017 ejecuta procdump, psexec, mimikatz, rclone y otros 4",
             _p2_tp, "Demo: post-explotación en el puesto, aislado.",
             negocio="Un puesto de Compras, que sólo corre Outlook, ejecuta de golpe 8 "
                     "herramientas de volcado de credenciales, ejecución remota y "
                     "exfiltración.",
             observar="Bandeja: «Ejecución inusual — WS-CORP-017 → …», más severa que la de "
                      "TI. Grafo: 8 binarios nuevos colgando del puesto. MITRE T1204."),
    ),
    "p3": Pilar(
        "p3", "network", "CONECTO", "red",
        Caso(BACKUP, "false_positive",
             "SRV-BACKUP-02 empieza a respaldar 7 puestos, el file server y el ERP",
             _p3_fp, "Demo: política de backup nueva, validada con Infraestructura.",
             negocio="Infraestructura activa la política de backup nueva: el servidor de "
                     "backup copia por SMB los puestos de Administración, el file server y "
                     "el ERP.",
             observar="Bandeja: «Movimiento lateral — SRV-BACKUP-02 → …», TCP · puerto 445 "
                      "(T1021.002). Grafo: 9 conexiones nuevas desde un servidor que no "
                      "tenía ninguna validada."),
        Caso(COMPROMETIDO, "true_positive",
             "WS-CONTA-014 barre 8 equipos por SMB y abre RDP a tesorería y al ERP",
             _p3_tp, "Demo: movimiento lateral confirmado, puesto aislado.",
             negocio="El puesto de la contadora, que sólo habla con el DC y el file server, "
                     "barre por SMB los puestos de Administración y la base de datos, y "
                     "abre escritorio remoto contra tesorería y el ERP.",
             observar="Bandeja: «Movimiento lateral — WS-CONTA-014 → …» con T1021.002 (SMB), "
                      "T1021.001 (RDP) y T1046 (barrido). XAI: conexiones y pares nuevos."),
        ventanas_separadas=True,
    ),
    "p4-web": Pilar(
        "p4-web", "appdb", "PIDIO", "aplicaciones (peticiones web)",
        Caso(REPORTES, "false_positive",
             "SRV-REPORTES-01 pide los 6 endpoints nuevos de /api/v2/reportes",
             _p4web_fp, "Demo: migración del tablero de ventas a la API v2, autorizada.",
             negocio="Inteligencia de negocio migra el tablero de ventas a la API v2: el "
                     "servidor de reportes empieza a pedir los 6 endpoints nuevos.",
             observar="Bandeja: «Petición inusual — SRV-REPORTES-01 → /api/v2/…» (T1213). "
                      "Grafo: 6 aristas PIDIO nuevas. XAI: endpoints nunca pedidos."),
        Caso(CLIENTE_P4, "true_positive",
             "WS-CORP-012 pide 6 endpoints de administración y exportación",
             _p4web_tp, "Demo: extracción de datos por la intranet, confirmada.",
             negocio="Un puesto de Recursos Humanos, que sólo abre la intranet, pide "
                     "/admin/users, /admin/export, /rrhh/export, /finanzas/export y "
                     "/api/v1/dump.",
             observar="Bandeja: «Petición inusual — WS-CORP-012 → …», más severa que la de "
                      "reportes. Grafo: 6 PIDIO hacia endpoints de criticidad alta."),
    ),
    "p4-db": Pilar(
        "p4-db", "appdb", "CONSULTO", "bases de datos (consultas)",
        Caso(ETL, "false_positive",
             "SRV-ETL-01 consulta por primera vez 6 tablas contables",
             _p4db_fp, "Demo: carga contable del cierre de mes, autorizada.",
             negocio="Cierre de mes: el ETL de Inteligencia de negocio estrena la carga "
                     "contable y consulta asientos, balances, facturas, órdenes de compra, "
                     "conciliaciones y movimientos de stock.",
             observar="Bandeja: «Consulta inusual — SRV-ETL-01 → …» (T1213.006, la "
                      "subtécnica de bases de datos; la web es T1213). Grafo: 6 aristas "
                      "CONSULTO hacia tablas contables. XAI: objetos nunca consultados."),
        Caso(SVC_BI, "true_positive",
             "svc_bi consulta 6 tablas con datos personales que nunca había tocado",
             _p4db_tp, "Demo: credencial de servicio filtrada, rotada y bloqueada.",
             negocio="La cuenta de servicio del data warehouse, que sólo lee "
                     "bi.ventas_diarias, consulta salarios, legajos, pagos, cuentas "
                     "bancarias, tarjetas y datos personales de clientes.",
             observar="Bandeja: «Consulta inusual — svc_bi → …»: el sujeto es una cuenta de "
                      "servicio, no un equipo. Grafo: 6 CONSULTO hacia tablas de criticidad "
                      "alta."),
    ),
}


def novedosos(caso: Caso) -> set[tuple[str, str]]:
    """Pares del caso que no están en el backbone."""
    return set(_pares(caso.specs())) - set(BACKBONE)


def cuerpo_seed() -> dict:
    """El body de `POST /admin/demo/seed`."""
    return {
        "namespace": NS,
        "assets": [asdict(a) for a in ACTIVOS],
        "validated": [{"src": s, "dst": d} for s, d in BACKBONE],
    }


# --- Eventos (esquema común del SIEM) ---
_TIPO_EVENTO = {"identity": "auth", "host": "process", "appdb": "http"}


def _entidad(clave: str) -> dict:
    tipo, ns, ident = clave.split(":", 2)
    return {"type": tipo, "id": ident, "namespace": ns}


def _host_del_evento(src: str, dst: str) -> str:
    """Nombre del host al que pertenece el evento (el campo `host` del esquema)."""
    for clave in (src, dst):
        if clave.split(":", 1)[0] == "host":
            return nombre(clave)
    return ""


def evento_de_flujo(f: Flujo, cuando: datetime, rng: random.Random) -> dict:
    sport = rng.randint(49152, 65535)
    salida = max(1, int(f.bytes_ * rng.uniform(0.75, 1.25)))
    entrada = max(1, int(salida * rng.uniform(0.05, 0.25)))
    return {
        "event_time": cuando.isoformat(),
        "host": nombre(f.src),
        "src_ip": f.src,
        "dst_ip": f.dst,
        "src_port": sport,
        "dst_port": f.puerto,
        "proto": f.proto,
        "event_type": "netflow",
        "raw_message": (
            f"netflow proto={f.proto} sport={sport} dport={f.puerto} "
            f"in_bytes={entrada} out_bytes={salida}"
        ),
        "in_bytes": entrada,
        "out_bytes": salida,
        "pillar": "network",
        "src_entity": _entidad(f.src),
        "dst_entity": _entidad(f.dst),
    }


def _bytes_de_respuesta(a: Accion, rng: random.Random) -> int:
    """2–20 kB, o ±25 % alrededor de `a.bytes_`.

    Hace una sola tirada del generador en los dos casos: con la misma semilla, el resto de
    la corrida no cambia."""
    base = rng.randint(2_000, 20_000)
    if not a.bytes_:
        return base
    return int(a.bytes_ * (0.75 + 0.5 * (base - 2_000) / 18_000))


def evento_de_accion(a: Accion, cuando: datetime, rng: random.Random) -> dict:
    tipo_evento = "db" if a.accion == "db_query" else _TIPO_EVENTO[a.pilar]
    src_tipo = a.src.split(":", 1)[0]
    dst_tipo = a.dst.split(":", 1)[0]
    con_bytes = a.pilar == "appdb"
    return {
        "event_time": cuando.isoformat(),
        "host": _host_del_evento(a.src, a.dst),
        "user": a.src.split(":", 2)[2] if src_tipo in ("usuario", "cuenta") else "",
        "src_ip": a.src,
        "dst_ip": a.dst,
        "event_type": tipo_evento,
        # estable por acción: una plantilla de Drain3 por clase de evento
        "raw_message": (
            f"{tipo_evento} action={a.accion} src_type={src_tipo} dst_type={dst_tipo} "
            f"outcome={a.resultado}"
        ),
        "in_bytes": rng.randint(200, 2_000) if con_bytes else 0,
        "out_bytes": _bytes_de_respuesta(a, rng) if con_bytes else 0,
        "pillar": a.pilar,
        "action": a.accion,
        "outcome": a.resultado,
        "src_entity": _entidad(a.src),
        "dst_entity": _entidad(a.dst),
    }


def construir_eventos(
    specs: list[Spec], fin: datetime, minutos: float, intensidad: float, semilla: int
) -> list[dict]:
    """Expande los specs a eventos repartidos en los `minutos` previos a `fin`.

    `fin` es la hora **del servidor**: los eventos tienen que caer en su ventana de
    inferencia.
    """
    rng = random.Random(semilla)
    span = max(1.0, minutos * 60.0)
    eventos: list[tuple[datetime, dict]] = []
    for s in specs:
        for _ in range(max(1, int(round(s.n * intensidad)))):
            cuando = fin - timedelta(seconds=rng.uniform(1.0, span))
            ev = (
                evento_de_flujo(s, cuando, rng)
                if isinstance(s, Flujo)
                else evento_de_accion(s, cuando, rng)
            )
            eventos.append((cuando, ev))
    eventos.sort(key=lambda par: par[0])
    return [ev for _, ev in eventos]


# --- Consola ---
with contextlib.suppress(AttributeError, OSError, ValueError):  # pragma: no cover
    sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]

_ANSI = os.environ.get("NO_COLOR") is None and sys.stdout.isatty()
_T0 = time.monotonic()


def _c(texto: str, codigo: str) -> str:
    return f"\033[{codigo}m{texto}\033[0m" if _ANSI else texto


def ok(t: str) -> str:
    return _c(t, "32")


def mal(t: str) -> str:
    return _c(t, "31")


def aviso(t: str) -> str:
    return _c(t, "33")


def tenue(t: str) -> str:
    return _c(t, "2")


def negrita(t: str) -> str:
    return _c(t, "1")


def say(texto: str = "") -> None:
    if not texto:
        print()
        return
    s = int(time.monotonic() - _T0)
    print(f"{tenue(f'[{s // 60:02d}:{s % 60:02d}]')} {texto}", flush=True)


def detalle(texto: str) -> None:
    print(f"        {tenue(texto)}", flush=True)


def regla() -> None:
    print(tenue("-" * 74))


# --- Cliente HTTP de las dos superficies ---
class ErrorDeEntorno(Exception):
    """El entorno impide seguir: no responde, credenciales, sandbox apagado (exit 2)."""


class Siem:
    """Cliente HTTP de las dos superficies públicas del SIEM.

    `dormir` y `reloj` son inyectables para los tests.
    """

    def __init__(
        self,
        ingest_url: str,
        soc_url: str,
        ingest_key: str | None,
        *,
        verify: bool | str = True,
        transport: httpx.BaseTransport | None = None,
        dormir: Callable[[float], None] = time.sleep,
        reloj: Callable[[], float] = time.monotonic,
    ) -> None:
        cabeceras = {"X-Ingest-Key": ingest_key} if ingest_key else {}
        self.ingest = httpx.Client(
            base_url=ingest_url.rstrip("/"), verify=verify, timeout=30.0,
            transport=transport, headers=cabeceras,
        )
        self.soc = httpx.Client(
            base_url=soc_url.rstrip("/"), verify=verify, timeout=30.0, transport=transport
        )
        self.token: str | None = None
        self.desfase = timedelta(0)
        self.dormir = dormir
        self.reloj = reloj

    def cerrar(self) -> None:
        self.ingest.close()
        self.soc.close()

    # --- reloj del servidor ---
    def _anotar_fecha(self, resp: httpx.Response) -> None:
        """Desfase entre el reloj del servidor (cabecera `Date`) y el local."""
        fecha = resp.headers.get("date")
        if not fecha:
            return
        with contextlib.suppress(TypeError, ValueError):
            servidor = parsedate_to_datetime(fecha)
            if servidor.tzinfo is None:
                servidor = servidor.replace(tzinfo=UTC)
            self.desfase = servidor - datetime.now(UTC)

    def ahora_servidor(self) -> datetime:
        return datetime.now(UTC) + self.desfase

    # --- SOC API ---
    def _cabeceras(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.token}"} if self.token else {}

    def get(self, path: str, params: dict | None = None) -> tuple[int, dict | None]:
        """`(status, json)`; status 0 = no hubo respuesta."""
        try:
            resp = self.soc.get(path, params=params, headers=self._cabeceras())
        except httpx.HTTPError:
            return 0, None
        self._anotar_fecha(resp)
        try:
            return resp.status_code, resp.json()
        except ValueError:
            return resp.status_code, None

    def post(self, path: str, body: dict) -> tuple[int, dict | None]:
        try:
            resp = self.soc.post(path, json=body, headers=self._cabeceras())
        except httpx.HTTPError:
            return 0, None
        self._anotar_fecha(resp)
        try:
            return resp.status_code, resp.json()
        except ValueError:
            return resp.status_code, None

    def login(self, usuario: str, clave: str, otp: str | None = None) -> None:
        cuerpo = {"username": usuario, "password": clave}
        if otp:
            cuerpo["otp"] = otp
        code, data = self.post("/auth/login", cuerpo)
        if code == 200 and data and data.get("access_token"):
            self.token = data["access_token"]
            if (data.get("user") or {}).get("must_change_password"):
                raise ErrorDeEntorno(
                    f"{usuario} tiene una clave temporal: cambiala en el frontend antes de la demo"
                )
            return
        motivo = (data or {}).get("detail") if isinstance(data, dict) else None
        if motivo == "mfa_requerido":
            raise ErrorDeEntorno("la cuenta tiene MFA: pasá el código con --otp (o METRIAGE_OTP)")
        if code == 0:
            raise ErrorDeEntorno(f"la SOC API no responde en {self.soc.base_url}")
        raise ErrorDeEntorno(f"login rechazado para {usuario} (HTTP {code}: {motivo or 'sin detalle'})")

    def salud(self, cual: str) -> dict | None:
        cliente = self.ingest if cual == "ingest" else self.soc
        try:
            resp = cliente.get("/health")
            self._anotar_fecha(resp)
            return resp.json()
        except (httpx.HTTPError, ValueError):
            return None

    # --- Ingest Gateway ---
    def enviar(self, eventos: list[dict], lote: int = 200, tasa: float = 2000.0) -> int:
        """`POST /events/batch` en lotes. Respeta el 503 + `Retry-After` de la cola."""
        if "X-Ingest-Key" not in self.ingest.headers:
            raise ErrorDeEntorno("falta la clave de ingesta: --ingest-key o METRIAGE_INGEST_KEY")
        enviados = 0
        pausa = (lote / tasa) if tasa > 0 else 0.0
        for i in range(0, len(eventos), lote):
            trozo = eventos[i : i + lote]
            for intento in range(6):
                try:
                    resp = self.ingest.post("/events/batch", json={"events": trozo})
                except httpx.HTTPError as exc:
                    if intento == 5:
                        raise ErrorDeEntorno(f"el gateway no responde: {exc}") from exc
                    self.dormir(2.0)
                    continue
                if resp.status_code == 202:
                    enviados += len(trozo)
                    break
                if resp.status_code == 503 and intento < 5:
                    espera = float(resp.headers.get("retry-after") or 5)
                    detalle(f"la cola de ingesta pide esperar {espera:g} s")
                    self.dormir(espera)
                    continue
                if resp.status_code in (401, 403):
                    raise ErrorDeEntorno(
                        f"el gateway rechazó la clave de ingesta (HTTP {resp.status_code}): "
                        f"{resp.text[:200]}"
                    )
                raise ErrorDeEntorno(f"el gateway respondió HTTP {resp.status_code}: {resp.text[:200]}")
            if pausa:
                self.dormir(pausa)
        return enviados


# --- La bandeja ---
@dataclass
class Marca:
    """Qué había en la bandeja ANTES de inyectar.

    Una detección es una alerta **nueva** (`id > ultimo_id`) o una viva cuyas `occurrences`
    crecieron: el SIEM deduplica sobre la alerta existente.
    """

    ultimo_id: int = 0
    vivas: dict[int, int] = field(default_factory=dict)


def alertas_del_escenario(siem: Siem) -> list[dict] | None:
    """Alertas (también las suprimidas) cuyo activo es del namespace `demo`."""
    code, data = siem.get(
        "/alerts", {"include_suppressed": "true", "limit": 500, "q": f":{NS}:"}
    )
    if code != 200 or not isinstance(data, dict):
        return None
    return [
        a for a in data.get("items", [])
        if any(del_escenario(n) for n in (a.get("target_nodes") or []))
    ]


def marca_de_agua(siem: Siem) -> Marca:
    """Estado actual de la bandeja, para reconocer después lo nuevo.

    `vivas` son las que pueden absorber una reobservación: las abiertas y las suprimidas.
    """
    alertas = alertas_del_escenario(siem) or []
    return Marca(
        ultimo_id=max((int(a["id"]) for a in alertas), default=0),
        vivas={
            int(a["id"]): int(a.get("occurrences") or 1)
            for a in alertas
            if a.get("suppressed") or a.get("status") != "resolved"
        },
    )


def es_deteccion(alerta: dict, marca: Marca) -> bool:
    if int(alerta["id"]) > marca.ultimo_id:
        return True
    previas = marca.vivas.get(int(alerta["id"]))
    return previas is not None and int(alerta.get("occurrences") or 1) > previas


def detecciones(alertas: list[dict], marca: Marca, sujetos: Iterable[str]) -> dict[str, dict]:
    """La detección más reciente de cada sujeto posterior a `marca`."""
    out: dict[str, dict] = {}
    for a in sorted(alertas, key=lambda x: int(x["id"])):
        if not es_deteccion(a, marca):
            continue
        for s in sujetos:
            if s in (a.get("target_nodes") or []):
                out[s] = a
    return out


def esperar_alertas(
    siem: Siem,
    sujetos: list[str],
    marca: Marca,
    timeout: float,
    al_detectar: Callable[[str, dict], None] | None = None,
    poll: float = 5.0,
) -> dict[str, dict]:
    """Consulta la bandeja hasta ver una detección de cada sujeto o agotar `timeout`.

    `al_detectar` se llama apenas aparece cada una.
    """
    limite = siem.reloj() + timeout
    vistos: dict[str, dict] = {}
    ultimo_aviso = siem.reloj()
    while True:
        for s, a in detecciones(alertas_del_escenario(siem) or [], marca, sujetos).items():
            if s not in vistos:
                vistos[s] = a
                if al_detectar:
                    al_detectar(s, a)
        if len(vistos) == len(sujetos) or siem.reloj() >= limite:
            return vistos
        if siem.reloj() - ultimo_aviso >= 30:
            detalle(f"·· esperando a la inferencia (quedan {int(limite - siem.reloj())} s)")
            ultimo_aviso = siem.reloj()
        siem.dormir(poll)


def detalle_alerta(siem: Siem, alert_id: int) -> dict | None:
    code, data = siem.get(f"/alerts/{alert_id}")
    return data if code == 200 and isinstance(data, dict) else None


def esperar_explicacion(siem: Siem, alert_id: int, timeout: float, poll: float = 5.0) -> str | None:
    limite = siem.reloj() + timeout
    while True:
        d = detalle_alerta(siem, alert_id) or {}
        if d.get("explanation"):
            return (d["explanation"] or {}).get("text") or ""
        if siem.reloj() >= limite:
            return None
        siem.dormir(poll)


def esperar_resolucion(siem: Siem, alert_id: int, timeout: float, poll: float = 5.0) -> dict | None:
    """Modo manual: espera a que el analista firme el veredicto en el frontend."""
    limite = siem.reloj() + timeout
    while True:
        d = detalle_alerta(siem, alert_id) or {}
        if d.get("resolution"):
            return d["resolution"]
        if siem.reloj() >= limite:
            return None
        siem.dormir(poll)


def evidencia(alerta: dict) -> dict[str, int]:
    conteo: dict[str, int] = {}
    for e in alerta.get("target_edges") or []:
        rel = str(e.get("rel") or "CONECTO")
        conteo[rel] = conteo.get(rel, 0) + 1
    return conteo


def pilar_dominante(alerta: dict) -> str | None:
    conteo: dict[str, int] = {}
    for rel, n in evidencia(alerta).items():
        p = PILAR_DE_REL.get(rel, "network")
        conteo[p] = conteo.get(p, 0) + n
    return max(conteo, key=lambda p: conteo[p]) if conteo else None


def rel_dominante(alerta: dict) -> str | None:
    """La clase de arista que más pesa en la evidencia. Distingue `PIDIO` de `CONSULTO`,
    que comparten pilar."""
    conteo = evidencia(alerta)
    return max(conteo, key=lambda r: conteo[r]) if conteo else None


# --- Informe ---
@dataclass
class Chequeo:
    paso: str
    descripcion: str
    ok: bool
    observado: str = ""


@dataclass
class Informe:
    chequeos: list[Chequeo] = field(default_factory=list)
    alertas: dict[str, dict] = field(default_factory=dict)
    resets: list[dict] = field(default_factory=list)
    inicio: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    def anotar(self, paso: str, descripcion: str, cumple: bool, observado: str = "") -> bool:
        self.chequeos.append(Chequeo(paso, descripcion, bool(cumple), observado))
        marca = ok("✓") if cumple else mal("✕")
        detalle(f"{marca} {descripcion}" + (f"  ({observado})" if observado else ""))
        return bool(cumple)

    @property
    def cumplido(self) -> bool:
        return all(c.ok for c in self.chequeos)

    def a_json(self) -> dict:
        return {
            "inicio": self.inicio,
            "fin": datetime.now(UTC).isoformat(),
            "cumplido": self.cumplido,
            "chequeos": [asdict(c) for c in self.chequeos],
            "alertas": self.alertas,
            "resets": self.resets,
        }


def resumen_alerta(alerta: dict) -> dict:
    return {
        "id": alerta.get("id"),
        "title": alerta.get("title"),
        "severity": alerta.get("severity"),
        "score": alerta.get("score"),
        "status": alerta.get("status"),
        "suppressed": alerta.get("suppressed"),
        "severity_reason": alerta.get("severity_reason"),
        "suppressed_reason": alerta.get("suppressed_reason"),
        "occurrences": alerta.get("occurrences"),
        "evidencia": evidencia(alerta),
        "mitre": [m.get("id") for m in alerta.get("mitre") or []],
    }


def narrar(sujeto: str, alerta: dict) -> None:
    """Una línea por alerta, en el momento en que aparece en la bandeja."""
    evid = ", ".join(f"{rel}×{n}" for rel, n in sorted(evidencia(alerta).items())) or "sin evidencia"
    estado = "suprimida" if alerta.get("suppressed") else str(alerta.get("status") or "")
    inc = negrita(f"INC-{int(alerta['id']):04d}")
    say(
        f"{inc} sobre {nombre(sujeto)} · "
        f"severidad {alerta.get('severity')} · score {float(alerta.get('score') or 0):.3f} · {estado}"
    )
    detalle(f"{alerta.get('title') or ''}")
    mitre = ", ".join(str(m.get("id")) for m in alerta.get("mitre") or [] if m.get("id"))
    detalle(f"evidencia: {evid}" + (f" · MITRE {mitre}" if mitre else ""))
    if alerta.get("severity_reason"):
        detalle(f"motivo de severidad: {alerta['severity_reason']}")
    if alerta.get("suppressed_reason"):
        detalle(f"motivo de supresión: {alerta['suppressed_reason']}")


_REL_LEGIBLE = {
    "AUTENTICO_EN": "autenticaciones", "EJECUTO": "ejecuciones", "CONECTO": "conexiones",
    "PIDIO": "peticiones web", "CONSULTO": "consultas a base de datos",
}


def _ficha(clave: str) -> str:
    a = next((x for x in ACTIVOS if x.id == clave), None)
    if a is None:
        return nombre(clave)
    return f"{a.name} · {a.role} · criticidad {a.criticality}" + (
        f" · dueño: {a.owner}" if a.owner else ""
    )


def presentar_caso(ctx: Ctx, rel: str, caso: Caso) -> None:
    """Imprime la ficha del caso: [Negocio] → [Telemetría] → [Observá] → [Veredicto]."""
    specs = caso.specs()
    eventos = sum(max(1, int(round(s.n * ctx.args.intensidad))) for s in specs)
    nuevos = len(novedosos(caso))
    if caso.es_fp:
        tipo, efecto = "FALSO POSITIVO esperado", (
            f"Falso positivo → gradúa los {nuevos} pares a [:MANTIENE_AUTORIZADO]; en el "
            "replay no vuelve (la novedad cae a cero), y el historial de auditoría queda."
        )
    else:
        tipo, efecto = "AMENAZA esperada", (
            f"Amenaza confirmada → marca los {nuevos} pares [:CONFIRMADO_MALICIOSO]; en el "
            "replay vuelve con la severidad escalada y el motivo a la vista."
        )
    say(negrita(f"{tipo} · {nombre(caso.sujeto)}") + f" — {caso.titulo}")
    detalle(f"[Negocio]    {_ficha(caso.sujeto)}")
    for linea in _envolver(caso.negocio):
        detalle(f"             {linea}")
    detalle(f"[Telemetría] {eventos} eventos · {nuevos} pares nuevos que salen de "
            f"{nombre(caso.sujeto)} ({_REL_LEGIBLE.get(rel, rel)}, [:{rel}])")
    for i, linea in enumerate(_envolver(caso.observar)):
        detalle(("[Observá]    " if i == 0 else "             ") + linea)
    for i, linea in enumerate(_envolver(efecto)):
        detalle(("[Veredicto]  " if i == 0 else "             ") + linea)


def _envolver(texto: str, ancho: int = 60) -> list[str]:
    import textwrap

    return textwrap.wrap(texto, ancho) if texto else []


# --- Contexto de la corrida ---
@dataclass
class Ctx:
    """Lo que comparten las escenas de una corrida.

    `resetear`, `sembrar` y `diagnosticar` son los ganchos de la demo local
    (`demo/demo_defensa.py`), que abre las bases desde el host. Sin ellos, el reset y la
    siembra van por HTTP al sandbox.
    """

    siem: Siem
    args: argparse.Namespace
    informe: Informe
    intervalo: int = 60
    ventana: int = 300
    umbral: float | None = None
    ultimo_envio: float = 0.0  # reloj del cliente (monotónico) del último envío
    resetear: Callable[[Ctx, bool, bool], dict] | None = None   # (ctx, esperar, dry_run)
    sembrar: Callable[[Ctx], dict] | None = None
    diagnosticar: Callable[[Ctx, Caso], list[str]] | None = None

    @property
    def timeout(self) -> float:
        return float(self.args.timeout or (self.intervalo * 3 + 60))


def inyectar(ctx: Ctx, specs: list[Spec], etiqueta: str) -> None:
    eventos = construir_eventos(
        specs, ctx.siem.ahora_servidor(), ctx.args.minutos, ctx.args.intensidad, ctx.args.semilla
    )
    enviados = ctx.siem.enviar(eventos, ctx.args.lote, ctx.args.tasa)
    ctx.ultimo_envio = ctx.siem.reloj()
    detalle(f"{etiqueta}: {len(_pares(specs))} pares · {enviados} eventos enviados")


def _duracion_a_segundos(valor: object, defecto: int) -> int:
    texto = str(valor or "").strip().lower()
    if not texto:
        return defecto
    unidades = {"s": 1, "m": 60, "h": 3600}
    try:
        if texto[-1] in unidades:
            return int(float(texto[:-1]) * unidades[texto[-1]])
        return int(float(texto))
    except ValueError:
        return defecto


# --- Escenas ---
def preflight(ctx: Ctx, *, exigir_sandbox: bool = True) -> None:
    """Salud, login, parámetros de la inferencia y, si se va a usar, el sandbox."""
    say(negrita("preflight"))
    siem = ctx.siem
    gw = siem.salud("ingest")
    if not gw or gw.get("status") != "ok":
        raise ErrorDeEntorno(
            f"el gateway de ingesta no está sano en {siem.ingest.base_url} ({gw or 'sin respuesta'})"
        )
    detalle(f"gateway  {siem.ingest.base_url}  {ok('ok')}")
    soc = siem.salud("soc")
    if not soc or soc.get("status") != "ok":
        raise ErrorDeEntorno(f"la SOC API no está sana en {siem.soc.base_url} ({soc or 'sin respuesta'})")
    detalle(f"soc-api  {siem.soc.base_url}  {ok('ok')}")

    a = ctx.args
    siem.login(a.user, a.password, a.otp)
    detalle(f"sesión JWT iniciada como {a.user}")

    code, cfg = siem.get("/settings")
    if code != 200 or not isinstance(cfg, dict):
        raise ErrorDeEntorno(f"GET /settings respondió HTTP {code}")
    ctx.intervalo = int(cfg.get("inference_interval_sec") or 60)
    ctx.ventana = _duracion_a_segundos(cfg.get("inference_window"), 300)
    ctx.umbral = cfg.get("alert_threshold")
    detalle(f"inferencia cada {ctx.intervalo} s · ventana {ctx.ventana} s · umbral {ctx.umbral}")
    motor = cfg.get("engine") or {}
    if motor.get("served"):
        detalle(f"motor: STGCN · {motor.get('checkpoint') or '?'}")
    elif motor.get("served") is False:
        detalle(aviso("motor: baseline de cold-start (el STGCN no se está sirviendo)"))
    else:
        detalle(aviso("motor: sin observación reciente"))
    desfase = siem.desfase.total_seconds()
    if abs(desfase) >= 5:
        detalle(aviso(f"el reloj del servidor difiere {desfase:+.0f} s: los eventos se fechan con el suyo"))

    if not exigir_sandbox:
        return
    code, data = siem.post("/admin/demo/reset", {"namespace": NS, "confirm": NS, "dry_run": True})
    _exigir_sandbox(code, data)
    detalle(f"sandbox `{NS}` {ok('habilitado')} · {_resumen_reset(data)}")


def _exigir_sandbox(code: int, data: dict | None) -> None:
    if code == 404:
        raise ErrorDeEntorno(
            "el sandbox de demo está apagado: poné SOC_DEMO_SANDBOX_ENABLED=true en el "
            ".env del despliegue y reiniciá la soc-api"
        )
    if code == 403:
        raise ErrorDeEntorno("al usuario le falta admin:all (o tiene un alcance restringido)")
    if code == 409:
        conflictos = (data or {}).get("detail", {})
        raise ErrorDeEntorno(f"el reset toca evidencia preservada o ajena: {conflictos}")
    if code != 200 or not isinstance(data, dict):
        raise ErrorDeEntorno(f"POST /admin/demo/reset respondió HTTP {code}: {data}")


def _resumen_reset(data: dict) -> str:
    neo = data.get("neo4j") or {}
    pg = data.get("postgres") or {}
    ch = data.get("clickhouse") or {}
    return (
        f"{neo.get('total_nodes', 0)} nodos y {neo.get('total_relationships', 0)} aristas en "
        f"Neo4j · {pg.get('alerts', 0)} alertas y {pg.get('asset_metadata', 0)} fichas en "
        f"PostgreSQL · {ch.get('events_last_24h')} eventos (24 h) en ClickHouse"
    )


def escena_reset(ctx: Ctx, *, esperar_ventana: bool, dry_run: bool = False) -> dict:
    if ctx.resetear is not None:
        return ctx.resetear(ctx, esperar_ventana, dry_run)
    say(negrita("reset") + (" (sólo cuenta)" if dry_run else " del namespace demo"))
    code, data = ctx.siem.post(
        "/admin/demo/reset", {"namespace": NS, "confirm": NS, "dry_run": dry_run}
    )
    _exigir_sandbox(code, data)
    assert data is not None
    ctx.informe.resets.append(data)
    detalle(("se borraría: " if dry_run else "borrado: ") + _resumen_reset(data))
    for tipo, n in (data.get("neo4j") or {}).get("relationships", {}).items():
        detalle(f"  [:{tipo}] × {n}")
    restos = data.get("remaining") or {}
    if not dry_run:
        if data.get("clean"):
            detalle(ok("estado virgen: 0 nodos, 0 alertas, 0 fichas del namespace"))
        else:
            detalle(aviso(f"quedaron restos: {restos}"))
    ch = data.get("clickhouse") or {}
    detalle(f"ClickHouse: {ch.get('note', '')}")
    if esperar_ventana and ch.get("window_clear_at"):
        limpio = datetime.fromisoformat(str(ch["window_clear_at"]))
        espera = (limpio - ctx.siem.ahora_servidor()).total_seconds() + 5
        if espera > 0:
            say(f"esperando {espera:.0f} s a que la corrida anterior salga de la ventana de inferencia")
            _dormir_con_aviso(ctx, espera)
    return data


def escena_seed(ctx: Ctx) -> dict:
    say(negrita("seed") + " — topología corporativa en el namespace demo")
    if ctx.sembrar is not None:
        data = ctx.sembrar(ctx)
    else:
        code, data = ctx.siem.post("/admin/demo/seed", cuerpo_seed())
        if code == 404:
            _exigir_sandbox(code, data)
        if code != 200 or not isinstance(data, dict):
            raise ErrorDeEntorno(f"POST /admin/demo/seed respondió HTTP {code}: {data}")
    detalle(
        f"{data.get('nodes_written')} activos con ficha · "
        f"{data.get('validated_written')} relaciones [:VALIDADO] · {data.get('assets_by_type')}"
    )
    detalle("ningún sujeto de un caso tiene validada la relación que va a estrenar:")
    detalle("de ahí nace cada alerta como novedad estructural")
    return data


def escena_baseline(ctx: Ctx) -> None:
    say(negrita("baseline") + " — tráfico normal de los cuatro pilares")
    inyectar(ctx, trafico_normal(), "tráfico normal")


def _firmar(ctx: Ctx, caso: Caso, alerta: dict, paso: str) -> dict | None:
    """Veredicto automático por `POST /alerts/{id}/feedback`, el endpoint del frontend."""
    if ctx.args.pausa_veredicto > 0:
        detalle(f"pausa de {ctx.args.pausa_veredicto:g} s antes de firmar (mostrala en el frontend)")
        ctx.siem.dormir(ctx.args.pausa_veredicto)
    etiqueta = "FALSO POSITIVO" if caso.es_fp else "AMENAZA CONFIRMADA"
    say(f"firmando {etiqueta} sobre INC-{int(alerta['id']):04d}")
    code, data = ctx.siem.post(
        f"/alerts/{alerta['id']}/feedback", {"verdict": caso.veredicto, "notes": caso.notas}
    )
    if code != 200:
        ctx.informe.anotar(paso, f"el veredicto sobre {nombre(caso.sujeto)} se registra", False,
                           f"HTTP {code}")
        return None
    return data or {}


def _esperar_manual(ctx: Ctx, caso: Caso, alerta: dict, paso: str) -> dict | None:
    etiqueta = "Falso positivo" if caso.es_fp else "Amenaza confirmada"
    say(f"resolvé INC-{int(alerta['id']):04d} en el frontend como «{etiqueta}» "
        f"(espero hasta {ctx.args.espera_manual:.0f} s)")
    res = esperar_resolucion(ctx.siem, int(alerta["id"]), ctx.args.espera_manual)
    if res is None:
        ctx.informe.anotar(paso, f"el analista resuelve la alerta de {nombre(caso.sujeto)}", False,
                           "sin veredicto a tiempo")
        return None
    ctx.informe.anotar(paso, f"el analista la cierra como {caso.veredicto}",
                       res.get("verdict") == caso.veredicto, str(res.get("verdict")))
    return res


def colaterales(siem: Siem, marca: Marca, esperados: Iterable[str]) -> list[dict]:
    """Detecciones posteriores a `marca` sobre un sujeto que no protagoniza el caso.

    El escenario está armado para que no las haya: un activo que **recibe** una relación
    nueva también puede alertar.
    """
    esperados = set(esperados)
    return [
        a for a in (alertas_del_escenario(siem) or [])
        if es_deteccion(a, marca)
        and any(es_sujeto(n) and n not in esperados for n in a.get("target_nodes") or [])
    ]


def _anotar_colaterales(ctx: Ctx, paso: str, marca: Marca, esperados: Iterable[str]) -> None:
    extra = colaterales(ctx.siem, marca, esperados)
    detalle_extra = ", ".join(
        f"INC-{int(a['id']):04d} {nombre(str((a.get('target_nodes') or ['?'])[0]))}"
        for a in extra
    )
    ctx.informe.anotar(paso, "ninguna alerta colateral (un destino que alerte solo)",
                       not extra, detalle_extra or "sólo los sujetos del caso")


def _diagnostico(ctx: Ctx, caso: Caso) -> None:
    if ctx.diagnosticar is None:
        return
    for linea in ctx.diagnosticar(ctx, caso):
        detalle(f"  {linea}")


def fase_pilar(ctx: Ctx, clave: str, veredictos: str) -> dict[str, dict]:
    """Inyecta el FP y la amenaza del pilar, espera las dos alertas y las resuelve."""
    p = PILARES[clave]
    inf = ctx.informe
    say(negrita(f"{clave} · {p.titulo}") + f" ({p.pilar}, [:{p.rel}])")
    for caso in (p.fp, p.tp):
        presentar_caso(ctx, p.rel, caso)

    marca = marca_de_agua(ctx.siem)
    if p.ventanas_separadas:
        # una ventana por caso: juntos, el más chico se hunde (ver `Pilar`)
        inyectar(ctx, trafico_normal() + p.fp.specs(), f"{nombre(p.fp.sujeto)} + tráfico normal")
        say(f"esperando a la inferencia (máx {ctx.timeout:.0f} s)")
        vistos = esperar_alertas(ctx.siem, [p.fp.sujeto], marca, ctx.timeout, narrar)
        pausa_entre_pilares(ctx, "que el falso positivo salga de la ventana antes de la amenaza")
        inyectar(ctx, trafico_normal() + p.tp.specs(), f"{nombre(p.tp.sujeto)} + tráfico normal")
        say(f"esperando a la inferencia (máx {ctx.timeout:.0f} s)")
        vistos |= esperar_alertas(ctx.siem, [p.tp.sujeto], marca, ctx.timeout, narrar)
    else:
        inyectar(ctx, trafico_normal() + p.fp.specs() + p.tp.specs(),
                 "incidentes + tráfico normal")
        say(f"esperando a la inferencia (máx {ctx.timeout:.0f} s) — la pantalla Incidentes "
            "las muestra al aparecer")
        vistos = esperar_alertas(ctx.siem, [p.fp.sujeto, p.tp.sujeto], marca, ctx.timeout, narrar)

    for caso in (p.fp, p.tp):
        paso = f"{clave}-{'fp' if caso.es_fp else 'tp'}"
        a = vistos.get(caso.sujeto)
        if not inf.anotar(paso, f"el SIEM alerta solo sobre {nombre(caso.sujeto)}", a is not None,
                          "" if a else f"sin alerta en {ctx.timeout:.0f} s"):
            _diagnostico(ctx, caso)
            continue
        assert a is not None
        inf.alertas[paso] = resumen_alerta(a)
        inf.anotar(paso, f"la evidencia son {_REL_LEGIBLE.get(p.rel, p.rel)} [:{p.rel}]",
                   rel_dominante(a) == p.rel,
                   ", ".join(f"{r}×{n}" for r, n in sorted(evidencia(a).items())))
        if caso.es_fp:
            inf.anotar(paso, "entra a la bandeja abierta (no hay un veredicto previo)",
                       not a.get("suppressed"))
        else:
            inf.anotar(paso, "sale sin escalada (nadie la confirmó todavía)",
                       not a.get("severity_reason"), str(a.get("severity_reason") or "sin motivo"))
        texto = esperar_explicacion(ctx.siem, int(a["id"]), 90)
        inf.anotar(paso, "el XAI+NLG escribe la justificación solo", bool(texto),
                   f"{len(texto)} caracteres" if texto else "no llegó en 90 s")
        if texto:
            inf.alertas[paso]["explicacion"] = texto
            detalle(f"«{texto[:220]}{'…' if len(texto) > 220 else ''}»")

    objetos = [
        a for a in (alertas_del_escenario(ctx.siem) or [])
        if es_deteccion(a, marca) and any(not es_sujeto(n) for n in a.get("target_nodes") or [])
    ]
    inf.anotar(clave, "ningún objeto (binario, endpoint, tabla) genera una alerta propia",
               not objetos, f"{len(objetos)} alertas sobre objetos" if objetos else "sólo sujetos")
    _anotar_colaterales(ctx, clave, marca, (p.fp.sujeto, p.tp.sujeto))

    for caso in (p.fp, p.tp):
        paso = f"{clave}-{'fp' if caso.es_fp else 'tp'}"
        a = vistos.get(caso.sujeto)
        if a is None:
            continue
        if veredictos == "auto":
            r = _firmar(ctx, caso, a, paso)
            if r is None:
                continue
        else:
            r = _esperar_manual(ctx, caso, a, paso)
            if r is None:
                continue
        if caso.es_fp:
            n = len(r.get("graduated_edges") or [])
            inf.anotar(paso, "el veredicto gradúa las relaciones al backbone [:MANTIENE_AUTORIZADO]",
                       n > 0, f"{n} aristas")
        else:
            n = len(r.get("confirmed_edges") or [])
            inf.anotar(paso, "el veredicto marca las relaciones [:CONFIRMADO_MALICIOSO]",
                       n > 0, f"{n} aristas")
    return vistos


def _ultima_resuelta(siem: Siem, sujeto: str, hasta_id: int) -> dict | None:
    candidatas = [
        a for a in (alertas_del_escenario(siem) or [])
        if sujeto in (a.get("target_nodes") or []) and int(a["id"]) <= hasta_id
        and a.get("status") == "resolved" and not a.get("suppressed")
    ]
    return max(candidatas, key=lambda a: int(a["id"])) if candidatas else None


def fase_replay(ctx: Ctx, clave: str) -> None:
    """El mismo tráfico tras los veredictos: el FP ya no molesta, la amenaza vuelve escalada."""
    p = PILARES[clave]
    inf = ctx.informe
    paso = f"{clave}-replay"
    say(negrita(f"replay {clave}") + " — exactamente el mismo tráfico, tras los veredictos")
    marca = marca_de_agua(ctx.siem)
    antes = _ultima_resuelta(ctx.siem, p.tp.sujeto, marca.ultimo_id)
    inyectar(ctx, trafico_normal() + p.fp.specs() + p.tp.specs(), "los dos incidentes otra vez")
    say(f"esperando a la inferencia (máx {ctx.timeout:.0f} s)")

    vistos = esperar_alertas(ctx.siem, [p.tp.sujeto], marca, ctx.timeout, narrar)
    a = vistos.get(p.tp.sujeto)
    if inf.anotar(paso, f"{nombre(p.tp.sujeto)} vuelve a la bandeja", a is not None):
        assert a is not None
        inf.alertas[paso] = resumen_alerta(a)
        # se verifica el motivo y no el nivel: la severidad la decide el SIEM
        motivo = str(a.get("severity_reason") or "")
        previa = f"antes {antes.get('severity')} → ahora {a.get('severity')}" if antes else \
            f"ahora {a.get('severity')}"
        inf.anotar(paso, "y vuelve con la escalada aplicada por el veredicto previo",
                   bool(motivo), f"{previa} · {motivo.split(':')[0] or 'sin motivo de severidad'}")

    # Con la amenaza en la bandeja, la inferencia ya puntuó esta ventana. Se da una pasada más
    # de margen al falso positivo.
    extra = esperar_alertas(ctx.siem, [p.fp.sujeto], marca, min(30.0, ctx.timeout), narrar)
    fp = extra.get(p.fp.sujeto)
    if fp is None:
        cumple, obs = True, "ni siquiera cruzó el umbral: el score bajó solo"
    elif fp.get("suppressed"):
        cumple, obs = True, "suprimida por la regla determinista"
    else:
        cumple, obs = False, f"volvió a la bandeja abierta (score {float(fp.get('score') or 0):.3f})"
    if fp is not None:
        inf.alertas[f"{clave}-replay-fp"] = resumen_alerta(fp)
    inf.anotar(paso, f"{nombre(p.fp.sujeto)} ya no molesta al analista", cumple, obs)
    _anotar_colaterales(ctx, paso, marca, (p.fp.sujeto, p.tp.sujeto))


# --- la regla determinista de supresión, actuando ---
@dataclass(frozen=True)
class Supresion:
    """Un activo ya resuelto como falso positivo vuelve a cruzar el umbral **sin ninguna
    relación nueva**: el caso en que actúa la regla `feedback_fp_sin_novedad`
    (`scoring.apply_feedback_policy`).

    En el replay la regla no se ve, porque el score cae solo al graduarse los pares.
    """

    clave: str          # la escena de la que depende (su FP tiene que estar resuelto)
    sujeto: str
    titulo: str
    specs: Callable[[], list[Spec]]
    negocio: str
    observar: str


def _supresion() -> list[Spec]:
    """Todo lo que el servidor de reportes tiene validado, a la vez y con 5× el volumen.

    Lo que cruza el umbral sin novedad es usar **muchos pares validados a la vez**
    (`distinct_peers`): medido con el STGCN servido, el volumen solo no alcanza. Los 6
    endpoints v2 están validados por el veredicto de `p4-web`.
    """
    k = 5
    return [
        *(Accion(REPORTES, u, "appdb", "http_request", 6 * k) for u in URL_REPORTES_V1),
        *(Accion(REPORTES, u, "appdb", "http_request", 10 * k) for u in URL_REPORTES_V2),
        Accion(REPORTES, TABLA_PEDIDOS, "appdb", "db_query", 6 * k),
        Flujo(REPORTES, DB_SRV, 5432, "TCP", 4 * k, 80_000),
    ]


SUPRESION = Supresion(
    "p4-web", REPORTES,
    "SRV-REPORTES-01 genera el cierre de mes con todo lo que ya tiene validado",
    _supresion,
    negocio="Cierre de mes: el servidor de reportes genera todos los reportes del período "
            "a la vez —la API v1, los 6 endpoints v2 que el analista ya validó, la tabla de "
            "pedidos y la base— con 5 veces el volumen de un día normal. Nada nuevo: sólo "
            "más, y todo junto.",
    observar="Bandeja: no entra a las abiertas. Con «Incluir suprimidas» aparece cerrada por "
             "la regla determinista (feedback_fp_sin_novedad), con el motivo y el incidente "
             "del falso positivo que la originó.",
)


def fase_supresion(ctx: Ctx) -> None:
    """La regla de supresión, actuando: mismo activo, mismos pares, más volumen."""
    s = SUPRESION
    inf = ctx.informe
    paso = "supresion"
    say(negrita("supresion · la regla determinista de supresión") +
        f" (depende del falso positivo de {s.clave})")
    previo = _ultima_resuelta(ctx.siem, s.sujeto, 10**12)
    veredicto = ((detalle_alerta(ctx.siem, int(previo["id"])) or {}).get("resolution")
                 or {}).get("verdict") if previo else None
    if not inf.anotar(paso, f"{nombre(s.sujeto)} ya tiene un veredicto de falso positivo",
                      veredicto == "false_positive",
                      f"INC-{int(previo['id']):04d}: {veredicto}" if previo else
                      f"corré antes --escena {s.clave} y resolvé su falso positivo"):
        return
    say(negrita(f"SUPRESIÓN esperada · {nombre(s.sujeto)}") + f" — {s.titulo}")
    detalle(f"[Negocio]    {_ficha(s.sujeto)}")
    for linea in _envolver(s.negocio):
        detalle(f"             {linea}")
    nuevos = set(_pares(s.specs())) - set(BACKBONE) - set(_pares(PILARES[s.clave].fp.specs()))
    eventos = sum(max(1, int(round(x.n * ctx.args.intensidad))) for x in s.specs())
    detalle(f"[Telemetría] {eventos} eventos · {len(_pares(s.specs()))} pares, "
            f"{len(nuevos)} nuevos: todos los graduó el veredicto anterior")
    for i, linea in enumerate(_envolver(s.observar)):
        detalle(("[Observá]    " if i == 0 else "             ") + linea)
    for i, linea in enumerate(_envolver(
        "No hace falta veredicto: la regla aplica el falso positivo ya firmado. Si el "
        "activo estableciera una relación nueva, dejaría de aplicar y la alerta volvería."
    )):
        detalle(("[Veredicto]  " if i == 0 else "             ") + linea)

    marca = marca_de_agua(ctx.siem)
    inyectar(ctx, trafico_normal() + s.specs(), "cierre de mes + tráfico normal")
    say(f"esperando a la inferencia (máx {ctx.timeout:.0f} s)")
    a = esperar_alertas(ctx.siem, [s.sujeto], marca, ctx.timeout, narrar).get(s.sujeto)
    if not inf.anotar(paso, f"el SIEM vuelve a marcar {nombre(s.sujeto)} sin ninguna relación nueva",
                      a is not None and not a.get("target_edges"),
                      ("sin alerta: el volumen no alcanzó el umbral" if a is None else
                       f"{len(a.get('target_edges') or [])} aristas novedosas")):
        return
    assert a is not None
    inf.alertas[paso] = resumen_alerta(a)
    motivo = str(a.get("suppressed_reason") or "")
    inf.anotar(paso, "la regla determinista la cierra: no entra a la bandeja abierta",
               bool(a.get("suppressed")) and "feedback_fp_sin_novedad" in motivo,
               motivo.split(":")[0] if motivo else "no quedó suprimida")
    texto = esperar_explicacion(ctx.siem, int(a["id"]), 90)
    if texto:
        inf.alertas[paso]["explicacion"] = texto
    inf.anotar(paso, "la explicación nombra la regla que la cerró",
               bool(texto) and "regla determinista de supresión" in (texto or ""),
               f"{len(texto)} caracteres" if texto else "no llegó en 90 s")
    _anotar_colaterales(ctx, paso, marca, (s.sujeto,))


def _dormir_con_aviso(ctx: Ctx, segundos: float) -> None:
    limite = ctx.siem.reloj() + segundos
    while (restante := limite - ctx.siem.reloj()) > 0:
        ctx.siem.dormir(min(30.0, restante))
        if limite - ctx.siem.reloj() > 1:
            detalle(f"·· quedan {int(limite - ctx.siem.reloj())} s")


def pausa_entre_pilares(ctx: Ctx, motivo: str = "que este pilar salga de la ventana "
                                               "antes del siguiente") -> None:
    """Hasta que el último envío salga de la ventana de inferencia (+15 s)."""
    if ctx.args.pausa != "auto":
        segundos = float(ctx.args.pausa)
    else:
        segundos = ctx.ultimo_envio + ctx.ventana + 15 - ctx.siem.reloj()
    if segundos <= 0:
        return
    say(f"pausa de {segundos:.0f} s: {motivo}")
    detalle("mientras tanto, las alertas y sus explicaciones se pueden recorrer en el frontend")
    _dormir_con_aviso(ctx, segundos)


def veredicto_final(inf: Informe) -> int:
    print()
    regla()
    for c in inf.chequeos:
        marca = ok("✓") if c.ok else mal("✕")
        print(f"  {marca} {c.paso:<11} {c.descripcion}")
    regla()
    fallados = [c for c in inf.chequeos if not c.ok]
    if fallados:
        print(mal(negrita(f"DEMO CON FALLAS — {len(fallados)} de {len(inf.chequeos)} criterios sin cumplir")))
        for c in fallados:
            print(mal(f"  · {c.paso}: {c.descripcion}") + (tenue(f" — {c.observado}") if c.observado else ""))
        return 1
    print(ok(negrita(f"DEMO OK — {len(inf.chequeos)} de {len(inf.chequeos)} criterios cumplidos")))
    return 0


def escena_ciclo(ctx: Ctx) -> int:
    say(negrita("CICLO COMPLETO") + " — reset → seed → 4 pilares (FP/TP) → veredictos → "
        "replay → supresión → reset")
    escena_reset(ctx, esperar_ventana=True)
    escena_seed(ctx)
    escena_baseline(ctx)
    claves = list(PILARES)
    for i, clave in enumerate(claves):
        say()
        fase_pilar(ctx, clave, ctx.args.veredictos or "auto")
        say()
        fase_replay(ctx, clave)
        if clave == SUPRESION.clave:
            pausa_entre_pilares(ctx, "que el replay salga de la ventana antes de la supresión")
            say()
            fase_supresion(ctx)
        if i < len(claves) - 1:
            pausa_entre_pilares(ctx)
    if not ctx.args.sin_reset_final:
        say()
        final = escena_reset(ctx, esperar_ventana=False)
        ctx.informe.anotar("reset", "el reset final deja el namespace en estado virgen",
                           bool(final.get("clean")), str(final.get("remaining")))
    return veredicto_final(ctx.informe)


def correr(ctx: Ctx) -> int:
    preflight(ctx)
    say()
    return correr_escena(ctx)


def correr_escena(ctx: Ctx) -> int:
    """Corre `ctx.args.escena` con el preflight ya hecho (también desde la demo local)."""
    a = ctx.args
    if a.escena == "preflight":
        return 0
    if a.escena == "reset":
        escena_reset(ctx, esperar_ventana=a.esperar_ventana, dry_run=a.dry_run)
        return 0
    if a.escena == "seed":
        escena_seed(ctx)
        return 0
    if a.escena == "baseline":
        escena_baseline(ctx)
        return 0
    if a.escena in PILARES:
        fase_pilar(ctx, a.escena, a.veredictos or "manual")
        return veredicto_final(ctx.informe)
    if a.escena == "supresion":
        fase_supresion(ctx)
        return veredicto_final(ctx.informe)
    if a.escena == "replay":
        claves = list(PILARES) if a.pilar == "todos" else [a.pilar]
        for i, clave in enumerate(claves):
            fase_replay(ctx, clave)
            if i < len(claves) - 1:
                pausa_entre_pilares(ctx)
        return veredicto_final(ctx.informe)
    return escena_ciclo(ctx)


# --- CLI ---
ESCENAS = ("preflight", "reset", "seed", "baseline", *PILARES, "supresion", "replay", "ciclo")


def _pausa(valor: str) -> str:
    if valor == "auto":
        return valor
    try:
        if float(valor) < 0:
            raise ValueError
    except ValueError:
        raise argparse.ArgumentTypeError("--pausa es `auto` o una cantidad de segundos") from None
    return valor


def construir_parser() -> argparse.ArgumentParser:
    env = os.environ.get
    p = argparse.ArgumentParser(
        prog="demo_remota.py",
        # el docstring del módulo es la documentación de `--help`
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--escena", "--scene", dest="escena", choices=ESCENAS, default="preflight")
    p.add_argument("--pilar", choices=[*PILARES, "todos"], default="todos",
                   help="para `replay`: qué pilar reemitir")
    p.add_argument("--ingest-url", default=env("METRIAGE_INGEST_URL"))
    p.add_argument("--soc-url", default=env("METRIAGE_SOC_URL"))
    p.add_argument("--ingest-key", default=env("METRIAGE_INGEST_KEY"))
    p.add_argument("--user", default=env("METRIAGE_USER"))
    p.add_argument("--password", default=env("METRIAGE_PASSWORD"))
    p.add_argument("--otp", default=env("METRIAGE_OTP"))
    p.add_argument("--ca-cert", help="CA para validar el TLS del servidor")
    p.add_argument("--insecure", action="store_true", help="no validar el certificado TLS")
    p.add_argument("--veredictos", choices=("auto", "manual"),
                   help="auto: los firma el script; manual: los firma el analista en el frontend "
                        "(default: auto en `ciclo`, manual en p1..p4)")
    p.add_argument("--pausa-veredicto", type=float, default=0.0,
                   help="segundos de pausa antes de cada veredicto automático")
    p.add_argument("--espera-manual", type=float, default=900.0,
                   help="segundos que se espera al analista en modo manual")
    p.add_argument("--pausa", type=_pausa, default="auto",
                   help="pausa entre pilares: `auto` (ventana + 15 s, lo medido) o segundos")
    p.add_argument("--timeout", type=float, default=0.0,
                   help="espera máxima de cada alerta (0 = 3 intervalos de inferencia + 60 s)")
    p.add_argument("--esperar-ventana", action="store_true",
                   help="en `reset`: esperar a que la corrida anterior salga de la ventana")
    p.add_argument("--dry-run", action="store_true", help="en `reset`: sólo contar")
    p.add_argument("--sin-reset-final", action="store_true",
                   help="en `ciclo`: dejar el escenario armado al terminar")
    p.add_argument("--minutos", type=float, default=4.0,
                   help="minutos hacia atrás en los que se reparten los eventos (< ventana)")
    p.add_argument("--intensidad", type=float, default=1.0, help="multiplicador de volumen")
    p.add_argument("--lote", type=int, default=200, help="eventos por POST /events/batch")
    p.add_argument("--tasa", type=float, default=2000.0, help="eventos por segundo")
    p.add_argument("--semilla", type=int, default=27, help="semilla (determinismo)")
    p.add_argument("--reporte-json", help="guarda el informe de la corrida en este archivo")
    return p


def main(argv: list[str] | None = None, transport: httpx.BaseTransport | None = None) -> int:
    parser = construir_parser()
    args = parser.parse_args(argv)
    faltan = [n for n, v in (("--soc-url", args.soc_url), ("--ingest-url", args.ingest_url),
                             ("--user", args.user)) if not v]
    if faltan:
        parser.error(f"faltan {', '.join(faltan)} (o sus variables METRIAGE_*)")
    if not args.password:
        if not sys.stdin.isatty():
            parser.error("falta --password (o METRIAGE_PASSWORD)")
        args.password = getpass.getpass(f"contraseña de {args.user}: ")

    verify: bool | str = args.ca_cert or not args.insecure
    siem = Siem(args.ingest_url, args.soc_url, args.ingest_key, verify=verify, transport=transport)
    ctx = Ctx(siem=siem, args=args, informe=Informe())
    print(negrita(f"METRIAGE · demo remota · {datetime.now(UTC):%Y-%m-%d %H:%M} UTC"))
    regla()
    try:
        codigo = correr(ctx)
    except ErrorDeEntorno as exc:
        say(mal(f"no se puede seguir: {exc}"))
        if ctx.informe.chequeos:  # lo que ya se evaluó no se pierde
            veredicto_final(ctx.informe)
        codigo = 2
    except KeyboardInterrupt:
        say(tenue("interrumpido"))
        codigo = 130
    finally:
        siem.cerrar()
    if args.reporte_json:
        with open(args.reporte_json, "w", encoding="utf-8") as fh:
            json.dump(ctx.informe.a_json(), fh, ensure_ascii=False, indent=2)
        detalle(f"informe guardado en {args.reporte_json}")
    return codigo


if __name__ == "__main__":
    sys.exit(main())
