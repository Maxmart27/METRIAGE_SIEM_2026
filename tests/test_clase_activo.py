"""Clase de un host/IP (`services.soc_api.clase_activo`, migración 0027).

1. La sugerencia: qué clase deduce cada rol, con siglas, plurales y sin tildes.
2. La precedencia del rol: directorio, analista, grafo.
3. El CHECK de la base, el tipo de la API y el del frontend ofrecen las mismas clases en el
   mismo orden; si no, la ficha ofrecería un valor que la base rechaza, o al revés.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from services.soc_api.clase_activo import CLASES, rol_efectivo, sugerir_clase

RAIZ = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(
    ("rol", "esperada"),
    [
        # los roles de la demo
        ("Workstation", "workstation"),
        ("Estación de administración", "workstation"),
        ("Domain Controller", "servidor"),
        ("File Server", "servidor"),
        ("Backup Server", "servidor"),
        ("ERP", "servidor"),
        ("Servidor de legajos", "servidor"),
        ("Servidor de base de datos", "basedatos"),
        # lo que se escribe de verdad: siglas, plurales, mayúsculas, sin tildes
        ("BD de ventas", "basedatos"),
        ("Bases de datos", "basedatos"),
        ("SQL Server", "basedatos"),
        ("PostgreSQL", "basedatos"),
        ("PC", "workstation"),
        ("PC de escritorio", "workstation"),
        ("Terminal", "workstation"),
        ("Laptop Juan Perez", "workstation"),
        ("ESTACIÓN DE TRABAJO", "workstation"),
        ("estacion", "workstation"),
        ("Windows Server 2019", "servidor"),
        ("Servidores", "servidor"),
        # equipos de red
        ("Firewall", "red"),
        ("Router", "red"),
        ("Switch de core", "red"),
        ("Access Point", "red"),
        ("Punto de acceso", "red"),
        ("Enrutador", "red"),
    ],
)
def test_cada_rol_sugiere_su_clase(rol: str, esperada: str) -> None:
    assert sugerir_clase(rol) == esperada


@pytest.mark.parametrize(
    ("rol", "esperada"),
    [
        ("Servidor BD", "basedatos"),
        ("Servidor de integración de datos", "servidor"),
        ("Servidor de escritorios remotos", "servidor"),
        ("Terminal Server", "servidor"),
        ("Estación de trabajo / servidor de pruebas", "servidor"),
    ],
    ids=["sigla_bd_gana_a_servidor", "etl_no_es_base_de_datos", "escritorios_remotos",
         "terminal_server", "dos_clases_gana_la_primera_regla"],
)
def test_un_rol_que_nombra_dos_cosas_toma_la_primera_regla(rol: str, esperada: str) -> None:
    assert sugerir_clase(rol) == esperada


@pytest.mark.parametrize(
    "rol",
    [
        # la palabra clave está dentro de otra
        "Control de estacionamiento",
        "Equipo compuesto",
        # no dicen qué es el equipo: no se adivina
        "Equipo de contaduría",
        "NO APAGAR",
        "Impresora",
        "Windows 10 Pro",
        "",
        "   ",
        None,
        42,
    ],
)
def test_lo_que_no_dice_nada_reconocible_no_se_adivina(rol: object) -> None:
    assert sugerir_clase(rol) is None


def test_el_rol_efectivo_es_el_de_la_ficha() -> None:
    assert rol_efectivo("Firewall", "Workstation", "db") == "Firewall", "el directorio primero"
    assert rol_efectivo(None, "Workstation", "db") == "Workstation"
    assert rol_efectivo(None, None, "db") == "db"
    assert rol_efectivo("", None, None) is None


def test_la_base_acepta_exactamente_las_clases_de_la_api() -> None:
    sql = (RAIZ / "db/postgres/migrations/0027_clase_de_activo.sql").read_text(encoding="utf-8")
    check = re.search(r"clase IN \(([^)]*)\)", sql)
    assert check, "la migración no declara el CHECK de la clase"
    assert tuple(re.findall(r"'(\w+)'", check.group(1))) == CLASES


def test_el_frontend_ofrece_exactamente_las_clases_de_la_api() -> None:
    tipos = (RAIZ / "frontend/src/api/types.ts").read_text(encoding="utf-8")
    tipo = re.search(r"export type ClaseActivo\s*=([^;]*);", tipos)
    assert tipo, "el frontend no declara ClaseActivo"
    assert tuple(re.findall(r'"(\w+)"', tipo.group(1))) == CLASES

    # y la lista que muestra la ficha, en el mismo orden
    vista = (RAIZ / "frontend/src/lib/graphView.ts").read_text(encoding="utf-8")
    lista = re.search(r"CLASES_ACTIVO[^=]*=\s*\[(.*?)\];", vista, re.S)
    assert lista, "el frontend no declara CLASES_ACTIVO"
    assert tuple(re.findall(r'clase: "(\w+)"', lista.group(1))) == CLASES
