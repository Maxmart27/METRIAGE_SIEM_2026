"""Conector del directorio LDAP/AD (ADR-29), con un doble del servidor.

Protege el mapeo de fichas, los pares usuario–host, TLS exigido y el arranque bloqueado sin
contraseña. Una sincronización propone relaciones nuevas y nunca las siembra.
"""

from __future__ import annotations

import asyncio
import threading

import pytest
from services.common.config import Settings
from services.common.periodo import Alcance
from services.maintenance import directorio as d
from services.maintenance import observacion


def _cfg(**kw) -> Settings:
    base = dict(
        ldap_url="ldaps://dc01.corp.local", ldap_bind_dn="CN=svc,DC=corp",
        ldap_bind_password="x", ldap_base_dn="DC=corp,DC=local",
    )
    base.update(kw)
    return Settings(_env_file=None, **base)


# --- Configuración ---
def test_sin_url_el_directorio_esta_apagado():
    assert d.validar_configuracion(_cfg(ldap_url="")) is None


def test_con_url_y_sin_contrasena_no_arranca():
    with pytest.raises(d.ConfiguracionInvalida, match="LDAP_BIND_PASSWORD"):
        d.validar_configuracion(_cfg(ldap_bind_password=""))


def test_el_default_de_la_contrasena_es_vacio():
    """Ningún secreto que funcione vive en el repositorio."""
    assert Settings.model_fields["ldap_bind_password"].default == ""


def test_ldaps_y_starttls_son_tls():
    assert d.validar_configuracion(_cfg()).tls
    con = d.validar_configuracion(_cfg(ldap_url="ldap://dc01", ldap_starttls=True))
    assert con.tls and con.starttls


def test_ldap_sin_tls_no_arranca_salvo_el_flag_de_desarrollo(caplog):
    with pytest.raises(d.ConfiguracionInvalida, match="exige TLS"):
        d.validar_configuracion(_cfg(ldap_url="ldap://dc01"))
    con = d.validar_configuracion(_cfg(ldap_url="ldap://dc01", ldap_permitir_sin_tls=True))
    assert con is not None and not con.tls
    assert "SIN TLS" in caplog.text


def test_el_flag_de_desarrollo_viene_apagado():
    assert Settings.model_fields["ldap_permitir_sin_tls"].default is False


def test_el_arranque_de_graph_maintenance_valida_el_directorio():
    import inspect

    from services.maintenance import retention

    fuente = inspect.getsource(retention.main)
    assert "directorio.validar_configuracion()" in fuente
    assert fuente.index("validar_configuracion") < fuente.index("asyncio.run(_bucles())")


def test_env_example_trae_las_ldap_sin_valor():
    from pathlib import Path

    texto = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
    for clave in ("LDAP_URL", "LDAP_BIND_DN", "LDAP_BIND_PASSWORD", "LDAP_BASE_DN"):
        assert f"\n{clave}=\n" in texto


# --- Doble del servidor y mapeo ---
DN_JEFA = "CN=Ana Gómez,OU=Usuarios,DC=corp,DC=local"
DN_JDOE = "CN=John Doe,OU=Usuarios,DC=corp,DC=local"

USUARIOS = [
    (DN_JEFA, {"sAMAccountName": [b"AGomez"], "displayName": ["Ana Gómez".encode()],
               "title": [b"Gerente"], "department": [b"Finanzas"]}),
    (DN_JDOE, {"sAMAccountName": [b"JDoe"], "displayName": [b"John Doe"],
               "department": [b"Contabilidad"], "manager": [DN_JEFA.encode()],
               "userWorkstations": [b"WS01,WS02"]}),
]
EQUIPOS = [
    ("CN=WS01,OU=Equipos,DC=corp,DC=local",
     {"name": [b"WS01"], "dNSHostName": [b"WS01.corp.local"],
      "description": [b"Puesto de contabilidad"], "managedBy": [DN_JDOE.encode()]}),
    ("CN=SRV-FILES,OU=Servidores,DC=corp,DC=local",
     {"name": [b"SRV-FILES"], "managedBy": [b"CN=Infra,OU=Grupos,DC=corp,DC=local"]}),
]


class LectorDoble:
    def __init__(self, usuarios=USUARIOS, equipos=EQUIPOS, falla: Exception | None = None):
        self.usuarios, self.equipos, self.falla = usuarios, equipos, falla

    def leer(self):
        if self.falla:
            raise self.falla
        return self.usuarios, self.equipos


def test_mapeo_de_fichas():
    fichas, _ = d.mapear(USUARIOS, EQUIPOS)
    jdoe = fichas["usuario::jdoe"]
    assert (jdoe.display_name, jdoe.role, jdoe.owner) == ("John Doe", "Contabilidad", "Ana Gómez")
    assert fichas["usuario::agomez"].role == "Gerente (Finanzas)"
    ws01 = fichas["host::ws01"]
    assert (ws01.display_name, ws01.role, ws01.owner) == (
        "WS01.corp.local", "Puesto de contabilidad", "John Doe"
    )
    # managedBy a un grupo: el dueño es su CN, y no hay par
    assert fichas["host::srv-files"].owner == "Infra"


def test_pares_usuario_host():
    _, pares = d.mapear(USUARIOS, EQUIPOS)
    assert pares == {
        ("usuario::jdoe", "host::ws01", "userWorkstations"),
        ("usuario::jdoe", "host::ws02", "userWorkstations"),
        ("usuario::jdoe", "host::ws01", "managedBy"),
    }


def test_las_claves_del_directorio_son_las_del_worker():
    """`JDoe` y `WS01.corp.local` dan las mismas claves que normaliza el worker."""
    from services.common.identidad import normalizar_clave

    fichas, _ = d.mapear(USUARIOS, EQUIPOS)
    assert normalizar_clave("usuario::CORP\\JDoe") in fichas
    assert normalizar_clave("host::WS01.corp.local") in fichas


def test_a_proponer_filtra_backbone_amenaza_pendientes_y_periodo_abierto():
    pares = {
        ("usuario::a", "host::h1", "userWorkstations"),
        ("usuario::b", "host::h2", "userWorkstations"),
        ("usuario::c", "host::h3", "userWorkstations"),
        ("usuario::d", "host::h4", "userWorkstations"),
        ("usuario::e", "host::h5", "userWorkstations"),
    }
    nuevos, filtrados = d.a_proponer(
        pares,
        backbone=frozenset({("host::h1", "usuario::a")}),
        amenazas=frozenset({("host::h2", "usuario::b")}),
        periodos_abiertos=[Alcance.de(activos=["host::h3"])],
        pendientes=frozenset({("host::h4", "usuario::d")}),
    )
    assert list(nuevos) == [("host::h5", "usuario::e")]
    assert filtrados == {"ya_en_backbone": 1, "amenaza": 1, "periodo_abierto": 1,
                         "ya_propuesto": 1}


# --- Sincronización ---
class _Tx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class PgSync:
    def __init__(self):
        self.fichas: list[tuple] = []
        self.pares: list[tuple] = []
        self.pares_propuestos: list[tuple] = []
        self.syncs: dict[int, dict] = {}
        self.auditoria: list[str] = []
        self.ejecutadas: list[str] = []
        self.propuesta: int | None = None

    def transaction(self):
        return _Tx()

    async def fetchrow(self, sql, *args):
        assert sql == d._ABRIR_SYNC_SQL
        self.syncs[1] = {"tls": args[0]}
        return {"id": 1, "started_at": "inicio"}

    async def fetch(self, sql, *args):
        if sql == d._PERIODOS_ABIERTOS_SQL or sql == d._PENDIENTES_SQL:
            return []
        if "FROM alerts" in sql:  # amenazas: ninguna
            return []
        raise AssertionError(sql)

    async def fetchval(self, sql, *args):
        if sql == d._PROPUESTA_PENDIENTE_SQL:
            return self.propuesta
        if sql == d._NUEVA_PROPUESTA_SQL:
            self.propuesta = 9
            return 9
        raise AssertionError(sql)

    async def executemany(self, sql, filas):
        filas = list(filas)
        if sql == d._FICHA_SQL:
            self.fichas.extend(filas)
        elif sql == d._PAR_SQL:
            self.pares.extend(filas)
        else:
            self.pares_propuestos.extend(filas)

    async def execute(self, sql, *args):
        self.ejecutadas.append(sql)
        if sql == d._CERRAR_SYNC_SQL:
            self.syncs[args[0]].update(ok=args[1], error=args[2], new_pairs=args[7])
        elif "INSERT INTO audit_log" in sql:
            self.auditoria.append(args[1])
        elif sql in (d._FICHAS_VIEJAS_SQL, d._BORRAR_PARES_SQL, d._RESUMEN_SQL):
            pass
        else:
            raise AssertionError(sql)


class Neo4jSinEscrituras:
    def session(self):
        class S:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def run(self, cypher, **params):
                assert "MERGE" not in cypher and "CREATE" not in cypher, "el directorio no siembra"
                return []

        return S()


def test_sincronizar_actualiza_fichas_y_propone_sin_sembrar():
    pg = PgSync()
    con = d.validar_configuracion(_cfg())
    res = asyncio.run(d.sincronizar(pg, Neo4jSinEscrituras(), LectorDoble(), con))
    assert res["ok"] and res["nuevos"] == 2 and res["propuesta"] == 9
    assert {f[0] for f in pg.fichas} == {
        "usuario::agomez", "usuario::jdoe", "host::ws01", "host::srv-files"
    }
    # las columnas que se escriben son las ad_*: las del analista no aparecen
    assert "ad_display_name" in d._FICHA_SQL and " display_name" not in d._FICHA_SQL
    assert {(p[1], p[2]) for p in pg.pares_propuestos} == {
        ("host::ws01", "usuario::jdoe"), ("host::ws02", "usuario::jdoe")
    }
    assert pg.syncs[1] == {"tls": True, "ok": True, "error": None, "new_pairs": 2}
    assert pg.auditoria == ["directory.synced"]


def test_una_lectura_vacia_es_una_falla_y_no_borra_nada():
    pg = PgSync()
    con = d.validar_configuracion(_cfg())
    lector = LectorDoble()
    lector.usuarios, lector.equipos = [], []
    res = asyncio.run(d.sincronizar(pg, Neo4jSinEscrituras(), lector, con))
    assert not res["ok"] and pg.syncs[1]["ok"] is False
    assert d._FICHAS_VIEJAS_SQL not in pg.ejecutadas and d._BORRAR_PARES_SQL not in pg.ejecutadas
    assert pg.auditoria == ["directory.sync_failed"]


def test_la_lectura_del_directorio_no_frena_a_los_otros_bucles(monkeypatch):
    """El LDAP y Neo4j son síncronos: corren en otro hilo que el loop del SLA."""
    hilos: list[int] = []

    class Lector(LectorDoble):
        def leer(self):
            hilos.append(threading.get_ident())
            return super().leer()

    def _backbone(driver, nodos):
        hilos.append(threading.get_ident())
        return frozenset()

    monkeypatch.setattr(observacion, "backbone_entre", _backbone)
    con = d.validar_configuracion(_cfg())
    assert asyncio.run(d.sincronizar(PgSync(), Neo4jSinEscrituras(), Lector(), con))["ok"]
    assert len(hilos) == 2 and threading.get_ident() not in hilos


def test_una_sincronizacion_fallida_queda_registrada():
    pg = PgSync()
    con = d.validar_configuracion(_cfg())
    res = asyncio.run(
        d.sincronizar(pg, Neo4jSinEscrituras(), LectorDoble(falla=OSError("sin red")), con)
    )
    assert not res["ok"] and "sin red" in res["error"]
    assert pg.syncs[1]["ok"] is False
    assert pg.auditoria == ["directory.sync_failed"]
    assert pg.fichas == [] and pg.pares_propuestos == []
