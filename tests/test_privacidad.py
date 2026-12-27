"""Visibilidad de datos personales por rol (ADR-25).

Lo que un rol no puede ver no debe filtrarse por ninguna salida: grafo, títulos, texto libre,
línea cruda, nombre de activo ni resultados de búsqueda. Todo usa dobles de asyncpg, salvo
la prueba marcada `integration`.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException
from services.soc_api import privacy
from services.soc_api.privacy import (
    ALIAS_RE,
    OCULTO,
    PARCIAL_RE,
    Masker,
    canonico,
    categoria_de,
    masker_completo,
    niveles_efectivos,
    parcial,
    redactar_secretos,
    seudonimo,
)
from services.soc_api.rbac import CurrentUser

RAIZ = Path(__file__).resolve().parents[1]
CLAVE = b"k" * 32

#: Matriz por defecto de la migración 0019, escrita aparte para detectar cambios.
ANALISTA = {
    "usuario": "seudonimo", "host_usuario": "seudonimo", "host_infra": "completo",
    "ip_interna": "completo", "ip_externa": "completo", "linea_cruda": "parcial",
    "notas": "completo",
}
VISOR = {
    "usuario": "seudonimo", "host_usuario": "seudonimo", "host_infra": "completo",
    "ip_interna": "parcial", "ip_externa": "completo", "linea_cruda": "oculto",
    "notas": "oculto",
}


def _analista(**kw) -> Masker:
    return Masker(niveles=dict(ANALISTA), clave=CLAVE, **kw)


def _visor(**kw) -> Masker:
    return Masker(niveles=dict(VISOR), clave=CLAVE, **kw)


# Clasificación y seudónimos
@pytest.mark.parametrize("nodo,categoria", [
    ("usuario::jperez", "usuario"),
    ("usuario:lanl:U748@DOM1", "usuario"),
    ("cuenta::svc_backup", "usuario"),
    ("host::WS-CORP-017", "host_usuario"),
    ("10.20.1.14", "ip_interna"),
    ("ip::10.20.1.14", "ip_interna"),
    ("unsw:10.0.0.1", "ip_interna"),
    ("8.8.8.8", "ip_externa"),
    ("url:demo:/admin/config", "url"),
    ("proceso::C:\\Users\\Public\\x.exe", "proceso"),
    ("NOTEBOOK-JPEREZ", "host_usuario"),
])
def test_cada_id_cae_en_su_categoria(nodo: str, categoria: str) -> None:
    assert categoria_de(nodo) == categoria


def test_un_activo_de_infraestructura_no_es_personal() -> None:
    assert categoria_de("host::SRV-DC-01", frozenset({"host::SRV-DC-01"})) == "host_infra"


def test_el_seudonimo_es_estable_y_no_revela_nada() -> None:
    a = seudonimo("usuario::jperez", "usuario", CLAVE)
    assert a == seudonimo("usuario::jperez", "usuario", CLAVE)
    assert ALIAS_RE.match(a) and a.startswith("usr-") and "jperez" not in a
    assert a != seudonimo("usuario::jperez", "usuario", b"otra" * 8), "depende de la clave"
    assert a != seudonimo("usuario::agomez", "usuario", CLAVE)


def test_la_misma_persona_tiene_el_mismo_seudonimo_en_el_grafo_y_en_los_logs() -> None:
    """`usuario::jperez` (nodo) y `jperez` (columna `user`) son la misma persona."""
    m = _analista()
    assert canonico("jperez", "usuario") == "usuario::jperez"
    assert m.valor("jperez", "usuario") == m.entidad("usuario::jperez")
    assert canonico("10.20.1.14", "host") == "10.20.1.14", "una IP queda como está"


def test_el_parcial_no_fusiona_dos_ips_de_la_misma_red() -> None:
    a = parcial("10.20.1.14", "ip_interna", seudonimo("10.20.1.14", "ip_interna", CLAVE))
    b = parcial("10.20.1.15", "ip_interna", seudonimo("10.20.1.15", "ip_interna", CLAVE))
    assert a.startswith("10.20.1.x#") and b.startswith("10.20.1.x#")
    assert a != b and PARCIAL_RE.search(a)


def test_con_varios_roles_rige_el_nivel_mas_permisivo() -> None:
    filas = [{"category": "usuario", "level": "seudonimo"},
             {"category": "usuario", "level": "parcial"},
             {"category": "notas", "level": "oculto"}]
    assert niveles_efectivos(filas) == {"usuario": "parcial", "notas": "oculto"}


# Texto, línea cruda y nombres
def test_el_texto_libre_no_filtra_identidades() -> None:
    m = _analista()
    titulo = "Acceso nunca visto — usuario::jperez ↔ host::WS-017"
    out = m.texto(titulo, ["usuario::jperez", "host::WS-017"])
    assert "jperez" not in out and "WS-017" not in out
    assert m.entidad("usuario::jperez") in out


def test_el_nombre_legible_de_una_clave_tambien_se_enmascara() -> None:
    """El título y el NLG citan al nodo por su nombre (`graph.nombre_visible`), no por su id:
    esa forma también debe reconocerse."""
    m = _analista()
    titulo = "Autenticación inusual — u.corp016 → WS-CORP-010 (+5)"
    out = m.texto(titulo, ["usuario:demo:u.corp016", "host:demo:WS-CORP-010"])
    assert "u.corp016" not in out and "WS-CORP-010" not in out
    assert m.entidad("usuario:demo:u.corp016") in out
    assert m.entidad("host:demo:WS-CORP-010") in out
    # la infraestructura queda en claro, con nombre o con id
    infra = _analista(infraestructura=frozenset({"host:demo:SRV-DC-01"}))
    assert infra.texto("hacia SRV-DC-01", ["host:demo:SRV-DC-01"]) == "hacia SRV-DC-01"


def test_dos_claves_con_el_mismo_nombre_no_dejan_pasar_la_que_no_se_ve() -> None:
    m = _analista(infraestructura=frozenset({"host:demo:admin"}))
    out = m.texto("cuenta admin en host admin", ["host:demo:admin", "usuario:demo:admin"])
    assert " admin " not in f" {out} ", out


def test_el_texto_no_corta_palabras_ni_pierde_el_punto_final() -> None:
    m = _visor()  # el visor ve la IP interna parcial
    texto = "Desde 10.0.0.1. Otro: 10.0.0.10 y 110.0.0.1"
    out = m.texto(texto, ["10.0.0.1"])
    assert "10.0.0.10" in out and "110.0.0.1" in out, "no se toca dentro de otra IP"
    assert not re.search(r"(?<![\d.])10\.0\.0\.1(?![\d])", out), "la IP del final sí"


def test_el_id_mas_largo_gana() -> None:
    m = _analista()
    out = m.texto("pidió url:demo:/admin/config", ["url:demo:/admin", "url:demo:/admin/config"])
    assert out == "pidió url:demo:/admin/config", "las URL se ven completas para el analista"
    m2 = Masker(niveles={"url": "seudonimo"}, clave=CLAVE)
    out2 = m2.texto("pidió url:demo:/admin/config", ["url:demo:/admin", "url:demo:/admin/config"])
    assert out2 == "pidió " + m2.entidad("url:demo:/admin/config")


def test_la_linea_cruda_segun_el_nivel() -> None:
    linea = "Failed password for invalid user jperez from 203.0.113.9 port 40022 ssh2"
    plantilla = "Failed password for invalid user jperez from <IP> port <NUM> ssh2"
    fila = {"src_ip": "usuario::jperez", "dst_ip": "host::srv-db01", "host": "srv-db01",
            "user": "jperez"}
    m = _analista()
    out = m.linea_cruda(linea, plantilla, m.conocidas_de_evento(fila))
    assert "jperez" not in out and "<IP>" in out, "plantilla redactada"
    assert _visor().linea_cruda(linea, plantilla, []) == OCULTO
    assert masker_completo().linea_cruda(linea, plantilla, []) == linea


@pytest.mark.parametrize("crudo,no_debe_quedar", [
    ("net use \\\\srv /user:CORP\\ana P@ssw0rd!", "P@ssw0rd!"),
    ("GET /login?password=hunter2&x=1", "hunter2"),
    ("Authorization: Bearer eyJhbGciOi.abc.def", "eyJhbGciOi"),
    ("api_key=AKIA1234567890", "AKIA1234567890"),
    ("tarjeta 4111 1111 1111 1111 aprobada", "4111 1111 1111 1111"),
    ('login password="mi clave" ok', "clave"),
    ("login pwd='mi clave' ok", "clave"),
])
def test_los_secretos_que_se_cuelan_en_un_log_se_redactan(crudo: str, no_debe_quedar: str) -> None:
    assert no_debe_quedar not in redactar_secretos(crudo)


@pytest.mark.parametrize(("linea", "direccion"), [
    ("desde fe80::1 a 10.0.0.5", "fe80::1"),
    ("src:fe80::1: rechazada", "fe80::1"),
    ("[fd00::a:1]:443 cerrada", "fd00::a:1"),
    ("desde FE80::1.", "FE80::1"),
    ("desde ::ffff:10.0.0.7 ok", "10.0.0.7"),
])
def test_la_linea_parcial_enmascara_las_ipv6_sueltas(linea: str, direccion: str) -> None:
    m = Masker(niveles={"ip_interna": "seudonimo", "linea_cruda": "parcial"}, clave=CLAVE)
    out = m.linea_cruda(linea, None, [])
    assert direccion not in out
    if "ffff" not in linea:
        assert m.entidad(direccion.lower()) in out, "el seudónimo es el de su forma canónica"


def test_una_hora_una_mac_o_una_clave_no_son_ipv6() -> None:
    m = Masker(niveles={"ip_interna": "seudonimo", "linea_cruda": "parcial"}, clave=CLAVE)
    linea = "12:34:56 aa:bb:cc:dd:ee:ff std::cafe a :: b"
    assert m.linea_cruda(linea, None, []) == linea


def test_un_numero_que_no_pasa_luhn_no_es_una_tarjeta() -> None:
    assert "1234567890123456" in redactar_secretos("pedido 1234567890123456")
    assert "****1111" in redactar_secretos("4111111111111111")


def test_el_nombre_de_un_activo_no_filtra_el_host() -> None:
    """La IP es visible para el analista, pero el nombre del equipo contiene el del usuario."""
    m = _analista()
    assert m.entidad("10.20.1.14") == "10.20.1.14"
    nombre = m.nombre_de_activo("notebook-jperez", "10.20.1.14")
    assert "jperez" not in nombre and nombre.startswith("hst-")
    infra = _analista(infraestructura=frozenset({"10.20.0.10"}))
    assert infra.nombre_de_activo("SRV-DC-01", "10.20.0.10") == "SRV-DC-01"


def test_lo_revelado_se_ve_en_claro() -> None:
    m = _analista(revelados=frozenset({"usuario::jperez"}))
    assert m.entidad("usuario::jperez") == "usuario::jperez"
    assert m.entidad("usuario::agomez") != "usuario::agomez"


def test_personal_del_soc_y_notas() -> None:
    m = Masker(niveles={"personal_soc": "oculto", "notas": "oculto"}, clave=CLAVE)
    assert m.persona_soc("Ana Gómez", "AG") == "AG"
    assert m.nota("dueño: Juan Pérez") == OCULTO


def test_el_grafo_conserva_la_topologia() -> None:
    m = _analista()
    elementos = {"elements": {
        "nodes": [{"data": {"id": "usuario::jperez"}}, {"data": {"id": "host::WS-017"}},
                  {"data": {"id": "8.8.8.8", "name": "dns-publico"}}],
        "edges": [{"data": {"id": "evidence:usuario::jperez->host::WS-017",
                            "source": "usuario::jperez", "target": "host::WS-017"}}],
    }}
    m.cytoscape(elementos)
    ids = {n["data"]["id"] for n in elementos["elements"]["nodes"]}
    arista = elementos["elements"]["edges"][0]["data"]
    assert {arista["source"], arista["target"]} <= ids, "la arista apunta a nodos que existen"
    assert "8.8.8.8" in ids, "la IP externa se ve"
    assert not any("jperez" in i or "WS-017" in i for i in ids)
    assert arista["id"] == f"evidence:{arista['source']}->{arista['target']}"
    assert set(m.alias_emitidos) == {m.entidad("usuario::jperez"), m.entidad("host::WS-017")}


# Routers con dobles de asyncpg
_T = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)


def _fila_alerta() -> dict:
    return {
        "id": 7, "created_at": _T, "window_start": _T, "window_end": _T, "score": 0.93,
        "severity": "high", "status": "open",
        "title": "Autenticación nunca vista — usuario::jperez ↔ host::WS-017",
        "description": "El activo usuario::jperez estableció 1 autenticación hacia host::WS-017",
        "environment": "corp", "mitre": '["T1021"]',
        "target_nodes": '["usuario::jperez"]',
        "target_edges": '[{"src": "usuario::jperez", "dst": "host::WS-017", "rel": "AUTENTICO_EN"}]',
        "assigned_to": None, "auto_resolution_proposed": False, "auto_close_rule": None,
        "suppressed": False, "suppressed_reason": None, "severity_reason": None,
        "prior_alert_id": None, "occurrences": 1, "last_seen_at": None,
        "analyst_name": "Ana Gómez", "analyst_initials": "AG", "team": "Alpha",
        # el motivo de escalada es texto libre y cita las identidades
        "sla_deadline": _T, "sla_breached": False, "escalated_at": _T,
        "escalated_by": 4, "escalated_to": 6,
        "escalation_reason": "Revisar usuario::jperez en host::WS-017",
        "escalated_by_name": "Ana Gómez", "escalated_by_initials": "AG",
        "escalated_to_name": "Jefe de SOC", "escalated_to_initials": "J",
        # ni absorbida ni principal de una fusión
        "merged_into_id": None, "merged_at": None, "merged_count": 0,
    }


class _PgDetalle:
    def __init__(self) -> None:
        self.alias: list = []
        self.consultas: list[tuple] = []

    async def fetchrow(self, sql: str, *args):
        if "FROM explanations" in sql:
            return {"nlg_text": "El activo usuario::jperez generó una alerta hacia host::WS-017.",
                    "features": "{}", "generated_at": _T, "method": "x", "params": "{}",
                    "model_version": "v", "feature_attribution": "{}",
                    "subgraph": json.dumps({"edges": [{"src": "usuario::jperez",
                                                        "dst": "host::WS-017"}],
                                            "top_peers": ["host::WS-017"]})}
        if "FROM alert_resolutions" in sql:
            return None
        return _fila_alerta()

    async def fetch(self, sql: str, *args):
        self.consultas.append((sql, args))
        if "id <> $1" in sql or "verdict_proposals" in sql:
            return []  # sin correlacionadas ni propuestas pendientes
        return [_fila_alerta()]

    async def fetchval(self, sql: str, *args):
        self.consultas.append((sql, args))
        if "FROM privacy_aliases" in sql:
            return "usuario::jperez"
        return 1

    async def execute(self, sql: str, *args):
        if "privacy_aliases" in sql:
            self.alias.extend(zip(args[0], args[1], strict=True))
        return "INSERT 0 1"


def test_el_detalle_de_una_alerta_para_un_analista() -> None:
    from services.soc_api.routers import alerts

    pg = _PgDetalle()
    out = asyncio.run(alerts.get_alert(7, conn=pg, _u=None, masker=_analista()))
    volcado = json.dumps(out, default=str)
    assert "jperez" not in volcado and "WS-017" not in volcado, "nada en claro, ni en el texto"
    assert out["masked_entities"] and all(ALIAS_RE.match(a) for a in out["masked_entities"])
    assert out["analyst"] == "Ana Gómez", "el personal del SOC se ve (no está en la matriz)"
    assert {real for _, real in pg.alias} == {"usuario::jperez", "host::WS-017"}, (
        "los seudónimos emitidos quedan registrados para resolverlos"
    )


def test_el_titulo_de_una_correlacionada_se_enmascara_con_sus_identidades() -> None:
    """La correlacionada comparte un activo, pero cita a otros que esta alerta no conoce."""
    from services.soc_api.routers import alerts

    class _Pg(_PgDetalle):
        async def fetch(self, sql: str, *args):
            if "id <> $1" in sql:
                return [{"id": 9, "title": "Autenticación inusual — WS-CONTA-014 ← agomez",
                         "severity": "high", "status": "open",
                         "target_nodes": '["host::WS-CONTA-014"]',
                         "target_edges": '[{"src": "usuario::agomez",'
                                         ' "dst": "host::WS-CONTA-014"}]'}]
            return await super().fetch(sql, *args)

    out = asyncio.run(alerts.get_alert(7, conn=_Pg(), _u=None, masker=_analista()))
    [c] = out["correlated"]
    assert set(c) == {"id", "title", "severity", "status"}
    assert "agomez" not in c["title"] and "WS-CONTA-014" not in c["title"]


def test_quien_ve_todo_recibe_la_alerta_en_claro() -> None:
    from services.soc_api.routers import alerts

    out = asyncio.run(alerts.get_alert(7, conn=_PgDetalle(), _u=None, masker=masker_completo()))
    assert "usuario::jperez" in out["target_nodes"]
    assert out["masked_entities"] == []


def test_la_busqueda_no_es_un_oraculo() -> None:
    """Un analista enmascarado que busca un nombre real no lo encuentra en los títulos.

    `_busqueda` devuelve (texto completo, activo, técnica o número): quien ve seudónimos sólo
    busca por los dos últimos.
    """
    from services.soc_api.routers import alerts

    pg = _PgDetalle()
    assert asyncio.run(alerts._busqueda(pg, "jperez", _analista())) == (None, None, "jperez")
    assert asyncio.run(alerts._busqueda(pg, "usr-abcdefghij", _analista())) == (
        None, "usuario::jperez", None)
    assert asyncio.run(alerts._busqueda(pg, "jperez", masker_completo())) == ("jperez", None, None)


def test_exportar_pide_su_propio_permiso() -> None:
    from services.soc_api.routers import alerts

    assert 'require_permission("alerts:export")' in inspect.getsource(alerts.export_csv)


def test_una_fila_de_logs_para_un_analista() -> None:
    from services.soc_api.routers.logs import enmascarar_evento

    m = _analista()
    fila = {"src_ip": "usuario::jperez", "dst_ip": "host::srv-db01", "host": "srv-db01",
            "user": "jperez", "template": "Accepted publickey for jperez from <IP>",
            "raw_message": "Accepted publickey for jperez from 10.20.1.15 port 52114"}
    enmascarar_evento(fila, m)
    assert "jperez" not in json.dumps(fila)
    assert fila["user"] == fila["src_ip"], "la columna y el nodo dan el mismo seudónimo"
    assert fila["raw_message"].startswith("Accepted publickey for usr-")


def test_el_directorio_segun_el_nivel_del_personal() -> None:
    from services.soc_api.routers.users import _directorio

    fila = {"id": 4, "username": "mtorres", "full_name": "M. Torres", "initials": "MT",
            "email": "m@corp", "team": "Alpha", "roles": ["analyst"], "last_login_at": _T}
    assert _directorio(fila, "completo") == fila
    assert "email" not in _directorio(fila, "parcial")
    assert _directorio(fila, "oculto") == {"id": 4, "initials": "MT", "team": "Alpha"}


class _PgRevelar:
    def __init__(self) -> None:
        self.revelados: list[tuple] = []
        self.auditoria: list[tuple] = []

    async def fetchval(self, sql: str, *args):
        if "FROM privacy_aliases" in sql:
            return {"usr-aaaaaaaaaa": "usuario::jperez", "usr-bbbbbbbbbb": "usuario::otro"}.get(
                args[0])
        if "FROM explanations" in sql:
            return None
        return None

    async def fetchrow(self, sql: str, *args):
        return {"target_nodes": '["usuario::jperez"]', "target_edges": "[]"}

    async def fetch(self, sql: str, *args):
        return []

    async def execute(self, sql: str, *args):
        (self.revelados if "privacy_reveals" in sql else self.auditoria).append(args)
        return "INSERT 0 1"


_ANALISTA_USER = CurrentUser(id=4, username="mtorres", segment=None,
                             permissions={"alerts:read", "pii:reveal"}, roles=["analyst"])


def test_revelar_exige_una_identidad_de_la_alerta() -> None:
    from services.soc_api.routers import privacy as router

    pg = _PgRevelar()
    with pytest.raises(HTTPException) as exc:
        asyncio.run(router.reveal(router.RevelarIn(alert_id=7, alias="usr-bbbbbbbbbb",
                                                   reason="investigación"), conn=pg,
                                  user=_ANALISTA_USER))
    assert exc.value.status_code == 403
    with pytest.raises(HTTPException) as exc:
        asyncio.run(router.reveal(router.RevelarIn(alert_id=7, alias="usr-zzzzzzzzzz",
                                                   reason="x"), conn=pg, user=_ANALISTA_USER))
    assert exc.value.status_code == 404, "un seudónimo inventado no corresponde a nada"


def test_con_alcance_no_se_revela_en_una_alerta_ajena() -> None:
    from services.soc_api.routers import privacy as router

    pg = _PgRevelar()  # ninguna alerta cae en su alcance
    interno = CurrentUser(id=5, username="sucursal", segment=None, permissions={"pii:reveal"},
                          roles=["analyst"], restringido=True)
    with pytest.raises(HTTPException) as exc:
        asyncio.run(router.reveal(router.RevelarIn(alert_id=7, alias="usr-aaaaaaaaaa",
                                                   reason="x"), conn=pg, user=interno))
    assert exc.value.status_code == 404 and pg.revelados == []


def test_revelar_con_motivo_queda_registrado_y_vence() -> None:
    from services.soc_api.routers import privacy as router

    pg = _PgRevelar()
    out = asyncio.run(router.reveal(router.RevelarIn(alert_id=7, alias="usr-aaaaaaaaaa",
                                                     reason="contener el incidente"),
                                    conn=pg, user=_ANALISTA_USER))
    assert out["valor"] == "usuario::jperez" and out["categoria"] == "usuario"
    assert pg.revelados and pg.revelados[0][5] == "contener el incidente"
    assert any(a[1] == "pii.reveal" for a in pg.auditoria)


def test_la_politica_rechaza_lo_que_su_categoria_no_admite() -> None:
    from services.soc_api.routers import privacy as router

    for cat, nivel in (("usuario", "oculto"), ("notas", "parcial"), ("inventada", "completo")):
        with pytest.raises(HTTPException) as exc:
            asyncio.run(router.update_policy(
                router.PoliticaIn(cambios=[{"role": "viewer", "category": cat, "level": nivel}]),
                conn=None, user=None,
            ))
        assert exc.value.status_code == 422


def test_guardar_una_ficha_no_pisa_el_dato_real_con_lo_enmascarado() -> None:
    """El formulario se precarga con lo visible: un seudónimo no puede volver como nombre."""
    m = _analista()
    alias = m.entidad("host::WS-017")
    parcial_ip = _visor().entidad("10.20.1.14")
    edicion = {"display_name": alias, "notes": OCULTO, "owner": parcial_ip,
               "criticality": "alta", "retained": True}
    assert privacy.sin_valores_enmascarados(edicion) == {"criticality": "alta", "retained": True}


def test_marcar_infraestructura_pide_privacy_admin() -> None:
    from services.soc_api.routers import graph

    fuente = inspect.getsource(graph.update_node)
    assert '"infraestructura" in fields and not user.can("privacy:admin")' in fuente


# La matriz por defecto
MIGRACION = (RAIZ / "db/postgres/migrations/0019_privacidad.sql").read_text(encoding="utf-8")


def test_la_matriz_por_defecto_es_la_aprobada() -> None:
    filas = re.findall(r"\('(analyst|viewer)',\s*'(\w+)',\s*'(\w+)'\)", MIGRACION)
    matriz: dict[str, dict] = {"analyst": {}, "viewer": {}}
    for rol, cat, nivel in filas:
        matriz[rol][cat] = nivel
    assert matriz["analyst"] == ANALISTA
    assert matriz["viewer"] == VISOR


def test_las_categorias_de_la_migracion_son_las_del_codigo() -> None:
    en_sql = re.search(r"category IN \(\s*(.*?)\)\),", MIGRACION, re.DOTALL).group(1)
    assert set(re.findall(r"'(\w+)'", en_sql)) == set(privacy.CATEGORIAS)


# Contra PostgreSQL real
@pytest.mark.integration
def test_politica_y_seudonimos_contra_postgres_real() -> None:
    asyncio.run(_real())


async def _real() -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")
    if not await conn.fetchval("SELECT to_regclass('privacy_policy') IS NOT NULL"):
        await conn.close()
        pytest.skip("falta la migración 0019 (docker compose up -d postgres-init)")
    tx = conn.transaction()
    await tx.start()
    try:
        analista = CurrentUser(id=-1, username="x", segment=None, permissions=set(),
                               roles=["analyst"])
        m = await privacy.cargar_masker(conn, analista)
        assert m.nivel("usuario") == "seudonimo" and m.nivel("ip_externa") == "completo"
        alias = m.entidad("usuario::prueba-plan-a")
        await privacy.registrar_alias(conn, m)
        assert await privacy.resolver(conn, alias) == "usuario::prueba-plan-a"
        assert await privacy.resolver(conn, "usr-noexiste0") == "usr-noexiste0"

        admin = CurrentUser(id=-2, username="a", segment=None, permissions={"admin:all"},
                            roles=["admin"])
        assert (await privacy.cargar_masker(conn, admin)).ve_todo
    finally:
        await tx.rollback()
        await conn.close()


def test_el_dueno_que_cita_el_nlg_se_oculta_a_quien_no_ve_notas() -> None:
    """El dueño del activo es el nombre de una persona: rige el nivel de las notas, igual que
    en la ficha del nodo."""
    from services.soc_api.routers.alerts import _enmascarar_detalle

    def detalle() -> dict:
        nodo = "host:demo:WS-CONTA-014"
        return {
            "target_nodes": [nodo], "target_edges": [], "title": "t", "description": "d",
            "explanation": {
                "text": "El activo WS-CONTA-014 … Contexto empresarial — rol del activo: "
                        "Workstation; criticidad: alta; dueño: Juan Pérez. Método …",
                "subgraph": {"edges": [], "top_peers": [], "owner": "Juan Pérez"},
            },
        }

    oculto = detalle()
    _enmascarar_detalle(oculto, _visor())
    assert "Juan Pérez" not in oculto["explanation"]["text"]
    assert f"dueño: {OCULTO}" in oculto["explanation"]["text"]
    assert oculto["explanation"]["subgraph"]["owner"] == OCULTO
    # tampoco el nombre del activo: el visor no ve hosts de usuario
    assert "WS-CONTA-014" not in oculto["explanation"]["text"]

    visible = detalle()
    _enmascarar_detalle(visible, _analista())  # el analista ve las notas
    assert "dueño: Juan Pérez" in visible["explanation"]["text"]
