"""Tests de la demo local: el escenario compartido con la remota, su reset y el guion.

Puros: sin bases, sin red. Fijan lo que decide si un caso **puede** alertar y si cada
desenlace se lee sin interferencia de otro.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]

# Importar `demo_defensa` redirige los hosts en tiempo de import. Se desactiva con el escape
# previsto, para no cambiar variables de entorno.
os.environ.setdefault("SIEM_DEMO_DB_HOST", "none")

from services.common.graph import entity_type_of, relationship_type  # noqa: E402

from demo import demo_scenario as escenario  # noqa: E402
from demo.demo_defensa import (  # noqa: E402
    pares_esperados_novedosos,
)
from demo.remota import demo_remota as motor  # noqa: E402

CASOS = [c for p in motor.PILARES.values() for c in (p.fp, p.tp)]
SUJETOS = {c.sujeto for c in CASOS}


# --- Paridad: la local y la remota son la misma demostración ---
def test_la_local_usa_el_escenario_de_la_remota() -> None:
    assert escenario.ACTIVOS is motor.ACTIVOS
    assert escenario.PILARES is motor.PILARES
    assert set(escenario.actos()) == {
        "baseline", "supresion", *(f"{k}-{x}" for k in motor.PILARES for x in ("fp", "tp"))
    }
    from demo import demo_defensa

    assert set(motor.PILARES) | {"supresion", "replay", "ciclo"} <= set(demo_defensa.ESCENAS)


def test_los_cuatro_pilares_y_las_cinco_clases_de_arista() -> None:
    assert {p.pilar for p in motor.PILARES.values()} == {"identity", "host", "network", "appdb"}
    assert {p.rel for p in motor.PILARES.values()} == {
        "AUTENTICO_EN", "EJECUTO", "CONECTO", "PIDIO", "CONSULTO"
    }


# --- Cada caso es novedad, desde su sujeto, y no contamina a otro ---
def test_la_linea_de_base_no_tiene_ninguna_novedad() -> None:
    """`preparar` emite tráfico sobre el backbone: con una novedad, alertaría."""
    assert pares_esperados_novedosos(motor.trafico_normal()) == set()


@pytest.mark.parametrize("clave", list(motor.PILARES))
def test_cada_caso_es_novedad_de_su_clase_de_arista(clave: str) -> None:
    p = motor.PILARES[clave]
    for caso in (p.fp, p.tp):
        nuevos = pares_esperados_novedosos(caso.specs())
        assert len(nuevos) >= 6, f"{caso.sujeto}: {len(nuevos)}"
        for ev in escenario.build_events(caso.specs()[:1], 1.0, 1.0, 1):
            assert relationship_type(ev) == p.rel, caso.sujeto
            assert ev.src_ip == caso.sujeto, "el SIEM alerta sobre quien inicia (ADR-2)"


def test_la_amenaza_de_red_no_exige_los_pares_que_ya_estan_validados() -> None:
    """El RDP al DC y el SMB al file server son pares de cualquier puesto."""
    tp = motor.PILARES["p3"].tp
    todos = {(s.src, s.dst) for s in tp.specs()}
    nuevos = pares_esperados_novedosos(tp.specs())
    assert len(todos) == len(nuevos) + 2
    assert len(nuevos) == 10, "barrido de 10 pares: T1046"


def test_ningun_destino_es_sujeto_de_otro_caso() -> None:
    """Un activo que recibe una relación nueva también puede alertar, y la deduplicación
    absorbería la alerta del caso propio con la explicación de otro pilar."""
    assert len(SUJETOS) == len(CASOS) == 10
    for caso in CASOS + [motor.SUPRESION]:
        destinos = {s.dst for s in caso.specs()}
        assert not destinos & SUJETOS, (caso.sujeto, destinos & SUJETOS)


def test_en_una_ventana_ningun_destino_es_vecino_del_otro_sujeto() -> None:
    """Cuando el falso positivo y la amenaza comparten ventana, los destinos de uno no tocan
    el vecindario autorizado del otro: un vecino que recibe una relación nueva puede alertar
    solo."""
    vecinos: dict[str, set[str]] = {}
    for s, d in motor.BACKBONE:
        vecinos.setdefault(s, set()).add(d)
        vecinos.setdefault(d, set()).add(s)
    for p in motor.PILARES.values():
        if p.ventanas_separadas:
            continue
        for caso, otro in ((p.fp, p.tp), (p.tp, p.fp)):
            destinos = {s.dst for s in caso.specs()}
            assert not destinos & vecinos.get(otro.sujeto, set()), (
                p.clave, caso.sujeto, destinos & vecinos.get(otro.sujeto, set()))


def test_los_casos_no_comparten_aristas() -> None:
    pares = {c.sujeto: pares_esperados_novedosos(c.specs()) for c in CASOS}
    for i, a in enumerate(CASOS):
        for b in CASOS[i + 1:]:
            assert not pares[a.sujeto] & pares[b.sujeto], (a.sujeto, b.sujeto)


def test_pidio_y_consulto_tienen_cada_uno_su_falso_positivo_y_su_amenaza() -> None:
    web, db = motor.PILARES["p4-web"], motor.PILARES["p4-db"]
    for caso in (web.fp, web.tp):
        assert {entity_type_of(s.dst) for s in caso.specs()} == {"url"}
    for caso in (db.fp, db.tp):
        assert {entity_type_of(s.dst) for s in caso.specs()} == {"objeto_db"}
    # la amenaza de base la protagoniza una cuenta de servicio, no un equipo
    assert entity_type_of(db.tp.sujeto) == "cuenta"
    (ev,) = escenario.build_events(db.tp.specs()[:1], 1.0, 0.1, 1)
    assert relationship_type(ev) == "CONSULTO" and ev.event_type == "db"
    assert ev.user == "svc_bi"


def test_la_supresion_no_trae_ninguna_relacion_nueva_tras_el_falso_positivo() -> None:
    """La regla `feedback_fp_sin_novedad` sólo actúa sin novedad: todo par de la escena está
    en el backbone o lo graduó el veredicto del FP del que depende."""
    s = motor.SUPRESION
    p = motor.PILARES[s.clave]
    assert s.sujeto == p.fp.sujeto
    graduados = pares_esperados_novedosos(p.fp.specs())
    assert pares_esperados_novedosos(s.specs()) <= graduados
    # y usa a la vez más pares validados que un día normal (lo que el modelo marca)
    assert len({(x.src, x.dst) for x in s.specs()}) >= 10


def test_las_criticidades_cuentan_la_historia() -> None:
    """La amenaza nunca va sobre un activo menos crítico que el de su falso positivo."""
    orden = {"baja": 0, "media": 1, "alta": 2}
    crit = {a.id: a.criticality for a in motor.ACTIVOS}
    for p in motor.PILARES.values():
        if p.clave == "p1":
            # Excepción a propósito: la amenaza es una cuenta común (`baja`). Su score
            # extremo la lleva igual por encima del FP y le deja un escalón para el replay.
            assert orden[crit[p.tp.sujeto]] < orden[crit[p.fp.sujeto]]
            continue
        assert orden[crit[p.tp.sujeto]] >= orden[crit[p.fp.sujeto]], p.clave


# --- Eventos ---
def test_los_eventos_llevan_la_clave_en_las_columnas_legacy() -> None:
    """Sin la clave en `src_ip`/`dst_ip`, el nodo existe en el grafo pero no tiene features."""
    from services.common.graph import event_endpoints

    p1 = motor.PILARES["p1"].fp
    eventos = escenario.build_events(p1.specs()[:1], minutes=1.0, intensity=1.0, seed=1)
    assert len(eventos) == 6
    for ev in eventos:
        assert ev.pillar == "identity" and ev.action == "logon"
        assert ev.src_entity.type == "usuario" and ev.src_entity.namespace == "demo"
        assert ev.src_ip == p1.sujeto and ev.dst_entity.type == "host"
        assert event_endpoints(ev) == (p1.sujeto, ev.dst_ip)
        assert ev.user == "u.soporte"
    mezcla = escenario.build_events(motor.trafico_normal()[:1] + p1.specs()[:1], 1.0, 1.0, 1)
    assert {e.pillar for e in mezcla} == {"network", "identity"}
    assert mezcla == sorted(mezcla, key=lambda e: e.event_time)


def test_todo_lo_que_se_inyecta_tiene_ficha_y_es_del_escenario() -> None:
    ids = set(escenario.nodos_del_escenario())
    for _desc, specs in escenario.actos().values():
        for s in specs:
            assert {s.src, s.dst} <= ids
            assert escenario.es_del_escenario(s.src) and escenario.es_del_escenario(s.dst)
    assert not escenario.es_del_escenario("10.0.0.1")
    assert not escenario.es_del_escenario("usuario:lanl:U1")
    assert escenario.es_del_escenario("10.20.1.14"), "lo de la versión vieja también se limpia"


# --- Siembra y reset ---
def test_la_siembra_escribe_la_ficha_como_el_sandbox() -> None:
    """Nodo con nombre, rol, criticidad y dueño, y la misma ficha en `asset_metadata`."""
    q = escenario._typed_nodes_cypher("host")
    assert "MERGE (h:Host {id: n.id})" in q and "h.owner = n.owner" in q
    assert "INSERT INTO asset_metadata" in escenario._UPSERT_FICHA_SQL
    assert "owner = EXCLUDED.owner" in escenario._UPSERT_FICHA_SQL


def test_el_reset_cubre_el_namespace_demo_y_las_ips_viejas() -> None:
    assert "STARTS WITH '10.20.'" in escenario._RESET_CYPHER
    assert "CONTAINS ':demo:'" in escenario._RESET_CYPHER
    assert "$3" in escenario._RESET_PG_SQL and "$4" in escenario._RESET_PG_SQL


def test_el_reset_borra_tambien_las_fichas_de_activo_y_conexion() -> None:
    """`asset_metadata` sobrevive a la poda de Neo4j **por diseño** (ADR-8): sin borrarla, el
    nodo aparecería ya conservado en la corrida siguiente."""
    for tabla in ("alerts", "asset_metadata", "edge_metadata"):
        assert f"DELETE FROM {tabla}" in escenario._RESET_PG_SQL, tabla


def test_el_reset_de_clickhouse_borra_solo_los_eventos_de_la_demo(monkeypatch) -> None:
    import services.common.clients as clients

    class _Sesion:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def run(self, *a, **k):
            return None

    class _Neo4j:
        def session(self):
            return _Sesion()

        def close(self):
            pass

    comandos: list[str] = []

    class _CH:
        def command(self, sql):
            comandos.append(sql)

        def close(self):
            pass

    monkeypatch.setattr(clients, "get_neo4j_driver", lambda: _Neo4j())
    monkeypatch.setattr(clients, "get_clickhouse_client", lambda: _CH())
    monkeypatch.setattr(escenario, "_reset_postgres", lambda: escenario.ResetReport())
    reporte = escenario.reset_scenario()
    assert reporte.aviso_clickhouse is None
    assert len(comandos) == 2, comandos
    for sql, columna in zip(comandos, ("src_ip", "dst_ip"), strict=True):
        assert sql.startswith("ALTER TABLE siem.events DELETE WHERE"), sql
        assert f"{columna} LIKE '{escenario.DEMO_PREFIX}%'" in sql, sql
        assert f"{columna} LIKE '%:{escenario.DEMO_NAMESPACE}:%'" in sql, sql


def test_el_reset_no_toca_la_auditoria() -> None:
    """`audit_log` es la traza de auditoría: la demo no la borra."""
    assert "audit_log" not in escenario._RESET_PG_SQL


def test_el_reset_reporta_el_fallo_en_vez_de_tragarselo() -> None:
    assert escenario.ResetReport(alertas=3, fichas=1).ok
    assert not escenario.ResetReport(problemas=["postgres: ConnectionError"]).ok


# --- El guion ---
def test_un_envio_fallido_sale_con_1_y_no_promete_la_alerta(monkeypatch, capsys) -> None:
    import httpx

    codigo = [401]
    monkeypatch.setattr(httpx.Client, "post",
                        lambda self, url, json: httpx.Response(codigo[0], text="falta X-Ingest-Key"))
    monkeypatch.setattr("sys.argv", ["demo_scenario", "--act", "p1-fp", "--no-seed-topology",
                                     "--rate", "0"])
    assert escenario.main() == 1
    assert "aparece sola" not in capsys.readouterr().out
    codigo[0] = 202
    assert escenario.main() == 0
    assert "aparece sola" in capsys.readouterr().out


def test_una_pausa_invalida_se_rechaza_al_arrancar() -> None:
    from demo import demo_defensa

    parser = demo_defensa.construir_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["--pausa", "abc"])
    assert parser.parse_args(["--pausa", "30"]).pausa == "30"
    assert parser.parse_args([]).pausa == "auto"


def test_por_defecto_solo_el_ciclo_firma_veredictos() -> None:
    """En las escenas el analista firma en el frontend (`manual`); sólo el ensayo `ciclo`
    firma por la API."""
    from demo import demo_defensa

    escena = demo_defensa._args_del_motor(demo_defensa.construir_parser().parse_args(
        ["--escena", "p3"]))
    assert escena.veredictos is None  # → el motor usa `manual` en las escenas
    fuente = (REPO / "demo/remota/demo_remota.py").read_text(encoding="utf-8")
    assert 'fase_pilar(ctx, a.escena, a.veredictos or "manual")' in fuente
    assert 'fase_pilar(ctx, clave, ctx.args.veredictos or "auto")' in fuente


def test_el_guion_lee_el_grafo_acotado_al_escenario(monkeypatch) -> None:
    """`leer_grafo` pide sólo lo que toca a los activos del escenario, no el grafo entero."""
    import services.common.clients as clients

    import demo.demo_defensa as dd

    class _Driver:
        def close(self) -> None:
            pass

    llamadas: list[tuple] = []

    def _backbone(driver, node_ids=None, *, incident=False):
        llamadas.append(("backbone", sorted(node_ids or []), incident))
        return set()

    def _confirmados(driver, node_ids=None, *, incident=False):
        llamadas.append(("confirmed", sorted(node_ids or []), incident))
        return set()

    monkeypatch.setattr(clients, "get_neo4j_driver", lambda: _Driver())
    monkeypatch.setattr(dd, "fetch_backbone", _backbone)
    monkeypatch.setattr(dd, "fetch_confirmed", _confirmados)
    assert dd.leer_grafo() == (set(), set())
    esperados = sorted(escenario.nodos_del_escenario())
    assert llamadas == [("backbone", esperados, True), ("confirmed", esperados, True)]


def test_la_precondicion_detecta_un_caso_ya_graduado(monkeypatch) -> None:
    import demo.demo_defensa as dd

    p = motor.PILARES["p2"]
    graduados = pares_esperados_novedosos(p.fp.specs())
    monkeypatch.setattr(dd, "leer_grafo", lambda: (graduados, set()))
    seguir, lineas = dd.verificar_precondicion("p2")
    assert not seguir
    assert any("WS-ADMIN-01: 0 de 6" in linea for linea in lineas)


def test_el_escenario_corre_invocado_por_ruta() -> None:
    """Por ruta, Python pone `demo/` en `sys.path` y no la raíz del repositorio."""
    import subprocess
    import sys

    entorno = {**os.environ, "SIEM_DEMO_DB_HOST": "none"}
    r = subprocess.run(
        [sys.executable, str(REPO / "demo" / "demo_scenario.py"), "--help"],
        capture_output=True, text=True, cwd=REPO, env=entorno, timeout=120,
    )
    assert r.returncode == 0, r.stderr[-2000:]


def test_el_guion_corre_invocado_por_ruta() -> None:
    import subprocess
    import sys

    entorno = {**os.environ, "SIEM_DEMO_DB_HOST": "none"}
    r = subprocess.run(
        [sys.executable, str(REPO / "demo" / "demo_defensa.py"), "--help"],
        capture_output=True, text=True, cwd=REPO, env=entorno, timeout=120,
    )
    assert r.returncode == 0, r.stderr[-2000:]
    assert "p4-db" in r.stdout and "supresion" in r.stdout
