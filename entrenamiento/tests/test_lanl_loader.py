"""Loader de LANL: tres pilares (identidad, host, red) con las mismas identidades.

Protege el mapeo de fila a `Event` por archivo, el pilar explícito (el default es `network`),
la etiqueta de red team, la lectura en streaming y que el seed del backbone vea los mismos
extremos y etiquetas que la actividad.
"""
from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from services.common.graph import event_endpoints, relationship_type
from services.common.schemas import ENTITY_TYPES, Event

from entrenamiento.datos.loaders import lanl

REPO = Path(__file__).resolve().parents[2]

# Líneas reales del release, copiadas tal cual del comienzo de cada archivo.
LINEA_AUTH = "151036,U748@DOM1,U748@DOM1,C17693,C305,Kerberos,Network,LogOn,Success"
LINEA_PROC = "1,C1001$@DOM1,C1001,P4,Start"
LINEA_FLOWS = "1,0,C1065,389,C3799,N10451,6,10,5323"
LINEAS = {"auth": LINEA_AUTH, "proc": LINEA_PROC, "flows": LINEA_FLOWS}

#: La entrada de `redteam.txt.gz` que corresponde a `LINEA_AUTH`.
REDTEAM = frozenset({(151036, "U748@DOM1", "C17693", "C305")})

ORIGIN = datetime(2026, 1, 1, tzinfo=UTC)


def construir(source: str, linea: str | None = None, **kwargs) -> Event:
    """Traduce una línea con los defaults de los tests."""
    kwargs.setdefault("origin", ORIGIN)
    kwargs.setdefault("redteam", REDTEAM)
    return lanl.BUILDERS[source]((linea or LINEAS[source]).split(","), **kwargs)


# Fila cruda → Event esperado, por archivo


def test_auth_mapea_a_una_autenticacion_de_usuario_en_host() -> None:
    ev = construir("auth")

    assert ev.pillar == "identity"
    assert ev.src_entity.key == "usuario:lanl:U748@DOM1"
    assert ev.dst_entity.key == "host:lanl:C305"
    assert ev.action == "logon"
    assert ev.outcome == "success"
    assert ev.event_type == "auth"
    # la computadora de origen no es un nodo: viaja en la columna `host`
    assert ev.host == "C17693"
    assert ev.user == "U748@DOM1"


def test_proc_mapea_a_un_binario_ejecutado_por_un_host() -> None:
    ev = construir("proc")

    assert ev.pillar == "host"
    assert ev.src_entity.key == "host:lanl:C1001"
    # `proceso` denota el binario, nunca la instancia (ADR-11)
    assert ev.dst_entity.key == "proceso:lanl:P4"
    assert ev.action == "process_start"
    assert ev.user == "C1001$@DOM1"


def test_flows_mapea_a_una_conexion_entre_hosts() -> None:
    ev = construir("flows")

    assert ev.pillar == "network"
    assert ev.src_entity.key == "host:lanl:C1065"
    assert ev.dst_entity.key == "host:lanl:C3799"
    assert ev.proto == "TCP"
    assert ev.src_port == 389
    assert ev.out_bytes == 5323 and ev.in_bytes == 0


def test_un_puerto_pseudonimizado_no_rompe_el_entero() -> None:
    """`N10451` es un seudónimo, no un puerto: la columna es `int` y queda en 0."""
    ev = construir("flows")

    assert ev.dst_port == 0
    # tampoco entra al raw_message: un token por puerto multiplicaría las plantillas de Drain3
    assert "N10451" not in ev.raw_message


def test_los_extremos_de_lanl_son_host_y_no_ip() -> None:
    """`C1065` es un seudónimo consistente, no una dirección."""
    ev = construir("flows")

    assert ev.src_entity.type == "host"
    assert ev.dst_entity.type == "host"


# El pilar de cada archivo es explícito


@pytest.mark.parametrize(
    ("source", "pilar"),
    [("auth", "identity"), ("proc", "host"), ("flows", "network")],
)
def test_cada_archivo_declara_su_pilar(source: str, pilar: str) -> None:
    """Un pilar sin declarar entraría como red sin error, en ClickHouse y en Neo4j."""
    assert lanl.SOURCES[source].pillar == pilar
    assert construir(source).pillar == pilar


def test_los_pilares_que_no_son_red_no_caen_en_el_default() -> None:
    """El pilar declarado difiere del default de `Event`."""
    assert construir("auth").pillar != Event().pillar
    assert construir("proc").pillar != Event().pillar


def test_la_tabla_de_sources_cubre_los_tres_archivos() -> None:
    assert set(lanl.SOURCES) == {"auth", "proc", "flows"}
    assert set(lanl.BUILDERS) == set(lanl.SOURCES)
    assert set(lanl._ENDPOINT_COLS) == set(lanl.SOURCES)


@pytest.mark.parametrize("source", ["auth", "proc", "flows"])
def test_los_tipos_de_extremo_declarados_existen(source: str) -> None:
    for tipo in lanl.SOURCES[source].endpoints:
        assert tipo in ENTITY_TYPES


# Arista y extremos


@pytest.mark.parametrize(
    ("source", "rel"),
    [("auth", "AUTENTICO_EN"), ("proc", "EJECUTO"), ("flows", "CONECTO")],
)
def test_la_arista_sale_del_pilar_y_no_se_escribe_a_mano(source: str, rel: str) -> None:
    """Los cuatro pilares son clases de arista sobre el mismo grafo (ADR-11)."""
    assert relationship_type(construir(source)) == rel


@pytest.mark.parametrize("source", ["auth", "proc", "flows"])
def test_la_clave_adr10_va_tambien_en_las_columnas_legacy(source: str) -> None:
    """El entrenamiento filtra y agrupa por `src_ip`/`dst_ip`: vacías, no saldría ninguna ventana y
    no habría error."""
    ev = construir(source)

    assert ev.src_ip == ev.src_entity.key
    assert ev.dst_ip == ev.dst_entity.key
    # la misma cadena con la que el nodo entra al grafo
    assert event_endpoints(ev) == (ev.src_entity.key, ev.dst_entity.key)


@pytest.mark.parametrize("source", ["auth", "proc", "flows"])
def test_los_extremos_del_atajo_coinciden_con_los_del_event(source: str) -> None:
    """El seed usa `endpoint_keys` en lugar de construir `Event`s: si divergieran, toda la
    actividad se vería como novedad estructural."""
    campos = LINEAS[source].split(",")
    ev = construir(source)

    assert lanl.endpoint_keys(source, campos, lanl.DEFAULT_NAMESPACE) == event_endpoints(ev)


def test_el_namespace_separa_lanl_de_los_testbeds_nf() -> None:
    ev = construir("flows", namespace="lanl")
    otro = construir("flows", namespace="unsw")

    assert ev.src_entity.key != otro.src_entity.key


# Etiquetas (redteam.txt)


def test_una_linea_del_ejercicio_de_red_team_queda_etiquetada() -> None:
    ev = construir("auth")

    assert ev.label == 1
    assert ev.attack == "redteam"


@pytest.mark.parametrize(
    "linea",
    [
        # mismo usuario y mismo origen, otro destino
        "151036,U748@DOM1,U748@DOM1,C17693,C999,Kerberos,Network,LogOn,Success",
        # misma tupla, otro segundo
        "151037,U748@DOM1,U748@DOM1,C17693,C305,Kerberos,Network,LogOn,Success",
        # mismo destino, otro usuario
        "151036,U999@DOM1,U999@DOM1,C17693,C305,Kerberos,Network,LogOn,Success",
    ],
    ids=["otro-destino", "otro-segundo", "otro-usuario"],
)
def test_un_casi_acierto_no_se_etiqueta(linea: str) -> None:
    """La clave es la tupla entera: comparar sólo el usuario etiquetaría como ataque sus
    autenticaciones legítimas."""
    assert construir("auth", linea).label == 0


@pytest.mark.parametrize("source", ["proc", "flows"])
def test_proc_y_flows_nunca_traen_positivos(source: str) -> None:
    """LANL etiqueta sólo `auth`; propagarlo sería atribuir sin evidencia."""
    assert lanl.SOURCES[source].labeled is False
    assert construir(source).label == 0
    assert lanl.redteam_hit(source, LINEAS[source].split(","), REDTEAM) is False


def test_sin_ground_truth_cargado_no_hay_positivos() -> None:
    assert construir("auth", redteam=frozenset()).label == 0


@pytest.mark.skipif(
    not (REPO / "entrenamiento/datos/raw/redteam.txt.gz").exists(),
    reason="el dataset no está en esta máquina",
)
def test_el_redteam_real_trae_los_749_eventos() -> None:
    """Contra el archivo real; sin él, se saltea."""
    entradas = lanl.load_redteam(str(REPO / "entrenamiento/datos/raw/redteam.txt.gz"))

    assert len(entradas) <= lanl.LANL_REDTEAM_EVENTS
    assert (150885, "U620@DOM1", "C17693", "C1003") in entradas
    # los tiempos son segundos de ejercicio, no epoch
    assert max(t for t, *_ in entradas) < lanl.LANL_MAX_SECONDS


# Tiempo relativo → línea temporal real


def test_el_desplazamiento_temporal_es_constante() -> None:
    """Conserva el orden y los intervalos, que es lo que lee el STGCN."""
    origin = lanl.rebase_origin(1000, datetime(2026, 9, 1, tzinfo=UTC))

    assert lanl.event_time(origin, 1000) == datetime(2026, 9, 1, tzinfo=UTC)
    assert lanl.event_time(origin, 400) - lanl.event_time(origin, 100) == timedelta(seconds=300)
    assert lanl.event_time(origin, 1) < lanl.event_time(origin, 2)


def test_la_franja_rebasada_es_reciente() -> None:
    """Sin rebase, el segundo 1 de LANL se interpretaría como 1970."""
    ahora = datetime.now(UTC)
    origin = lanl.rebase_origin(400_000)

    # el inicio queda a los 250.000 s de la franja (~2,9 días) del final
    assert ahora - lanl.event_time(origin, 150_000) < timedelta(days=3)
    assert lanl.event_time(origin, 400_000) <= ahora + timedelta(seconds=5)


def test_sin_until_el_rebase_usa_los_58_dias_del_ejercicio() -> None:
    fin = datetime(2026, 9, 1, tzinfo=UTC)

    assert lanl.rebase_origin(None, fin) == fin - timedelta(seconds=lanl.LANL_MAX_SECONDS)


# Muestreo del desbalance


def test_el_muestreo_es_determinista_entre_corridas() -> None:
    lineas = [f"{i},U{i}@DOM1,U{i}@DOM1,C1,C2,Kerberos,Network,LogOn,Success" for i in range(500)]

    primera = [x for x in lineas if lanl.keep_benign(x, 50)]
    segunda = [x for x in lineas if lanl.keep_benign(x, 50)]

    assert primera == segunda
    assert 0 < len(primera) < len(lineas)


def test_la_semilla_cambia_la_muestra() -> None:
    lineas = [f"{i},U{i}@DOM1,U{i}@DOM1,C1,C2,Kerberos,Network,LogOn,Success" for i in range(500)]

    a = [x for x in lineas if lanl.keep_benign(x, 50, seed=0)]
    b = [x for x in lineas if lanl.keep_benign(x, 50, seed=7)]

    assert a != b


def test_sample_1_conserva_todo() -> None:
    assert lanl.keep_benign("lo que sea", 1) is True


def test_los_positivos_nunca_se_muestrean() -> None:
    """Hay 749 positivos en todo el dataset: no se descarta ninguno por azar."""
    lineas = [LINEA_AUTH] + [
        f"{i},U{i}@DOM1,U{i}@DOM1,C1,C2,Kerberos,Network,LogOn,Success" for i in range(2000)
    ]
    stats = lanl.Stats()

    eventos = list(
        lanl.iter_events(lineas, "auth", origin=ORIGIN, redteam=REDTEAM, sample=1000, stats=stats)
    )

    assert stats.positivos == 1
    assert any(e.label == 1 for e in eventos)
    assert stats.muestreadas_fuera > 0  # los benignos sí se muestrean


# Lectura en streaming


def test_lee_un_gz_sin_descomprimirlo_a_disco(tmp_path: Path) -> None:
    destino = tmp_path / "auth.txt.gz"
    with gzip.open(destino, "wt", encoding="utf-8") as fh:
        fh.write(LINEA_AUTH + "\n" + LINEA_AUTH + "\n")

    assert len(list(lanl.iter_lines(str(destino)))) == 2
    assert not (tmp_path / "auth.txt").exists()


def test_la_lectura_corta_al_pasar_until() -> None:
    """Los archivos vienen ordenados: no hace falta recorrer 7,6 GB para descartarlos."""
    lineas = [f"{t},U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success" for t in range(1, 100)]
    stats = lanl.Stats()

    leidos = list(lanl.iter_records(lineas, "auth", until=10, stats=stats))

    assert [t for t, _ in leidos] == list(range(1, 10))
    assert stats.corte_temprano is True
    assert stats.leidas == 10  # se leyó una de más: la que disparó el corte


def test_since_descarta_sin_cortar() -> None:
    lineas = [f"{t},U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success" for t in range(1, 21)]
    stats = lanl.Stats()

    leidos = list(lanl.iter_records(lineas, "auth", since=15, stats=stats))

    assert [t for t, _ in leidos] == list(range(15, 21))
    assert stats.antes_del_corte == 14


def test_las_lineas_rotas_se_cuentan_y_no_revientan() -> None:
    lineas = [
        LINEA_AUTH,
        "1,dos,campos",  # menos columnas de las que tiene auth
        "no-es-un-numero,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "",
        LINEA_AUTH,
    ]
    stats = lanl.Stats()

    leidos = list(lanl.iter_records(lineas, "auth", stats=stats))

    assert len(leidos) == 2
    assert stats.malformadas == 2
    assert stats.leidas == 4  # la línea vacía no cuenta como leída


def test_las_lineas_fuera_de_orden_se_cuentan() -> None:
    """El orden temporal se supone, y por eso se mide."""
    lineas = [
        "10,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
        "5,U1@DOM1,U1@DOM1,C1,C2,Kerberos,Network,LogOn,Success",
    ]
    stats = lanl.Stats()

    list(lanl.iter_records(lineas, "auth", stats=stats))

    assert stats.desordenadas == 1
    assert stats.max_t == 10


# Backbone del baseline: el Cypher


def test_el_seed_de_identidad_ancla_al_usuario_en_activo_y_al_host_en_host() -> None:
    """El worker ancla los usuarios en `:Activo`: con `:Host` en el seed habría dos nodos para la
    misma entidad."""
    cypher = lanl.seed_cypher("usuario", "host")

    assert "MERGE (s:Activo {id: p.src})" in cypher
    assert "MERGE (d:Host {id: p.dst})" in cypher
    # las etiquetas se agregan con un SET aparte, nunca dentro del patrón
    assert "SET s:Usuario" in cypher
    assert "MERGE (s:Activo:Usuario" not in cypher
    assert "[r:VALIDADO]" in cypher


def test_el_seed_de_red_ancla_los_dos_extremos_en_la_etiqueta_legacy() -> None:
    """El worker ancla los hosts en `:Host`: el seed tiene que usar la misma ancla."""
    cypher = lanl.seed_cypher("host", "host")

    assert cypher.count("MERGE (s:Host {id: p.src})") == 1
    assert cypher.count("MERGE (d:Host {id: p.dst})") == 1
    assert "SET s:Activo" in cypher and "SET d:Activo" in cypher


def test_el_seed_de_proceso_etiqueta_el_binario() -> None:
    cypher = lanl.seed_cypher("host", "proceso")

    assert "MERGE (d:Activo {id: p.dst})" in cypher
    assert "SET d:Proceso" in cypher


def test_una_etiqueta_desconocida_no_llega_a_interpolarse() -> None:
    """Cypher no parametriza etiquetas: sólo se interpolan las de la lista blanca."""
    with pytest.raises(KeyError):
        lanl.seed_cypher("servidor", "host")


def test_el_baseline_excluye_los_pares_del_ejercicio_de_red_team(tmp_path: Path) -> None:
    """Una arista del red team en el backbone quedaría legítima para siempre y apagaría la señal de
    novedad (ADR-2)."""
    destino = tmp_path / "auth.txt"
    destino.write_text(
        LINEA_AUTH + "\n" + "151037,U100@DOM1,U100@DOM1,C1,C2,Kerberos,Network,LogOn,Success\n",
        encoding="utf-8",
    )

    stats = lanl.run_seed(
        "auth",
        str(destino),
        namespace="lanl",
        until=None,
        redteam=REDTEAM,
        max_pairs=100,
        batch=10,
        dry_run=True,
        reset=False,
    )
    assert stats.leidas == 2
    assert stats.emitidos == 1, "sólo el par benigno entra al backbone"


# Borrado por namespace


def test_los_prefijos_cubren_todos_los_tipos_de_entidad() -> None:
    prefijos = lanl.namespace_prefixes("lanl")

    assert len(prefijos) == len(ENTITY_TYPES)
    assert "usuario:lanl:" in prefijos and "proceso:lanl:" in prefijos


def test_el_borrado_por_namespace_no_alcanza_al_escenario_de_la_demo() -> None:
    """Los ids de la demo no llevan el prefijo del dataset, así que `--mode reset` no los
    alcanza."""
    prefijos = lanl.namespace_prefixes("lanl")

    for ajeno in ("10.20.1.14", "10.20.0.30", "unsw:59.166.0.5", "hostlanl:x"):
        assert not any(ajeno.startswith(p) for p in prefijos)


def test_borrar_un_namespace_vacio_se_rechaza() -> None:
    """Sin namespace, el prefijo sería `tipo::` y borraría la telemetría viva."""
    with pytest.raises(ValueError):
        lanl.namespace_prefixes("")


def test_el_reset_es_un_modo_y_no_pide_source_ni_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deshacer una carga no exige volver a nombrar el archivo de origen."""
    llamadas: list[tuple[str, int]] = []

    class _DriverFalso:
        def close(self) -> None:
            pass

    monkeypatch.setattr(lanl, "namespace_prefixes", lambda ns: [f"host:{ns}:"])
    monkeypatch.setattr(
        lanl, "reset_namespace", lambda drv, ns, batch: llamadas.append((ns, batch)) or 7
    )
    monkeypatch.setitem(
        __import__("sys").modules,
        "services.common.clients",
        type("M", (), {"get_neo4j_driver": staticmethod(lambda: _DriverFalso())}),
    )
    monkeypatch.setattr("sys.argv", ["lanl", "--mode", "reset", "--namespace", "lanl"])

    assert lanl.main() == 0
    assert llamadas == [("lanl", 4000)]


# Números del dataset


def test_la_tasa_base_declarada_es_la_del_denominador_de_auth() -> None:
    """0,0000713 % es 749 sobre los eventos de `auth`, no sobre los del release entero."""
    tasa_auth = 100.0 * lanl.LANL_REDTEAM_EVENTS / lanl.LANL_AUTH_EVENTS_APROX
    tasa_release = 100.0 * lanl.LANL_REDTEAM_EVENTS / lanl.LANL_TOTAL_EVENTS

    assert round(tasa_auth, 7) == 7.13e-05
    assert tasa_release < tasa_auth
