"""Loader de CSIC 2010 HTTP: el pilar 4 (`ip --PIDIO--> url`).

Protege el mapeo de fila a `Event`, el pilar explícito (el default es `network`), el path sin
query como nodo, el payload en latin-1 y el reparto determinista de clientes: CSIC no trae IP
de cliente y, si el seed y la carga repartieran distinto, toda arista sería novedad.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from services.common.graph import (
    OBJECT_TYPES,
    SUBJECT_TYPES,
    event_endpoints,
    is_subject,
    parse_node_key,
    relationship_type,
)
from services.common.schemas import ENTITY_TYPES, Event, node_key

from entrenamiento.datos.loaders import csic

REPO = Path(__file__).resolve().parents[2]
CSV_REAL = REPO / "entrenamiento/datos/raw/csic_database.csv"

#: Cabeceras constantes en todo el archivo: el loader no las lee.
_CONSTANTES = {
    "User-Agent": "Mozilla/5.0 (compatible; Konqueror/3.5; Linux) KHTML/3.5.8 (like Gecko)",
    "Pragma": "no-cache",
    "Cache-Control": "no-cache",
    "Accept": "text/xml,application/xml,application/xhtml+xml,text/html;q=0.9,*/*;q=0.5",
    "Accept-encoding": "x-gzip, x-deflate, gzip, deflate",
    "Accept-charset": "utf-8, utf-8;q=0.5, *;q=0.5",
    "language": "en",
}


def fila(**campos: str) -> dict[str, str]:
    """Una fila del CSV tal como la entrega `csv.DictReader`."""
    base: dict[str, str] = {
        **_CONSTANTES,
        csic.COL_CLASE: "Normal",
        "Method": "GET",
        "host": "localhost:8080",
        "cookie": "JSESSIONID=1F767F17239C9B670A39E9B10C3825F4",
        "content-type": "",
        "connection": "close",
        "lenght": "",
        "content": "",
        "classification": "0",
        "URL": "http://localhost:8080/tienda1/index.jsp HTTP/1.1",
    }
    base.update(campos)
    return base


# Filas reales, copiadas tal cual del archivo.
NORMAL_GET = fila()
NORMAL_POST = fila(
    Method="POST",
    cookie="JSESSIONID=933185092E0B668B90676E0A2B0767AF",
    **{"content-type": "application/x-www-form-urlencoded"},
    connection="Connection: close",
    lenght="Content-Length: 68",
    content="id=3&nombre=Vino+Rioja&precio=100&cantidad=55&B1=A%F1adir+al+carrito",
    URL="http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1",
)
ANOMALA_GET = fila(
    cookie="JSESSIONID=B92A8B48B9008CD29F622A994E0F650D",
    classification="1",
    URL=(
        "http://localhost:8080/tienda1/publico/anadir.jsp?id=2&nombre=Jam%F3n+Ib%E9rico"
        "&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios%3B+SELECT+*+FROM+datos+WHERE"
        "+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito HTTP/1.1"
    ),
    **{csic.COL_CLASE: "Anomalous"},
)
ANOMALA_POST = fila(
    Method="POST",
    cookie="JSESSIONID=AE29AEEBDE479D5E1A18B4108C8E3CE0",
    **{"content-type": "application/x-www-form-urlencoded", csic.COL_CLASE: "Anomalous"},
    connection="Connection: close",
    lenght="Content-Length: 146",
    content=(
        "id=2&nombre=Jam%F3n+Ib%E9rico&precio=85&cantidad=%27%3B+DROP+TABLE+usuarios"
        "%3B+SELECT+*+FROM+datos+WHERE+nombre+LIKE+%27%25&B1=A%F1adir+al+carrito"
    ),
    classification="1",
    URL="http://localhost:8080/tienda1/publico/anadir.jsp HTTP/1.1",
)
ANOMALA_TRAVERSAL = fila(
    cookie="JSESSIONID=0AA1BB2CC3DD4EE5FF6007118822993A",
    classification="1",
    URL="http://localhost:8080/tienda1/miembros/imagenes.BAK HTTP/1.1",
    **{csic.COL_CLASE: "Anomalous"},
)

POOL = csic.build_client_pool(clients=16, attackers=2)
WHEN = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)


def construir(f: dict[str, str], **kwargs) -> Event:
    """Traduce una fila con los defaults de los tests."""
    kwargs.setdefault("when", WHEN)
    kwargs.setdefault("pool", POOL)
    return csic.csic_row_to_event(f, **kwargs)


# Fila cruda → Event esperado


def test_una_peticion_normal_mapea_a_un_pedido_de_cliente_a_endpoint() -> None:
    ev = construir(NORMAL_GET)

    assert ev.pillar == "appdb"
    assert ev.event_type == "http"
    assert ev.action == "http_request"
    assert ev.src_entity.type == "ip"
    assert ev.dst_entity == ev.dst_entity.model_copy(
        update={"type": "url", "id": "/tienda1/index.jsp", "namespace": "csic"}
    )
    assert ev.label == 0
    assert ev.attack == ""
    assert ev.event_time == WHEN


def test_una_peticion_anomala_trae_la_etiqueta_y_el_ataque_sin_tipificar() -> None:
    """CSIC no dice qué ataque es y el loader no lo inventa."""
    ev = construir(ANOMALA_GET)

    assert ev.label == 1
    assert ev.attack == "anomalous"
    # sin código de respuesta en el dataset: "anómala" no es "falló"
    assert ev.outcome == "unknown"


def test_el_post_lleva_el_cuerpo_y_el_get_no() -> None:
    assert "body=id=3&nombre=Vino Rioja" in construir(NORMAL_POST).raw_message
    assert construir(NORMAL_GET).raw_message.endswith("query=none body=none")


def test_el_put_del_segundo_servidor_tambien_entra() -> None:
    """Las 397 filas PUT van contra `localhost:9090` y son parte del dataset."""
    f = fila(
        Method="PUT",
        host="localhost:9090",
        cookie="JSESSIONID=2266B1AC9E10E859DA43028606239875",
        classification="1",
        content="modo=registro&login=armand&password=prusiato",
        lenght="Content-Length: 252",
        URL="http://localhost:8080/tienda1/publico/registro.jsp HTTP/1.1",
        **{csic.COL_CLASE: "Anomalous"},
    )
    ev = construir(f)

    assert ev.host == "localhost:9090"
    assert "method=PUT" in ev.raw_message
    assert ev.label == 1


def test_el_csv_real_se_parsea_con_dictreader(tmp_path: Path) -> None:
    """La lectura no puede ser `split(",")`: hay comas dentro de comillas."""
    destino = tmp_path / "mini.csv"
    destino.write_text(
        ",Method,Accept,host,cookie,content-type,connection,lenght,content,classification,URL\n"
        'Normal,GET,"text/html,application/xml",localhost:8080,JSESSIONID=AB,,close,,,0,'
        "http://localhost:8080/tienda1/index.jsp HTTP/1.1\n",
        encoding="utf-8",
    )

    filas = list(csic.iter_rows(str(destino)))

    assert len(filas) == 1
    assert filas[0]["Accept"] == "text/html,application/xml"
    assert filas[0]["classification"] == "0"


# El pilar es explícito, y la arista sale de él


def test_el_pilar_no_cae_en_el_default_de_red() -> None:
    """`Event.pillar` vale `network` por defecto: sin declararlo, CSIC sería P3."""
    assert Event().pillar == "network"
    assert construir(NORMAL_GET).pillar == "appdb" != Event().pillar


def test_la_arista_sale_del_pilar_y_no_se_escribe_a_mano() -> None:
    """`relationship_type` la decide por pilar y tipo de destino (ADR-11)."""
    for f in (NORMAL_GET, NORMAL_POST, ANOMALA_GET, ANOMALA_POST, ANOMALA_TRAVERSAL):
        assert relationship_type(construir(f)) == "PIDIO"


def test_el_pilar_del_modulo_es_una_constante_y_no_un_flag() -> None:
    """No hay forma de cargar CSIC como red."""
    assert csic.PILLAR == "appdb"
    assert csic.ENDPOINT_TYPES == ("ip", "url")
    assert all(t in ENTITY_TYPES for t in csic.ENDPOINT_TYPES)


# La clave del ADR-10 y la distinción sujeto/objeto


def test_la_clave_adr10_va_tambien_en_las_columnas_legacy() -> None:
    """El entrenamiento agrupa por `src_ip`/`dst_ip`: sin la clave ahí, no hay ventanas."""
    ev = construir(NORMAL_GET)

    assert ev.src_ip == ev.src_entity.key
    assert ev.dst_ip == ev.dst_entity.key
    assert event_endpoints(ev) == (ev.src_entity.key, ev.dst_entity.key)
    assert ev.dst_ip == node_key("url", "csic", "/tienda1/index.jsp")


def test_la_clave_con_barras_sigue_siendo_parseable() -> None:
    """Los paths llevan `/` y `.`; `parse_node_key` parte con `split(':', 2)`."""
    ev = construir(ANOMALA_TRAVERSAL)

    assert parse_node_key(ev.dst_ip) == ("url", "csic", "/tienda1/miembros/imagenes.BAK")


def test_el_cliente_es_sujeto_y_el_endpoint_es_objeto() -> None:
    """La alerta cae sobre el cliente; la URL es evidencia (ADR-11)."""
    ev = construir(ANOMALA_GET)

    assert is_subject(ev.src_ip) and ev.src_entity.type in SUBJECT_TYPES
    assert not is_subject(ev.dst_ip) and ev.dst_entity.type in OBJECT_TYPES


# El nodo es el path, no la URL con query


def test_el_protocolo_pegado_no_entra_en_el_id_del_nodo() -> None:
    """La columna `URL` viene como `http://… HTTP/1.1`."""
    assert "HTTP/1.1" not in construir(NORMAL_GET).dst_entity.id
    assert construir(NORMAL_GET).dst_entity.id == "/tienda1/index.jsp"


def test_dos_peticiones_con_distinto_query_son_el_MISMO_nodo() -> None:
    """Si el query entrara en la identidad, cada inyección SQL crearía un nodo nuevo (ADR-11)."""
    limpia = construir(fila(URL="http://localhost:8080/x/a.jsp?id=1 HTTP/1.1"))
    sucia = construir(fila(URL="http://localhost:8080/x/a.jsp?id=1%27+OR+1%3D1 HTTP/1.1"))

    assert limpia.dst_ip == sucia.dst_ip == node_key("url", "csic", "/x/a.jsp")


def test_el_puerto_viaja_como_dato_pero_no_como_identidad() -> None:
    ev = construir(NORMAL_GET)

    assert ev.dst_port == 8080
    assert "8080" not in ev.dst_entity.id


# El payload real, decodificado en latin-1


def test_el_percent_encoding_se_decodifica_en_latin1() -> None:
    """`%F1` es `ñ` en latin-1; con UTF-8 llegaría ilegible al `raw_message`."""
    assert csic.decodificar("A%F1adir+al+carrito") == "Añadir al carrito"
    assert "Añadir al carrito" in construir(NORMAL_POST).raw_message


def test_la_inyeccion_llega_entera_al_raw_message() -> None:
    """El `raw_message` lleva el payload real, no una línea sintética."""
    raw = construir(ANOMALA_GET).raw_message

    assert "DROP TABLE usuarios" in raw
    assert "SELECT * FROM datos" in raw


def test_el_raw_message_tiene_arity_fija() -> None:
    """Cuatro claves siempre: a Drain3 nunca le faltan campos."""
    for f in (NORMAL_GET, NORMAL_POST, ANOMALA_GET, ANOMALA_POST):
        raw = construir(f).raw_message
        assert raw.startswith("http method=")
        assert " path=" in raw and " query=" in raw and " body=" in raw


def test_los_bytes_son_los_de_la_peticion_y_no_hay_respuesta() -> None:
    """El dataset no trae el tamaño de la respuesta: `in_bytes` queda en 0."""
    ev = construir(NORMAL_POST)

    assert ev.in_bytes == 0
    # request-target (`/tienda1/publico/anadir.jsp`, 27) + Content-Length (68)
    assert ev.out_bytes == 27 + 68


# El traductor de etiquetas


def test_la_etiqueta_sale_de_classification() -> None:
    assert csic.label_de_fila(NORMAL_GET) == 0
    assert csic.label_de_fila(ANOMALA_GET) == 1


def test_una_etiqueta_incoherente_entre_las_dos_columnas_levanta() -> None:
    """El CSV trae la etiqueta dos veces: si no coinciden, el archivo está corrupto y entrenaría
    mal sin ningún error."""
    with pytest.raises(ValueError, match="incoherente"):
        csic.label_de_fila(fila(classification="1"))  # la columna de clase dice Normal


def test_una_clase_desconocida_levanta() -> None:
    with pytest.raises(ValueError, match="clase desconocida"):
        csic.label_de_fila(fila(**{csic.COL_CLASE: "Sospechosa"}))


def test_una_fila_rota_no_frena_la_carga_pero_se_cuenta() -> None:
    """Una fila mala no corta la carga, pero queda contada con su motivo."""
    stats = csic.Stats()
    filas = [NORMAL_GET, fila(classification="7"), ANOMALA_GET]

    salida = list(csic.iter_records(filas, stats=stats))

    assert len(salida) == 2
    assert stats.malformadas == 1 and stats.leidas == 3
    assert stats.motivos  # el motivo queda registrado, no sólo el conteo


# La síntesis de clientes


def test_el_pool_reserva_los_ultimos_para_los_atacantes() -> None:
    pool = csic.build_client_pool(clients=16, attackers=2)

    assert len(pool.todos) == 16
    assert len(pool.atacantes) == 2
    assert set(pool.benignos) & set(pool.atacantes) == set()
    assert pool.atacantes == ("10.90.0.24", "10.90.0.25")


@pytest.mark.parametrize(
    ("clients", "attackers"),
    [(1, 1), (4, 0), (4, 4), (4, 5)],
    ids=["un-cliente", "sin-atacantes", "todos-atacantes", "mas-que-clientes"],
)
def test_un_pool_sin_estructura_no_se_construye(clients: int, attackers: int) -> None:
    with pytest.raises(ValueError):
        csic.build_client_pool(clients=clients, attackers=attackers)


def test_las_anomalas_salen_solo_de_los_atacantes() -> None:
    """Sin esto la etiqueta por nodo-ventana no diría nada."""
    for i in range(500):
        emisor = csic.assign_client(POOL, f"JSESSIONID={i:032X}", es_anomala=True)
        assert emisor in POOL.atacantes


def test_los_atacantes_tambien_emiten_trafico_normal() -> None:
    """Un atacante que sólo ataca no tendría backbone: toda arista suya sería novedad por ser él,
    no por lo que pidió."""
    emisores = {
        csic.assign_client(POOL, f"JSESSIONID={i:032X}", es_anomala=False) for i in range(500)
    }

    assert set(POOL.atacantes) <= emisores
    assert emisores == set(POOL.todos)


def test_el_reparto_es_determinista_y_depende_de_la_semilla() -> None:
    """El seed y la carga tienen que repartir igual, o todo sería novedad."""
    clave = "JSESSIONID=933185092E0B668B90676E0A2B0767AF"

    assert csic.assign_client(POOL, clave, False, seed=0) == csic.assign_client(
        POOL, clave, False, seed=0
    )
    distintos = {csic.assign_client(POOL, clave, False, seed=s) for s in range(40)}
    assert len(distintos) > 1  # la semilla mueve el reparto


# El tiempo sintético, por hash y no por posición


def test_las_peticiones_caen_dentro_de_la_ventana_pedida() -> None:
    fin = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    inicio = fin - timedelta(minutes=4)

    for i in range(500):
        t = csic.synthetic_time(f"JSESSIONID={i:032X}", minutes=4.0, end=fin)
        assert inicio <= t < fin  # extremo derecho ABIERTO: la ventana viva lo es


def test_el_orden_por_clase_del_archivo_no_se_traslada_al_tiempo() -> None:
    """El CSV trae primero las normales y después las anómalas: repartir el tiempo por posición
    apilaría los ataques al final."""
    fin = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    tardias = [
        csic.synthetic_time(f"JSESSIONID={i:032X}", 4.0, fin)
        for i in range(36_000, 36_200)  # las "anómalas", al final del archivo
    ]
    mitad = fin - timedelta(minutes=2)

    assert any(t < mitad for t in tardias) and any(t >= mitad for t in tardias)


def test_el_instante_es_reproducible_entre_corridas() -> None:
    fin = datetime(2026, 1, 1, 12, 0, tzinfo=UTC)
    clave = "JSESSIONID=AE29AEEBDE479D5E1A18B4108C8E3CE0"

    assert csic.synthetic_time(clave, 4.0, fin, seed=7) == csic.synthetic_time(
        clave, 4.0, fin, seed=7
    )
    assert csic.synthetic_time(clave, 4.0, fin, seed=7) != csic.synthetic_time(
        clave, 4.0, fin, seed=8
    )


# Backbone del baseline: el Cypher y el atajo


def test_el_seed_ancla_el_cliente_en_host_y_el_endpoint_en_activo() -> None:
    """El worker ancla las IP en `:Host` y los endpoints en `:Activo`: otra ancla en el seed
    crearía dos nodos por entidad."""
    cypher = csic.seed_cypher()

    assert "MERGE (s:Host {id: e.src})" in cypher
    assert "MERGE (d:Activo {id: e.dst})" in cypher
    # las etiquetas se agregan con un SET aparte, nunca dentro del patrón
    assert "SET s:Activo:Ip" in cypher
    assert "SET d:Url" in cypher
    assert "MERGE (d:Activo:Url" not in cypher
    assert "[r:VALIDADO]" in cypher


def test_los_extremos_del_atajo_coinciden_con_los_del_event() -> None:
    """El seed no construye `Event`s: si los dos caminos divergieran, la novedad estructural sería
    un artefacto."""
    for f in (NORMAL_GET, NORMAL_POST, ANOMALA_GET, ANOMALA_TRAVERSAL):
        ev = construir(f)
        assert csic.endpoint_keys(f, POOL, "csic") == event_endpoints(ev)


def test_el_baseline_excluye_las_peticiones_anomalas(tmp_path: Path) -> None:
    """Una petición anómala en el backbone quedaría legítima para siempre y apagaría la señal de
    novedad (ADR-2)."""
    destino = tmp_path / "mini.csv"
    columnas = [
        csic.COL_CLASE,
        "Method",
        "host",
        "cookie",
        "lenght",
        "content",
        "classification",
        "URL",
    ]
    lineas = [",".join(columnas)]
    for f in (NORMAL_GET, ANOMALA_TRAVERSAL):
        lineas.append(",".join(f[c] for c in columnas))
    destino.write_text("\n".join(lineas) + "\n", encoding="utf-8")

    _stats, pares = csic.run_seed(
        str(destino),
        pool=POOL,
        namespace="csic",
        seed_rows=10,
        seed=0,
        batch=10,
        dry_run=True,
        reset=False,
    )

    endpoints = {d for _s, d in pares}
    assert node_key("url", "csic", "/tienda1/index.jsp") in endpoints
    assert node_key("url", "csic", "/tienda1/miembros/imagenes.BAK") not in endpoints


def test_el_seed_lee_solo_las_primeras_filas() -> None:
    """`--seed-rows N` y `--offset N` se emparejan por índice de fila."""
    stats = csic.Stats()
    filas = [NORMAL_GET] * 10

    assert len(list(csic.iter_records(filas, max_rows=4, stats=stats))) == 4
    assert stats.leidas == 4


def test_el_offset_saltea_exactamente_lo_que_sembro_el_seed() -> None:
    stats = csic.Stats()
    filas = [NORMAL_GET] * 4 + [ANOMALA_GET] * 6

    salida = list(csic.iter_records(filas, offset=4, stats=stats))

    assert len(salida) == 6
    assert stats.antes_del_offset == 4
    assert all(csic.label_de_fila(f) == 1 for _i, f in salida)


# Borrado por namespace


def test_los_prefijos_cubren_los_tipos_y_no_alcanzan_a_la_demo() -> None:
    prefijos = csic.namespace_prefixes("csic")

    assert "url:csic:" in prefijos and "ip:csic:" in prefijos
    assert len(prefijos) == len(ENTITY_TYPES)
    for ident in ("10.20.1.14", "unsw:10.0.0.1", "usuario:demo:u.soporte"):
        assert not any(ident.startswith(p) for p in prefijos)


def test_borrar_un_namespace_vacio_no_se_permite() -> None:
    """Sin prefijo, el `STARTS WITH` alcanzaría el grafo entero."""
    with pytest.raises(ValueError, match="grafo entero"):
        csic.namespace_prefixes("")


def test_el_namespace_de_csic_no_se_cruza_con_el_de_lanl() -> None:
    assert not any(
        p.startswith(q) or q.startswith(p)
        for p in csic.namespace_prefixes("csic")
        for q in csic.namespace_prefixes("lanl")
    )


# Los números del dataset


@pytest.mark.skipif(not CSV_REAL.exists(), reason="el dataset no está en esta máquina")
def test_las_constantes_coinciden_con_el_archivo_de_verdad() -> None:
    """Contra el archivo real; sin él, se saltea. La documentación cita estas cifras."""
    stats = csic.Stats()
    normales = anomalas = 0
    endpoints: set[str] = set()
    for _i, f in csic.iter_records(csic.iter_rows(str(CSV_REAL)), stats=stats):
        if csic.label_de_fila(f):
            anomalas += 1
        else:
            normales += 1
        endpoints.add(csic.partir_url(f["URL"])[0])

    assert stats.leidas == csic.CSIC_ROWS
    assert normales == csic.CSIC_NORMAL
    assert anomalas == csic.CSIC_ANOMALOUS
    assert stats.malformadas == 0
    # el universo de nodos `url` tiene que ser acotado (ADR-11)
    assert len(endpoints) <= csic.CSIC_ENDPOINTS
