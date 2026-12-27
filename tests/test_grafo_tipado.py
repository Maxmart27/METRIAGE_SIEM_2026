"""Grafo tipado: etiquetas de nodo por entidad (ADR-10) y aristas por pilar (ADR-11).

- El vocabulario se deriva de `schemas.py`: cada tipo de entidad tiene etiqueta y cada
  pilar, arista.
- La ancla del `MERGE` de una IP es `:Host`: con `:Activo` dejaría de matchear los nodos ya
  escritos y duplicaría el grafo en silencio.
- Las aristas de actividad mutan contadores: ningún `CREATE` las duplica.
- Lo que se interpola en un Cypher sale de una lista blanca, porque las etiquetas y los
  tipos de relación no se pueden parametrizar.

Puros, salvo el marcado `integration`. Los casos que dependen de `demo/` y
`entrenamiento/` están en el `tests/test_grafo_tipado.py` de cada carpeta.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import pytest
from services.common.graph import (
    ACTIVITY_REL_PATTERN,
    ACTIVITY_RELS,
    ALL_LABELS,
    LABEL_BY_ENTITY_TYPE,
    SUPER_LABEL,
    anchor_label,
    assert_label,
    assert_relationship,
    event_endpoints,
    extra_labels,
    graph_node_id,
    label_set_suffix,
    relationship_type,
)
from services.common.schemas import ENTITY_TYPES, Entity, Event
from services.inference.loader import fetch_activity
from services.workers.sinks import _EVENTS_COLUMNS, activity_cypher, merge_activity


# --- Dobles de prueba: un driver de Neo4j que sólo captura ---
class _Filas(list):
    """Resultado de `run`: iterable como el de Neo4j, y `consume()` no hace nada."""

    def consume(self) -> None:
        return None


class _FakeSession:
    """Registra `(consulta, parámetros)` y devuelve filas fijas. `execute_write` pasa la
    propia sesión como transacción."""

    def __init__(self, capturas: list[tuple[str, dict]], filas: list[dict]) -> None:
        self._capturas = capturas
        self._filas = filas
        self.transacciones = 0

    def run(self, query: str, **params):  # noqa: ANN201
        self._capturas.append((query, params))
        return _Filas(self._filas)

    def execute_write(self, funcion):  # noqa: ANN201
        self.transacciones += 1
        return funcion(self)

    def __enter__(self) -> _FakeSession:
        return self

    def __exit__(self, *exc) -> bool:
        return False


class _FakeDriver:
    def __init__(self, filas: list[dict] | None = None) -> None:
        self.capturas: list[tuple[str, dict]] = []
        self._filas = filas or []
        self.sesiones: list[_FakeSession] = []

    def session(self) -> _FakeSession:
        self.sesiones.append(_FakeSession(self.capturas, self._filas))
        return self.sesiones[-1]


def _evento(pillar: str, src: Entity, dst: Entity, **extra) -> Event:
    return Event(pillar=pillar, src_entity=src, dst_entity=dst, **extra)  # type: ignore[arg-type]


# --- 1) El tipo de arista sale del pilar (ADR-11) ---
def test_cada_pilar_tiene_su_arista() -> None:
    ip = Entity(type="ip", id="10.0.0.1")
    assert relationship_type(
        _evento("identity", Entity(type="usuario", id="jperez"), Entity(type="host", id="DC1"))
    ) == "AUTENTICO_EN"
    assert relationship_type(
        _evento("host", Entity(type="host", id="PC1"), Entity(type="archivo", id="mimikatz.exe"))
    ) == "EJECUTO"
    assert relationship_type(_evento("network", ip, Entity(type="ip", id="10.0.0.2"))) == "CONECTO"


def test_el_pilar_4_se_parte_por_el_tipo_del_destino() -> None:
    """Pedir una URL y consultar un objeto de base son evidencias distintas."""
    cliente = Entity(type="ip", id="10.0.0.9")
    assert relationship_type(
        _evento("appdb", cliente, Entity(type="url", id="/admin.php"))
    ) == "PIDIO"
    assert relationship_type(
        _evento("appdb", cliente, Entity(type="objeto_db", id="clientes.tarjetas"))
    ) == "CONSULTO"


def test_un_evento_pelado_cae_en_conecto() -> None:
    """El default de `Event` es `network`: NetFlow y la demo son P3."""
    assert relationship_type(Event(src_ip="10.20.1.14", dst_ip="10.20.0.30")) == "CONECTO"


def test_los_tipos_de_arista_declarados_son_los_del_adr_11() -> None:
    assert set(ACTIVITY_RELS) == {
        "CONECTO",
        "AUTENTICO_EN",
        "EJECUTO",
        "PIDIO",
        "CONSULTO",
    }
    # el patrón del MATCH los lista todos y en el mismo orden
    assert ACTIVITY_REL_PATTERN.split("|") == list(ACTIVITY_RELS)
    # el backbone NO es actividad: no lleva contadores ni se poda por TTL
    for backbone in ("VALIDADO", "MANTIENE_AUTORIZADO", "CONFIRMADO_MALICIOSO"):
        assert backbone not in ACTIVITY_RELS


def test_todos_los_pilares_del_evento_producen_una_arista_declarada() -> None:
    """Un pilar nuevo en `Event` no puede caer en un tipo inventado."""
    for pilar in ("identity", "host", "network", "appdb"):
        ev = _evento(pilar, Entity(type="ip", id="a"), Entity(type="ip", id="b"))
        assert relationship_type(ev) in ACTIVITY_RELS


# --- 2) Etiquetas de nodo (ADR-10) ---
def test_toda_entidad_tiene_etiqueta() -> None:
    """Un tipo sin etiqueta sería un `KeyError` dentro del worker: la ingesta se caería."""
    assert set(LABEL_BY_ENTITY_TYPE) == set(ENTITY_TYPES)


def test_los_cinco_nombres_del_encargo_son_exactos() -> None:
    for tipo, etiqueta in [
        ("ip", "Ip"),
        ("host", "Host"),
        ("usuario", "Usuario"),
        ("url", "Url"),
        ("objeto_db", "ObjetoDB"),
    ]:
        assert LABEL_BY_ENTITY_TYPE[tipo] == etiqueta
        assert etiqueta in ALL_LABELS


def test_la_ip_ancla_en_host_y_no_en_activo() -> None:
    """`MERGE` matchea por etiqueta + propiedad: anclar una IP en `:Activo` crearía un
    segundo nodo por activo, con la actividad en uno y el backbone en el otro. Los sitios
    fuera del worker que crean nodos IP anclan igual.
    """
    assert anchor_label("ip") == "Host"
    assert anchor_label("host") == "Host"
    # la super-etiqueta llega igual, pero por `SET`, no por el patrón del MERGE
    assert SUPER_LABEL in extra_labels("ip")
    assert [anchor_label("ip"), *extra_labels("ip")] == ["Host", "Activo", "Ip"]
    assert [anchor_label("host"), *extra_labels("host")] == ["Host", "Activo"]


def test_las_entidades_nuevas_anclan_en_activo() -> None:
    """Los demás tipos anclan en la super-etiqueta y suman la propia."""
    assert anchor_label("usuario") == SUPER_LABEL
    assert [anchor_label("usuario"), *extra_labels("usuario")] == ["Activo", "Usuario"]
    assert [anchor_label("objeto_db"), *extra_labels("objeto_db")] == ["Activo", "ObjetoDB"]


def test_ninguna_etiqueta_se_repite_en_el_set() -> None:
    """`SET n:Host:Host` es válido pero delata un mapa mal armado."""
    for tipo in ENTITY_TYPES:
        etiquetas = [anchor_label(tipo), *extra_labels(tipo)]
        assert len(etiquetas) == len(set(etiquetas)), tipo


# --- 3) Identidad del extremo: la cadena legacy manda ---
def test_la_cadena_legacy_gana_sobre_la_clave() -> None:
    """El `id` del nodo es el mismo string que hay en ClickHouse y en las alertas."""
    ev = Event(src_ip="10.20.1.14", dst_ip="10.20.0.30")
    assert event_endpoints(ev) == ("10.20.1.14", "10.20.0.30")
    # …y no la clave del ADR-10, que rompería `alerts.target_nodes`, `asset_metadata` y el
    # frontend
    assert ev.src_entity.key == "ip::10.20.1.14"


def test_una_entidad_sin_columna_legacy_entra_con_su_clave() -> None:
    """El caso de LANL: pseudónimos, no direcciones."""
    ev = _evento(
        "identity",
        Entity(type="usuario", id="U748@DOM1", namespace="lanl"),
        Entity(type="host", id="C17693", namespace="lanl"),
    )
    assert event_endpoints(ev) == ("usuario:lanl:U748@DOM1", "host:lanl:C17693")


def test_una_entidad_vacia_no_fabrica_un_nodo_fantasma() -> None:
    assert graph_node_id(Entity(type="ip", id=""), "") == ""
    assert event_endpoints(Event()) == ("", "")


# --- 4) Contadores en el texto del Cypher ---
_TODAS_LAS_CLASES = [
    ("CONECTO", "ip", "ip"),
    ("AUTENTICO_EN", "usuario", "host"),
    ("EJECUTO", "host", "archivo"),
    ("PIDIO", "ip", "url"),
    ("CONSULTO", "ip", "objeto_db"),
]


@pytest.mark.parametrize(("rel", "src", "dst"), _TODAS_LAS_CLASES)
def test_toda_arista_muta_contadores_y_ninguna_crea(rel: str, src: str, dst: str) -> None:
    """`MERGE` + `ON MATCH SET count = count + …` para los cinco tipos. Con `CREATE`, cada
    evento sería una arista más y el grafo explotaría."""
    q = activity_cypher(rel, src, dst)

    assert f"MERGE (s)-[r:{rel} {{proto: e.proto}}]->(d)" in q
    assert "ON MATCH  SET r.count = r.count + e.count" in q
    assert "r.bytes = r.bytes + e.bytes" in q
    assert "r.last_seen = datetime()" in q
    # el único `CREATE` admisible es el de `ON CREATE SET`
    sueltos = [m for m in re.finditer(r"CREATE", q) if not q[: m.start()].endswith("ON ")]
    assert not sueltos, q


@pytest.mark.parametrize(("rel", "src", "dst"), _TODAS_LAS_CLASES)
def test_los_dos_extremos_se_mergean_y_marcan_last_seen(rel: str, src: str, dst: str) -> None:
    """`last_seen` va también en el NODO: la marca de la arista muere con la arista."""
    q = activity_cypher(rel, src, dst)
    assert f"MERGE (s:{anchor_label(src)} {{id: e.src}})" in q
    assert f"MERGE (d:{anchor_label(dst)} {{id: e.dst}})" in q
    assert q.count("ON MATCH  SET s.last_seen = datetime()") == 1
    assert q.count("ON MATCH  SET d.last_seen = datetime()") == 1
    for var, tipo in (("s", src), ("d", dst)):
        assert f"SET {var}:" + ":".join(extra_labels(tipo)) in q


def test_las_etiquetas_nuevas_van_fuera_del_patron_del_merge() -> None:
    """Si entraran en el `MERGE`, dejaría de matchear lo que ya está."""
    q = activity_cypher("CONECTO", "ip", "ip")
    assert "MERGE (s:Host {id: e.src})" in q
    assert "MERGE (s:Host:Activo:Ip" not in q
    assert "\nSET s:Activo:Ip" in q


# --- 5) Los sitios fuera del worker etiquetan igual que él ---
def test_label_set_suffix_deriva_del_vocabulario() -> None:
    """El sufijo del `SET` se deriva del vocabulario, no se copia."""
    assert label_set_suffix("ip") == ":Activo:Ip"
    assert label_set_suffix("host") == ":Activo"
    assert label_set_suffix("usuario") == ":Usuario"
    for tipo in ENTITY_TYPES:
        assert label_set_suffix(tipo) == (
            ":" + ":".join(extra_labels(tipo)) if extra_labels(tipo) else ""
        )


def _asserts_de_t092(nombre: str, q: str) -> None:
    """Cada `MERGE` de nodo ancla en `:Host` y gana las etiquetas por `SET`."""
    sufijo = label_set_suffix("ip")
    variables = re.findall(r"MERGE \((\w+):Host \{id:", q)
    assert variables, f"{nombre}: no se encontró ningún MERGE de nodo anclado en :Host"
    assert ":Host:Activo" not in q, (
        f"{nombre}: las etiquetas nuevas entraron al patrón del MERGE — deja de "
        f"matchear los nodos existentes y duplica el grafo"
    )
    for var in variables:
        assert f"SET {var}{sufijo}" in q, (
            f"{nombre}: el nodo `{var}` se crea sin las etiquetas del ADR-10 "
            f"(falta `SET {var}{sufijo}`) — hallazgo T-09.2"
        )


def test_los_sitios_de_t092_del_feedback_etiquetan_con_activo() -> None:
    """Los sitios que crean nodos fuera del worker corren después de `neo4j-init`: su
    backfill no los alcanza, así que las etiquetas van en su propio Cypher. Las siembras de
    la demo y de los datasets se fijan en los tests de esas carpetas.
    """
    from services.soc_api.routers.feedback import (
        _CONFIRM_CYPHER,
        _GRADUATE_CYPHER,
        _RETAIN_CYPHER,
    )

    consultas = {
        "feedback._GRADUATE_CYPHER": _GRADUATE_CYPHER,
        "feedback._CONFIRM_CYPHER": _CONFIRM_CYPHER,
        "feedback._RETAIN_CYPHER": _RETAIN_CYPHER,
    }
    for nombre, q in consultas.items():
        _asserts_de_t092(nombre, q)


def test_conservar_desde_la_ficha_etiqueta_con_activo() -> None:
    """`graph._set_retained_in_graph` arma el Cypher adentro y se captura con el driver
    falso. La rama que deja de conservar no crea nodos: no necesita etiquetas."""
    from services.soc_api.routers.graph import _set_retained_in_graph

    driver = _FakeDriver()
    _set_retained_in_graph(driver, "10.20.1.14", retained=True)
    ((q, params),) = driver.capturas
    _asserts_de_t092("graph._set_retained_in_graph", q)
    assert params == {"ids": ["10.20.1.14"]}

    driver = _FakeDriver()
    _set_retained_in_graph(driver, "10.20.1.14", retained=False)
    ((q, _),) = driver.capturas
    assert "MERGE" not in q and "REMOVE n.retained" in q


# --- 6) Lista blanca: lo que se interpola es lo declarado ---
def test_una_etiqueta_inventada_no_llega_al_cypher() -> None:
    with pytest.raises(ValueError, match="etiqueta de nodo desconocida"):
        assert_label("Activo`) DETACH DELETE (n")
    with pytest.raises(KeyError, match="no tiene etiqueta declarada"):
        activity_cypher("CONECTO", "ip", "servidor")


def test_una_relacion_inventada_no_llega_al_cypher() -> None:
    with pytest.raises(ValueError, match="tipo de arista de actividad desconocido"):
        assert_relationship("VALIDADO")  # backbone: no es actividad
    with pytest.raises(ValueError, match="tipo de arista de actividad desconocido"):
        activity_cypher("BORRA_TODO", "ip", "ip")


# --- 7) merge_activity: agrupa, agrega y no consulta de más ---
def test_agrupa_por_clase_de_arista_y_agrega_los_contadores() -> None:
    """Dos eventos del mismo par = un `ON MATCH SET count = count + 2`."""
    driver = _FakeDriver()
    eventos = [
        Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", proto="TCP", in_bytes=10, out_bytes=5,
              dst_port=3389),
        Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", proto="TCP", in_bytes=1, out_bytes=4,
              dst_port=445),
        _evento(
            "identity",
            Entity(type="usuario", id="jperez"),
            Entity(type="host", id="DC1"),
            action="logon",
        ),
    ]
    escritas = merge_activity(driver, eventos)

    assert escritas == 2                     # un par por clase, no un evento por fila
    assert len(driver.capturas) == 2         # una consulta por clase de arista
    # …y las dos en una transacción: si fallara la segunda, el reintento sumaría otra vez
    # la primera
    assert [s.transacciones for s in driver.sesiones] == [1]
    por_rel = {
        q.split("MERGE (s)-[r:")[1].split(" ")[0]: params["edges"]
        for q, params in driver.capturas
    }
    # los puertos destino del par, sin repetir: es lo que distingue SMB de RDP
    assert por_rel["CONECTO"] == [
        {"src": "10.0.0.1", "dst": "10.0.0.2", "proto": "TCP", "count": 2, "bytes": 20,
         "ports": [445, 3389]}
    ]
    assert por_rel["AUTENTICO_EN"] == [
        {"src": "usuario::jperez", "dst": "host::DC1", "proto": "", "count": 1, "bytes": 0,
         "ports": []}
    ]


def test_los_puertos_de_una_arista_estan_acotados() -> None:
    """Un barrido de puertos sobre un par no hace crecer la arista."""
    from services.workers.sinks import MAX_PORTS_POR_ARISTA

    driver = _FakeDriver()
    eventos = [
        Event(src_ip="10.0.0.1", dst_ip="10.0.0.2", proto="TCP", dst_port=p)
        for p in range(1000, 1050)
    ]
    merge_activity(driver, eventos)
    (_q, params), = driver.capturas
    assert len(params["edges"][0]["ports"]) == MAX_PORTS_POR_ARISTA
    q = activity_cypher("CONECTO", "ip", "ip")
    assert f"size(acc) >= {MAX_PORTS_POR_ARISTA}" in q
    # un lote sin puertos no borra los que la arista ya tenía
    assert "WHEN size(coalesce(e.ports, [])) = 0 THEN r.ports" in q


def test_un_evento_sin_extremos_no_escribe_nada() -> None:
    driver = _FakeDriver()
    assert merge_activity(driver, [Event(host="C17693")]) == 0
    assert driver.capturas == []


def test_el_pilar_viaja_a_clickhouse() -> None:
    """Sin la columna, el pilar existiría en el grafo y no en el disco forense."""
    assert "pillar" in _EVENTS_COLUMNS
    # columnas y valores del INSERT se alinean por posición: se fija el orden relativo
    assert _EVENTS_COLUMNS.index("pillar") == _EVENTS_COLUMNS.index("dataset") + 1


# --- 8) El loader lee los cinco tipos y devuelve cuál era ---
def test_fetch_activity_pregunta_por_los_cinco_tipos() -> None:
    filas = [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": None, "count": 3, "bytes": 0},
    ]
    driver = _FakeDriver(filas)
    edges = fetch_activity(driver, datetime.now(UTC) - timedelta(minutes=5))

    consulta = driver.capturas[0][0]
    for rel in ACTIVITY_RELS:
        assert rel in consulta
    assert "type(r) AS rel" in consulta
    # el tipo llega a la arista: con él se arma `Â_r`
    assert edges == [
        {"src": "u", "dst": "h", "rel": "AUTENTICO_EN", "proto": "", "count": 3, "bytes": 0,
         "ports": []}
    ]
    assert "coalesce(properties(r)['ports'], []) AS ports" in consulta


def test_una_arista_sin_tipo_queda_como_conecto() -> None:
    """Una actividad sin `rel` se lee como `CONECTO`, igual en entrenamiento y en servicio."""
    torch = pytest.importorskip("torch")
    from services.inference.loader import build_window_graph

    inicio = datetime(2026, 9, 9, 10, 0, tzinfo=UTC)
    wg = build_window_graph(
        backbone_pairs=set(),
        activity_edges=[{"src": "a", "dst": "b", "proto": "TCP", "count": 1, "bytes": 5}],
        node_features={},
        window_start=inicio,
        window_end=inicio + timedelta(minutes=5),
        bucket_seconds=60,
    )
    assert wg.edges[0]["rel"] == "CONECTO"
    assert isinstance(wg.adjacency, torch.Tensor)


# --- 9) Integración: 3 pilares, contadores mutando, cero duplicados ---
#: Marca de los nodos de este test, para borrar sólo lo suyo. Se busca con `CONTAINS`: la
#: clave del ADR-10 lleva el tipo adelante (`usuario::t09-test-jperez`).
_PREFIJO = "t09-test"


def _borrar_rastro(driver) -> None:
    """Saca del grafo todo lo que haya dejado este test."""
    with driver.session() as s:
        s.run("MATCH (n) WHERE n.id CONTAINS $marca DETACH DELETE n", marca=_PREFIJO)


def _neo4j_o_skip():
    """Driver de Neo4j, o `skip` si no hay ninguno.

    Prueba el URI configurado y, si no responde, el loopback: el `.env` apunta a los
    hostnames de la red de Docker, que desde el host no resuelven.
    """
    from neo4j import GraphDatabase
    from services.common.config import settings

    for uri in (settings.neo4j_uri, "bolt://127.0.0.1:7687"):
        try:
            driver = GraphDatabase.driver(
                uri, auth=(settings.neo4j_user, settings.neo4j_password)
            )
            with driver.session() as s:
                s.run("RETURN 1").consume()
            return driver
        except Exception:  # noqa: BLE001, S110
            continue
    pytest.skip("Neo4j no alcanzable (ni por el URI configurado ni por loopback)")


@pytest.mark.integration
def test_tres_pilares_sin_duplicados_y_con_contadores_mutando() -> None:
    """El mismo lote dos veces: la segunda pasada no crea ninguna arista y todos los
    contadores valen el doble."""
    driver = _neo4j_o_skip()
    # También antes: con restos de una corrida interrumpida, el `count` arrancaría en 2.
    _borrar_rastro(driver)

    usuario = Entity(type="usuario", id=f"{_PREFIJO}-jperez")
    dc = Entity(type="host", id=f"{_PREFIJO}-DC1")
    binario = Entity(type="archivo", id=f"{_PREFIJO}-mimikatz.exe")
    pc = Entity(type="host", id=f"{_PREFIJO}-PC14")
    lote = [
        # P1 — identidad
        _evento("identity", usuario, dc, action="logon", outcome="failure"),
        # P2 — endpoint
        _evento("host", pc, binario, action="process_create"),
        # P3 — red (con `src_ip`, sin entidad explícita)
        Event(
            src_ip=f"{_PREFIJO}-10.0.0.1",
            dst_ip=f"{_PREFIJO}-10.0.0.2",
            proto="TCP",
            in_bytes=100,
            out_bytes=50,
        ),
    ]

    contar = """
    MATCH (a)-[r]->(b)
    WHERE a.id CONTAINS $marca OR b.id CONTAINS $marca
    RETURN type(r) AS rel, count(r) AS aristas, sum(r.count) AS eventos
    ORDER BY rel
    """
    try:
        assert merge_activity(driver, lote) == 3
        assert merge_activity(driver, lote) == 3   # segunda pasada: nada nuevo

        with driver.session() as s:
            filas = {
                r["rel"]: (r["aristas"], r["eventos"])
                for r in s.run(contar, marca=_PREFIJO)
            }
            etiquetas = {
                r["id"]: set(r["labels"])
                for r in s.run(
                    "MATCH (n) WHERE n.id CONTAINS $marca "
                    "RETURN n.id AS id, labels(n) AS labels",
                    marca=_PREFIJO,
                )
            }

        # tres pilares presentes…
        assert set(filas) == {"AUTENTICO_EN", "EJECUTO", "CONECTO"}
        # …una sola arista por par (cero duplicados) y el contador mutado
        for rel, (aristas, eventos) in filas.items():
            assert aristas == 1, f"{rel} duplicó la arista"
            assert eventos == 2, f"{rel} no mutó el contador"

        # super-etiqueta en todos, tipo propio en cada uno, ancla `:Host` sólo en ip y host
        assert etiquetas[usuario.key] == {"Activo", "Usuario"}
        assert etiquetas[dc.key] == {"Activo", "Host"}
        assert etiquetas[binario.key] == {"Activo", "Archivo"}
        assert etiquetas[f"{_PREFIJO}-10.0.0.1"] == {"Activo", "Host", "Ip"}
    finally:
        _borrar_rastro(driver)
