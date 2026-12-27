"""Nodos tipados: el feedback los ancla por su tipo y la alerta dice de qué pilar es.

`usuario:demo:u.soporte` existe como `:Activo:Usuario`. Un `MERGE (s:Host {id})` no lo
matchea: crearía otro nodo con el mismo id y chocaría con `activo_id_unique`. Por eso el
ancla sale del tipo que el id lleva adentro (ADR-10). La alerta transporta la clase de
arista (`rel`) para que título, MITRE, evidencia y contexto hablen del pilar correcto.

Puros: el driver falso sólo captura el Cypher.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime, timedelta

import pytest
from services.common.graph import (
    WRITABLE_RELS,
    backbone_cypher,
    entity_type_of,
    group_ids_by_type,
    group_pairs_by_type,
    parse_node_key,
    retain_cypher,
)
from services.inference.mitre import map_mitre
from services.inference.scoring import dominant_rel
from services.soc_api.routers import feedback
from services.soc_api.routers import graph as graph_router


class _Rec(dict):
    pass


class _FakeSession:
    def __init__(self, capturas: list[tuple[str, dict]]) -> None:
        self._capturas = capturas

    def run(self, query: str, **params):  # noqa: ANN201
        self._capturas.append((query, params))
        return self

    def single(self) -> dict:
        return _Rec(escritas=len(self._capturas[-1][1].get("edges", [])), conservados=1)

    def __enter__(self) -> _FakeSession:
        return self

    def __exit__(self, *exc) -> bool:
        return False


class _FakeDriver:
    def __init__(self) -> None:
        self.capturas: list[tuple[str, dict]] = []

    def session(self) -> _FakeSession:
        return _FakeSession(self.capturas)


# --- 1) Del id al tipo ---
@pytest.mark.parametrize(
    "node_id, tipo",
    [
        ("10.20.1.14", "ip"),
        ("fe80::1", "ip"),                       # IPv6: lleva ':' y no es clave
        ("2001:db8::8a2e:370:7334", "ip"),
        ("unsw:10.0.0.1", "ip"),                 # prefijo de dataset NF, no clave
        ("foo:bar:baz", "ip"),                   # tipo desconocido → legacy
        ("usuario:demo:u.soporte", "usuario"),
        ("usuario:lanl:U748@DOM1", "usuario"),
        ("host:lanl:C17693", "host"),
        ("proceso:demo:psexec.exe", "proceso"),
        ("url:demo:/admin/export", "url"),
        ("objeto_db:demo:dbo.clientes", "objeto_db"),
        ("usuario::sin.namespace", "usuario"),   # namespace vacío = telemetría viva
        ("usuario:demo:", "ip"),                 # id vacío no es una clave
    ],
)
def test_entity_type_of(node_id: str, tipo: str) -> None:
    assert entity_type_of(node_id) == tipo


def test_parse_node_key() -> None:
    assert parse_node_key("usuario:demo:u.soporte") == ("usuario", "demo", "u.soporte")
    assert parse_node_key("url:demo:/a:b/c") == ("url", "demo", "/a:b/c"), "el id puede llevar ':'"
    assert parse_node_key("10.20.1.14") is None
    assert parse_node_key("fe80::1") is None


# --- 2) El Cypher ancla por tipo ---
def test_una_ip_sigue_anclando_en_host_con_las_etiquetas_por_set() -> None:
    q = backbone_cypher("MANTIENE_AUTORIZADO", "ip", "ip", on_create="r.since = datetime()")
    assert "MERGE (s:Host {id: e.src})\nSET s:Activo:Ip" in q
    assert "MERGE (d:Host {id: e.dst})\nSET d:Activo:Ip" in q
    assert "MERGE (s)-[r:MANTIENE_AUTORIZADO]->(d)" in q
    assert "ON CREATE SET r.since = datetime()" in q
    assert "CREATE (" not in q, "restricción #3: MERGE siempre"
    assert ":Host:Activo" not in q, "las etiquetas nuevas van fuera del patrón del MERGE"


def test_un_usuario_ancla_en_activo_y_nunca_en_host() -> None:
    q = backbone_cypher("MANTIENE_AUTORIZADO", "usuario", "ip", on_create="r.x = 1")
    assert "MERGE (s:Activo {id: e.src})\nSET s:Usuario" in q
    assert "MERGE (d:Host {id: e.dst})\nSET d:Activo:Ip" in q
    assert not re.search(r"MERGE \(s:Host", q), "el usuario existe como :Activo:Usuario"


def test_un_binario_y_una_url_anclan_en_activo() -> None:
    q = backbone_cypher("CONFIRMADO_MALICIOSO", "ip", "proceso", on_create="r.x = 1")
    assert "MERGE (d:Activo {id: e.dst})\nSET d:Proceso" in q
    q = backbone_cypher("CONFIRMADO_MALICIOSO", "ip", "url", on_create="r.x = 1")
    assert "MERGE (d:Activo {id: e.dst})\nSET d:Url" in q


def test_solo_las_aristas_declaradas_se_escriben() -> None:
    assert {"VALIDADO", "MANTIENE_AUTORIZADO", "CONFIRMADO_MALICIOSO"} == WRITABLE_RELS
    with pytest.raises(ValueError, match="no escribible"):
        backbone_cypher("CONECTO", "ip", "ip", on_create="r.x = 1")
    with pytest.raises(ValueError):
        backbone_cypher("VALIDADO`) DETACH DELETE (n", "ip", "ip", on_create="r.x = 1")


def test_retain_cypher_por_tipo() -> None:
    ip = retain_cypher("ip")
    assert "MERGE (n:Host {id: id})" in ip and "SET n:Activo:Ip, n.retained = true" in ip
    usuario = retain_cypher("usuario")
    assert "MERGE (n:Activo {id: id})" in usuario and "SET n:Usuario, n.retained = true" in usuario
    host = retain_cypher("host")   # ancla Host, sólo gana :Activo
    assert "MERGE (n:Host {id: id})" in host and "SET n:Activo, n.retained = true" in host


def test_agrupar_por_tipo() -> None:
    pares = [
        {"src": "usuario:demo:u1", "dst": "10.20.1.10"},
        {"src": "usuario:demo:u1", "dst": "10.20.1.11"},
        {"src": "10.20.1.17", "dst": "proceso:demo:psexec.exe"},
        {"src": "10.20.0.30", "dst": "10.20.1.12"},
    ]
    grupos = group_pairs_by_type(pares)
    assert set(grupos) == {("usuario", "ip"), ("ip", "proceso"), ("ip", "ip")}
    assert len(grupos[("usuario", "ip")]) == 2
    assert group_ids_by_type(["10.20.1.14", "usuario:demo:u1", "10.20.0.30"]) == {
        "ip": ["10.20.1.14", "10.20.0.30"],
        "usuario": ["usuario:demo:u1"],
    }


# --- 3) El router de feedback escribe un statement por par de tipos ---
def test_el_feedback_gradua_pares_tipados_con_su_ancla() -> None:
    driver = _FakeDriver()
    pares = [
        {"src": "usuario:demo:u.soporte", "dst": "10.20.1.10"},
        {"src": "usuario:demo:u.soporte", "dst": "10.20.1.11"},
        {"src": "10.20.0.30", "dst": "10.20.1.12"},
    ]
    escritas = feedback._escribir_pares(driver, "MANTIENE_AUTORIZADO", pares, alert_id=7)

    assert escritas == 3
    assert len(driver.capturas) == 2, "un statement por par de tipos (usuario,ip) y (ip,ip)"
    por_ancla = {q.split("\n")[1]: params for q, params in driver.capturas}
    assert por_ancla["MERGE (s:Activo {id: e.src})"]["edges"] == pares[:2]
    assert por_ancla["MERGE (s:Host {id: e.src})"]["edges"] == pares[2:]
    for q, params in driver.capturas:
        assert "MANTIENE_AUTORIZADO" in q and "$alert_id" in q
        assert params["alert_id"] == 7


def test_el_feedback_confirma_binarios_con_su_ancla() -> None:
    driver = _FakeDriver()
    pares = [{"src": "10.20.1.17", "dst": "proceso:demo:mimikatz.exe"}]
    feedback._escribir_pares(driver, "CONFIRMADO_MALICIOSO", pares, alert_id=9)
    ((q, _),) = driver.capturas
    assert "MERGE (d:Activo {id: e.dst})\nSET d:Proceso" in q
    assert "[r:CONFIRMADO_MALICIOSO]" in q


def test_conservar_agrupa_por_tipo() -> None:
    driver = _FakeDriver()
    feedback._conservar_en_el_grafo(driver, ["10.20.1.14", "usuario:demo:u.soporte"])
    assert len(driver.capturas) == 2
    consultas = {params["ids"][0]: q for q, params in driver.capturas}
    assert "MERGE (n:Host {id: id})" in consultas["10.20.1.14"]
    assert "MERGE (n:Activo {id: id})" in consultas["usuario:demo:u.soporte"]


def test_las_constantes_historicas_son_la_instanciacion_ip_ip() -> None:
    assert backbone_cypher(
        "MANTIENE_AUTORIZADO", "ip", "ip", on_create=feedback._ON_CREATE_FEEDBACK
    ) == feedback._GRADUATE_CYPHER
    assert backbone_cypher(
        "CONFIRMADO_MALICIOSO", "ip", "ip", on_create=feedback._ON_CREATE_FEEDBACK
    ) == feedback._CONFIRM_CYPHER
    assert retain_cypher("ip") == feedback._RETAIN_CYPHER


def test_conservar_desde_la_ficha_ancla_por_tipo() -> None:
    driver = _FakeDriver()
    graph_router._set_retained_in_graph(driver, "usuario:demo:u.soporte", retained=True)
    ((q, params),) = driver.capturas
    assert "MERGE (n:Activo {id: id})" in q and "SET n:Usuario, n.retained = true" in q
    assert params == {"ids": ["usuario:demo:u.soporte"]}


# --- 4) La alerta dice de qué pilar es ---
def _ventana_con_rel():
    torch = pytest.importorskip("torch")
    from services.inference.loader import FEATURE_NAMES, WindowGraph

    start = datetime(2026, 1, 1, tzinfo=UTC)
    nodos = ["10.20.1.10", "usuario:demo:u.soporte"]
    return WindowGraph(
        node_ids=nodos,
        adjacency=torch.tensor([[0.0, 1.0], [1.0, 0.0]]),
        features=torch.zeros((1, 2, len(FEATURE_NAMES))),
        feature_names=FEATURE_NAMES,
        edges=[{"src": nodos[1], "dst": nodos[0], "rel": "AUTENTICO_EN", "proto": "",
                "count": 3, "bytes": 0, "novel": True, "confirmed": False}],
        window_start=start,
        window_end=start + timedelta(minutes=5),
        bucket_seconds=60,
        node_index={n: i for i, n in enumerate(nodos)},
    )


def test_select_alerts_propaga_la_clase_de_arista() -> None:
    torch = pytest.importorskip("torch")
    from services.inference.scoring import select_alerts

    wg = _ventana_con_rel()
    (alerta,) = select_alerts(wg, torch.tensor([0.1, 0.95]), threshold=0.8)
    assert alerta["node_id"] == "usuario:demo:u.soporte"
    assert alerta["novel_edges"][0]["rel"] == "AUTENTICO_EN"
    # nombre legible y flecha: la cuenta es el origen de la autenticación
    assert alerta["title"] == "Autenticación inusual — u.soporte → 10.20.1.10"
    assert "autenticación(es) estructuralmente novedosa(s)" in alerta["description"]
    assert {m["id"] for m in alerta["mitre"]} == {"T1078"}


def test_el_titulo_lo_nombra_la_clase_dominante_y_cuenta_el_resto() -> None:
    """El título cuenta sólo la clase dominante, y la descripción menciona el resto aparte."""
    from services.inference.scoring import _incident_description, _incident_title

    sujeto = "host:demo:WS-CORP-012"
    aristas = [{"src": "usuario:demo:u.soporte", "dst": sujeto, "rel": "AUTENTICO_EN"}] + [
        {"src": sujeto, "dst": f"url:demo:/admin/{x}", "rel": "PIDIO"} for x in ("b", "a", "c")
    ]
    assert _incident_title(sujeto, aristas) == "Petición inusual — WS-CORP-012 → /admin/a (+2)"
    descripcion = _incident_description(sujeto, aristas)
    assert descripcion.startswith(f"El activo {sujeto} estableció 3 petición(es) HTTP")
    assert "u.soporte" not in descripcion.split(" Además")[0]
    assert "1 arista(s) novedosa(s) de otra clase (AUTENTICO_EN)" in descripcion
    # el activo como destino: la flecha se invierte
    receptor = [{"src": "usuario:demo:u.corp016", "dst": "host:demo:SRV-DB-01",
                 "rel": "AUTENTICO_EN"}]
    assert _incident_title("host:demo:SRV-DB-01", receptor) == (
        "Autenticación inusual — SRV-DB-01 ← u.corp016"
    )


def test_select_alerts_sin_rel_sigue_siendo_red() -> None:
    """Una arista sin `rel` se lee como red (`CONECTO`)."""
    torch = pytest.importorskip("torch")
    from services.inference.loader import FEATURE_NAMES, WindowGraph
    from services.inference.scoring import select_alerts

    start = datetime(2026, 1, 1, tzinfo=UTC)
    wg = WindowGraph(
        node_ids=["a", "b"], adjacency=torch.tensor([[0.0, 1.0], [1.0, 0.0]]),
        features=torch.zeros((1, 2, len(FEATURE_NAMES))), feature_names=FEATURE_NAMES,
        edges=[{"src": "a", "dst": "b", "proto": "TCP", "bytes": 10, "novel": True}],
        window_start=start, window_end=start + timedelta(minutes=5), bucket_seconds=60,
        node_index={"a": 0, "b": 1},
    )
    (alerta,) = select_alerts(wg, torch.tensor([0.9, 0.1]), threshold=0.8)
    assert alerta["novel_edges"][0]["rel"] == "CONECTO"
    assert alerta["title"] == "Movimiento lateral — a → b"
    assert "posible movimiento lateral" in alerta["description"]
    assert "ports" not in alerta["novel_edges"][0], "sin puertos en la arista, no se inventan"


def test_los_puertos_de_la_arista_llegan_a_mitre() -> None:
    """Sin los `ports` de la arista, SMB y RDP quedarían en el T1021 genérico."""
    torch = pytest.importorskip("torch")
    from services.inference.loader import FEATURE_NAMES, WindowGraph
    from services.inference.scoring import select_alerts

    start = datetime(2026, 1, 1, tzinfo=UTC)
    nodos = ["host:demo:WS-CONTA-014", "host:demo:WS-CORP-010", "host:demo:SRV-DC-01"]
    wg = WindowGraph(
        node_ids=nodos, adjacency=torch.ones((3, 3)) - torch.eye(3),
        features=torch.zeros((1, 3, len(FEATURE_NAMES))), feature_names=FEATURE_NAMES,
        edges=[
            {"src": nodos[0], "dst": nodos[1], "rel": "CONECTO", "proto": "TCP", "bytes": 9,
             "ports": [445], "novel": True},
            {"src": nodos[0], "dst": nodos[2], "rel": "CONECTO", "proto": "TCP", "bytes": 9,
             "ports": [3389], "novel": True},
        ],
        window_start=start, window_end=start + timedelta(minutes=5), bucket_seconds=60,
        node_index={n: i for i, n in enumerate(nodos)},
    )
    (alerta,) = select_alerts(wg, torch.tensor([0.95, 0.1, 0.1]), threshold=0.8)
    assert [e["ports"] for e in alerta["novel_edges"]] == [[445], [3389]]
    assert {"T1021", "T1021.002", "T1021.001"} <= {m["id"] for m in alerta["mitre"]}


def test_el_fan_out_de_t1046_cuenta_solo_pares_de_red() -> None:
    """Una conexión nueva más diez binarios no es un barrido de red."""
    torch = pytest.importorskip("torch")
    from services.inference.loader import build_window_graph
    from services.inference.scoring import select_alerts

    start = datetime(2026, 1, 1, tzinfo=UTC)

    def tecnicas(rel: str, prefijo: str) -> set[str]:
        actividad = [{"src": "10.0.0.1", "dst": "10.0.0.9", "rel": "CONECTO", "proto": "TCP",
                      "count": 1, "bytes": 1}]
        actividad += [{"src": "10.0.0.1", "dst": f"{prefijo}{i}", "rel": rel, "proto": "",
                       "count": 1, "bytes": 1} for i in range(10)]
        wg = build_window_graph(set(), actividad, {}, start, start + timedelta(minutes=5), 60)
        scores = torch.zeros(wg.num_nodes)
        scores[wg.node_index["10.0.0.1"]] = 0.95
        (alerta,) = select_alerts(wg, scores, threshold=0.8)
        return {m["id"] for m in alerta["mitre"]}

    assert "T1046" not in tecnicas("EJECUTO", "proceso::bin")
    assert "T1046" in tecnicas("CONECTO", "10.0.1.")


def test_los_objetos_no_generan_alerta_propia() -> None:
    """Un endpoint o un binario sobre el umbral es evidencia del sujeto que lo tocó, no
    una alerta aparte (ADR-11)."""
    torch = pytest.importorskip("torch")
    from services.common.graph import OBJECT_TYPES, SUBJECT_TYPES, is_subject
    from services.inference.loader import FEATURE_NAMES, WindowGraph
    from services.inference.scoring import select_alerts

    assert {
        "ip", "host", "usuario", "cuenta", "proceso", "archivo", "url", "objeto_db"
    } == SUBJECT_TYPES | OBJECT_TYPES
    assert not SUBJECT_TYPES & OBJECT_TYPES
    assert is_subject("10.20.1.12") and is_subject("usuario:demo:u.soporte")
    assert not is_subject("url:demo:/admin/export") and not is_subject("proceso:demo:psexec.exe")

    start = datetime(2026, 1, 1, tzinfo=UTC)
    nodos = ["10.20.1.12", "url:demo:/admin/export", "proceso:demo:psexec.exe"]
    adj = torch.tensor([[0.0, 1.0, 1.0], [1.0, 0.0, 0.0], [1.0, 0.0, 0.0]])
    wg = WindowGraph(
        node_ids=nodos, adjacency=adj,
        features=torch.zeros((1, 3, len(FEATURE_NAMES))), feature_names=FEATURE_NAMES,
        edges=[
            {"src": nodos[0], "dst": nodos[1], "rel": "PIDIO", "proto": "", "count": 12,
             "bytes": 0, "novel": True, "confirmed": False},
            {"src": nodos[0], "dst": nodos[2], "rel": "EJECUTO", "proto": "", "count": 3,
             "bytes": 0, "novel": True, "confirmed": False},
        ],
        window_start=start, window_end=start + timedelta(minutes=5), bucket_seconds=60,
        node_index={n: i for i, n in enumerate(nodos)},
    )
    alertas = select_alerts(wg, torch.tensor([0.99, 0.98, 0.97]), threshold=0.8)
    assert [a["node_id"] for a in alertas] == ["10.20.1.12"], "los dos objetos no alertan"
    # y siguen siendo evidencia de la alerta del sujeto
    assert {e["dst"] for e in alertas[0]["novel_edges"]} == set(nodos[1:])


def test_dominant_rel_desempata_por_el_orden_del_adr_11() -> None:
    assert dominant_rel([]) == "CONECTO"
    assert dominant_rel([{"rel": "EJECUTO"}, {"rel": "EJECUTO"}, {"rel": "CONECTO"}]) == "EJECUTO"
    assert dominant_rel([{"rel": "PIDIO"}, {"rel": "AUTENTICO_EN"}]) == "AUTENTICO_EN"
    assert dominant_rel([{}]) == "CONECTO"


def test_map_mitre_por_clase_de_arista() -> None:
    assert {m["id"] for m in map_mitre([{"rel": "AUTENTICO_EN"}] * 8, 8)} == {"T1078"}
    assert {m["id"] for m in map_mitre([{"rel": "EJECUTO"}] * 3, 3)} == {"T1204"}
    assert {m["id"] for m in map_mitre([{"rel": "PIDIO"}], 1)} == {"T1213"}
    # las dos clases del pilar 4 no comparten técnica: una tabla es una base de datos
    assert map_mitre([{"rel": "CONSULTO"}] * 6, 6) == [
        {"id": "T1213.006", "name": "Data from Information Repositories: Databases"}
    ]
    assert {m["id"] for m in map_mitre([{"rel": "PIDIO"}, {"rel": "CONSULTO"}], 2)} == {
        "T1213",
        "T1213.006",
    }
    # red: genérico + puerto + fan-out
    red = {m["id"] for m in map_mitre([{"rel": "CONECTO", "dst_port": 445}] * 10, 12)}
    assert red == {"T1021", "T1021.002", "T1046"}
    # la lista `ports` de la capa de actividad, con más de un puerto por par
    red = {m["id"] for m in map_mitre([{"rel": "CONECTO", "ports": [445, 3389]}], 1)}
    assert red == {"T1021", "T1021.002", "T1021.001"}
    # sin `rel` también es red
    assert "T1021" in {m["id"] for m in map_mitre([{"dst_port": 3389}], 1)}
    # el fan-out de red no se le atribuye a un pilar que no es de red
    assert "T1046" not in {m["id"] for m in map_mitre([{"rel": "AUTENTICO_EN"}] * 12, 12)}


# --- 5) El router del grafo: evidencia con su clase, contexto multipilar ---
def test_la_evidencia_conserva_la_clase_de_arista() -> None:
    elementos = {"elements": {"nodes": [], "edges": []}}
    graph_router._merge_evidence(
        elementos,
        ["usuario:demo:u.soporte"],
        [
            {"src": "usuario:demo:u.soporte", "dst": "10.20.1.10", "rel": "AUTENTICO_EN"},
            {"src": "10.20.0.30", "dst": "10.20.1.12"},  # sin rel: se lee como CONECTO
        ],
    )
    tipos = {e["data"]["id"]: e["data"]["type"] for e in elementos["elements"]["edges"]}
    assert tipos["evidence:usuario:demo:u.soporte->10.20.1.10"] == "AUTENTICO_EN"
    assert tipos["evidence:10.20.0.30->10.20.1.12"] == "CONECTO"


def test_el_contexto_del_nodo_cuenta_las_cinco_aristas_de_actividad() -> None:
    q = graph_router._NODE_CONTEXT_CYPHER
    assert "MATCH (a:Activo {id: $id})" in q
    for rel in ("CONECTO", "AUTENTICO_EN", "EJECUTO", "PIDIO", "CONSULTO"):
        assert rel in q, f"el contexto no cuenta la actividad de tipo {rel}"
