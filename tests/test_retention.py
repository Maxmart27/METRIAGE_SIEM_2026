"""Retención y poda del grafo (`services.maintenance.retention`, ADR-8).

`should_prune_node` es la especificación en Python de `_PRUNE_NODES_CYPHER`: conservado y
backbone nunca se podan, malicioso con ventana corta y el resto con la común. El test de
integración compara las dos contra Neo4j; los demás son puros y no ejecutan el Cypher.
"""

from __future__ import annotations

import asyncio
import itertools
import json
import sys

import pytest
from services.common import clients
from services.common.auditoria import SQL_REGISTRO
from services.common.config import settings
from services.maintenance import pulso, retention
from services.maintenance.retention import (
    BATCH_LIMIT,
    MIN_DAYS,
    MIN_INTERVAL_MIN,
    RetentionPolicy,
    build_policy,
    should_prune_node,
)

POLICY = RetentionPolicy(
    node_inactivity_days=30,
    malicious_inactivity_days=3,
    activity_ttl_days=3,
    maintenance_interval_min=360,
)


def _prune(dias: float | None, **kw) -> bool:
    """Atajo: por defecto un activo común, sin retención ni backbone."""
    return should_prune_node(
        days_inactive=dias,
        retained=kw.get("retained", False),
        has_backbone=kw.get("has_backbone", False),
        confirmed_malicious=kw.get("confirmed_malicious", False),
        policy=kw.get("policy", POLICY),
    )


# Conservado: la decisión del analista gana siempre
def test_conservado_no_se_poda_por_viejo_que_este() -> None:
    assert _prune(10_000, retained=True) is False


def test_conservado_gana_sobre_confirmado_malicioso() -> None:
    # p. ej., un servidor interno usado como pivote y ya remediado
    assert _prune(999, retained=True, confirmed_malicious=True) is False


def test_backbone_validado_no_se_poda() -> None:
    assert _prune(10_000, has_backbone=True) is False


# Ventana común
def test_comun_inactivo_pasada_la_ventana_se_poda() -> None:
    assert _prune(31) is True


def test_comun_con_actividad_reciente_no_se_poda() -> None:
    assert _prune(2) is False


def test_comun_justo_en_el_limite_no_se_poda() -> None:
    # el corte es estrictamente mayor
    assert _prune(30) is False


# Ventana corta del nodo malicioso
def test_malicioso_usa_la_ventana_corta_y_no_la_comun() -> None:
    # 5 días está entre las dos ventanas: es lo que las distingue
    assert _prune(5) is False
    assert _prune(5, confirmed_malicious=True) is True


def test_malicioso_todavia_activo_no_se_poda() -> None:
    # la ventana se mide desde la última actividad, no desde la confirmación
    assert _prune(1, confirmed_malicious=True) is False


def test_password_spray_se_limpia_entero(monkeypatch) -> None:
    # más IPs externas confirmadas que las que entran en una tanda
    monkeypatch.setattr(retention, "BATCH_LIMIT", 200)
    spray = [{"id": f"ip:x:{i}", "ventana_dias": 3} for i in range(500)]
    neo = FakeNeo4j(candidatos=spray)
    cantidad, muestra = retention.prune_nodes(neo, POLICY, False, [])
    assert (cantidad, len(muestra), neo.candidatos) == (500, retention.MUESTRA, [])


# Sin marca temporal
def test_sin_marca_temporal_no_se_poda() -> None:
    # ante la duda se conserva: perder evidencia es peor
    assert _prune(None) is False
    assert _prune(None, confirmed_malicious=True) is False


# Política: lectura, defaults y mínimos
def test_build_policy_sin_fila_cae_a_la_configuracion() -> None:
    p = build_policy(None)
    assert p.node_inactivity_days == settings.node_inactivity_days
    assert p.malicious_inactivity_days == settings.malicious_inactivity_days
    assert p.activity_ttl_days == settings.activity_ttl_days


def test_build_policy_lee_la_fila() -> None:
    p = build_policy(
        {
            "node_inactivity_days": 45,
            "malicious_inactivity_days": 2,
            "activity_ttl_days": 7,
            "maintenance_interval_min": 60,
        }
    )
    assert (p.node_inactivity_days, p.malicious_inactivity_days) == (45, 2)
    assert (p.activity_ttl_days, p.maintenance_interval_min) == (7, 60)


@pytest.mark.parametrize("malo", [0, -3, "  ", None])
def test_build_policy_recorta_valores_invalidos(malo) -> None:
    # un valor inválido no debe frenar el mantenimiento: usa el mínimo del CHECK o el default
    p = build_policy(
        {
            "node_inactivity_days": malo,
            "malicious_inactivity_days": malo,
            "activity_ttl_days": malo,
            "maintenance_interval_min": malo,
        }
    )
    assert p.node_inactivity_days >= MIN_DAYS
    assert p.malicious_inactivity_days >= MIN_DAYS
    assert p.activity_ttl_days >= MIN_DAYS
    assert p.maintenance_interval_min >= MIN_INTERVAL_MIN


def test_build_policy_con_una_fila_incompleta_usa_los_defaults() -> None:
    # una `soc_settings` a medio migrar puede traer la fila sin las columnas
    assert build_policy({}) == build_policy(None)


def test_intervalo_en_segundos() -> None:
    assert POLICY.interval_sec == 360 * 60


def test_una_ventana_mas_larga_para_maliciosos_tambien_funciona() -> None:
    # las dos ventanas son independientes: el SOC puede invertirlas
    invertida = RetentionPolicy(
        node_inactivity_days=1,
        malicious_inactivity_days=90,
        activity_ttl_days=3,
        maintenance_interval_min=60,
    )
    assert _prune(10, policy=invertida) is True
    assert _prune(10, confirmed_malicious=True, policy=invertida) is False


# La pasada contra dobles de Neo4j y PostgreSQL, que despachan por las constantes Cypher del
# módulo: una consulta nueva sin su doble hace fallar el test
class _Resultado:
    def __init__(self, filas: list[dict]) -> None:
        self.filas = filas

    def single(self) -> dict | None:
        return self.filas[0] if self.filas else None

    def __iter__(self):
        return iter(self.filas)


class FakeNeo4j:
    """Driver síncrono: `session()` es un context manager con `run(cypher, **params)`."""

    def __init__(
        self,
        *,
        aristas: int = 0,
        candidatos: list[dict] | None = None,
        liberados: int = 0,
    ) -> None:
        self.aristas = aristas
        self.candidatos = candidatos or []
        self.liberados = liberados
        self.llamadas: list[tuple[str, dict]] = []
        self.cerrado = False

    def session(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> bool:
        return False

    def close(self) -> None:
        self.cerrado = True

    def cyphers(self) -> list[str]:
        return [c for c, _ in self.llamadas]

    def run(self, cypher: str, **params):
        self.llamadas.append((cypher, params))
        if cypher == retention._SET_RETAINED:
            return _Resultado([{"marcados": len(params["ids"])}])
        if cypher == retention._CLEAR_RETAINED:
            return _Resultado([{"liberados": self.liberados}])
        if cypher == retention._PRUNE_EDGES_PREVIEW:
            return _Resultado([{"podadas": self.aristas}])
        if cypher == retention._PRUNE_EDGES_CYPHER:
            tanda = min(self.aristas, params["batch"])
            self.aristas -= tanda
            return _Resultado([{"podadas": tanda}])
        if cypher in (retention._PRUNE_NODES_PREVIEW, retention._PRUNE_NODES_COUNT):
            vistos = [c for c in self.candidatos if c["id"] not in params["conservados"]]
            if cypher == retention._PRUNE_NODES_COUNT:
                return _Resultado([{"podados": len(vistos)}])
            return _Resultado([dict(c) for c in vistos[: params["muestra"]]])
        if cypher == retention._PRUNE_NODES_CYPHER:
            tanda = self.candidatos[: params["batch"]]
            del self.candidatos[: params["batch"]]
            return _Resultado([{"podados": len(tanda)}])
        raise AssertionError(f"cypher inesperado: {cypher[:80]}")


class FakePg:
    def __init__(
        self,
        fila: dict | None = None,
        *,
        sin_migrar: bool = False,
        conservados: tuple[str, ...] = (),
    ) -> None:
        self.fila = fila
        self.sin_migrar = sin_migrar
        self.conservados = conservados
        self.auditoria: list[tuple] = []
        self.cerrada = False

    async def fetchrow(self, sql: str, *args):
        assert "FROM soc_settings WHERE id = 1" in sql
        if self.sin_migrar:
            raise RuntimeError('column "node_inactivity_days" does not exist')
        return self.fila

    async def fetch(self, sql: str, *args):
        assert sql == "SELECT asset_id FROM asset_metadata WHERE retained"
        return [{"asset_id": a} for a in self.conservados]

    async def execute(self, sql: str, *args):
        assert sql == SQL_REGISTRO
        self.auditoria.append(args)

    async def close(self) -> None:
        self.cerrada = True


_FILA = {
    "node_inactivity_days": 30,
    "malicious_inactivity_days": 3,
    "activity_ttl_days": 3,
    "maintenance_interval_min": 360,
}


def _conectar(monkeypatch, pg: FakePg, neo: FakeNeo4j) -> None:
    async def _pg():
        return pg

    monkeypatch.setattr(clients, "connect_postgres", _pg)
    monkeypatch.setattr(clients, "get_neo4j_driver", lambda: neo)


def test_load_policy_lee_soc_settings() -> None:
    p = asyncio.run(retention.load_policy(FakePg({**_FILA, "node_inactivity_days": 45})))
    assert p.node_inactivity_days == 45


def test_load_policy_con_la_base_sin_migrar_cae_al_entorno() -> None:
    p = asyncio.run(retention.load_policy(FakePg(sin_migrar=True)))
    assert p == build_policy(None)


def test_la_proyeccion_marca_lo_conservado_y_libera_lo_demas() -> None:
    neo = FakeNeo4j(liberados=2)
    assert retention.project_retained(neo, ["host:x:a", "host:x:b"]) == {
        "marcados": 2,
        "liberados": 2,
    }


def test_sin_conservados_no_se_marca_nada_pero_se_libera_igual() -> None:
    # al desmarcar el último, el grafo también tiene que soltarlo
    neo = FakeNeo4j(liberados=1)
    assert retention.project_retained(neo, []) == {"marcados": 0, "liberados": 1}
    assert retention._SET_RETAINED not in neo.cyphers()


def test_el_dry_run_de_aristas_cuenta_con_el_mismo_filtro_y_sin_tope() -> None:
    neo = FakeNeo4j(aristas=7)
    assert retention.prune_activity_edges(neo, POLICY, dry_run=True) == 7
    assert neo.llamadas == [(retention._PRUNE_EDGES_PREVIEW, {"dias": 3})]


def test_la_poda_de_aristas_borra_con_el_ttl_y_el_tope_por_tanda() -> None:
    neo = FakeNeo4j(aristas=7)
    assert retention.prune_activity_edges(neo, POLICY, dry_run=False) == 7
    assert neo.llamadas == [(retention._PRUNE_EDGES_CYPHER, {"dias": 3, "batch": BATCH_LIMIT})]


def test_la_poda_sigue_por_tandas_hasta_vaciar(monkeypatch) -> None:
    monkeypatch.setattr(retention, "BATCH_LIMIT", 3)
    neo = FakeNeo4j(aristas=7)
    assert retention.prune_activity_edges(neo, POLICY, dry_run=False) == 7
    assert len(neo.llamadas) == 3


def test_la_poda_corta_en_su_plazo_y_avisa_que_queda_trabajo(monkeypatch, caplog) -> None:
    monkeypatch.setattr(retention, "BATCH_LIMIT", 3)
    monkeypatch.setattr(retention, "PLAZO_DE_PODA_S", 0.0)
    neo = FakeNeo4j(aristas=7)
    assert retention.prune_activity_edges(neo, POLICY, dry_run=False) == 3
    assert "puede quedar trabajo" in caplog.text


def test_el_dry_run_de_nodos_lista_sin_borrar_y_la_muestra_tiene_tope() -> None:
    candidatos = [{"id": f"ip:x:{i}", "ventana_dias": 30} for i in range(25)]
    neo = FakeNeo4j(candidatos=candidatos)
    cantidad, muestra = retention.prune_nodes(neo, POLICY, True, ["ip:x:0"])
    assert (cantidad, len(muestra)) == (24, 20), "lo conservado no se podaría"
    # por parámetro: `--dry-run` no proyecta `n.retained`, que puede estar desactualizada
    for cypher in (retention._PRUNE_NODES_PREVIEW, retention._PRUNE_NODES_COUNT):
        assert "NOT n.id IN $conservados" in cypher and "n.retained" not in cypher
    assert retention._PRUNE_NODES_CYPHER not in neo.cyphers()


def test_la_poda_de_nodos_lista_antes_de_borrar() -> None:
    # tras el DETACH DELETE no se puede consultar qué se borró
    neo = FakeNeo4j(candidatos=[{"id": "ip:x:1", "ventana_dias": 3}])
    cantidad, muestra = retention.prune_nodes(neo, POLICY, False, [])
    assert (cantidad, muestra) == (1, [{"id": "ip:x:1", "ventana_dias": 3}])
    assert neo.cyphers()[-2:] == [retention._PRUNE_NODES_PREVIEW, retention._PRUNE_NODES_CYPHER]
    assert neo.llamadas[-1][1] == {"dias_comun": 30, "dias_malicioso": 3, "batch": BATCH_LIMIT}


def test_una_pasada_que_poda_queda_en_la_auditoria(monkeypatch) -> None:
    pg = FakePg(_FILA, conservados=("host:x:srv",))
    neo = FakeNeo4j(aristas=4, candidatos=[{"id": "ip:x:1", "ventana_dias": 30}])
    _conectar(monkeypatch, pg, neo)

    resumen = asyncio.run(retention.run_once())

    assert (resumen["aristas_podadas"], resumen["nodos_podados"]) == (4, 1)
    assert resumen["conservados"] == 1 and resumen["proyeccion"]["marcados"] == 1
    [(actor, accion, target, payload, *_origen, outcome)] = pg.auditoria
    assert outcome == "success"
    assert (actor, accion, target) == ("system:maintenance", "graph.prune", "neo4j")
    assert json.loads(payload)["nodos_podados"] == 1
    assert neo.cerrado and pg.cerrada


def test_el_dry_run_no_audita_aunque_haya_candidatos(monkeypatch) -> None:
    pg = FakePg(_FILA)
    neo = FakeNeo4j(aristas=4, candidatos=[{"id": "ip:x:1", "ventana_dias": 30}])
    _conectar(monkeypatch, pg, neo)

    resumen = asyncio.run(retention.run_once(dry_run=True))

    assert resumen["dry_run"] is True and resumen["nodos_podados"] == 1
    assert pg.auditoria == []
    # sólo lectura: tampoco marca ni desmarca `n.retained`
    assert set(neo.cyphers()) == {
        retention._PRUNE_EDGES_PREVIEW, retention._PRUNE_NODES_PREVIEW,
        retention._PRUNE_NODES_COUNT,
    }


def test_una_pasada_sin_nada_que_podar_no_ensucia_la_auditoria(monkeypatch) -> None:
    pg = FakePg(_FILA)
    _conectar(monkeypatch, pg, FakeNeo4j())
    asyncio.run(retention.run_once())
    assert pg.auditoria == []


def test_si_la_pasada_falla_igual_cierra_las_conexiones(monkeypatch) -> None:
    pg = FakePg(_FILA)
    neo = FakeNeo4j()

    def _neo4j_caido(*_a, **_k):
        raise RuntimeError("neo4j caído")

    monkeypatch.setattr(retention, "project_retained", _neo4j_caido)
    _conectar(monkeypatch, pg, neo)

    with pytest.raises(RuntimeError, match="neo4j caído"):
        asyncio.run(retention.run_once())
    assert neo.cerrado and pg.cerrada


class _Corte(Exception):
    """Saca al bucle infinito después de las esperas que el test quiere ver."""


def _esperas(monkeypatch, cuantas: int) -> list[float]:
    esperas: list[float] = []

    async def _dormir(segundos: float, _latido) -> None:
        esperas.append(segundos)
        if len(esperas) >= cuantas:
            raise _Corte

    monkeypatch.setattr(retention, "dormir", _dormir)
    return esperas


def test_mientras_duerme_cada_bucle_marca_su_propio_latido(monkeypatch, tmp_path) -> None:
    tramos: list[float] = []

    async def _sleep(segundos: float) -> None:
        tramos.append(segundos)

    monkeypatch.setattr(settings, "latido_archivo", str(tmp_path / "latido"))
    monkeypatch.setattr(pulso.asyncio, "sleep", _sleep)
    latido = pulso.latido_de("poda")
    marcas: list[int] = []
    marcar = latido.marcar
    monkeypatch.setattr(latido, "marcar", lambda: (marcas.append(1), marcar()))

    asyncio.run(pulso.dormir(70.0, latido))

    assert tramos == [30.0, 30.0, 10.0] and len(marcas) == 4
    assert [a.name for a in tmp_path.iterdir()] == ["latido-poda"]


def test_el_bucle_espera_lo_que_dice_la_politica_y_no_muere_por_una_pasada(
    monkeypatch, tmp_path
) -> None:
    monkeypatch.setattr(settings, "latido_archivo", str(tmp_path / "latido"))
    pasadas = iter([{"politica": {**_FILA, "maintenance_interval_min": 15}}, RuntimeError("x")])

    async def _run_once():
        resultado = next(pasadas)
        if isinstance(resultado, Exception):
            raise resultado
        return resultado

    monkeypatch.setattr(retention, "run_once", _run_once)
    esperas = _esperas(monkeypatch, 2)

    with pytest.raises(_Corte):
        asyncio.run(retention._loop())
    # la primera espera usa el intervalo de la política; la que sigue a la falla, el del entorno
    assert esperas == [15 * 60, settings.maintenance_interval_min * 60]


def test_main_once_dry_run_imprime_el_resumen(monkeypatch, capsys) -> None:
    pedidos: list[bool] = []

    async def _run_once(dry_run: bool = False):
        pedidos.append(dry_run)
        return {"dry_run": dry_run, "nodos_podados": 0}

    monkeypatch.setattr(retention, "run_once", _run_once)
    monkeypatch.setattr(sys, "argv", ["retention", "--once", "--dry-run"])

    retention.main()

    assert pedidos == [True]
    assert json.loads(capsys.readouterr().out) == {"dry_run": True, "nodos_podados": 0}


def test_main_loop_corre_la_poda_y_la_pasada_de_sla_en_paralelo(monkeypatch) -> None:
    """También la del período de observación y el directorio."""
    from services.maintenance import observacion, sla

    corrieron: list[str] = []

    async def _poda():
        corrieron.append("poda")

    async def _sla():
        corrieron.append("sla")

    async def _observacion():
        corrieron.append("observacion")

    monkeypatch.setattr(retention, "_loop", _poda)
    monkeypatch.setattr(sla, "bucle", _sla)
    monkeypatch.setattr(observacion, "bucle", _observacion)
    monkeypatch.setattr(sys, "argv", ["retention", "--loop"])

    retention.main()

    assert sorted(corrieron) == ["observacion", "poda", "sla"]


# La regla en Python y el Cypher que poda, sobre los mismos casos
_MARCA = "poda-test"


def _neo4j_o_skip():
    """Driver de Neo4j, por el URI configurado o por loopback; `skip` si no hay ninguno."""
    from neo4j import GraphDatabase

    for uri in (settings.neo4j_uri, "bolt://127.0.0.1:7687"):
        try:
            driver = GraphDatabase.driver(
                uri, auth=(settings.neo4j_user, settings.neo4j_password)
            )
            driver.verify_connectivity()
            return driver
        except Exception:  # noqa: BLE001, S112
            continue
    pytest.skip("Neo4j no alcanzable (ni por el URI configurado ni por loopback)")


@pytest.mark.integration
def test_el_cypher_de_la_poda_decide_lo_mismo_que_should_prune_node() -> None:
    casos = {
        f"{_MARCA}-{i}": {
            "dias": dias, "campo": campo, "retained": conservado, "backbone": backbone,
            "malicioso": malicioso,
        }
        for i, (dias, campo, conservado, backbone, malicioso) in enumerate(itertools.product(
            (None, 1, 3, 5, 30, 31), ("last_seen", "first_seen"), (False, True),
            (None, "VALIDADO", "MANTIENE_AUTORIZADO"), (False, True),
        ))
    }
    esperados = {
        nid for nid, c in casos.items()
        if _prune(c["dias"], retained=c["retained"], has_backbone=c["backbone"] is not None,
                  confirmed_malicious=c["malicioso"])
    }
    plazos = {
        "dias_comun": POLICY.node_inactivity_days,
        "dias_malicioso": POLICY.malicious_inactivity_days,
    }
    driver = _neo4j_o_skip()
    # Todo en una transacción que se revierte: la poda recorre el grafo entero y no puede
    # llevarse nodos ajenos. `datetime()` avanza entre sentencias: con 10 minutos de margen, los
    # casos del límite exacto siguen adentro del plazo.
    with driver, driver.session() as s, s.begin_transaction() as tx:
        try:
            tx.run("CREATE (:Activo {id: $id, retained: true})", id=f"{_MARCA}-vecino").consume()
            for nid, c in casos.items():
                tx.run(
                    "CREATE (n:Activo {id: $id, retained: $retained}) "
                    "WITH n WHERE $dias IS NOT NULL "
                    f"SET n.{c['campo']} = datetime() - duration({{days: $dias, minutes: -10}})",
                    id=nid, retained=c["retained"], dias=c["dias"],
                ).consume()
                rels = [c["backbone"], "CONFIRMADO_MALICIOSO" if c["malicioso"] else None]
                for rel in filter(None, rels):
                    tx.run(
                        "MATCH (n:Activo {id: $id}), (v:Activo {id: $vecino}) "
                        f"CREATE (n)-[:{rel}]->(v)",
                        id=nid, vecino=f"{_MARCA}-vecino",
                    ).consume()
            conservados = [nid for nid, c in casos.items() if c["retained"]]
            previstos = {
                r["id"] for r in tx.run(
                    retention._PRUNE_NODES_PREVIEW, **plazos, muestra=1_000_000,
                    conservados=[*conservados, f"{_MARCA}-vecino"],
                )
            } & casos.keys()
            tx.run(retention._PRUNE_NODES_CYPHER, **plazos, batch=1_000_000).consume()
            quedan = {
                r["id"] for r in tx.run(
                    "MATCH (n:Activo) WHERE n.id STARTS WITH $marca RETURN n.id AS id",
                    marca=f"{_MARCA}-",
                )
            }
        finally:
            tx.rollback()
    assert f"{_MARCA}-vecino" in quedan
    assert casos.keys() - quedan == esperados, "la poda real se aparta de la regla"
    assert previstos == esperados, "`--dry-run` se aparta de la regla"
