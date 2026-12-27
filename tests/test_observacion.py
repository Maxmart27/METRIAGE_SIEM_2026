"""Propuesta de backbone de un período de observación (ADR-29).

Cubre los filtros (externos, repetición, fallidas, amenazas, alcance y backbone previo) y
que vencer un período arma la propuesta sin escribir ninguna arista.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
from datetime import UTC, datetime, timedelta

from services.common.periodo import Alcance
from services.maintenance import observacion as obs
from services.maintenance.observacion import Criterios, ParObservado

T0 = datetime(2026, 10, 1, tzinfo=UTC)


def _par(a="10.0.0.1", b="10.0.0.2", *, pilares=("network",), occ=10, fallidas=0, dias=3, ab=10):
    return ParObservado(a=a, b=b, pilares=pilares, ocurrencias=occ, fallidas=fallidas,
                        dias_ok=dias, ab=ab)


def test_un_par_interno_repetido_entra():
    assert obs.motivo_observado(_par(), Criterios()) is None


def test_filtro_1_un_extremo_externo_no_entra_aunque_se_repita():
    p = _par(b="8.8.8.8", occ=10_000, dias=7)
    assert obs.motivo_observado(p, Criterios()) == "externo"


def test_filtro_1_un_rango_propio_hace_interna_una_ip_publica():
    p = _par(b="200.1.1.10")
    c = Criterios(rangos_propios=(ipaddress.ip_network("200.1.1.0/24"),))
    assert obs.motivo_observado(p, c) is None


def test_filtro_2_por_debajo_de_los_dias_minimos_no_entra():
    assert obs.motivo_observado(_par(dias=1), Criterios(min_dias=2)) == "repeticion"
    assert obs.motivo_observado(_par(dias=2), Criterios(min_dias=2)) is None


def test_filtro_3_solo_autenticaciones_fallidas_no_entra():
    p = _par("usuario::jdoe", "host::ws01", pilares=("identity",), occ=40, fallidas=40, dias=0)
    assert obs.motivo_observado(p, Criterios()) == "fallida"


def test_filtro_3_las_fallidas_no_cuentan_para_la_repeticion():
    """`dias_ok` llega de SQL sin las fallidas: con éxitos en un solo día no alcanza."""
    p = _par("usuario::jdoe", "host::ws01", pilares=("identity",), occ=40, fallidas=39, dias=1)
    assert obs.motivo_observado(p, Criterios(min_dias=2)) == "repeticion"
    assert "outcome = 'failure'" in obs._OBSERVADO_SQL
    assert "n - nf >= {min_occ:UInt32}" in obs._OBSERVADO_SQL


def test_filtro_4_un_par_de_una_amenaza_confirmada_no_entra():
    c = Criterios(amenazas=frozenset({("10.0.0.1", "10.0.0.2")}))
    assert obs.motivo_observado(_par(), c) == "amenaza"


def test_lo_que_ya_es_backbone_no_se_propone():
    c = Criterios(backbone=frozenset({("10.0.0.1", "10.0.0.2")}))
    assert obs.motivo_observado(_par(), c) == "ya_en_backbone"


def test_periodo_acotado_entra_el_par_con_un_extremo_adentro():
    c = Criterios(alcance=Alcance.de(["10.30.0.0/16"]))
    assert obs.motivo_observado(_par("10.30.0.7", "10.20.0.10"), c) is None
    assert obs.motivo_observado(_par("10.20.0.9", "10.20.0.10"), c) == "fuera_del_alcance"


def test_lo_observado_es_solo_la_telemetria_viva_de_la_ventana_del_periodo():
    assert "dataset = ''" in obs._OBSERVADO_SQL
    assert "toDate(event_time, {zona:String})" in obs._OBSERVADO_SQL


def test_la_direccion_dominante_y_la_clase():
    p = _par("host::ws01", "proceso::cmd.exe", pilares=("host",), occ=10, ab=0)
    assert (p.src, p.dst) == ("proceso::cmd.exe", "host::ws01")
    p = _par("host::ws01", "proceso::cmd.exe", pilares=("host",), occ=10, ab=10)
    assert (p.src, p.dst) == ("host::ws01", "proceso::cmd.exe")
    assert p.rels == ("EJECUTO",)


def test_armar_propuesta_junta_los_dos_origenes_y_cuenta_los_filtrados():
    observados = [
        _par("usuario::jdoe", "host::ws01", pilares=("identity",)),
        _par("10.0.0.1", "8.8.8.8"),
        _par("10.0.0.1", "10.0.0.3", dias=1),
    ]
    directorio = [("usuario::jdoe", "host::ws01"), ("usuario::ana", "host::ws02")]
    prop = obs.armar_propuesta(observados, directorio, Criterios())
    assert set(prop.pares) == {("host::ws01", "usuario::jdoe"), ("host::ws02", "usuario::ana")}
    assert prop.pares[("host::ws01", "usuario::jdoe")]["origins"] == ["directory", "observed"]
    assert prop.pares[("host::ws02", "usuario::ana")]["origins"] == ["directory"]
    res = prop.resumen
    assert res["observed"]["entran"] == 1
    assert res["observed"]["filtrados"] == {"externo": 1, "repeticion": 1}
    assert res["observed"]["por_clase"]["AUTENTICO_EN"]["entran"] == 1
    assert res["directory"]["entran"] == 2


def test_al_directorio_solo_le_aplican_alcance_amenaza_y_backbone():
    c = Criterios(min_dias=99, amenazas=frozenset({("host::ws02", "usuario::ana")}))
    assert obs.motivo_directorio("usuario::jdoe", "host::ws01", c) is None
    assert obs.motivo_directorio("usuario::ana", "host::ws02", c) == "amenaza"


def test_toca_sincronizar():
    class Pg:
        def __init__(self, ultima):
            self.ultima = ultima

        async def fetchrow(self, sql, *args):
            assert sql == obs._ULTIMA_SYNC_SQL
            return self.ultima

    ahora = T0 + timedelta(days=2)

    def toca(exitosa_hace: timedelta | None, intento_hace: timedelta | None) -> bool:
        fila = {
            "exitosa": None if exitosa_hace is None else ahora - exitosa_hace,
            "intento": None if intento_hace is None else ahora - intento_hace,
        }
        return asyncio.run(obs.toca_sincronizar(Pg(fila), 24, ahora))

    horas, minutos = (lambda n: timedelta(hours=n)), (lambda n: timedelta(minutes=n))
    assert toca(None, None), "nunca se sincronizó"
    assert toca(horas(25), horas(25))
    assert not toca(horas(2), horas(2))
    # la última falló: se reintenta sin esperar el intervalo, pero no en cada pasada
    assert toca(horas(25), minutos(31)) and toca(None, minutos(31))
    assert not toca(horas(25), minutos(5)) and not toca(None, minutos(5))
    assert "FILTER (WHERE ok) AS exitosa" in obs._ULTIMA_SYNC_SQL


# Vencer un período: propuesta y revisión, sin escribir aristas
class _Tx:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class PgVencido:
    def __init__(self, periodo: dict, amenazas: list[list[dict]] | None = None):
        self.periodo = periodo
        self.amenazas = amenazas or []
        self.propuestas: list[dict] = []
        self.pares: list[tuple] = []
        self.auditoria: list[str] = []

    def transaction(self):
        return _Tx()

    async def fetchrow(self, sql, *args):
        assert sql == obs._CONFIG_SQL
        return {"observation_min_days": 2, "observation_min_occurrences": 1,
                "internal_ranges": [], "timezone": "America/Argentina/Buenos_Aires",
                "directory_sync_hours": 24}

    async def fetch(self, sql, *args):
        if sql == obs._VENCIDOS_SQL:
            return [self.periodo] if self.periodo["status"] == "open" else []
        if sql == obs._DIRECTORIO_SQL:
            return [{"src": "usuario::jdoe", "dst": "host::ws01"}]
        if sql == obs._AMENAZAS_SQL:
            assert args == () and "created_at" not in sql, "amenazas de cualquier fecha"
            return [{"target_edges": json.dumps(e)} for e in self.amenazas]
        raise AssertionError(sql)

    async def fetchval(self, sql, *args):
        assert sql == obs._INSERT_PROPUESTA_SQL
        self.propuestas.append({"origin": args[0], "period_id": args[1],
                                "summary": json.loads(args[2])})
        return 77

    async def executemany(self, sql, filas):
        assert sql == obs._INSERT_PAR_SQL
        self.pares.extend(filas)

    async def execute(self, sql, *args):
        if sql == obs._A_REVISION_SQL:
            self.periodo["status"] = "in_review"
        elif "INSERT INTO audit_log" in sql:
            self.auditoria.append(args[1])
        else:
            raise AssertionError(sql)


class Ch:
    def __init__(self, filas):
        self.filas = filas
        self.parametros = None

    def query(self, sql, parameters=None):
        assert sql == obs._OBSERVADO_SQL
        self.parametros = parameters

        class R:
            result_rows = self.filas

        return R()


class Neo4jSoloLectura:
    """Responde la consulta de backbone; cualquier escritura revienta."""

    def __init__(self, backbone):
        self.backbone = backbone
        self.consultas: list[str] = []

    def session(self):
        neo = self

        class S:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def run(self, cypher, **params):
                neo.consultas.append(cypher)
                assert "MERGE" not in cypher and "DELETE" not in cypher and "CREATE" not in cypher
                return [{"a": a, "b": b} for a, b in neo.backbone]

        return S()


def test_vencer_un_periodo_arma_la_propuesta_y_no_siembra_nada():
    periodo = {"id": 5, "status": "open", "scope_cidrs": [], "scope_assets": [],
               "opened_at": T0, "ends_at": T0 + timedelta(days=7)}
    pg = PgVencido(periodo, amenazas=[[{"src": "10.0.0.5", "dst": "10.0.0.6"}]])
    ch = Ch([
        ("10.0.0.1", "10.0.0.2", ["network"], 30, 0, 3, 30),      # entra
        ("10.0.0.1", "8.8.8.8", ["network"], 900, 0, 7, 900),     # externo
        ("10.0.0.3", "10.0.0.4", ["network"], 5, 0, 1, 5),         # repetición
        ("10.0.0.5", "10.0.0.6", ["network"], 30, 0, 3, 30),      # amenaza
        ("10.0.0.7", "10.0.0.8", ["network"], 30, 0, 3, 30),      # ya en backbone
    ])
    neo = Neo4jSoloLectura({("10.0.0.7", "10.0.0.8")})
    hechos = asyncio.run(obs.cerrar_vencidos(pg, ch, neo))

    assert hechos == [5] and periodo["status"] == "in_review"
    assert ch.parametros["desde"] == "2026-10-01 00:00:00.000"
    assert ch.parametros["zona"] == "America/Argentina/Buenos_Aires"
    pares = {(f[1], f[2]) for f in pg.pares}
    assert pares == {("10.0.0.1", "10.0.0.2"), ("host::ws01", "usuario::jdoe")}
    resumen = pg.propuestas[0]["summary"]
    assert resumen["observed"]["filtrados"] == {"externo": 1, "repeticion": 1, "amenaza": 1,
                                                "ya_en_backbone": 1}
    assert pg.auditoria == ["backbone.proposal_built"]


def test_solo_se_cierran_los_periodos_abiertos_y_vencidos():
    assert "status = 'open' AND ends_at <= now()" in obs._VENCIDOS_SQL


def test_un_periodo_ya_en_revision_no_se_toca():
    periodo = {"id": 5, "status": "in_review", "scope_cidrs": [], "scope_assets": [],
               "opened_at": T0, "ends_at": T0 + timedelta(days=7)}
    pg = PgVencido(periodo)
    assert asyncio.run(obs.cerrar_vencidos(pg, Ch([]), Neo4jSoloLectura(set()))) == []
    assert pg.propuestas == []
