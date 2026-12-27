"""Deduplicación de alertas (`persist_alerts`): una alerta viva por activo dentro de la
ventana de enfriamiento.

La inferencia corre cada 60 s sobre una ventana de 5 min: el mismo tráfico se puntúa unas
cinco veces. Una alerta cerrada no absorbe (es reincidencia y merece otro incidente), salvo
la suprimida: la cerró la regla, y absorbe las siguientes del mismo veredicto.

Puros, con un doble de PostgreSQL, salvo los marcados `integration`.
"""

from __future__ import annotations

import asyncio
import copy
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from services.inference.loader import WindowGraph
from services.inference.scoring import persist_alerts

NODO = "10.20.1.14"
OTRO = "10.20.0.30"


def run(coro):
    """Ejecuta una corrutina. El repo no depende de pytest-asyncio."""
    return asyncio.run(coro)


# --- Doble de PostgreSQL ---
class FakeRow(dict):
    """Fila estilo asyncpg."""


class _Tx:
    """`conn.transaction()`: si el bloque levanta, el estado vuelve atrás."""

    def __init__(self, pg: FakePg) -> None:
        self.pg = pg

    async def __aenter__(self) -> _Tx:
        self.foto = copy.deepcopy((self.pg.alerts, self.pg.resolutions, self.pg.audit))
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        if exc_type is not None:
            self.pg.alerts, self.pg.resolutions, self.pg.audit = self.foto
        return False


class FakePg:
    """Doble mínimo de `asyncpg.Connection` para `persist_alerts`.

    Modela sólo lo que la función toca: la tabla `alerts` (con su estado y su
    terminalidad), `soc_settings`, `alert_resolutions` y `audit_log`.
    """

    def __init__(self, auto_resolve: list[str] | None = None, sla: str | None = None):
        self.alerts: list[dict] = []
        self.resolutions: list[dict] = []
        self.audit: list[dict] = []
        self.auto_resolve = auto_resolve or []
        #: `soc_settings.sla_minutes_by_severity` como texto; None = el default de 0024
        self.sla = sla
        self._next_id = 1
        self.terminal_statuses = {"resolved"}
        #: prefijo de SQL que levanta al ejecutarse (inyección de fallas)
        self.falla_en: str | None = None

    # --- helpers de test ------------------------------------------------
    def alert(self, alert_id: int) -> dict:
        return next(a for a in self.alerts if a["id"] == alert_id)

    def actions(self) -> list[str]:
        return [a["action"] for a in self.audit]

    def _sql(self, sql: str) -> str:
        s = " ".join(sql.split())
        if self.falla_en and s.startswith(self.falla_en):
            raise RuntimeError(f"falla inyectada en: {self.falla_en}")
        return s

    # --- superficie de asyncpg -----------------------------------------
    def transaction(self) -> _Tx:
        return _Tx(self)

    async def fetchrow(self, sql: str, *args):
        s = self._sql(sql)

        if "FROM soc_settings" in s:
            return FakeRow(
                auto_resolve_severities=self.auto_resolve,
                default_environment="corp-intranet",
                sla_minutes_by_severity=self.sla,
            )

        # búsqueda de la suprimida a absorber (`_FIND_SUPPRESSED_DUPLICATE_SQL`)
        if "AND a.suppressed AND a.prior_alert_id = $2" in s:
            dedup_key, prior, cooldown = args
            corte = datetime.now(UTC) - timedelta(seconds=cooldown)

            def tocada(aid: int) -> bool:
                return any(
                    r["alert_id"] == aid
                    and r.get("reverted_at") is None
                    and (not r["auto"] or r["reviewed"])
                    for r in self.resolutions
                )

            suprimidas = [
                a
                for a in self.alerts
                if a["dedup_key"] == dedup_key
                and a["suppressed"]
                and a["prior_alert_id"] == prior
                and a.get("merged_into_id") is None
                and a["created_at"] >= corte
                and not tocada(a["id"])
            ]
            if not suprimidas:
                return None
            ultima = max(suprimidas, key=lambda a: a["created_at"])
            return FakeRow(
                id=ultima["id"],
                score=ultima["score"],
                severity=ultima["severity"],
                occurrences=ultima["occurrences"],
                auto_close_rule=ultima["auto_close_rule"],
                auto_resolution_proposed=ultima["auto_resolution_proposed"],
                dedup_key=ultima["dedup_key"],
                es_principal=False,
            )

        # búsqueda del candidato a absorber
        if "JOIN alert_statuses" in s and "dedup_key" in s:
            dedup_key, cooldown = args[0], args[1]
            corte = datetime.now(UTC) - timedelta(seconds=cooldown)
            vivas = [
                a
                for a in self.alerts
                if a["dedup_key"] == dedup_key
                and a["status"] not in self.terminal_statuses
                and not a["suppressed"]
                and a["created_at"] >= corte
            ]
            if not vivas:
                return None
            ultima = max(vivas, key=lambda a: a["created_at"])
            return FakeRow(
                id=ultima["id"],
                score=ultima["score"],
                severity=ultima["severity"],
                occurrences=ultima["occurrences"],
                auto_close_rule=ultima["auto_close_rule"],
                auto_resolution_proposed=ultima["auto_resolution_proposed"],
                # estos tests no fusionan: ninguna es principal
                dedup_key=ultima["dedup_key"],
                es_principal=False,
            )

        if s.startswith("INSERT INTO alerts"):
            ahora = datetime.now(UTC)
            minutos = args[18]
            row = {
                "id": self._next_id,
                "window_start": args[0],
                "window_end": args[1],
                "score": args[2],
                "severity": args[3],
                "status": args[4],
                "title": args[5],
                "description": args[6],
                "environment": args[7],
                "mitre": json.loads(args[8]),
                "target_nodes": json.loads(args[9]),
                "target_edges": json.loads(args[10]),
                "model_id": args[11],
                "suppressed": args[12],
                "suppressed_reason": args[13],
                "severity_reason": args[14],
                "prior_alert_id": args[15],
                "dedup_key": args[16],
                "auto_close_rule": args[17],
                "occurrences": 1,
                "created_at": ahora,
                "last_seen_at": ahora,
                "assigned_to": None,
                "auto_resolution_proposed": False,
                # `now() + make_interval(mins => $19)`: NULL da NULL
                "sla_deadline": None if minutos is None else ahora + timedelta(minutes=minutos),
                "sla_breached": False,
            }
            self.alerts.append(row)
            self._next_id += 1
            return FakeRow(id=row["id"])

        raise AssertionError(f"fetchrow inesperado: {s[:90]}")

    async def fetchval(self, sql: str, *args):
        s = self._sql(sql)
        if s.startswith("UPDATE alerts a SET auto_resolution_proposed = FALSE"):
            # `_WITHDRAW_PROPOSAL_SQL`: evalúa la fila ya actualizada por la reobservación
            alert_id, regla, configuradas = args
            a = self.alert(alert_id)
            revisada = any(
                r["alert_id"] == alert_id and r["auto"] and r["reviewed"] for r in self.resolutions
            )
            if (
                a["auto_close_rule"] == regla
                and a["auto_resolution_proposed"]
                and a["severity"] not in configuradas
                and not revisada
            ):
                a["auto_resolution_proposed"] = False
                a["auto_close_rule"] = None
                return a["severity"]
            return None
        if s.startswith("UPDATE alerts SET occurrences = occurrences + 1"):
            alert_id, w_start, w_end, score, severity = args[:5]
            a = self.alert(alert_id)
            a["occurrences"] += 1
            a["last_seen_at"] = datetime.now(UTC)
            a["window_start"], a["window_end"] = w_start, w_end
            minutos = args[9]
            orden = ["low", "medium", "high", "critical"]
            if (
                score > a["score"]
                and minutos is not None
                and a["sla_deadline"] is not None
                and not a["sla_breached"]
                and orden.index(severity) > orden.index(a["severity"])
            ):
                a["sla_deadline"] = a["created_at"] + timedelta(minutes=minutos)
            if score > a["score"] and orden.index(severity) > orden.index(a["severity"]):
                a["severity"] = severity  # la severidad sube, nunca baja
            a["score"] = max(a["score"], score)
            a["target_edges"] = json.loads(args[5])
            a["mitre"] = json.loads(args[6])
            a["title"], a["description"] = args[7], args[8]
            return a["occurrences"]
        raise AssertionError(f"fetchval inesperado: {s[:90]}")

    async def fetch(self, sql: str, *args):
        s = self._sql(sql)
        if s.startswith("DELETE FROM alert_resolutions"):
            # `_DELETE_PROPOSAL_SQL`: la fila automática `inconclusive` sin revisar
            def borrar(r: dict) -> bool:
                return (
                    r["alert_id"] == args[0]
                    and r["auto"]
                    and not r["reviewed"]
                    and r["verdict"] == "inconclusive"
                )

            borradas = [r for r in self.resolutions if borrar(r)]
            self.resolutions = [r for r in self.resolutions if not borrar(r)]
            return [FakeRow(notes=r["notes"]) for r in borradas]
        # `fetch_prior_verdicts`: sin veredictos humanos previos en estos tests
        return []

    async def execute(self, sql: str, *args):
        s = self._sql(sql)
        if s.startswith("INSERT INTO audit_log"):
            self.audit.append(
                {
                    "actor": args[0],
                    "action": args[1],
                    "target": args[2],
                    "payload": json.loads(args[3]),
                }
            )
        elif s.startswith("INSERT INTO alert_resolutions"):
            # el veredicto va literal en el SQL de cada rama, no como argumento;
            # `persist_alerts` sólo escribe filas automáticas sin revisar
            verdict = next(
                v for v in ("false_positive", "true_positive", "inconclusive") if f"'{v}'" in s
            )
            self.resolutions.append(
                {
                    "alert_id": args[0],
                    "verdict": verdict,
                    "notes": args[1],
                    "auto": True,
                    "reviewed": False,
                }
            )
        elif "auto_resolution_proposed = TRUE" in s:
            self.alert(args[0])["auto_resolution_proposed"] = True
        return "OK"


@pytest.fixture(autouse=True)
def _sin_registro_de_modelos(monkeypatch):
    """`persist_alerts` consulta `model_registry`; acá no hay base."""

    async def _sin_promovido(_conn):
        return None

    monkeypatch.setattr("models.registry.get_promoted", _sin_promovido)


def ventana() -> WindowGraph:
    """`WindowGraph` mínimo: `persist_alerts` sólo lee la ventana temporal."""
    fin = datetime.now(UTC)
    return WindowGraph(
        node_ids=[NODO, OTRO],
        adjacency=None,  # `persist_alerts` no toca los tensores
        features=None,
        feature_names=[],
        edges=[],
        window_start=fin - timedelta(minutes=5),
        window_end=fin,
        bucket_seconds=60,
        confirmed_pairs=set(),
    )


def alerta(node_id: str = NODO, *, score: float = 0.9, severity: str = "high") -> dict:
    return {
        "node_id": node_id,
        "score": score,
        "severity": severity,
        "title": f"Movimiento lateral — {node_id}",
        "description": "descripción de prueba",
        "mitre": [{"id": "T1021", "name": "Remote Services"}],
        "novel_edges": [{"src": node_id, "dst": "10.20.0.10", "proto": "TCP", "bytes": 1}],
    }


def persistir(pg: FakePg, alertas: list[dict]) -> list[int]:
    return run(persist_alerts(pg, ventana(), alertas))


# --- Tests ---
def test_la_primera_ventana_crea_la_alerta():
    pg = FakePg()
    ids = persistir(pg, [alerta()])

    assert len(pg.alerts) == 1
    assert ids == [1]
    assert pg.alert(1)["dedup_key"] == NODO
    assert pg.alert(1)["occurrences"] == 1
    assert "alert.created" in pg.actions()


def test_reobservar_dentro_del_enfriamiento_actualiza_en_vez_de_duplicar():
    pg = FakePg()
    persistir(pg, [alerta()])
    ids = persistir(pg, [alerta()])

    assert len(pg.alerts) == 1, "no debe crear un incidente por cada ventana"
    assert ids == [1]
    assert pg.alert(1)["occurrences"] == 2
    assert "alert.reobserved" in pg.actions()


def test_cinco_ventanas_seguidas_dejan_un_solo_incidente():
    """Intervalo de 60 s dentro de una ventana de 5 min."""
    pg = FakePg()
    for _ in range(5):
        persistir(pg, [alerta()])

    assert len(pg.alerts) == 1
    assert pg.alert(1)["occurrences"] == 5


def test_una_alerta_ya_resuelta_no_absorbe_es_reincidencia():
    pg = FakePg()
    persistir(pg, [alerta()])
    pg.alert(1)["status"] = "resolved"  # el analista la cerró

    persistir(pg, [alerta()])

    assert len(pg.alerts) == 2, "tras el cierre, volver a alertar es una detección nueva"
    assert pg.alert(2)["occurrences"] == 1


def test_fuera_del_enfriamiento_crea_una_alerta_nueva():
    pg = FakePg()
    persistir(pg, [alerta()])
    # la alerta viva quedó vieja respecto de la ventana de enfriamiento
    pg.alert(1)["created_at"] = datetime.now(UTC) - timedelta(hours=3)

    persistir(pg, [alerta()])
    assert len(pg.alerts) == 2


def test_la_severidad_sube_pero_nunca_baja():
    pg = FakePg()
    persistir(pg, [alerta(score=0.86, severity="medium")])

    persistir(pg, [alerta(score=0.97, severity="critical")])
    assert pg.alert(1)["severity"] == "critical"
    assert pg.alert(1)["score"] == pytest.approx(0.97)

    persistir(pg, [alerta(score=0.81, severity="low")])
    assert pg.alert(1)["severity"] == "critical", "una ventana floja no degrada el incidente"
    assert pg.alert(1)["score"] == pytest.approx(0.97)


def test_la_reobservacion_conserva_el_trabajo_del_analista():
    pg = FakePg()
    persistir(pg, [alerta()])
    pg.alert(1)["status"] = "investigating"
    pg.alert(1)["assigned_to"] = 7

    persistir(pg, [alerta()])

    assert pg.alert(1)["status"] == "investigating"
    assert pg.alert(1)["assigned_to"] == 7


def test_activos_distintos_no_se_deduplican_entre_si():
    pg = FakePg()
    persistir(pg, [alerta(NODO), alerta(OTRO)])
    assert len(pg.alerts) == 2
    assert {a["dedup_key"] for a in pg.alerts} == {NODO, OTRO}


FP_PREVIO = 6  # el incidente que un analista resolvió como falso positivo


def suprimida(prior: int = FP_PREVIO, *, score: float = 0.98, severity: str = "high") -> dict:
    """Como la deja `apply_feedback_policy`: sin novedad y con el FP que la cierra."""
    a = alerta(score=score, severity=severity)
    a["novel_edges"] = []
    a["suppressed"] = True
    a["prior_alert_id"] = prior
    a["suppressed_reason"] = (
        f"el analista ya resolvió este activo como falso positivo (INC-{prior})"
    )
    return a


def test_una_suprimida_absorbe_la_suprimida_del_mismo_veredicto():
    """Un activo que sigue cruzando el umbral sin novedad es un incidente con sus
    reobservaciones: una fila por corrida inflaría el KPI de cerradas por la regla."""
    pg = FakePg()
    for score in (0.98, 0.99, 0.97):
        persistir(pg, [suprimida(score=score)])

    [fila] = pg.alerts
    assert (fila["occurrences"], fila["status"], fila["suppressed"]) == (3, "resolved", True)
    assert fila["score"] == pytest.approx(0.99)
    assert fila["sla_deadline"] is None, "sigue sin plazo: nació cerrada"
    assert pg.actions() == ["alert.suppressed", "alert.reobserved", "alert.reobserved"]
    assert [r["verdict"] for r in pg.resolutions] == ["false_positive"], "un solo cierre"
    payload = pg.audit[-1]["payload"]
    assert payload["suppressed"] is True and payload["prior_alert_id"] == FP_PREVIO


def test_una_suprimida_y_una_abierta_no_se_absorben_entre_si():
    """La abierta sigue en la bandeja aunque el activo vuelva sin novedad, y la suprimida
    no reabre nada."""
    pg = FakePg()
    persistir(pg, [alerta()])  # abierta: el activo estableció algo nuevo
    persistir(pg, [suprimida()])
    assert [(a["id"], a["suppressed"]) for a in pg.alerts] == [(1, False), (2, True)]

    persistir(pg, [alerta()])
    persistir(pg, [suprimida()])
    assert len(pg.alerts) == 2
    assert pg.alert(1)["occurrences"] == 2 and pg.alert(1)["status"] == "open"
    assert pg.alert(2)["occurrences"] == 2 and pg.alert(2)["status"] == "resolved"


def test_otro_veredicto_es_otra_suprimida():
    """Si el FP que la cierra cambia, el motivo cambia: no se pisa el anterior."""
    pg = FakePg()
    persistir(pg, [suprimida(prior=6)])
    persistir(pg, [suprimida(prior=9)])

    assert [a["prior_alert_id"] for a in pg.alerts] == [6, 9]


def test_una_suprimida_fuera_del_enfriamiento_no_absorbe():
    pg = FakePg()
    persistir(pg, [suprimida()])
    pg.alert(1)["created_at"] = datetime.now(UTC) - timedelta(hours=3)

    persistir(pg, [suprimida()])
    assert len(pg.alerts) == 2


@pytest.mark.parametrize(
    ("auto", "reviewed", "revertida", "absorbe"),
    [
        (True, True, False, False),  # el analista revisó el cierre de la regla
        (False, True, False, False),  # dictaminó la alerta por su cuenta
        (False, True, True, True),  # ese veredicto se revirtió: vuelve a ser de la regla
    ],
    ids=["regla_revisada", "veredicto_propio", "veredicto_revertido"],
)
def test_una_suprimida_que_toco_un_analista_no_absorbe(auto, reviewed, revertida, absorbe):
    """Como una cerrada a mano: lo que llegue después es una detección nueva."""
    pg = FakePg()
    persistir(pg, [suprimida()])
    if auto:
        pg.resolutions[0]["reviewed"] = reviewed
    else:
        pg.resolutions.append(
            {
                "alert_id": 1,
                "verdict": "false_positive",
                "notes": "revisada",
                "auto": False,
                "reviewed": reviewed,
                "reverted_at": datetime.now(UTC) if revertida else None,
            }
        )

    persistir(pg, [suprimida()])
    assert len(pg.alerts) == (1 if absorbe else 2)


def test_la_reobservacion_no_reinserta_la_auto_resolucion():
    pg = FakePg(auto_resolve=["high"])
    persistir(pg, [alerta(severity="high")])
    assert len(pg.resolutions) == 1

    persistir(pg, [alerta(severity="high")])
    assert len(pg.resolutions) == 1, "no debe apilar una resolución por ventana"


def test_la_reobservacion_actualiza_la_ventana_y_el_titulo():
    pg = FakePg()
    persistir(pg, [alerta()])
    primera_ventana = pg.alert(1)["window_end"]

    nueva = alerta()
    nueva["title"] = "Movimiento lateral — fan-out ampliado"
    nueva["novel_edges"] = [
        {"src": NODO, "dst": "10.20.0.10", "proto": "TCP", "bytes": 1},
        {"src": NODO, "dst": "10.20.0.20", "proto": "TCP", "bytes": 2},
    ]
    persistir(pg, [nueva])

    a = pg.alert(1)
    assert a["title"] == "Movimiento lateral — fan-out ampliado"
    assert len(a["target_edges"]) == 2, "las aristas reflejan la ventana más reciente"
    assert a["window_end"] >= primera_ventana


# --- Qué regla determinista actuó, persistida al nacer la alerta ---
def test_la_regla_de_supresion_cierra_y_queda_registrada():
    """`feedback_fp_sin_novedad`: nace cerrada, con su resolución automática."""
    pg = FakePg(auto_resolve=["high"])  # la supresión gana sobre la severidad
    a = alerta()
    a["suppressed"] = True
    a["suppressed_reason"] = "el analista ya resolvió este activo como falso positivo"

    persistir(pg, [a])

    fila = pg.alert(1)
    assert fila["auto_close_rule"] == "feedback_fp_sin_novedad"
    assert fila["status"] == "resolved"
    assert [r["verdict"] for r in pg.resolutions] == ["false_positive"]


def test_la_regla_de_severidad_propone_pero_no_cierra():
    """`severidad_auto_resuelta`: la alerta queda abierta hasta que un analista la revisa."""
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.81, severity="low")])

    fila = pg.alert(1)
    assert fila["auto_close_rule"] == "severidad_auto_resuelta"
    assert fila["status"] == "open", "la regla de severidad propone, no cierra"
    assert fila["auto_resolution_proposed"] is True
    [res] = pg.resolutions
    assert res["verdict"] == "inconclusive"
    assert "severidad_auto_resuelta" in res["notes"], "la nota nombra la regla"


def test_sin_regla_no_hay_cierre_ni_propuesta():
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(severity="high")])

    assert pg.alert(1)["auto_close_rule"] is None
    assert pg.alert(1)["auto_resolution_proposed"] is False
    assert pg.resolutions == []


# --- Una reobservación que saca a la alerta de la regla de severidad retira la propuesta ---
def retiros(pg: FakePg) -> list[dict]:
    return [x for x in pg.audit if x["action"] == "alert.auto_close_withdrawn"]


def test_low_reobservada_en_high_pierde_la_propuesta():
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.81, severity="low")])
    [nota] = [r["notes"] for r in pg.resolutions]

    persistir(pg, [alerta(score=0.95, severity="high")])

    fila = pg.alert(1)
    assert fila["severity"] == "high" and fila["occurrences"] == 2
    assert fila["auto_resolution_proposed"] is False
    assert fila["auto_close_rule"] is None
    assert pg.resolutions == [], "si la fila queda, ResolutionPanel sigue mostrando la propuesta"
    assert pg.actions() == ["alert.created", "alert.reobserved", "alert.auto_close_withdrawn"]
    [retiro] = retiros(pg)
    assert retiro["actor"] == "inference" and retiro["target"] == "1"
    payload = retiro["payload"]
    assert (payload["previous_severity"], payload["severity"]) == ("low", "high")
    assert payload["rule"] == "severidad_auto_resuelta"
    assert payload["resolution_note"] == nota and "severidad_auto_resuelta" in nota
    assert payload["deleted_resolutions"] == 1
    # la regla con la que nació sigue en su alta
    [alta] = [x for x in pg.audit if x["action"] == "alert.created"]
    assert alta["payload"]["auto_close_rule"] == "severidad_auto_resuelta"


def test_una_reobservacion_que_sigue_en_low_conserva_la_propuesta():
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.81, severity="low")])

    persistir(pg, [alerta(score=0.83, severity="low")])

    fila = pg.alert(1)
    assert fila["severity"] == "low" and fila["occurrences"] == 2
    assert fila["auto_resolution_proposed"] is True
    assert fila["auto_close_rule"] == "severidad_auto_resuelta"
    assert [(r["verdict"], r["reviewed"]) for r in pg.resolutions] == [("inconclusive", False)]
    assert retiros(pg) == []


@pytest.mark.parametrize("flag_arriba", [False, True], ids=["como_la_deja_feedback", "flag_arriba"])
def test_una_propuesta_ya_revisada_no_se_toca(flag_arriba):
    """`feedback.py` marca `reviewed` y baja el flag; si el analista reabre la alerta, sigue
    viva y absorbe. Con el flag arriba se ejerce la guarda `reviewed` del propio SQL."""
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.81, severity="low")])
    pg.resolutions[0]["reviewed"] = True
    pg.alert(1)["auto_resolution_proposed"] = flag_arriba
    pg.alert(1)["status"] = "investigating"

    persistir(pg, [alerta(score=0.95, severity="high")])

    fila = pg.alert(1)
    assert fila["severity"] == "high" and fila["occurrences"] == 2, "la absorbió igual"
    assert fila["auto_resolution_proposed"] is flag_arriba
    assert fila["auto_close_rule"] == "severidad_auto_resuelta"
    assert [(r["verdict"], r["reviewed"]) for r in pg.resolutions] == [("inconclusive", True)]
    assert retiros(pg) == []


def test_mas_severidad_con_menos_score_no_retira_nada():
    """Una escalada por veredicto previo puede traer más severidad con menos score, y
    `_ABSORB_SQL` no la sube. Cuenta la severidad resultante de la fila, no la de la ventana."""
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.85, severity="low")])

    persistir(pg, [alerta(score=0.84, severity="medium")])

    fila = pg.alert(1)
    assert fila["severity"] == "low"
    assert fila["auto_resolution_proposed"] is True
    assert len(pg.resolutions) == 1 and retiros(pg) == []


def test_mas_score_con_menos_severidad_no_la_baja():
    """Si el analista baja la criticidad del activo entre dos ventanas, más score puede
    traer menos severidad. `_ABSORB_SQL` sube, nunca baja."""
    pg = FakePg()
    persistir(pg, [alerta(score=0.97, severity="high")])

    persistir(pg, [alerta(score=0.99, severity="medium")])

    fila = pg.alert(1)
    assert (fila["severity"], fila["score"], fila["occurrences"]) == ("high", 0.99, 2)


def test_si_la_severidad_sale_de_la_lista_la_propuesta_se_retira():
    """Si un admin saca `low` de `auto_resolve_severities`, la regla deja de aplicar aunque
    la severidad no se haya movido."""
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.81, severity="low")])
    pg.auto_resolve = []

    persistir(pg, [alerta(score=0.81, severity="low")])

    fila = pg.alert(1)
    assert fila["auto_resolution_proposed"] is False and fila["auto_close_rule"] is None
    assert pg.resolutions == []
    [retiro] = retiros(pg)
    assert (retiro["payload"]["previous_severity"], retiro["payload"]["severity"]) == ("low", "low")
    assert retiro["payload"]["auto_resolve_severities"] == []


def test_si_el_borrado_falla_la_propuesta_queda_entera_y_se_retira_despues():
    """Las tres escrituras van en una transacción: sin ella quedaría el flag abajo y la fila
    automática huérfana, porque el UPDATE ya no matchearía."""
    pg = FakePg(auto_resolve=["low"])
    persistir(pg, [alerta(score=0.81, severity="low")])
    pg.falla_en = "DELETE FROM alert_resolutions"

    with pytest.raises(RuntimeError, match="falla inyectada"):
        persistir(pg, [alerta(score=0.95, severity="high")])

    fila = pg.alert(1)
    assert fila["auto_resolution_proposed"] is True
    assert fila["auto_close_rule"] == "severidad_auto_resuelta"
    assert [r["verdict"] for r in pg.resolutions] == ["inconclusive"]
    assert retiros(pg) == []
    # la reobservación entera se deshizo, no sólo el retiro de la propuesta
    assert (fila["severity"], fila["occurrences"]) == ("low", 1)
    assert pg.actions() == ["alert.created"]

    # la reobservación siguiente la vuelve a hacer y retira la propuesta
    pg.falla_en = None
    persistir(pg, [alerta(score=0.95, severity="high")])
    assert pg.alert(1)["auto_resolution_proposed"] is False
    assert pg.resolutions == [] and len(retiros(pg)) == 1


def test_si_el_audit_log_falla_la_alerta_nueva_no_queda_a_medias():
    """La alerta y su `alert.created` entran juntas o no entra ninguna."""
    pg = FakePg()
    pg.falla_en = "INSERT INTO audit_log"

    with pytest.raises(RuntimeError, match="falla inyectada"):
        persistir(pg, [alerta()])
    assert pg.alerts == [] and pg.audit == []

    # la pasada siguiente la vuelve a detectar y entra entera
    pg.falla_en = None
    persistir(pg, [alerta()])
    assert len(pg.alerts) == 1 and pg.actions() == ["alert.created"]


def test_una_suprimida_no_queda_cerrada_sin_su_resolucion_automatica():
    """Una suprimida nace cerrada: sin su fila en `alert_resolutions` sería un cierre sin
    veredicto."""
    pg = FakePg()
    pg.falla_en = "INSERT INTO alert_resolutions"

    with pytest.raises(RuntimeError, match="falla inyectada"):
        persistir(pg, [suprimida()])
    assert pg.alerts == [] and pg.audit == [] and pg.resolutions == []

    pg.falla_en = None
    persistir(pg, [suprimida()])
    # (el id es otro: como una secuencia real, el rollback no lo devuelve)
    [fila] = pg.alerts
    assert (fila["status"], fila["auto_resolution_proposed"]) == ("resolved", True)
    assert [r["verdict"] for r in pg.resolutions] == ["false_positive"]


# --- Plazo de atención (SLA) al nacer y al reobservar ---
def _minutos_de_plazo(a: dict) -> float:
    return (a["sla_deadline"] - a["created_at"]).total_seconds() / 60


def test_la_alerta_nace_con_el_plazo_de_su_severidad():
    pg = FakePg()  # sin configurar: el default de 0024
    persistir(pg, [alerta(severity="high"), alerta(OTRO, severity="critical")])

    assert _minutos_de_plazo(pg.alert(1)) == pytest.approx(60)
    assert _minutos_de_plazo(pg.alert(2)) == pytest.approx(15)


def test_el_plazo_sale_de_soc_settings():
    """asyncpg devuelve el JSONB como texto."""
    pg = FakePg(sla=json.dumps({"critical": 5, "high": 30, "medium": 120, "low": 600}))
    persistir(pg, [alerta(severity="high")])

    assert _minutos_de_plazo(pg.alert(1)) == pytest.approx(30)


def test_una_suprimida_no_tiene_plazo():
    """Nace cerrada: no hay nada que atender."""
    pg = FakePg()
    a = alerta()
    a["suppressed"] = True
    a["suppressed_reason"] = "falso positivo previo sin novedad"
    persistir(pg, [a])

    assert pg.alert(1)["sla_deadline"] is None


def test_si_la_severidad_sube_el_plazo_se_recalcula_desde_la_creacion():
    pg = FakePg()
    persistir(pg, [alerta(score=0.86, severity="medium")])
    assert _minutos_de_plazo(pg.alert(1)) == pytest.approx(240)

    persistir(pg, [alerta(score=0.97, severity="critical")])

    assert pg.alert(1)["severity"] == "critical"
    assert _minutos_de_plazo(pg.alert(1)) == pytest.approx(15)


def test_una_reobservacion_que_no_sube_la_severidad_no_toca_el_plazo():
    pg = FakePg()
    persistir(pg, [alerta(score=0.97, severity="critical")])
    antes = pg.alert(1)["sla_deadline"]

    persistir(pg, [alerta(score=0.99, severity="critical")])
    persistir(pg, [alerta(score=0.81, severity="low")])

    assert pg.alert(1)["sla_deadline"] == antes


def test_un_plazo_ya_vencido_no_se_recalcula():
    """El vencimiento ya quedó registrado: moverle el plazo lo borraría."""
    pg = FakePg()
    persistir(pg, [alerta(score=0.86, severity="medium")])
    pg.alert(1)["sla_breached"] = True
    antes = pg.alert(1)["sla_deadline"]

    persistir(pg, [alerta(score=0.97, severity="critical")])

    assert pg.alert(1)["sla_deadline"] == antes


@pytest.mark.parametrize(
    "valor",
    [None, "no es json", "[1, 2]", json.dumps({"critical": 0}), json.dumps({"high": True})],
)
def test_plazos_ilegibles_caen_al_default(valor):
    from services.common.escalacion import SLA_POR_DEFECTO, plazos_sla

    assert plazos_sla(valor) == SLA_POR_DEFECTO


def test_plazos_parciales_completan_con_el_default():
    from services.common.escalacion import plazos_sla

    assert plazos_sla({"critical": 7}) == {"critical": 7, "high": 60, "medium": 240, "low": 1440}


@pytest.mark.integration
def test_retiro_de_la_propuesta_contra_postgres_real():
    """El doble no valida el SQL: tipos (`TEXT` contra `TEXT[]`), `DELETE … RETURNING` y
    savepoint corren contra la base."""
    asyncio.run(_retiro_real())


async def _retiro_real() -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    prefijo = f"t34-{uuid.uuid4().hex[:8]}"
    sube, queda = f"{prefijo}-sube", f"{prefijo}-queda"
    # Todo en una transacción que siempre se revierte, `soc_settings` incluido.
    tx = conn.transaction()
    await tx.start()
    try:
        await conn.execute(
            "UPDATE soc_settings SET auto_resolve_severities = ARRAY['low'] WHERE id = 1"
        )

        async def filas() -> dict[str, dict]:
            rows = await conn.fetch(
                "SELECT id, dedup_key, severity, occurrences, auto_resolution_proposed, "
                "auto_close_rule FROM alerts WHERE dedup_key = ANY($1::text[])",
                [sube, queda],
            )
            return {r["dedup_key"]: dict(r) for r in rows}

        async def automaticas(aid: int) -> list[str]:
            return [
                r["verdict"]
                for r in await conn.fetch(
                    "SELECT verdict::text AS verdict FROM alert_resolutions "
                    "WHERE alert_id = $1 AND auto",
                    aid,
                )
            ]

        await persist_alerts(
            conn,
            ventana(),
            [alerta(sube, score=0.81, severity="low"), alerta(queda, score=0.81, severity="low")],
        )
        antes = await filas()
        assert all(f["auto_resolution_proposed"] for f in antes.values()), antes

        await persist_alerts(
            conn,
            ventana(),
            [alerta(sube, score=0.95, severity="high"), alerta(queda, score=0.82, severity="low")],
        )
        despues = await filas()

        s = despues[sube]
        assert (s["severity"], s["occurrences"]) == ("high", 2)
        assert s["auto_resolution_proposed"] is False and s["auto_close_rule"] is None
        assert await automaticas(s["id"]) == []

        q = despues[queda]
        assert (q["severity"], q["occurrences"]) == ("low", 2)
        assert q["auto_resolution_proposed"] is True
        assert q["auto_close_rule"] == "severidad_auto_resuelta"
        assert await automaticas(q["id"]) == ["inconclusive"]

        auditoria = await conn.fetch(
            "SELECT target, actor, payload FROM audit_log "
            "WHERE action = 'alert.auto_close_withdrawn' AND target = ANY($1::text[])",
            [str(s["id"]), str(q["id"])],
        )
        assert [r["target"] for r in auditoria] == [str(s["id"])]
        payload = json.loads(auditoria[0]["payload"])
        assert auditoria[0]["actor"] == "inference"
        assert (payload["previous_severity"], payload["severity"]) == ("low", "high")
        assert payload["node"] == sube and payload["deleted_resolutions"] == 1
        assert "severidad_auto_resuelta" in payload["resolution_note"]
    finally:
        await tx.rollback()
        await conn.close()


@pytest.mark.integration
def test_suprimidas_contra_postgres_real():
    """`_FIND_SUPPRESSED_DUPLICATE_SQL` contra la base, y que reobservar una suprimida no le
    ponga plazo ni otro cierre."""
    asyncio.run(_suprimidas_real())


async def _suprimidas_real() -> None:
    from services.common.clients import connect_postgres

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    nodo = f"dedup-supr-{uuid.uuid4().hex[:8]}"
    tx = conn.transaction()
    await tx.start()
    try:
        [fp] = await persist_alerts(conn, ventana(), [alerta(nodo)])
        for score in (0.97, 0.99):
            a = suprimida(fp, score=score)
            a["node_id"] = nodo
            await persist_alerts(conn, ventana(), [a])

        filas = await conn.fetch(
            "SELECT id, suppressed, status, occurrences, score, sla_deadline FROM alerts "
            "WHERE dedup_key = $1 ORDER BY id",
            nodo,
        )
        assert [r["suppressed"] for r in filas] == [False, True]
        s = filas[1]
        assert (s["status"], s["occurrences"], s["sla_deadline"]) == ("resolved", 2, None)
        assert float(s["score"]) == pytest.approx(0.99)
        cierres = await conn.fetchval(
            "SELECT count(*) FROM alert_resolutions WHERE alert_id = $1 AND auto", s["id"]
        )
        assert cierres == 1
    finally:
        await tx.rollback()
        await conn.close()
