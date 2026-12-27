"""Reversión de un veredicto (`POST /alerts/{id}/feedback/revert`): lo deshace entero y sin
pasarse.

- Entero: la arista que escribió desaparece, la alerta se reabre, las que ese FP había
  suprimido vuelven a la bandeja y el par vuelve a ser novedoso.
- Sin pasarse: no toca un par que cita otra resolución vigente ni el backbone sembrado
  (`[:VALIDADO]`), y sin motivo o sin permiso no pasa nada.

El flujo corre contra dobles con estado de PostgreSQL y Neo4j. `integration` lo repite
contra las bases reales, con el SQL en una transacción que se deshace (`audit_log` es de
sólo agregar) y el grafo en un prefijo único que se borra.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import threading
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.common.graph import (
    BACKBONE_RELS,
    CONFIRMED_REL,
    REVERTIBLE_RELS,
    backbone_cypher,
    unlink_cypher,
)
from services.inference.scoring import apply_feedback_policy, fetch_prior_verdicts
from services.soc_api import privacy
from services.soc_api.rbac import CurrentUser
from services.soc_api.routers import feedback

_RAIZ = Path(__file__).resolve().parents[1]

A, B, C = "10.20.0.30", "10.20.1.11", "10.20.1.12"
GRAD = "MANTIENE_AUTORIZADO"


def _undirected(a: str, b: str) -> tuple[str, str]:
    return (a, b) if a <= b else (b, a)


# --- Dobles ---
def _norm(sql: str) -> str:
    return " ".join(sql.split())


class _Tx:
    """`conn.transaction()`: si el bloque levanta, el estado vuelve atrás."""

    def __init__(self, pg: FakePg) -> None:
        self.pg = pg

    async def __aenter__(self) -> _Tx:
        self.snap = copy.deepcopy((self.pg.alerts, self.pg.resolutions, self.pg.audit))
        self.pg.en_transaccion += 1
        return self

    async def __aexit__(self, exc_type, exc, tb) -> bool:
        self.pg.en_transaccion -= 1
        if exc_type is not None:
            self.pg.alerts, self.pg.resolutions, self.pg.audit = self.snap
        return False


class FakePg:
    """PostgreSQL mínimo para el feedback: `alerts`, `alert_resolutions`, `audit_log`.

    Una sentencia que no conoce levanta: un SQL nuevo no pasa en silencio.
    """

    def __init__(self) -> None:
        self.alerts: dict[int, dict] = {}
        self.resolutions: list[dict] = []
        self.audit: list[dict] = []
        self.locks = 0
        self.en_transaccion = 0
        self.conservados: list[str] = []
        self.alias: dict[str, str] = {}
        self.falla_en: str | None = None  # prefijo de la sentencia que falla
        self._rid = 0
        self._reloj = 0

    # --- siembra ---------------------------------------------------------
    def alerta(
        self,
        aid: int,
        edges: list[tuple[str, str]] = (),
        *,
        nodes: list[str] | None = None,
        status: str = "open",
        suppressed: bool = False,
        prior: int | None = None,
        rule: str | None = None,
        proposed: bool = False,
        reason: str | None = None,
    ) -> dict:
        self.alerts[aid] = {
            "id": aid,
            "target_edges": [{"src": s, "dst": d, "proto": "TCP"} for s, d in edges],
            "target_nodes": nodes if nodes is not None else ([edges[0][0]] if edges else []),
            "status": status,
            "suppressed": suppressed,
            "suppressed_reason": reason,
            "prior_alert_id": prior,
            "auto_close_rule": rule,
            "auto_resolution_proposed": proposed,
        }
        return self.alerts[aid]

    def resolucion(
        self,
        alert_id: int,
        verdict: str,
        analyst_id: int | None,
        *,
        graduated: list[dict] = (),
        confirmed: list[dict] = (),
        auto: bool = False,
        reviewed: bool = True,
    ) -> dict:
        self._rid += 1
        fila = {
            "id": self._rid,
            "alert_id": alert_id,
            "analyst_id": analyst_id,
            "verdict": verdict,
            "graduated_edges": list(graduated),
            "confirmed_edges": list(confirmed),
            "auto": auto,
            "reviewed": reviewed,
            "reverted_at": None,
            "reverted_by": None,
            "revert_reason": None,
            "resolved_at": self._tick(),
        }
        self.resolutions.append(fila)
        return fila

    # --- helpers ---------------------------------------------------------
    def _tick(self) -> int:
        self._reloj += 1
        return self._reloj

    def _vigentes(self, alert_id: int) -> list[dict]:
        return [
            r for r in self.resolutions if r["alert_id"] == alert_id and r["reverted_at"] is None
        ]

    def _revertir(self, fila: dict, por: int, motivo: str) -> None:
        # el CHECK `alert_resolutions_revert_con_razon` de 0012
        assert por is not None and motivo.strip(), "revertida sin quién o sin por qué"
        fila.update(reverted_at=self._tick(), reverted_by=por, revert_reason=motivo)

    def humanas(self, alert_id: int) -> list[dict]:
        return [r for r in self.resolutions if r["alert_id"] == alert_id and not r["auto"]]

    def acciones(self) -> list[str]:
        return [a["action"] for a in self.audit]

    # --- superficie de asyncpg -------------------------------------------
    def transaction(self) -> _Tx:
        return _Tx(self)

    async def fetchval(self, sql: str, *args):
        s = _norm(sql)
        if s == "SELECT 1 FROM alerts WHERE id = $1":
            return 1 if args[0] in self.alerts else None
        if s.startswith("SELECT EXISTS") and "verdict = 'false_positive'" in s:
            return any(
                not r["auto"] and r["verdict"] == "false_positive" for r in self._vigentes(args[0])
            )
        if s.startswith("SELECT EXISTS (SELECT 1 FROM alert_resolutions"):
            return any(not r["auto"] for r in self._vigentes(args[0]))
        if s.startswith("UPDATE alerts SET status = CASE WHEN suppressed"):
            a = self.alerts[args[0]]
            a["status"] = "resolved" if a["suppressed"] else "open"
            a["auto_resolution_proposed"] = any(r["auto"] for r in self._vigentes(args[0]))
            return a["status"]
        if s == "SELECT status FROM alerts WHERE id = $1":
            return self.alerts[args[0]]["status"]
        raise AssertionError(f"fetchval inesperado: {s[:100]}")

    async def fetchrow(self, sql: str, *args):
        s = _norm(sql)
        if s.startswith("SELECT id, target_nodes, target_edges, merged_into_id, status FROM alerts"):
            assert "FOR UPDATE" in s and self.en_transaccion, "el veredicto bloquea su alerta"
            a = self.alerts.get(args[0])
            return None if a is None else {
                "id": a["id"], "target_nodes": json.dumps(a["target_nodes"]),
                "target_edges": json.dumps(a["target_edges"]),
                "merged_into_id": a.get("merged_into_id"), "status": a.get("status"),
            }
        if s.startswith("SELECT id, analyst_id, verdict::text AS verdict"):
            assert "FOR UPDATE" in s, "la resolución que se revierte se bloquea"
            assert self.en_transaccion and self.locks, "el revert corre serializado y en transacción"
            humanas = [r for r in self._vigentes(args[0]) if not r["auto"]]
            if not humanas:
                return None
            r = max(humanas, key=lambda r: (r["resolved_at"], r["id"]))
            return {
                "id": r["id"],
                "analyst_id": r["analyst_id"],
                "verdict": r["verdict"],
                # asyncpg devuelve el JSONB como texto
                "graduated_edges": json.dumps(r["graduated_edges"]),
                "confirmed_edges": json.dumps(r["confirmed_edges"]),
            }
        raise AssertionError(f"fetchrow inesperado: {s[:100]}")

    async def fetch(self, sql: str, *args):
        s = _norm(sql)
        m = re.search(r"jsonb_array_elements\(r\.(\w+)\)", s)
        if m:  # `feedback._pares_citados`
            columna = m.group(1)
            excluir, srcs, dsts = args
            buscados = set(zip(srcs, dsts, strict=True))
            citados = {
                (e["src"], e["dst"])
                for r in self.resolutions
                if r["id"] != excluir and r["reverted_at"] is None
                for e in r[columna]
                if (e["src"], e["dst"]) in buscados
            }
            return [{"src": x, "dst": y} for x, y in sorted(citados)]
        if s.startswith("UPDATE alerts a SET suppressed = FALSE"):
            devueltas = []
            for a in self.alerts.values():
                if (
                    a["prior_alert_id"] == args[0]
                    and a["suppressed"]
                    and not any(not r["auto"] for r in self._vigentes(a["id"]))
                ):
                    a.update(
                        suppressed=False,
                        status="open",
                        suppressed_reason="revertido: " + (a["suppressed_reason"] or ""),
                        auto_close_rule=None,
                        auto_resolution_proposed=False,
                    )
                    devueltas.append({"id": a["id"]})
            return devueltas
        if s.startswith("SELECT a.id, a.target_nodes, r.verdict::text"):  # fetch_prior_verdicts
            assert "r.reverted_at IS NULL" in s, "un veredicto revertido no puede suprimir ni escalar"
            buscados = set(args[0])
            filas = []
            for r in sorted(self.resolutions, key=lambda r: r["resolved_at"]):
                a = self.alerts[r["alert_id"]]
                if r["auto"] or r["reverted_at"] is not None or a["suppressed"]:
                    continue
                if buscados & set(a["target_nodes"]):
                    filas.append(
                        {"id": a["id"], "target_nodes": json.dumps(a["target_nodes"]),
                         "verdict": r["verdict"]}
                    )
            return filas
        if s.startswith("UPDATE verdict_proposals SET state = 'rejected'"):
            return []  # propuestas superadas por el veredicto: acá no hay ninguna
        raise AssertionError(f"fetch inesperado: {s[:100]}")

    async def execute(self, sql: str, *args):
        s = _norm(sql)
        if s.startswith("SELECT pg_advisory_xact_lock"):
            assert self.en_transaccion, "el lock es de transacción: fuera de una no sirve"
            self.locks += 1
        elif s.startswith("SELECT id FROM alerts WHERE id = $1 OR prior_alert_id = $1"):
            assert "FOR UPDATE" in s and self.en_transaccion
        elif s.startswith("INSERT INTO asset_metadata"):
            self.conservados.append(args[0])
        elif s.startswith("INSERT INTO privacy_aliases"):
            assert not self.en_transaccion, "la respuesta se enmascara después de confirmar"
            self.alias.update(zip(args[0], args[1], strict=True))
        elif self.falla_en is not None and s.startswith(self.falla_en):
            raise ConnectionError("PostgreSQL cortó la conexión")
        elif s.startswith("UPDATE alert_resolutions SET reverted_at = now()") and "ANY(" in s:
            for r in self.resolutions:
                if r["alert_id"] in args[0] and r["auto"] and r["reverted_at"] is None:
                    self._revertir(r, args[1], args[2])
        elif s.startswith("UPDATE alert_resolutions SET reverted_at = now()"):
            fila = next(r for r in self.resolutions if r["id"] == args[0])
            self._revertir(fila, args[1], args[2])
        elif s.startswith("UPDATE alert_resolutions SET reviewed = FALSE"):
            for r in self._vigentes(args[0]):
                if r["auto"]:
                    r["reviewed"] = False
        elif s.startswith("UPDATE alert_resolutions SET reviewed = TRUE"):
            for r in self.resolutions:
                if r["alert_id"] == args[0] and r["auto"]:
                    r["reviewed"] = True
        elif s.startswith("UPDATE alerts SET status = 'resolved', auto_resolution_proposed = FALSE"):
            self.alerts[args[0]].update(status="resolved", auto_resolution_proposed=False)
        elif s.startswith("INSERT INTO alert_resolutions"):
            # `approved_by`: NULL en un veredicto directo
            alert_id, analyst_id, verdict, _notes, grad, conf, _aprobado = args
            self.resolucion(
                alert_id, verdict, analyst_id,
                graduated=json.loads(grad), confirmed=json.loads(conf),
            )
        elif s.startswith("INSERT INTO audit_log"):
            self.audit.append(
                {"actor": args[0], "action": args[1], "target": args[2],
                 "payload": json.loads(args[3])}
            )
        else:
            raise AssertionError(f"execute inesperado: {s[:100]}")
        return "OK"


class _Sesion:
    def __init__(self, grafo: FakeGrafo) -> None:
        self.g = grafo
        self._n = 0

    def run(self, query: str, **params):  # noqa: ANN201
        g = self.g
        g.hilos.add(threading.get_ident())
        if g.caido:
            raise RuntimeError("ServiceUnavailable: Neo4j no responde")
        g.consultas.append((query, params))
        if "retained" in query:
            return self
        rel = re.search(r"\[r:(\w+)\]", query).group(1)
        self._n = 0
        for e in params.get("edges", []):
            clave = (rel, e["src"], e["dst"])
            if "MERGE (s)-[r:" in query:
                g.aristas.add(clave)
                self._n += 1
            elif "DELETE r" in query and clave in g.aristas:
                g.aristas.remove(clave)
                self._n += 1
        return self

    def single(self) -> dict:
        return {"escritas": self._n, "borradas": self._n}

    def __enter__(self) -> _Sesion:
        return self

    def __exit__(self, *exc) -> bool:
        return False


class FakeGrafo:
    """Neo4j mínimo: aristas `(rel, src, dst)` que el Cypher del feedback crea y borra."""

    def __init__(self, *, caido: bool = False) -> None:
        self.aristas: set[tuple[str, str, str]] = set()
        self.consultas: list[tuple[str, dict]] = []
        self.caido = caido
        self.hilos: set[int] = set()

    def session(self) -> _Sesion:
        return _Sesion(self)

    def backbone(self) -> set[tuple[str, str]]:
        """Lo que `loader.fetch_backbone` leería: `VALIDADO|MANTIENE_AUTORIZADO`, no dirigido."""
        return {_undirected(s, d) for rel, s, d in self.aristas if rel in BACKBONE_RELS}


def _usuario(uid: int, username: str, roles: list[str], perms: set[str] | None = None):
    return CurrentUser(
        id=uid, username=username, segment=None,
        permissions=perms or {"feedback:write"}, roles=roles,
    )


MTORRES = _usuario(3, "mtorres", ["analyst"])
ADIAZ = _usuario(4, "adiaz", ["analyst"])
JEFE = _usuario(8, "jefe", ["lead"])
ADMIN = _usuario(1, "admin", ["admin"], {"admin:all"})

_MOTIVO = "el backup no estaba agendado: era exfiltración"


def _veredicto(pg, grafo, alert_id: int, verdict: str, user: CurrentUser) -> dict:
    return asyncio.run(
        feedback.submit_feedback(
            alert_id, feedback.FeedbackIn(verdict=verdict), conn=pg, neo4j=grafo, user=user
        )
    )


def _revertir(pg, grafo, alert_id: int, user: CurrentUser, reason: str = _MOTIVO) -> dict:
    return asyncio.run(
        feedback.revert_feedback(
            alert_id, feedback.RevertIn(reason=reason), conn=pg, neo4j=grafo, user=user
        )
    )


def _status_de(fn, *args, **kw) -> int:
    with pytest.raises(HTTPException) as exc:
        fn(*args, **kw)
    return exc.value.status_code


# --- 1) El Cypher de borrado ---
def test_unlink_cypher_ancla_por_tipo_como_el_veredicto() -> None:
    ip = unlink_cypher(GRAD, "ip", "ip")
    assert "MATCH (s:Host {id: e.src})-[r:MANTIENE_AUTORIZADO]->(d:Host {id: e.dst})" in ip
    usuario = unlink_cypher(GRAD, "usuario", "ip")
    assert "(s:Activo {id: e.src})" in usuario and "(d:Host {id: e.dst})" in usuario
    binario = unlink_cypher(CONFIRMED_REL, "ip", "proceso")
    assert "-[r:CONFIRMADO_MALICIOSO]->(d:Activo {id: e.dst})" in binario


def test_unlink_cypher_borra_la_arista_y_nada_mas() -> None:
    q = unlink_cypher(GRAD, "ip", "ip")
    assert "\nDELETE r\n" in q
    assert "DETACH" not in q, "un nodo puede tener actividad, backbone o una retención"
    assert "DELETE s" not in q and "DELETE d" not in q
    assert "MERGE" not in q and "CREATE" not in q


@pytest.mark.parametrize("rel", ["VALIDADO", "CONECTO", "VALIDADO]->() DETACH DELETE (n"])
def test_unlink_cypher_nunca_toca_el_backbone_sembrado(rel: str) -> None:
    with pytest.raises(ValueError, match="no revertible"):
        unlink_cypher(rel, "ip", "ip")


def test_solo_se_revierte_lo_que_escribe_un_veredicto() -> None:
    assert {GRAD, CONFIRMED_REL} == REVERTIBLE_RELS
    assert "VALIDADO" not in REVERTIBLE_RELS
    assert set(feedback._EDGE_COLUMNS.values()) == REVERTIBLE_RELS


# --- 2) El veredicto es todo o nada ---
@pytest.mark.parametrize("sentencia", [
    "INSERT INTO alert_resolutions", "UPDATE alerts SET status = 'resolved'",
    "INSERT INTO audit_log",
])
def test_si_postgres_falla_el_veredicto_no_toca_el_grafo(sentencia: str) -> None:
    """Una arista de backbone sin resolución no se podría revertir."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    pg.falla_en = sentencia
    with pytest.raises(ConnectionError):
        _veredicto(pg, grafo, 1, "false_positive", MTORRES)
    assert grafo.consultas == [] and grafo.aristas == set()
    assert pg.resolutions == [] and pg.alerts[1]["status"] == "open"


def test_si_neo4j_falla_el_veredicto_no_queda_registrado() -> None:
    pg, grafo = FakePg(), FakeGrafo(caido=True)
    pg.alerta(1, [(A, B)])
    with pytest.raises(RuntimeError):
        _veredicto(pg, grafo, 1, "false_positive", MTORRES)
    assert pg.resolutions == [] and pg.audit == [] and pg.alerts[1]["status"] == "open"


def test_el_grafo_se_toca_fuera_del_hilo_del_event_loop() -> None:
    """El driver es síncrono: en el hilo del loop, un Neo4j lento congela toda la API."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    _conservar(pg, grafo, A)
    _revertir(pg, grafo, 1, MTORRES)
    assert len(grafo.consultas) == 3, "conservar, graduar y desvincular"
    assert threading.get_ident() not in grafo.hilos


def _conservar(pg, grafo, asset_id: str) -> dict:
    cuerpo = feedback.FeedbackIn(
        verdict="false_positive", retain=[{"asset_id": asset_id, "reason": "servidor propio"}]
    )
    return asyncio.run(
        feedback.submit_feedback(1, cuerpo, conn=pg, neo4j=grafo, user=MTORRES)
    )


@pytest.mark.parametrize("activo", [A, B], ids=["objetivo", "evidencia"])
def test_se_conserva_un_activo_que_la_alerta_cita(activo: str) -> None:
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    assert _conservar(pg, grafo, activo)["retained_assets"][0]["asset_id"] == activo
    assert pg.conservados == [activo]


def test_conservar_un_activo_ajeno_a_la_alerta_es_422() -> None:
    """El `MERGE` de la retención crearía un nodo que no se poda nunca."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    assert _status_de(_conservar, pg, grafo, C) == 422
    assert pg.conservados == [] and pg.resolutions == [] and grafo.consultas == []


# --- Privacidad de las respuestas (ADR-25) ---
_USUARIO, _PC = "usuario::jperez", "host::WS-CONTA-014"


def _masker_analista() -> privacy.Masker:
    return privacy.Masker(
        niveles={"usuario": "seudonimo", "host_usuario": "seudonimo", "personal_soc": "oculto"},
        clave=b"k" * 32,
    )


@pytest.mark.parametrize("veredicto,campo", [
    ("false_positive", "graduated_edges"), ("true_positive", "confirmed_edges"),
])
def test_el_veredicto_y_su_reversion_responden_con_seudonimos(veredicto: str, campo: str) -> None:
    """La respuesta va enmascarada; el grafo, la resolución y la auditoría, con ids reales."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(_USUARIO, _PC)])
    cuerpo = feedback.FeedbackIn(
        verdict=veredicto, retain=[{"asset_id": _PC, "reason": "la usa jperez"}]
    )
    out = asyncio.run(feedback.submit_feedback(
        1, cuerpo, conn=pg, neo4j=grafo, user=MTORRES, masker=_masker_analista()))
    rev = asyncio.run(feedback.revert_feedback(
        1, feedback.RevertIn(reason=_MOTIVO), conn=pg, neo4j=grafo, user=MTORRES,
        masker=_masker_analista()))

    assert len(out[campo]) == len(out["retained_assets"]) == len(rev["removed_edges"]) == 1
    for respuesta in (out, rev):
        texto = json.dumps(respuesta)
        assert "jperez" not in texto and "WS-CONTA-014" not in texto
    par = out[campo][0]
    assert {pg.alias[par["src"]], pg.alias[par["dst"]]} == {_USUARIO, _PC}
    assert pg.resolutions[0][campo] == [{"src": _USUARIO, "dst": _PC}]
    assert pg.conservados == [_PC]
    assert pg.audit[0]["payload"]["retained_assets"][0]["asset_id"] == _PC


def test_las_aristas_que_la_reversion_conserva_tambien_van_enmascaradas() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    for aid in (1, 2):
        pg.alerta(aid, [(_USUARIO, _PC)])
        _veredicto(pg, grafo, aid, "false_positive", MTORRES)
    out = asyncio.run(feedback.revert_feedback(
        1, feedback.RevertIn(reason=_MOTIVO), conn=pg, neo4j=grafo, user=MTORRES,
        masker=_masker_analista()))
    assert len(out["kept_edges"]) == 1 and "jperez" not in json.dumps(out)


def test_el_422_por_falta_de_razon_no_cita_el_activo() -> None:
    """El id pudo llegar como seudónimo y resolverse al real."""
    cuerpo = feedback.FeedbackIn(
        verdict="false_positive", retain=[{"asset_id": _PC, "reason": " "}]
    )
    with pytest.raises(HTTPException) as exc:
        asyncio.run(feedback.submit_feedback(
            1, cuerpo, conn=FakePg(), neo4j=FakeGrafo(), user=MTORRES))
    assert exc.value.status_code == 422 and "WS-CONTA-014" not in exc.value.detail


# --- 3) El flujo, contra dobles con estado ---
def _escena_fp() -> tuple[FakePg, FakeGrafo]:
    """INC-1 sobre A→B resuelta FP por mtorres; INC-2 suprimida por ese FP."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    _veredicto(pg, grafo, 1, "false_positive", MTORRES)
    pg.alerta(
        2, [], nodes=[A], status="resolved", suppressed=True, prior=1,
        rule="feedback_fp_sin_novedad", proposed=True,
        reason="Cerrada por regla determinista de supresión (feedback_fp_sin_novedad): INC-1",
    )
    pg.resolucion(2, "false_positive", None, auto=True, reviewed=False)
    return pg, grafo


def test_fp_gradua_y_el_revert_borra_la_arista_y_reabre() -> None:
    pg, grafo = _escena_fp()
    assert (GRAD, A, B) in grafo.aristas and pg.alerts[1]["status"] == "resolved"

    out = _revertir(pg, grafo, 1, MTORRES)

    assert (GRAD, A, B) not in grafo.aristas
    assert out["removed_edges"] == [{"src": A, "dst": B, "rel": GRAD}]
    assert out["kept_edges"] == []
    assert out["reopened"] is True and out["alert_status"] == "open"
    assert pg.alerts[1]["status"] == "open"
    # la resolución NO se borra: queda revertida, con quién y por qué
    (res,) = pg.humanas(1)
    assert res["reverted_by"] == MTORRES.id and res["revert_reason"] == _MOTIVO


def test_el_revert_queda_auditado_con_pares_y_motivo() -> None:
    pg, grafo = _escena_fp()
    _revertir(pg, grafo, 1, MTORRES)

    (fila,) = [a for a in pg.audit if a["action"] == "feedback.reverted"]
    assert fila["actor"] == "mtorres" and fila["target"] == "1"
    p = fila["payload"]
    assert p["reason"] == _MOTIVO and p["verdict"] == "false_positive"
    assert p["removed_edges"] == [{"src": A, "dst": B, "rel": GRAD}]
    assert p["unsuppressed_alerts"] == [2]


def test_las_suprimidas_por_ese_fp_vuelven_a_la_bandeja() -> None:
    pg, grafo = _escena_fp()
    out = _revertir(pg, grafo, 1, MTORRES)

    a = pg.alerts[2]
    assert out["unsuppressed_alerts"] == [2]
    assert a["suppressed"] is False and a["status"] == "open"
    assert a["suppressed_reason"].startswith("revertido: Cerrada por regla determinista de supresión")
    # la regla dejó de aplicar: la pantalla no puede seguir diciendo «cerrada por regla»
    assert a["auto_close_rule"] is None and a["auto_resolution_proposed"] is False
    # y su cierre automático, que nacía de ese FP, deja de estar vigente
    (auto,) = [r for r in pg.resolutions if r["alert_id"] == 2]
    assert auto["reverted_at"] is not None and "INC-1" in auto["revert_reason"]


def test_una_suprimida_que_un_analista_ya_dictamino_no_se_toca() -> None:
    pg, grafo = _escena_fp()
    pg.resolucion(2, "false_positive", ADIAZ.id)  # el analista confirmó el cierre
    out = _revertir(pg, grafo, 1, MTORRES)

    assert out["unsuppressed_alerts"] == []
    assert pg.alerts[2]["suppressed"] is True


def test_la_ventana_siguiente_vuelve_a_alertar() -> None:
    """Tras el revert `novel_edges` sube, `validated_frac` baja y la política de feedback no
    suprime."""
    pytest.importorskip("torch")
    from services.inference.loader import FEATURE_IDX, build_window_graph

    pg, grafo = _escena_fp()
    fin = datetime(2026, 9, 30, 12, 0, tzinfo=UTC)
    actividad = [{"src": A, "dst": B, "proto": "TCP", "count": 3, "bytes": 100}]

    def ventana_y_alerta():
        wg = build_window_graph(grafo.backbone(), actividad, {}, fin - timedelta(minutes=5), fin, 60)
        i = wg.node_index[A]
        novel = [e for e in wg.edges if e["novel"] and A in (e["src"], e["dst"])]
        alerta = {"node_id": A, "severity": "high", "novel_edges": novel, "peers": [B]}
        prior = asyncio.run(fetch_prior_verdicts(pg, [A]))
        [a] = apply_feedback_policy([alerta], prior, set())
        return (
            float(wg.features[0, i, FEATURE_IDX["novel_edges"]]),
            float(wg.features[0, i, FEATURE_IDX["validated_frac"]]),
            a["suppressed"],
        )

    antes = ventana_y_alerta()
    assert antes == (0.0, 1.0, True), "con el FP vigente: validada y suprimida"

    _revertir(pg, grafo, 1, MTORRES)

    novel, validated, suprimida = ventana_y_alerta()
    assert novel > antes[0], "el par vuelve a ser novedoso"
    assert validated < antes[1], "y deja de estar validado"
    assert suprimida is False, "y la alerta vuelve a la bandeja"


def test_un_par_citado_por_otra_resolucion_no_se_borra() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    pg.alerta(3, [(A, B)])
    _veredicto(pg, grafo, 1, "false_positive", MTORRES)
    _veredicto(pg, grafo, 3, "false_positive", ADIAZ)

    out = _revertir(pg, grafo, 1, MTORRES)
    assert (GRAD, A, B) in grafo.aristas, "INC-3 sigue respaldando el par"
    assert out["removed_edges"] == []
    assert out["kept_edges"] == [{"src": A, "dst": B, "rel": GRAD}]
    assert not any("DELETE r" in q for q, _ in grafo.consultas), "ni siquiera se intenta"

    out = _revertir(pg, grafo, 3, ADIAZ)
    assert (GRAD, A, B) not in grafo.aristas, "ya no la cita nadie"
    assert out["removed_edges"] == [{"src": A, "dst": B, "rel": GRAD}]


def test_el_par_es_dirigido_como_la_arista() -> None:
    """Una resolución sobre B→A respalda otra arista: no protege a A→B."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    pg.alerta(3, [(B, A)])
    _veredicto(pg, grafo, 1, "false_positive", MTORRES)
    _veredicto(pg, grafo, 3, "false_positive", MTORRES)

    _revertir(pg, grafo, 1, MTORRES)
    assert (GRAD, A, B) not in grafo.aristas
    assert (GRAD, B, A) in grafo.aristas


def test_el_tp_guarda_sus_pares_y_el_revert_los_borra() -> None:
    """Los pares de un TP quedan en `confirmed_edges`; con ellos el revert sabe qué borrar."""
    pg, grafo = FakePg(), FakeGrafo()
    grafo.aristas.add(("VALIDADO", A, C))  # backbone sembrado sobre el mismo par
    pg.alerta(1, [(A, C)])
    _veredicto(pg, grafo, 1, "true_positive", MTORRES)

    (res,) = pg.humanas(1)
    assert res["confirmed_edges"] == [{"src": A, "dst": C}]
    assert res["graduated_edges"] == []
    assert (CONFIRMED_REL, A, C) in grafo.aristas

    out = _revertir(pg, grafo, 1, MTORRES)
    assert (CONFIRMED_REL, A, C) not in grafo.aristas
    assert ("VALIDADO", A, C) in grafo.aristas, "el backbone sembrado no se toca nunca"
    assert out["removed_edges"] == [{"src": A, "dst": C, "rel": CONFIRMED_REL}]
    assert out["unsuppressed_alerts"] == [], "un TP no suprime: no hay nada que devolver"


def test_el_fp_tambien_convive_con_validado_sin_tocarlo() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    grafo.aristas.add(("VALIDADO", A, B))
    pg.alerta(1, [(A, B)])
    _veredicto(pg, grafo, 1, "false_positive", MTORRES)
    _revertir(pg, grafo, 1, MTORRES)
    assert grafo.aristas == {("VALIDADO", A, B)}


# --- Quién y con qué motivo ---
@pytest.mark.parametrize("motivo", ["", "   ", "\n\t"])
def test_sin_motivo_responde_422_y_no_toca_nada(motivo: str) -> None:
    pg, grafo = _escena_fp()
    antes = (copy.deepcopy(pg.resolutions), set(grafo.aristas))
    assert _status_de(_revertir, pg, grafo, 1, MTORRES, reason=motivo) == 422
    assert (pg.resolutions, grafo.aristas) == antes


def test_el_motivo_es_un_campo_obligatorio() -> None:
    """Sin `reason` en el cuerpo, pydantic lo rechaza (FastAPI → 422)."""
    with pytest.raises(ValidationError):
        feedback.RevertIn.model_validate({})


def test_un_analista_no_revierte_la_resolucion_de_otro() -> None:
    pg, grafo = _escena_fp()
    antes = (copy.deepcopy(pg.alerts), copy.deepcopy(pg.resolutions), set(grafo.aristas))

    assert _status_de(_revertir, pg, grafo, 1, ADIAZ) == 403

    assert (pg.alerts, pg.resolutions, grafo.aristas) == antes, "el 403 no deja nada a medias"
    assert "feedback.reverted" not in pg.acciones()


@pytest.mark.parametrize("quien", [JEFE, ADMIN], ids=["lead", "admin"])
def test_lead_y_admin_revierten_la_de_otro(quien: CurrentUser) -> None:
    pg, grafo = _escena_fp()
    out = _revertir(pg, grafo, 1, quien)
    assert out["removed_edges"] and pg.humanas(1)[0]["reverted_by"] == quien.id


def test_sin_veredicto_vigente_responde_409() -> None:
    pg, grafo = _escena_fp()
    _revertir(pg, grafo, 1, MTORRES)
    assert _status_de(_revertir, pg, grafo, 1, MTORRES) == 409, "no se revierte dos veces"

    pg.alerta(5, [(A, C)])
    assert _status_de(_revertir, pg, grafo, 5, MTORRES) == 409, "nunca tuvo veredicto"


def test_alerta_inexistente_responde_404() -> None:
    assert _status_de(_revertir, FakePg(), FakeGrafo(), 99, MTORRES) == 404


def test_si_neo4j_falla_nada_queda_revertido() -> None:
    """Todo PostgreSQL va en una transacción: un 503 no deja la resolución revertida con la
    arista todavía en el grafo."""
    pg, grafo = _escena_fp()
    grafo.caido = True

    assert _status_de(_revertir, pg, grafo, 1, MTORRES) == 503

    (res,) = pg.humanas(1)
    assert res["reverted_at"] is None
    assert pg.alerts[1]["status"] == "resolved" and pg.alerts[2]["suppressed"] is True
    assert (GRAD, A, B) in grafo.aristas
    assert "feedback.reverted" not in pg.acciones()


# --- Cómo queda la alerta ---
def test_la_propuesta_de_la_regla_vuelve_a_quedar_pendiente() -> None:
    """Tras revertir la revisión del analista, la propuesta de la regla de severidad vuelve
    a esperar revisión."""
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)], rule="severidad_auto_resuelta", proposed=True)
    pg.resolucion(1, "inconclusive", None, auto=True, reviewed=False)
    _veredicto(pg, grafo, 1, "inconclusive", MTORRES)
    assert pg.alerts[1]["auto_resolution_proposed"] is False

    out = _revertir(pg, grafo, 1, MTORRES)

    assert out["alert_status"] == "open" and out["removed_edges"] == []
    assert pg.alerts[1]["auto_resolution_proposed"] is True
    (auto,) = [r for r in pg.resolutions if r["auto"]]
    assert auto["reviewed"] is False and auto["reverted_at"] is None


def test_una_cerrada_por_la_regla_vuelve_a_ese_estado() -> None:
    """Vuelve a cerrada por la regla, no a `open`: abierta y suprimida a la vez se contaría
    abierta sin estar en la bandeja."""
    pg, grafo = _escena_fp()
    _veredicto(pg, grafo, 2, "true_positive", ADIAZ)
    out = _revertir(pg, grafo, 2, ADIAZ)

    assert out["alert_status"] == "resolved"
    a = pg.alerts[2]
    assert a["suppressed"] is True and a["auto_resolution_proposed"] is True


def test_si_queda_otro_veredicto_vigente_la_alerta_sigue_resuelta() -> None:
    pg, grafo = FakePg(), FakeGrafo()
    pg.alerta(1, [(A, B)])
    _veredicto(pg, grafo, 1, "inconclusive", ADIAZ)
    _veredicto(pg, grafo, 1, "false_positive", MTORRES)

    out = _revertir(pg, grafo, 1, MTORRES)  # revierte la última: la de mtorres
    assert out["verdict"] == "false_positive"
    assert out["reopened"] is False and pg.alerts[1]["status"] == "resolved"
    assert (GRAD, A, B) not in grafo.aristas


# --- 3) Los lectores ignoran lo revertido ---
_AHORA = datetime(2026, 9, 30, 12, 0, tzinfo=UTC)

#: Fila con las columnas de `alerts._SELECT`, como la devuelve asyncpg.
_FILA_ALERTA = {
    "id": 7, "created_at": _AHORA, "window_start": _AHORA - timedelta(minutes=5),
    "window_end": _AHORA, "score": 0.93, "severity": "high", "status": "open",
    "title": "Actividad anómala", "description": "", "environment": "corp",
    "mitre": "[]", "target_nodes": "[]", "target_edges": "[]",
    "assigned_to": None, "auto_resolution_proposed": False, "auto_close_rule": None,
    "suppressed": False, "suppressed_reason": None, "severity_reason": None,
    "prior_alert_id": None, "occurrences": 1, "last_seen_at": _AHORA,
    "analyst_name": None, "analyst_initials": None, "team": None,
    # SLA y escalación: sin escalar
    "sla_deadline": None, "sla_breached": False, "escalated_at": None,
    "escalated_by": None, "escalated_to": None, "escalation_reason": None,
    "escalated_by_name": None, "escalated_by_initials": None,
    "escalated_to_name": None, "escalated_to_initials": None,
    # fusión: ni absorbida ni principal
    "merged_into_id": None, "merged_at": None, "merged_count": 0,
}


class _Captura:
    """Conexión que registra el SQL y devuelve vacío."""

    def __init__(self) -> None:
        self.sql: list[str] = []

    async def fetchrow(self, sql: str, *args):
        self.sql.append(_norm(sql))
        return _FILA_ALERTA if "FROM alerts a" in sql else None

    async def fetch(self, sql: str, *args):
        self.sql.append(_norm(sql))
        return []

    async def fetchval(self, sql: str, *args):
        self.sql.append(_norm(sql))
        return 0


def test_el_detalle_muestra_la_ultima_resolucion_vigente() -> None:
    from services.soc_api.routers import alerts as alerts_router

    pg = _Captura()
    asyncio.run(alerts_router.get_alert(7, conn=pg, _u=None))
    (res,) = [s for s in pg.sql if "FROM alert_resolutions" in s]
    assert "reverted_at IS NULL" in res and "confirmed_edges" in res


def test_los_kpis_del_bucle_no_cuentan_lo_revertido() -> None:
    from services.soc_api.routers import dashboard

    pg = _Captura()
    asyncio.run(dashboard.summary(conn=pg, _u=None))
    kpis = [s for s in pg.sql if "jsonb_array_length" in s]
    assert len(kpis) == 2
    assert all("reverted_at IS NULL" in s and "FROM alert_resolutions" in s for s in kpis)
    assert not any("FROM audit_log" in s for s in kpis), "audit_log no se puede marcar revertido"


def test_la_ficha_del_nodo_ignora_lo_revertido() -> None:
    import inspect

    from services.soc_api.routers import graph as graph_router

    fuente = inspect.getsource(graph_router.node_context)
    lateral = fuente.split("LEFT JOIN LATERAL", 1)[1].split(") r ON TRUE", 1)[0]
    assert "ar.reverted_at IS NULL" in lateral


def test_la_migracion_declara_lo_que_el_codigo_lee() -> None:
    sql = (_RAIZ / "db/postgres/migrations/0012_feedback_revert.sql").read_text(encoding="utf-8")
    for columna in ("reverted_at", "reverted_by", "revert_reason", "confirmed_edges"):
        assert re.search(rf"ADD COLUMN IF NOT EXISTS {columna}\b", sql), columna
    assert "alert_resolutions_revert_con_razon" in sql
    assert "REFERENCES users(id)" in sql


# --- 4) Integración: PostgreSQL y Neo4j reales ---
def _neo4j_o_skip():
    """Prueba el URI configurado y, si no responde, el loopback."""
    from neo4j import GraphDatabase
    from services.common.config import settings

    for uri in (settings.neo4j_uri, "bolt://127.0.0.1:7687"):
        try:
            driver = GraphDatabase.driver(uri, auth=(settings.neo4j_user, settings.neo4j_password))
            with driver.session() as s:
                s.run("RETURN 1").consume()
            return driver
        except Exception:  # noqa: BLE001, S110
            continue
    pytest.skip("Neo4j no alcanzable (ni por el URI configurado ni por loopback)")


@pytest.mark.integration
def test_revert_contra_postgres_y_neo4j_reales() -> None:
    pytest.importorskip("torch")
    driver = _neo4j_o_skip()
    prefijo = f"t28-{uuid.uuid4().hex[:8]}"
    try:
        asyncio.run(_flujo_real(driver, prefijo))
    finally:
        with driver.session() as s:
            s.run("MATCH (n) WHERE n.id STARTS WITH $p DETACH DELETE n", p=prefijo).consume()
        driver.close()


async def _flujo_real(driver, prefijo: str) -> None:
    from services.common.clients import connect_postgres
    from services.inference.loader import (
        FEATURE_IDX,
        build_window_graph,
        fetch_backbone,
        fetch_confirmed,
    )
    from services.soc_api.rbac import load_user
    from services.soc_api.routers import alerts as alerts_router

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    n = {k: f"{prefijo}-10.0.0.{i}" for i, k in enumerate("ABCDEFG", start=1)}
    tx = conn.transaction()
    await tx.start()
    try:
        mtorres = await load_user(conn, "mtorres")
        adiaz = await load_user(conn, "adiaz")
        jefe = await load_user(conn, "jefe")

        async def alerta(pares, **kw) -> int:
            return await conn.fetchval(
                """
                INSERT INTO alerts (window_start, window_end, score, severity, status, title,
                    target_nodes, target_edges, suppressed, suppressed_reason, prior_alert_id,
                    auto_close_rule, auto_resolution_proposed, dedup_key)
                VALUES (now() - interval '5 minutes', now(), 0.9, 'high', $1, 'T-28',
                        $2::jsonb, $3::jsonb, $4, $5, $6, $7, $8, $9)
                RETURNING id
                """,
                kw.get("status", "open"),
                json.dumps([pares[0][0]] if pares else [n["A"]]),
                json.dumps([{"src": s, "dst": d} for s, d in pares]),
                kw.get("suppressed", False),
                kw.get("reason"),
                kw.get("prior"),
                kw.get("rule"),
                kw.get("proposed", False),
                pares[0][0] if pares else n["A"],
            )

        async def veredicto(aid, verdict, user):
            return await feedback.submit_feedback(
                aid, feedback.FeedbackIn(verdict=verdict), conn=conn, neo4j=driver, user=user
            )

        async def revertir(aid, user, reason=_MOTIVO):
            return await feedback.revert_feedback(
                aid, feedback.RevertIn(reason=reason), conn=conn, neo4j=driver, user=user
            )

        async def status_de(coro) -> int:
            with pytest.raises(HTTPException) as exc:
                await coro
            return exc.value.status_code

        def aristas_entre(a, b) -> dict[str, int]:
            with driver.session() as s:
                return {
                    r["t"]: r["c"]
                    for r in s.run(
                        "MATCH (x {id: $a})-[r]-(y {id: $b}) RETURN type(r) AS t, count(r) AS c",
                        a=a, b=b,
                    )
                }

        fin = datetime.now(UTC)

        def rasgos(par) -> tuple[float, float]:
            wg = build_window_graph(
                fetch_backbone(driver, list(par)),
                [{"src": par[0], "dst": par[1], "proto": "TCP", "count": 3, "bytes": 1}],
                {}, fin - timedelta(minutes=5), fin, 60,
            )
            i = wg.node_index[par[0]]
            return (
                float(wg.features[0, i, FEATURE_IDX["novel_edges"]]),
                float(wg.features[0, i, FEATURE_IDX["validated_frac"]]),
            )

        # backbone sembrado que no se puede tocar: A–B (otro par del mismo activo) y B–C (el
        # mismo par que después se gradúa)
        with driver.session() as s:
            s.run(
                backbone_cypher("VALIDADO", "ip", "ip", on_create="r.source = 'seed'"),
                edges=[{"src": n["A"], "dst": n["B"]}, {"src": n["B"], "dst": n["C"]}],
            ).consume()

        # --- FP → graduada → revert → ausente, y la ventana vuelve a alertar ---
        a1 = await alerta([(n["A"], n["C"])])
        await veredicto(a1, "false_positive", mtorres)
        assert _undirected(n["A"], n["C"]) in fetch_backbone(driver, [n["A"], n["C"]])
        assert rasgos((n["A"], n["C"])) == (0.0, 1.0)
        assert (await fetch_prior_verdicts(conn, [n["A"]]))[n["A"]] == {"false_positive": a1}

        s1 = await alerta(
            [], status="resolved", suppressed=True, prior=a1,
            rule="feedback_fp_sin_novedad", proposed=True, reason="Cerrada por regla",
        )
        await conn.execute(
            "INSERT INTO alert_resolutions (alert_id, analyst_id, verdict, notes, auto, reviewed) "
            "VALUES ($1, NULL, 'false_positive', 'regla', TRUE, FALSE)",
            s1,
        )

        assert await status_de(revertir(a1, adiaz)) == 403
        assert await status_de(revertir(a1, mtorres, "   ")) == 422

        out = await revertir(a1, mtorres)
        assert out["removed_edges"] == [{"src": n["A"], "dst": n["C"], "rel": GRAD}]
        assert out["reopened"] is True and out["alert_status"] == "open"
        assert out["unsuppressed_alerts"] == [s1]
        assert _undirected(n["A"], n["C"]) not in fetch_backbone(driver, [n["A"], n["C"]])
        assert _undirected(n["A"], n["B"]) in fetch_backbone(driver, [n["A"], n["B"]])
        novel, validated = rasgos((n["A"], n["C"]))
        assert novel > 0.0 and validated == 0.0, "la ventana siguiente vuelve a alertar"
        assert n["A"] not in await fetch_prior_verdicts(conn, [n["A"]])

        fila = await conn.fetchrow(
            "SELECT reverted_at, reverted_by, revert_reason FROM alert_resolutions "
            "WHERE alert_id = $1 AND NOT auto",
            a1,
        )
        assert fila["reverted_at"] is not None and fila["reverted_by"] == mtorres.id
        assert fila["revert_reason"] == _MOTIVO
        sup = await conn.fetchrow(
            "SELECT status, suppressed, suppressed_reason, auto_close_rule FROM alerts "
            "WHERE id = $1",
            s1,
        )
        assert (sup["status"], sup["suppressed"], sup["auto_close_rule"]) == ("open", False, None)
        assert sup["suppressed_reason"] == "revertido: Cerrada por regla"
        auditoria = await conn.fetchval(
            "SELECT payload FROM audit_log WHERE action = 'feedback.reverted' AND target = $1",
            str(a1),
        )
        assert json.loads(auditoria)["reason"] == _MOTIVO
        detalle = await alerts_router.get_alert(a1, conn=conn, _u=None)
        assert detalle["resolution"] is None, "la única resolución está revertida"

        assert await status_de(revertir(a1, mtorres)) == 409

        # --- un par citado por dos resoluciones no se toca al revertir una ---
        a2 = await alerta([(n["D"], n["E"])])
        a3 = await alerta([(n["D"], n["E"])])
        await veredicto(a2, "false_positive", mtorres)
        await veredicto(a3, "false_positive", mtorres)
        out = await revertir(a2, mtorres)
        assert out["removed_edges"] == [] and len(out["kept_edges"]) == 1
        assert aristas_entre(n["D"], n["E"]) == {GRAD: 1}
        out = await revertir(a3, jefe)  # un lead revierte la de otro
        assert len(out["removed_edges"]) == 1
        assert aristas_entre(n["D"], n["E"]) == {}

        # --- TP: los pares quedan en la resolución y el revert los borra ---
        a4 = await alerta([(n["F"], n["G"])])
        await veredicto(a4, "true_positive", mtorres)
        guardado = await conn.fetchval(
            "SELECT confirmed_edges FROM alert_resolutions WHERE alert_id = $1", a4
        )
        assert json.loads(guardado) == [{"src": n["F"], "dst": n["G"]}]
        assert _undirected(n["F"], n["G"]) in fetch_confirmed(driver, [n["F"], n["G"]])
        await revertir(a4, mtorres)
        assert fetch_confirmed(driver, [n["F"], n["G"]]) == set()

        # --- FP sobre un par ya sembrado: el revert borra sólo lo graduado ---
        a5 = await alerta([(n["B"], n["C"])])
        await veredicto(a5, "false_positive", mtorres)
        assert aristas_entre(n["B"], n["C"]) == {"VALIDADO": 1, GRAD: 1}
        await revertir(a5, mtorres)
        assert aristas_entre(n["B"], n["C"]) == {"VALIDADO": 1}
    finally:
        await tx.rollback()
        await conn.close()
