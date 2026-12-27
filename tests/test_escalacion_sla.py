"""Escalación al líder, plazos de atención (SLA) vencidos y notificaciones.

El doble de PostgreSQL despacha por las mismas constantes SQL de
`services.common.escalacion` y `services.maintenance.sla`: una consulta nueva sin su doble
rompe acá. El test `integration` corre el SQL real.
"""

from __future__ import annotations

import asyncio
import copy
import json
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from services.common import escalacion
from services.common.auditoria import SQL_REGISTRO
from services.common.escalacion import (
    MAX_MOTIVO,
    SEVERIDADES,
    SLA_POR_DEFECTO,
    NoEscalable,
    escalar,
)
from services.maintenance import sla
from services.soc_api.privacy import Masker

RAIZ = Path(__file__).resolve().parents[1]
MIGRACION = (RAIZ / "db/postgres/migrations/0024_escalacion_sla.sql").read_text(encoding="utf-8")
AHORA = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


def run(coro):
    return asyncio.run(coro)


# --- Doble de PostgreSQL ---
@dataclass
class Usuario:
    id: int
    username: str
    team_id: int | None = None
    lead: bool = False
    is_active: bool = True
    party_id: int | None = None
    vencida: bool = False
    full_name: str | None = None
    initials: str | None = None


@dataclass
class FakePg:
    usuarios: list[Usuario] = field(default_factory=list)
    alertas: list[dict] = field(default_factory=list)
    resoluciones: list[dict] = field(default_factory=list)
    avisos: list[dict] = field(default_factory=list)
    auditoria: list[dict] = field(default_factory=list)
    auto_escalate: bool = True
    terminales: frozenset[str] = frozenset({"resolved"})

    # --- helpers de test ------------------------------------------------
    def alerta(self, alert_id: int) -> dict:
        return next(a for a in self.alertas if a["id"] == alert_id)

    def nueva(self, **over) -> dict:
        a = {
            "id": len(self.alertas) + 1, "status": "open", "severity": "high",
            "assigned_to": None, "escalated_at": None, "escalated_by": None,
            "escalated_to": None, "escalation_reason": None,
            "sla_deadline": AHORA - timedelta(minutes=1), "sla_breached": False,
        }
        a.update(over)
        self.alertas.append(a)
        return a

    def acciones(self) -> list[str]:
        return [x["action"] for x in self.auditoria]

    def _usuario(self, uid: int | None) -> Usuario | None:
        return next((u for u in self.usuarios if u.id == uid), None)

    def _lideres_validos(self) -> list[Usuario]:
        return [
            u for u in self.usuarios
            if u.lead and u.is_active and u.party_id is None and not u.vencida
        ]

    def _sin_respuesta(self, a: dict) -> bool:
        humana = any(r["alert_id"] == a["id"] and not r["auto"] for r in self.resoluciones)
        return (
            a["status"] == "open" and a["assigned_to"] is None
            and a["escalated_at"] is None and not humana
        )

    def _vencida(self, a: dict) -> bool:
        return (
            a["sla_deadline"] is not None and not a["sla_breached"]
            and a["sla_deadline"] <= AHORA and self._sin_respuesta(a)
        )

    # --- superficie de asyncpg -----------------------------------------
    def transaction(self):
        pg = self

        class _Tx:
            async def __aenter__(self):
                self.foto = copy.deepcopy((pg.alertas, pg.avisos, pg.auditoria))
                return self

            async def __aexit__(self, exc_type, exc, tb):
                if exc_type is not None:
                    pg.alertas, pg.avisos, pg.auditoria = self.foto
                return False

        return _Tx()

    async def fetchrow(self, sql: str, *args):
        if sql == escalacion._ALERTA_SQL:
            alert_id, actor_id = args
            a = next((x for x in self.alertas if x["id"] == alert_id), None)
            if a is None:
                return None
            asignado, actor = self._usuario(a["assigned_to"]), self._usuario(actor_id)
            equipo = (asignado.team_id if asignado else None) or (actor.team_id if actor else None)
            return {
                "id": a["id"], "status": a["status"], "assigned_to": a["assigned_to"],
                "escalated_at": a["escalated_at"], "terminal": a["status"] in self.terminales,
                "team_id": equipo,
            }
        if sql == sla._MARCAR_SQL:
            a = self.alerta(args[0])
            if not self._vencida(a):
                return None
            a["sla_breached"] = True
            return {"severity": a["severity"], "sla_deadline": a["sla_deadline"]}
        raise AssertionError(f"fetchrow inesperado: {sql[:80]}")

    async def fetchval(self, sql: str, *args):
        if sql == escalacion._ELEGIR_LIDER_SQL:
            equipo, actor_id = args
            candidatos = [u for u in self._lideres_validos() if u.id != actor_id]
            if not candidatos:
                return None

            def abiertas(u: Usuario) -> int:
                return sum(
                    1 for a in self.alertas
                    if a["escalated_to"] == u.id and a["status"] not in self.terminales
                )

            candidatos.sort(
                key=lambda u: (not (equipo is not None and u.team_id == equipo), abiertas(u), u.id)
            )
            return candidatos[0].id
        if sql == escalacion._ESCALAR_SQL:
            alert_id, por, a_quien, motivo, asignado = args
            a = self.alerta(alert_id)
            if a["escalated_at"] is not None:
                return None
            a.update(escalated_at=AHORA, escalated_by=por, escalated_to=a_quien,
                     escalation_reason=motivo, assigned_to=asignado)
            return alert_id
        if "SELECT sla_auto_escalate FROM soc_settings" in sql:
            return self.auto_escalate
        if "SELECT 1 FROM alerts a WHERE a.id = $1 AND" in sql:  # alcance: fuera
            return None
        raise AssertionError(f"fetchval inesperado: {sql[:80]}")

    async def fetch(self, sql: str, *args):
        if sql == escalacion._LIDERES_SQL:
            return [{"id": u.id} for u in sorted(self._lideres_validos(), key=lambda u: u.id)]
        if sql == sla._VENCIDAS_SQL:
            vencidas = sorted((a for a in self.alertas if self._vencida(a)),
                              key=lambda a: a["sla_deadline"])
            return [{"id": a["id"]} for a in vencidas[: args[0]]]
        raise AssertionError(f"fetch inesperado: {sql[:80]}")

    async def execute(self, sql: str, *args):
        if sql == escalacion._AVISO_SQL:
            uid, tipo, alert_id, actor_id = args
            self.avisos.append(
                {"user_id": uid, "kind": tipo, "alert_id": alert_id, "actor_id": actor_id}
            )
        elif sql == SQL_REGISTRO:
            self.auditoria.append(
                {"actor": args[0], "action": args[1], "target": args[2],
                 "payload": json.loads(args[3])}
            )
        else:
            raise AssertionError(f"execute inesperado: {sql[:80]}")
        return "OK"


ALPHA, BRAVO, CHARLIE = 1, 2, 3


def soc() -> FakePg:
    """Dos analistas (Alpha y Bravo) y tres líderes (Alpha, Bravo, Charlie)."""
    return FakePg(usuarios=[
        Usuario(10, "mtorres", team_id=ALPHA),
        Usuario(11, "rvega", team_id=BRAVO),
        Usuario(20, "jefe_alpha", team_id=ALPHA, lead=True),
        Usuario(21, "jefe_bravo", team_id=BRAVO, lead=True),
        Usuario(22, "jefe_charlie", team_id=CHARLIE, lead=True),
    ])


def escalar_como(pg: FakePg, alert_id: int, uid: int, motivo: str | None = None):
    u = pg._usuario(uid)
    return run(escalar(pg, alert_id, actor=u.username, actor_id=uid, motivo=motivo))


# --- 1 · Escalación con un clic y aviso al líder ---
def test_el_analista_sigue_a_cargo_y_el_lider_de_su_equipo_queda_corresponsable():
    pg = soc()
    a = pg.nueva(assigned_to=10)  # mtorres, Alpha

    hecha = escalar_como(pg, a["id"], 10, "necesito una segunda opinión")

    assert hecha.escalated_to == 20, "el líder del equipo del asignado"
    assert pg.alerta(a["id"])["assigned_to"] == 10, "P3-C: no se reasigna"
    assert pg.alerta(a["id"])["escalated_by"] == 10
    assert pg.alerta(a["id"])["escalation_reason"] == "necesito una segunda opinión"
    assert pg.avisos == [
        {"user_id": 20, "kind": "escalation", "alert_id": a["id"], "actor_id": 10}
    ]
    [registro] = pg.auditoria
    assert (registro["actor"], registro["action"], registro["target"]) == (
        "mtorres", "alert.escalated", str(a["id"])
    )
    assert registro["payload"]["escalated_to"] == 20
    assert registro["payload"]["automatica"] is False


def test_el_equipo_lo_define_el_asignado_no_quien_escala():
    pg = soc()
    a = pg.nueva(assigned_to=11)  # rvega, Bravo

    assert escalar_como(pg, a["id"], 10).escalated_to == 21  # escala alguien de Alpha


def test_sin_lider_en_el_equipo_va_al_de_menos_escalaciones_abiertas():
    pg = soc()
    pg.usuarios = [u for u in pg.usuarios if u.id != 20]  # Alpha sin líder
    pg.nueva(escalated_at=AHORA, escalated_to=21)  # Bravo ya tiene una abierta
    a = pg.nueva(assigned_to=10)

    assert escalar_como(pg, a["id"], 10).escalated_to == 22


def test_las_escalaciones_cerradas_no_cuentan_como_carga():
    pg = soc()
    pg.usuarios = [u for u in pg.usuarios if u.id != 20]
    pg.nueva(escalated_at=AHORA, escalated_to=21, status="resolved")
    pg.nueva(escalated_at=AHORA, escalated_to=22)
    a = pg.nueva(assigned_to=10)

    assert escalar_como(pg, a["id"], 10).escalated_to == 21


def test_sin_asignado_queda_asignada_a_quien_escala():
    pg = soc()
    a = pg.nueva()

    hecha = escalar_como(pg, a["id"], 11)

    assert hecha.autoasignada is True
    assert pg.alerta(a["id"])["assigned_to"] == 11
    assert hecha.escalated_to == 21, "sin asignado, el equipo es el de quien escala"


def test_un_lider_nunca_se_escala_a_si_mismo():
    pg = soc()
    a = pg.nueva(assigned_to=20)

    assert escalar_como(pg, a["id"], 20).escalated_to != 20


@pytest.mark.parametrize(
    "cambio",
    [{"is_active": False}, {"party_id": 5}, {"vencida": True}],
    ids=["inactivo", "tercero", "cuenta_vencida"],
)
def test_solo_personal_interno_activo_es_corresponsable(cambio):
    pg = soc()
    for u in pg.usuarios:
        if u.lead and u.id != 22:
            for k, v in cambio.items():
                setattr(u, k, v)
    a = pg.nueva(assigned_to=10)

    assert escalar_como(pg, a["id"], 10).escalated_to == 22


def test_sin_ningun_lider_disponible_no_escala_y_no_toca_nada():
    pg = FakePg(usuarios=[Usuario(10, "mtorres", team_id=ALPHA)])
    a = pg.nueva()

    with pytest.raises(NoEscalable) as exc:
        escalar_como(pg, a["id"], 10)
    assert exc.value.codigo == "sin_lider"
    assert pg.alerta(a["id"])["assigned_to"] is None and pg.avisos == []


def test_una_alerta_se_escala_una_sola_vez():
    pg = soc()
    a = pg.nueva(assigned_to=10)
    escalar_como(pg, a["id"], 10)

    with pytest.raises(NoEscalable) as exc:
        escalar_como(pg, a["id"], 11)
    assert exc.value.codigo == "ya_escalada"
    assert len(pg.avisos) == 1


def test_una_cerrada_no_se_escala():
    pg = soc()
    a = pg.nueva(status="resolved")

    with pytest.raises(NoEscalable) as exc:
        escalar_como(pg, a["id"], 10)
    assert exc.value.codigo == "cerrada"


def test_una_inexistente_no_se_escala():
    with pytest.raises(NoEscalable) as exc:
        escalar_como(soc(), 999, 10)
    assert exc.value.codigo == "no_encontrada"


def test_el_motivo_se_recorta_y_el_vacio_no_se_guarda():
    pg = soc()
    a, b = pg.nueva(assigned_to=10), pg.nueva(assigned_to=10)

    escalar_como(pg, a["id"], 10, "x" * (MAX_MOTIVO + 50))
    escalar_como(pg, b["id"], 10, "   ")

    assert len(pg.alerta(a["id"])["escalation_reason"]) == MAX_MOTIVO
    assert pg.alerta(b["id"])["escalation_reason"] is None


# --- 2 · SLA vencido sin respuesta ---
def test_vencida_sin_respuesta_se_marca_escala_y_avisa_a_todos_los_lideres():
    pg = soc()
    a = pg.nueva(severity="critical")

    resumen = run(sla.revisar(pg))

    assert resumen["vencidas"] == [a["id"]] and resumen["escaladas"] == [a["id"]]
    fila = pg.alerta(a["id"])
    assert fila["sla_breached"] is True
    assert fila["escalated_by"] is None, "automática: no la escaló una persona"
    assert fila["assigned_to"] is None, "la pasada no autoasigna a nadie"
    assert fila["escalated_to"] in (20, 21, 22)
    assert sorted(x["user_id"] for x in pg.avisos) == [20, 21, 22], "uno por líder, sin repetir"
    assert {x["kind"] for x in pg.avisos} == {"sla_breach"}
    assert pg.acciones() == ["alert.escalated", "alert.sla_breached"]
    assert {x["actor"] for x in pg.auditoria} == {"sla"}
    assert "critical" in fila["escalation_reason"]


def test_con_la_escalacion_automatica_apagada_solo_marca_y_avisa():
    pg = soc()
    pg.auto_escalate = False
    a = pg.nueva()

    resumen = run(sla.revisar(pg))

    assert resumen["vencidas"] == [a["id"]] and resumen["escaladas"] == []
    assert pg.alerta(a["id"])["sla_breached"] is True
    assert pg.alerta(a["id"])["escalated_at"] is None
    assert sorted(x["user_id"] for x in pg.avisos) == [20, 21, 22]
    assert pg.acciones() == ["alert.sla_breached"]


@pytest.mark.parametrize(
    "respuesta",
    [
        {"assigned_to": 10},
        {"status": "investigating"},
        {"escalated_at": AHORA, "escalated_to": 20},
        {"sla_deadline": AHORA + timedelta(minutes=5)},
        {"sla_deadline": None},
    ],
    ids=["asignada", "cambio_de_estado", "escalada", "en_plazo", "sin_sla"],
)
def test_una_alerta_atendida_o_en_plazo_no_vence(respuesta):
    pg = soc()
    a = pg.nueva(**respuesta)

    assert run(sla.revisar(pg))["vencidas"] == []
    assert pg.alerta(a["id"])["sla_breached"] is False and pg.avisos == []


def test_un_veredicto_humano_detiene_el_reloj():
    pg = soc()
    a = pg.nueva()
    pg.resoluciones.append({"alert_id": a["id"], "auto": False})

    assert run(sla.revisar(pg))["vencidas"] == []


def test_una_propuesta_automatica_no_cuenta_como_respuesta():
    """La regla de severidad deja una fila `auto`: no la atendió nadie."""
    pg = soc()
    a = pg.nueva(severity="low")
    pg.resoluciones.append({"alert_id": a["id"], "auto": True})

    assert run(sla.revisar(pg))["vencidas"] == [a["id"]]


def test_sin_lider_disponible_el_vencimiento_queda_marcado():
    pg = FakePg(usuarios=[Usuario(10, "mtorres", team_id=ALPHA)])
    a = pg.nueva()

    resumen = run(sla.revisar(pg))

    assert resumen["sin_lider"] == [a["id"]]
    assert pg.alerta(a["id"])["sla_breached"] is True
    [registro] = pg.auditoria
    assert registro["action"] == "alert.sla_breached"
    assert registro["payload"]["no_escalada"] == "sin_lider"


def test_una_vencida_no_se_procesa_dos_veces():
    pg = soc()
    pg.nueva()
    run(sla.revisar(pg))
    avisos = len(pg.avisos)

    assert run(sla.revisar(pg))["vencidas"] == []
    assert len(pg.avisos) == avisos


def test_el_intervalo_tiene_piso(monkeypatch):
    monkeypatch.setattr(sla.settings, "sla_check_interval_sec", 1)
    assert sla.intervalo_sec() == sla.MIN_INTERVALO_SEC
    monkeypatch.setattr(sla.settings, "sla_check_interval_sec", 60)
    assert sla.intervalo_sec() == 60


def test_la_atendida_entre_la_lectura_y_la_marca_no_vence():
    """El `UPDATE` vuelve a mirar «sin respuesta»: gana el analista que la toma entre la
    lectura y la marca, y la pasada sigue con la próxima."""
    pg = soc()
    a, b = pg.nueva(), pg.nueva()
    leer = pg.fetch

    async def _y_alguien_toma_la_primera(sql: str, *args):
        filas = await leer(sql, *args)
        if sql == sla._VENCIDAS_SQL:
            pg.alerta(a["id"])["assigned_to"] = 10
        return filas

    pg.fetch = _y_alguien_toma_la_primera

    assert run(sla.revisar(pg))["vencidas"] == [b["id"]]
    assert pg.alerta(a["id"])["sla_breached"] is False
    assert "alert.sla_breached" in pg.acciones()


def test_la_pasada_suelta_abre_y_cierra_su_conexion(monkeypatch):
    from services.common import clients

    pg = soc()
    pg.nueva()
    cerradas: list[bool] = []

    async def _close():
        cerradas.append(True)

    async def _conectar():
        return pg

    pg.close = _close
    monkeypatch.setattr(clients, "connect_postgres", _conectar)

    assert run(sla.run_once())["vencidas"] == [1]
    assert cerradas == [True]


class _Corte(Exception):
    """Saca a `sla.bucle` del `while True` después de las esperas que se quieren ver."""


def test_el_bucle_de_sla_no_muere_por_una_pasada_que_falla(monkeypatch, tmp_path):
    pasadas: list[str] = []
    esperas: list[float] = []

    async def _run_once():
        pasadas.append("x")
        if len(pasadas) == 1:
            raise RuntimeError("postgres caído")
        return {}

    async def _dormir(segundos: float, latido):
        esperas.append(segundos)
        if len(esperas) == 2:
            raise _Corte

    monkeypatch.setattr(sla, "run_once", _run_once)
    monkeypatch.setattr(sla, "dormir", _dormir)
    monkeypatch.setattr(sla.settings, "latido_archivo", str(tmp_path / "latido"))

    with pytest.raises(_Corte):
        run(sla.bucle())
    assert len(pasadas) == 2, "después de la que falló vino otra"
    assert esperas == [sla.intervalo_sec()] * 2


def test_la_cli_once_imprime_el_resumen(monkeypatch, capsys):
    import sys

    async def _run_once():
        return {"auto_escalate": True, "vencidas": [3], "escaladas": [3], "sin_lider": []}

    monkeypatch.setattr(sla, "run_once", _run_once)
    monkeypatch.setattr(sys, "argv", ["sla", "--once"])

    sla.main()

    assert json.loads(capsys.readouterr().out)["vencidas"] == [3]


# --- 3 · La API: escalar, avisos y plazos ---
@dataclass
class _Yo:
    id: int
    username: str
    restringido: bool = False


def test_el_endpoint_traduce_los_errores_a_409():
    from services.soc_api.routers import alerts

    pg = soc()
    a = pg.nueva(assigned_to=10)
    out = run(alerts.escalate(a["id"], None, conn=pg, user=_Yo(10, "mtorres")))
    assert out["escalated_to"] == 20 and out["autoasignada"] is False

    with pytest.raises(HTTPException) as exc:
        run(alerts.escalate(a["id"], None, conn=pg, user=_Yo(10, "mtorres")))
    assert exc.value.status_code == 409


def test_fuera_de_alcance_responde_404_sin_escalar():
    from services.soc_api.routers import alerts

    pg = soc()
    a = pg.nueva(assigned_to=10)
    with pytest.raises(HTTPException) as exc:
        run(alerts.escalate(a["id"], None, conn=pg, user=_Yo(10, "mtorres", restringido=True)))
    assert exc.value.status_code == 404
    assert pg.alerta(a["id"])["escalated_at"] is None


def test_el_motivo_tiene_tope_en_la_api():
    from services.soc_api.routers.alerts import EscalateIn

    with pytest.raises(ValidationError):
        EscalateIn(reason="x" * (MAX_MOTIVO + 1))


def test_un_tercero_no_puede_escalar():
    """Escalar pide `alerts:write`, que el ADR-27 le recorta a un tercero."""
    from services.soc_api.rbac import PERMISOS_DE_TERCERO

    assert "alerts:write" not in PERMISOS_DE_TERCERO


class _PgAvisos:
    def __init__(self, filas: list[dict]) -> None:
        self.filas = filas
        self.ejecutados: list[tuple] = []

    async def fetch(self, sql: str, *args):
        assert "FROM notifications n" in sql and args[0] == 6
        return self.filas

    async def fetchval(self, sql: str, *args):
        if "FROM notifications WHERE id = $1 AND user_id = $2" in sql:
            return 1 if args == (1, 6) else None
        if "WITH m AS" in sql:
            return 3
        return len([f for f in self.filas if f["read_at"] is None])

    async def execute(self, sql: str, *args):
        self.ejecutados.append((sql, args))
        return "OK"


def _fila_aviso(**over) -> dict:
    fila = {
        "id": 1, "kind": "escalation", "alert_id": 7, "created_at": AHORA, "read_at": None,
        "actor_id": 4, "title": "Autenticación nunca vista — usuario::jperez ↔ host::WS-017",
        "severity": "high", "status": "open", "target_nodes": '["usuario::jperez"]',
        "target_edges": '[{"src": "usuario::jperez", "dst": "host::WS-017"}]',
        "actor_name": "Ana Gómez", "actor_initials": "AG",
    }
    fila.update(over)
    return fila


def test_la_campana_arma_el_texto_al_leer_y_con_el_nivel_del_rol():
    from services.soc_api.routers import notifications

    enmascarado = Masker(
        niveles={"usuario": "seudonimo", "host_usuario": "seudonimo", "personal_soc": "oculto"},
        clave=b"clave-de-prueba",
    )
    pg = _PgAvisos([_fila_aviso(), _fila_aviso(id=2, kind="sla_breach", actor_id=None,
                                                actor_name=None, actor_initials=None)])

    out = run(notifications.list_notifications(
        include_read=True, limit=20, conn=pg, user=_Yo(6, "jefe"), masker=enmascarado,
    ))

    assert out["unread"] == 2
    volcado = json.dumps(out, ensure_ascii=False)
    assert "jperez" not in volcado and "WS-017" not in volcado
    assert out["items"][0]["actor"] == "AG", "el personal del SOC con el nivel del rol"
    assert out["items"][1]["actor"] is None, "un SLA vencido no lo originó nadie"


def test_marcar_leido_un_aviso_ajeno_es_404():
    from services.soc_api.routers import notifications

    pg = _PgAvisos([])
    assert run(notifications.mark_read(1, conn=pg, user=_Yo(6, "jefe")))["status"] == "ok"
    with pytest.raises(HTTPException) as exc:
        run(notifications.mark_read(2, conn=pg, user=_Yo(6, "jefe")))
    assert exc.value.status_code == 404
    assert run(notifications.mark_all_read(conn=pg, user=_Yo(6, "jefe")))["marked"] == 3


class _PgSettings:
    def __init__(self, fila: dict | None) -> None:
        self.fila = fila
        self.ejecutados: list[tuple] = []

    async def fetchrow(self, sql: str, *args):
        return self.fila

    async def execute(self, sql: str, *args):
        self.ejecutados.append((sql, args))
        return "OK"


def test_put_sla_guarda_los_plazos_y_audita_el_antes_y_el_despues():
    from services.soc_api.routers import settings as settings_router

    pg = _PgSettings({"sla_minutes_by_severity": json.dumps(SLA_POR_DEFECTO),
                      "sla_auto_escalate": True})
    body = settings_router.SlaSettingsIn(
        sla_minutes_by_severity={"critical": 10, "high": 45, "medium": 180, "low": 720},
        sla_auto_escalate=False,
    )

    out = run(settings_router.update_sla(body, conn=pg, user=_Yo(6, "jefe")))

    assert out["sla"]["sla_auto_escalate"] is False
    [plazos, flag, auditoria] = pg.ejecutados
    assert json.loads(plazos[1][0]) == {"critical": 10, "high": 45, "medium": 180, "low": 720}
    assert flag[1] == (False,)
    assert auditoria[1][1] == "settings.sla_updated"
    payload = json.loads(auditoria[1][3])
    assert payload["antes"]["sla_minutes_by_severity"] == SLA_POR_DEFECTO
    assert payload["despues"]["sla_auto_escalate"] is False


def test_put_sla_sin_cambios_no_escribe_nada():
    from services.soc_api.routers import settings as settings_router

    pg = _PgSettings(None)
    run(settings_router.update_sla(settings_router.SlaSettingsIn(), conn=pg, user=_Yo(6, "j")))
    assert pg.ejecutados == []


@pytest.mark.parametrize("minutos", [0, -5])
def test_un_plazo_menor_a_un_minuto_es_422(minutos):
    from services.soc_api.routers.settings import SlaMinutes

    with pytest.raises(ValidationError):
        SlaMinutes(critical=minutos, high=60, medium=240, low=1440)


def test_put_sla_pide_su_propio_permiso():
    """El lead lo configura sin tener `admin:all`."""
    import inspect

    from services.soc_api.routers import settings as settings_router

    fuente = inspect.getsource(settings_router.update_sla)
    assert 'require_permission("settings:sla")' in fuente


async def _llamar(app, metodo: str, path: str, cuerpo: dict | None = None):
    """Un request ASGI a mano, sin cliente HTTP."""
    datos = json.dumps(cuerpo).encode() if cuerpo is not None else b""
    salida: list[dict] = []

    async def receive():
        return {"type": "http.request", "body": datos, "more_body": False}

    async def send(mensaje):
        salida.append(mensaje)

    await app(
        {
            "type": "http", "method": metodo, "path": path, "raw_path": path.encode(),
            "query_string": b"", "root_path": "", "scheme": "http", "http_version": "1.1",
            "headers": [(b"content-type", b"application/json")] if cuerpo is not None else [],
            "server": ("test", 80), "client": ("127.0.0.1", 9),
        },
        receive,
        send,
    )
    estado = next(m["status"] for m in salida if m["type"] == "http.response.start")
    cuerpo_resp = b"".join(m.get("body", b"") for m in salida if m["type"] == "http.response.body")
    return estado, json.loads(cuerpo_resp or b"null")


def test_por_http_un_clic_sin_cuerpo_escala_y_sin_permiso_no_se_toca_el_sla():
    """Con el ruteo y las dependencias de FastAPI: el cuerpo es opcional, un segundo clic es
    409 y `PUT /settings/sla` sin `settings:sla` es 403 auditado."""
    from fastapi import FastAPI
    from services.soc_api import deps, rbac
    from services.soc_api.routers import alerts
    from services.soc_api.routers import settings as settings_router

    pg = soc()
    a = pg.nueva(assigned_to=10)
    app = FastAPI()
    app.include_router(alerts.router)
    app.include_router(settings_router.router)
    yo = rbac.CurrentUser(id=10, username="mtorres", segment=None,
                          permissions={"alerts:read", "alerts:write"})

    async def _pg():
        yield pg

    app.dependency_overrides[deps.get_pg] = _pg
    app.dependency_overrides[rbac.current_user] = lambda: yo

    estado, cuerpo = run(_llamar(app, "POST", f"/alerts/{a['id']}/escalate"))
    assert (estado, cuerpo["escalated_to"]) == (200, 20)

    estado, cuerpo = run(_llamar(app, "POST", f"/alerts/{a['id']}/escalate", {"reason": "otra"}))
    assert estado == 409 and "ya fue escalada" in cuerpo["detail"]

    estado, _ = run(_llamar(app, "PUT", "/settings/sla", {"sla_auto_escalate": False}))
    assert estado == 403
    assert pg.acciones()[-1] == "authz.denied"


# --- 4 · La migración y el código dicen lo mismo ---
def test_el_default_de_la_migracion_es_el_del_codigo():
    m = re.search(r"sla_minutes_by_severity JSONB NOT NULL\s+DEFAULT '([^']+)'", MIGRACION)
    assert m, "no se encontró el DEFAULT de sla_minutes_by_severity"
    assert json.loads(m.group(1)) == SLA_POR_DEFECTO


def test_la_validacion_de_la_migracion_nombra_las_cuatro_severidades():
    lista = re.search(r"\?& ARRAY\[([^\]]+)\]", MIGRACION).group(1)
    assert {s.strip(" '") for s in lista.split(",")} == set(SEVERIDADES)


def test_el_permiso_nuevo_es_del_lead():
    assert "('settings:sla'" in MIGRACION
    assert re.search(r"r\.name = 'lead' AND p\.name = 'settings:sla'", MIGRACION)


def test_los_tipos_de_aviso_coinciden_con_el_check():
    assert f"CHECK (kind IN ('{escalacion.ESCALACION}', '{escalacion.SLA_VENCIDO}'))" in MIGRACION


# --- 5 · Contra PostgreSQL real ---
@pytest.mark.integration
def test_escalacion_y_sla_contra_postgres_real():
    """El doble no valida el SQL: tipos, `FOR UPDATE OF`, el CHECK de 0024 y su función de
    validación corren contra la base."""
    run(_contra_postgres())


def _ventana():
    from services.inference.loader import WindowGraph

    fin = datetime.now(UTC)
    return WindowGraph(
        node_ids=[], adjacency=None, features=None, feature_names=[], edges=[],
        window_start=fin - timedelta(minutes=5), window_end=fin, bucket_seconds=60,
        confirmed_pairs=set(),
    )


def _alerta_inferida(nodo: str, score: float, severidad: str) -> dict:
    return {
        "node_id": nodo, "score": score, "severity": severidad, "title": f"prueba {nodo}",
        "description": "", "mitre": [], "novel_edges": [],
    }


async def _contra_postgres() -> None:
    from services.common.clients import connect_postgres
    from services.inference.scoring import persist_alerts
    from services.soc_api.routers import notifications

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    sufijo = uuid.uuid4().hex[:8]
    tx = conn.transaction()
    await tx.start()
    try:
        equipo = await conn.fetchval(
            "INSERT INTO teams (name) VALUES ($1) RETURNING id", f"m01-{sufijo}"
        )

        async def usuario(nombre: str, rol: str) -> int:
            uid = await conn.fetchval(
                "INSERT INTO users (username, email, password_hash, full_name, initials, "
                "team_id) VALUES ($1, $2, 'x', $1, 'X', $3) RETURNING id",
                f"{nombre}-{sufijo}", f"{nombre}-{sufijo}@siem.local", equipo,
            )
            await conn.execute(
                "INSERT INTO user_roles (user_id, role_id) "
                "SELECT $1, id FROM roles WHERE name = $2", uid, rol,
            )
            return uid

        analista = await usuario("analista", "analyst")
        lider = await usuario("lider", "lead")

        async def alerta(minutos_atras: int) -> int:
            return await conn.fetchval(
                "INSERT INTO alerts (window_start, window_end, score, severity, title, "
                "target_nodes, sla_deadline) VALUES (now(), now(), 0.9, 'critical', 't', "
                "'[\"10.0.0.1\"]', now() - make_interval(mins => $1)) RETURNING id",
                minutos_atras,
            )

        manual, vencida = await alerta(-30), await alerta(5)

        # el CHECK de 0024 rechaza un plazo de 0 minutos
        with pytest.raises(Exception, match="soc_settings_sla_valido"):
            async with conn.transaction():
                await conn.execute(
                    "UPDATE soc_settings SET sla_minutes_by_severity = "
                    "'{\"critical\": 0, \"high\": 60, \"medium\": 240, \"low\": 1440}' WHERE id = 1"
                )
        await conn.execute("UPDATE soc_settings SET sla_auto_escalate = TRUE WHERE id = 1")

        hecha = await escalar(conn, manual, actor="analista", actor_id=analista, motivo="ayuda")
        assert hecha.autoasignada and hecha.assigned_to == analista
        assert hecha.escalated_to in await escalacion.lideres(conn)

        resumen = await sla.revisar(conn)
        assert vencida in resumen["vencidas"] and vencida in resumen["escaladas"]
        assert manual not in resumen["vencidas"], "escalada a mano: ya tuvo respuesta"
        fila = await conn.fetchrow(
            "SELECT sla_breached, escalated_by, escalated_to FROM alerts WHERE id = $1", vencida
        )
        assert fila["sla_breached"] and fila["escalated_by"] is None

        out = await notifications.list_notifications(
            include_read=True, limit=20, conn=conn,
            user=_Yo(lider, f"lider-{sufijo}"), masker=None,
        )
        tipos = {(i["alert_id"], i["kind"]) for i in out["items"]}
        assert (manual, "escalation") in tipos and (vencida, "sla_breach") in tipos
        assert out["unread"] >= 2

        # el plazo al nacer y su recálculo en `_ABSORB_SQL`, con el SQL real
        nodo = f"host:m01:{sufijo}"
        await persist_alerts(conn, _ventana(), [_alerta_inferida(nodo, 0.86, "medium")])
        await persist_alerts(conn, _ventana(), [_alerta_inferida(nodo, 0.97, "critical")])
        fila = await conn.fetchrow(
            "SELECT severity, sla_deadline - created_at AS plazo FROM alerts WHERE dedup_key = $1",
            nodo,
        )
        assert fila["severity"] == "critical" and fila["plazo"] == timedelta(minutes=15)
    finally:
        await tx.rollback()
        await conn.close()
