"""Informes en PDF y métricas por analista.

1. El render: texto con la fuente estándar, marcado escapado, mismo contenido → mismo archivo.
2. Informe técnico: permiso de exportar, enmascarado del rol, huella del PDF en `audit_log`
   e historial sólo con `audit:read`.
3. Reporte ejecutivo: permiso del dashboard y las mismas funciones que la pantalla.
4. Dashboard con período y rendimiento por analista; el frontend lee los mismos campos.
5. `integration`: MTTR, escalaciones y los dos PDF contra PostgreSQL.
"""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import json
import re
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest
from services.soc_api import informes
from services.soc_api.privacy import Masker
from services.soc_api.rbac import PERMISOS_DE_TERCERO, CurrentUser

_RAIZ = Path(__file__).resolve().parents[1]
_AHORA = datetime(2026, 10, 15, 12, 0, tzinfo=UTC)


def run(coro):
    return asyncio.run(coro)


def _usuario(*permisos: str, uid: int = 5, nombre: str = "Mariana Torres") -> CurrentUser:
    return CurrentUser(
        id=uid, username="mtorres", segment=None, permissions=set(permisos), full_name=nombre
    )


def _analista() -> Masker:
    return Masker(
        niveles={"usuario": "seudonimo", "host_usuario": "seudonimo", "personal_soc": "completo"},
        clave=b"clave-de-prueba",
    )


def _textos(bloques) -> str:
    """El texto de los bloques de un informe, como lo leería una persona."""
    from reportlab.platypus import Paragraph, Table

    out: list[str] = []
    for b in bloques:
        if isinstance(b, Paragraph):
            out.append(b.getPlainText())
        elif isinstance(b, Table):
            for fila in b._cellvalues:
                out.append(
                    " | ".join(c.getPlainText() if isinstance(c, Paragraph) else str(c) for c in fila)
                )
    return "\n".join(out)


@pytest.fixture
def sin_imprimir(monkeypatch):
    """Los informes devuelven su texto en vez del PDF: para leer lo que dicen."""
    monkeypatch.setattr(informes._Documento, "pdf", lambda self, **_: _textos(self.bloques))


# --- 1) El render ---
def _detalle(**over) -> dict:
    """Un detalle de `GET /alerts/{id}`, ya armado."""
    d = {
        "id": 42, "title": "Movimiento lateral — host:lanl:C1 ↔ host:lanl:C2",
        "description": "Dos conexiones nuevas.", "severity": "critical", "severity_reason": None,
        "status": "open", "score": 0.93, "confidence": 93.0,
        "created_at": "2026-10-15T10:00:00+00:00",
        "window": {"start": "2026-10-15T09:55:00+00:00", "end": "2026-10-15T10:00:00+00:00"},
        "occurrences": 2, "last_seen_at": None, "environment": "corp", "team": "Alpha",
        "analyst": "M. Torres", "mitre": [{"id": "T1021", "name": "Remote Services"}],
        "sla_deadline": None, "sla_breached": False, "escalated_at": None,
        "auto_close_rule": None, "suppressed_reason": None,
        "target_nodes": ["host:lanl:C1"],
        "target_edges": [{"src": "host:lanl:C1", "dst": "host:lanl:C2", "rel": "CONECTO",
                          "proto": "tcp", "bytes": 1024}],
        "explanation": {
            "text": "El activo host:lanl:C1 se conectó con un par nunca visto.",
            "features": {"novel_edges": 0.97}, "subgraph": {"edges": [], "top_peers": []},
            "generated_at": "2026-10-15T10:01:00+00:00", "method": "integrated_gradients",
            "params": {"logit": 3.0, "baseline_logit": 0.5}, "model_version": "t37s-s11",
            "feature_attribution": {"novel_edges": 2.0, "validated_frac": 0.5},
        },
        "resolution": None, "proposals": [], "merged": [], "merged_into": None,
        "correlated": [], "masked_entities": [],
    }
    d.update(over)
    return d


def _tecnico(detalle: dict | None = None, **over):
    kw = dict(
        estado="ABIERTA", terminal=False, firmado_por=None, playbooks=[], huellas=[],
        historial=None, generado_por="Jefe de SOC", generado_en=_AHORA,
    )
    kw.update(over)
    return informes.informe_tecnico(detalle or _detalle(), **kw)


def test_el_texto_se_dibuja_con_la_fuente_estandar() -> None:
    """Helvetica es cp1252: el español pasa entero, lo demás se reemplaza."""
    assert informes.texto("Contención — análisis «sí» · ñandú") == (
        "Contención — análisis «sí» · ñandú"
    )
    assert informes.texto("a ↔ b → c ≥ d ✓") == "a <-> b -> c >= d x"
    assert informes.texto("usuario 用户") == "usuario ??", "lo que no tiene equivalente: ?"
    assert informes.texto("a\x00b\x1bc") == "a b c", "un control no llega al PDF"
    assert informes.texto(None) == ""


def test_lo_que_trae_la_telemetria_se_lee_no_se_interpreta(sin_imprimir) -> None:
    """Un `Paragraph` interpreta etiquetas: un `<font>` en un título no puede ser marcado."""
    assert informes._e('<font color="red">x</font> & y') == (
        '&lt;font color="red"&gt;x&lt;/font&gt; &amp; y'
    )
    texto = _tecnico(_detalle(title='usuario::<font size="40">jperez</font>'))
    assert '<font size="40">jperez</font>' in texto, "se ve tal cual, como texto"


def test_mismo_contenido_mismo_archivo() -> None:
    """La huella que se asienta en `audit_log` identifica el contenido."""
    a, b = _tecnico(), _tecnico()
    assert a.startswith(b"%PDF-") and a == b
    assert _tecnico(generado_por="Otra persona") != a


def test_abierto_es_preliminar_y_cerrado_no(sin_imprimir) -> None:
    assert "INFORME PRELIMINAR" in _tecnico(terminal=False)
    assert "INFORME PRELIMINAR" not in _tecnico(estado="RESUELTA", terminal=True)


def test_una_absorbida_remite_a_su_principal(sin_imprimir) -> None:
    texto = _tecnico(
        _detalle(status="merged", merged_into={"id": 40, "title": "Principal"}),
        estado="FUSIONADA", terminal=True,
    )
    assert "absorbida por INC-0040" in texto
    assert "INFORME PRELIMINAR" not in texto


def test_la_explicacion_trae_los_dos_ejes_y_su_completitud(sin_imprimir) -> None:
    texto = _tecnico()
    assert "GNNExplainer" in texto and "Integrated Gradients" in texto
    assert "novel_edges | +2,0000 | lo sube | 0,970" in texto
    # las barras suman logit − logit de referencia: 2,0 + 0,5 = 3,0 − 0,5
    assert "suman +2,5000" in texto and "(3,0000)" in texto and "(0,5000)" in texto


def test_el_historial_sin_audit_read_no_se_muestra(sin_imprimir) -> None:
    sin_permiso = _tecnico(historial=None)
    assert "requiere el permiso audit:read" in sin_permiso
    con_permiso = _tecnico(
        historial=[{"ts": _AHORA, "actor": "mtorres", "action": "alert.feedback",
                    "outcome": "success", "payload": {"verdict": "true_positive"}}]
    )
    assert "alert.feedback" in con_permiso and "verdict=true_positive" in con_permiso
    assert "requiere el permiso audit:read" not in con_permiso


def test_veredicto_playbook_y_huellas(sin_imprimir) -> None:
    res = {"verdict": "true_positive", "notes": "Confirmado.", "graduated_edges": [],
           "confirmed_edges": [{"src": "host:lanl:C1", "dst": "host:lanl:C2"}],
           "resolved_at": "2026-10-15T10:40:00+00:00", "analyst_id": 5, "auto": False,
           "reviewed": True}
    guia = [{"name": "Movimiento lateral", "version": 2, "done": 1, "total": 2, "outdated": True,
             "steps": [{"phase": "contencion", "text": "Restringir", "done": True,
                        "done_by": "M. Torres", "done_at": "2026-10-15T10:20:00+00:00"},
                       {"phase": "cierre", "text": "Registrar", "done": False}]}]
    huellas = [{"tabla": "alerts", "id": 42, "chain_seq": 1234, "ts": _AHORA, "huella": "a" * 64},
               {"tabla": "explanations", "id": 7, "chain_seq": None, "ts": None, "huella": None}]
    texto = _tecnico(_detalle(resolution=res), firmado_por="M. Torres", playbooks=guia,
                     huellas=huellas)
    assert "Amenaza confirmada" in texto and "analista (M. Torres)" in texto
    assert "1: host:lanl:C1 - host:lanl:C2" in texto
    assert "1 de 2 pasos hechos" in texto and "la plantilla cambió" in texto
    assert "[x] | Contención | Restringir | M. Torres" in texto
    assert "Alerta #42 | 1234 |" in texto and "a" * 64 in texto
    assert "Explicación #7 | — | — | sin asiento" in texto


def _ejecutivo(**over):
    kw = dict(
        days=30,
        resumen={"total": 4, "open": 2, "critical_active": 1, "mttr_min": 42.5, "mttr_alerts": 3,
                 "rule_closed_pct": 25.0, "rule_closed": 1, "closed_total": 4,
                 "suppressed_by_feedback": 1, "rule_proposals_pending": 0, "sla_breached": 2,
                 "graduated_edges": 3, "confirmed_edges": 1},
        severidad={"critical": 1, "high": 1, "medium": 1, "low": 1},
        pilares={"identity": 1, "host": 0, "network": 2, "appdb": 0, "sin_novedad": 1},
        analistas=[{"name": "M. Torres", "team": "Alpha", "open": 2, "critical": 1,
                    "resolved_count": 3, "mttr_min": 42.5, "escalations_out": 1,
                    "escalations_in": 0, "escalations_in_sla": 0}],
        cadena=None, generado_por="Jefe de SOC", generado_en=_AHORA,
    )
    kw.update(over)
    return informes.reporte_ejecutivo(**kw)


def test_el_ejecutivo_dice_lo_mismo_que_la_pantalla(sin_imprimir) -> None:
    texto = _ejecutivo()
    assert "últimos 30 días" in texto and "2026-09-15 12:00 UTC a 2026-10-15 12:00 UTC" in texto
    assert "42,5 min · sobre 3 alerta(s)" in texto
    assert "SLA vencidos sin respuesta | 2" in texto
    assert "Red (P3) | 2 | 50,0 %" in texto and "Sin novedad estructural | 1 | 25,0 %" in texto
    assert "M. Torres | Alpha | 2 | 1 | 3 | 42,5 | 1 | 0 | 0" in texto
    assert "requiere el permiso audit:read" in texto, "sin cadena: lo dice, no inventa"


def test_el_ejecutivo_con_cadena_y_sin_veredictos(sin_imprimir) -> None:
    cadena = {"integra": False, "eslabones": 10, "ultimo_hash": "f" * 64,
              "decisiones": {"alerts": 4}, "problemas": ["alerts 3: alterada sin asiento"],
              "ultimo_sello": None, "verified_at": _AHORA.isoformat()}
    resumen = {"total": 0, "mttr_alerts": 0, "mttr_min": 0}
    texto = _ejecutivo(cadena=cadena, resumen=resumen, analistas=[])
    assert "CON PROBLEMAS" in texto and "alerts 3: alterada sin asiento" in texto
    assert "Todavía no hay sellos" in texto and "4 alertas" in texto
    assert "Sin veredictos de analista en el período" in texto, "sin veredictos no hay «0 min»"
    assert "Ningún analista" in texto


def test_el_ejecutivo_es_un_pdf_determinista() -> None:
    a = _ejecutivo()
    assert a.startswith(b"%PDF-") and a == _ejecutivo()


# --- 2) El informe técnico ---
def _fila(**over) -> dict:
    """Fila de `alerts._SELECT`, como la devuelve asyncpg."""
    fila = {
        "id": 42, "created_at": _AHORA, "window_start": _AHORA - timedelta(minutes=5),
        "window_end": _AHORA, "score": 0.93, "severity": "high", "status": "open",
        "title": "Autenticación inusual — usuario::jperez ↔ host:corp:ws-1",
        "description": "", "environment": "corp", "mitre": '[{"id": "T1078", "name": "Valid"}]',
        "target_nodes": '["usuario::jperez"]',
        "target_edges": '[{"src": "usuario::jperez", "dst": "host:corp:ws-1", "rel": "AUTENTICO_EN"}]',
        "assigned_to": 5, "auto_resolution_proposed": False, "auto_close_rule": None,
        "suppressed": False, "suppressed_reason": None, "severity_reason": None,
        "prior_alert_id": None, "occurrences": 1, "last_seen_at": None,
        "analyst_name": "M. Torres", "analyst_initials": "M", "team": "Alpha",
        "sla_deadline": None, "sla_breached": False, "escalated_at": None, "escalated_by": None,
        "escalated_to": None, "escalation_reason": None,
        "escalated_by_name": None, "escalated_by_initials": None,
        "escalated_to_name": None, "escalated_to_initials": None,
        "merged_into_id": None, "merged_at": None, "merged_count": 0,
    }
    fila.update(over)
    return fila


class _Pg:
    """Conexión asyncpg mínima para el informe técnico; registra lo que se consulta."""

    def __init__(self, fila: dict | None = None, *, historial: list | None = None) -> None:
        self.fila = fila if fila is not None else _fila()
        self.historial = historial or []
        self.consultas: list[str] = []
        self.auditoria: list[tuple] = []

    async def fetchrow(self, sql: str, *args):
        s = " ".join(sql.split())
        self.consultas.append(s)
        if "FROM explanations" in s or "FROM alert_resolutions" in s:
            return None
        if "FROM alert_statuses" in s:
            return {"display": "ABIERTA", "is_terminal": False}
        if s.startswith("SELECT id, mitre, merged_into_id"):
            return {k: self.fila[k] for k in ("id", "mitre", "merged_into_id", "target_nodes",
                                              "target_edges")}
        return self.fila

    async def fetch(self, sql: str, *args):
        s = " ".join(sql.split())
        self.consultas.append(s)
        if "WITH objetos" in s:
            return [{"tabla": "alerts", "id": 42, "chain_seq": 9, "ts": _AHORA, "huella": "c" * 64}]
        if "FROM audit_log" in s:
            return self.historial
        return []

    async def fetchval(self, sql: str, *args):
        return None

    async def execute(self, sql: str, *args):
        if "INSERT INTO audit_log" in sql:
            self.auditoria.append(args)
        return "OK"


@pytest.fixture
def capturar_tecnico(monkeypatch):
    """Lo que el endpoint le pasa al render, y un PDF fijo de vuelta."""
    from services.soc_api.routers import alerts

    visto: dict = {}

    def _informe(detalle, **kw):
        visto.update(kw, detalle=detalle)
        return b"%PDF-informe"

    monkeypatch.setattr(alerts.informes, "informe_tecnico", _informe)
    return visto


def test_el_informe_tecnico_pide_exportar_y_un_tercero_no_puede() -> None:
    """Un PDF sale de la consola como el CSV: `alerts:export`, que un tercero no tiene."""
    from services.soc_api.routers import alerts

    assert 'require_permission("alerts:export")' in inspect.getsource(alerts.report_pdf)
    assert "alerts:export" not in PERMISOS_DE_TERCERO, "ADR-27: un tercero no exporta"


def test_el_informe_tecnico_sale_enmascarado_y_deja_su_huella(capturar_tecnico) -> None:
    from services.soc_api.routers import alerts

    pg = _Pg()
    resp = run(alerts.report_pdf(42, conn=pg, _u=_usuario("alerts:read", "alerts:export"),
                                 masker=_analista()))

    assert resp.media_type == "application/pdf"
    assert resp.body == b"%PDF-informe"
    assert 'filename="INC-0042-informe-tecnico.pdf"' in resp.headers["content-disposition"]
    # el render recibe el detalle con el nivel del rol, como la pantalla
    assert "jperez" not in json.dumps(capturar_tecnico["detalle"], default=str)
    assert capturar_tecnico["detalle"]["masked_entities"]
    assert capturar_tecnico["terminal"] is False and capturar_tecnico["estado"] == "ABIERTA"
    assert capturar_tecnico["huellas"][0]["huella"] == "c" * 64
    # sin `audit:read`, ni se consulta el historial
    assert capturar_tecnico["historial"] is None
    assert not any("LIMIT $2" in s and "FROM audit_log" in s for s in pg.consultas)
    # la descarga queda asentada con la huella del archivo que salió
    (fila,) = [a for a in pg.auditoria if a[1] == "alert.report_exported"]
    actor, _, objetivo, payload = fila[:4]
    assert (actor, objetivo) == ("mtorres", "42")
    payload = json.loads(payload)
    assert payload["sha256"] == hashlib.sha256(b"%PDF-informe").hexdigest()
    assert payload["enmascarado"] is True and payload["alert_status"] == "open"


def test_con_audit_read_el_informe_trae_el_historial(capturar_tecnico) -> None:
    from services.soc_api.routers import alerts

    historial = [{"ts": _AHORA, "actor": "mtorres", "action": "alert.assigned", "target": "42",
                  "payload": '{"analyst_id": 5}', "outcome": "success", "chain_seq": 3}]
    pg = _Pg(historial=historial)
    run(alerts.report_pdf(42, conn=pg, _u=_usuario("alerts:export", "audit:read"), masker=None))

    (consulta,) = [s for s in pg.consultas if "FROM audit_log" in s and "LIMIT $2" in s]
    assert "alert.viewed" in consulta and "alert.reobserved" in consulta, "sin lecturas ni ruido"
    (fila,) = capturar_tecnico["historial"]
    assert fila["action"] == "alert.assigned" and fila["payload"] == {"analyst_id": 5}


def test_una_alerta_fuera_de_alcance_no_tiene_informe() -> None:
    """Como el detalle: 404, sin confirmar que existe (BOLA)."""
    from fastapi import HTTPException
    from services.soc_api.routers import alerts

    class _Vacia(_Pg):
        async def fetchrow(self, sql, *args):
            return None

    with pytest.raises(HTTPException) as exc:
        run(alerts.report_pdf(99, conn=_Vacia(), _u=_usuario("alerts:export"), masker=None))
    assert exc.value.status_code == 404


def test_el_informe_tecnico_imprime_un_pdf_de_verdad() -> None:
    """Sin dobles en el render: el endpoint devuelve un PDF."""
    from services.soc_api.routers import alerts

    resp = run(alerts.report_pdf(42, conn=_Pg(), _u=_usuario("alerts:export"), masker=_analista()))
    assert resp.body.startswith(b"%PDF-")


def test_el_detalle_y_el_informe_salen_del_mismo_armado() -> None:
    """El PDF dice lo que la pantalla: los dos pasan por `_detalle`."""
    from services.soc_api.routers import alerts

    assert "_detalle(conn, _u, masker, alert_id)" in inspect.getsource(alerts.get_alert)
    assert "_detalle(conn, _u, masker, alert_id)" in inspect.getsource(alerts.report_pdf)


# --- 3) El reporte ejecutivo ---
def test_el_ejecutivo_pide_el_permiso_del_dashboard() -> None:
    """Con `reports:read` lo bajarían los analistas y el auditor externo."""
    from services.soc_api.routers import reports

    fuente = inspect.getsource(reports.executive_pdf)
    assert 'require_permission("dashboard:read")' in fuente
    assert "reports:read" not in fuente


def test_el_ejecutivo_usa_las_funciones_de_la_pantalla(monkeypatch) -> None:
    from services.soc_api.routers import dashboard, reports

    llamadas: dict = {}

    async def _resumen(conn, days):
        llamadas["resumen"] = days
        return {"total": 0}

    async def _rendimiento(conn, masker, days):
        llamadas["rendimiento"] = days
        return []

    async def _distribucion(conn, days):
        llamadas["distribucion"] = days
        return {}, {}

    async def _cadena(conn):
        llamadas["cadena"] = True
        return {"integra": True}

    def _reporte(**kw):
        llamadas["render"] = kw
        return b"%PDF-ejecutivo"

    monkeypatch.setattr(dashboard, "resumen", _resumen)
    monkeypatch.setattr(dashboard, "rendimiento", _rendimiento)
    monkeypatch.setattr(reports, "distribucion", _distribucion)
    monkeypatch.setattr(reports, "estado_de_la_cadena", _cadena)
    monkeypatch.setattr(reports.informes, "reporte_ejecutivo", _reporte)

    pg = _Pg()
    resp = run(reports.executive_pdf(days=14, conn=pg, _u=_usuario("dashboard:read"), masker=None))
    assert resp.body == b"%PDF-ejecutivo"
    assert llamadas["resumen"] == llamadas["rendimiento"] == llamadas["distribucion"] == 14
    assert "cadena" not in llamadas and llamadas["render"]["cadena"] is None, "sin audit:read"
    (fila,) = [a for a in pg.auditoria if a[1] == "reports.executive_exported"]
    payload = json.loads(fila[3])
    assert payload == {"days": 14, "sha256": hashlib.sha256(b"%PDF-ejecutivo").hexdigest(),
                       "enmascarado": False}

    run(reports.executive_pdf(days=14, conn=_Pg(),
                              _u=_usuario("dashboard:read", "audit:read"), masker=None))
    assert llamadas["cadena"] is True and llamadas["render"]["cadena"] == {"integra": True}


def test_el_pilar_es_el_de_la_arista_que_nombra_la_alerta() -> None:
    from services.soc_api.routers.reports import pilar_de

    assert pilar_de([{"rel": "AUTENTICO_EN"}]) == "identity"
    assert pilar_de([{"rel": "EJECUTO"}, {"rel": "EJECUTO"}, {"rel": "CONECTO"}]) == "host"
    assert pilar_de([{"rel": "CONSULTO"}]) == "appdb"
    assert pilar_de([{}]) == "network", "sin clase declarada, la del productor de referencia"
    assert pilar_de([]) == "sin_novedad"


def test_la_distribucion_suma_lo_mismo_que_el_total() -> None:
    from services.soc_api.routers import reports

    class _Filas:
        sql = ""
        args: tuple = ()

        async def fetch(self, sql, *args):
            self.sql, self.args = " ".join(sql.split()), args
            return [
                {"severity": "high", "target_edges": '[{"rel": "AUTENTICO_EN"}]'},
                {"severity": "high", "target_edges": [{"rel": "CONECTO"}]},
                {"severity": "low", "target_edges": "[]"},
            ]

    pg = _Filas()
    severidad, pilares = run(reports.distribucion(pg, 30))
    assert severidad == {"critical": 0, "high": 2, "medium": 0, "low": 1}
    assert pilares == {"identity": 1, "host": 0, "network": 1, "appdb": 0, "sin_novedad": 1}
    assert "a.merged_into_id IS NULL AND NOT a.suppressed" in pg.sql, "el conjunto de `total`"
    assert pg.args == (30,)


def test_verify_y_el_ejecutivo_comparten_la_verificacion() -> None:
    from services.soc_api.routers import audit, reports

    assert "verificacion(conn)" in inspect.getsource(audit.verify_chain)
    assert "audit.verificacion(conn)" in inspect.getsource(reports.estado_de_la_cadena)
    assert "sha256" in audit.CAMPOS_SEGUROS, "el auditor ve la huella del PDF exportado"


# --- 4) Dashboard con período y rendimiento por analista ---
class _Captura:
    """Conexión que devuelve vacío y anota cada consulta con sus argumentos."""

    def __init__(self, filas: list | None = None) -> None:
        self.filas = filas or []
        self.consultas: list[tuple[str, tuple]] = []

    async def fetch(self, sql, *args):
        self.consultas.append((" ".join(sql.split()), args))
        return self.filas

    async def fetchrow(self, sql, *args):
        self.consultas.append((" ".join(sql.split()), args))
        return {"alertas": 0, "minutos": 0}

    async def fetchval(self, sql, *args):
        self.consultas.append((" ".join(sql.split()), args))
        return 0


def test_sin_periodo_el_resumen_es_el_de_siempre() -> None:
    from services.soc_api.routers import dashboard

    pg = _Captura()
    out = run(dashboard.summary(conn=pg, _u=None))
    assert out["period_days"] is None
    assert not any("make_interval" in s for s, _ in pg.consultas)
    assert {"total", "sla_breached"} <= set(out)


def test_con_periodo_cada_metrica_se_fecha_por_su_hecho() -> None:
    from services.soc_api.routers import dashboard

    pg = _Captura()
    out = run(dashboard.summary(days=30, conn=pg, _u=None))
    assert out["period_days"] == 30

    def consulta(fragmento: str) -> tuple[str, tuple]:
        (c,) = [c for c in pg.consultas if fragmento in c[0]]
        return c

    # una foto de ahora no depende del período: abiertas, críticas activas y propuestas
    ahora = [c for c in pg.consultas if "make_interval" not in c[0]]
    assert len(ahora) == 3 and len(pg.consultas) == 11
    assert sorted(args for _, args in ahora) == [(), (), ("severidad_auto_resuelta",)]
    # el MTTR por el primer veredicto, los incidentes por su creación
    sql, args = consulta("primer_veredicto")
    assert "WHERE p.resolved_at >= now() - make_interval(days => $1::int)" in sql
    assert args == (30,)
    sql, args = consulta("auto_close_rule = ANY")
    assert "a.created_at >= now() - make_interval(days => $2::int)" in sql
    assert args == (["feedback_fp_sin_novedad"], 30)
    sql, args = consulta("a.sla_breached")
    assert "a.created_at >=" in sql and args == (30,)
    for sql, args in [c for c in pg.consultas if "jsonb_array_length" in c[0]]:
        assert "resolved_at >=" in sql and args == (30,)


def test_el_periodo_viaja_como_parametro() -> None:
    from services.soc_api.routers.dashboard import con_periodo, desde

    assert desde("a.created_at", 1, None) == ""
    assert desde("a.created_at", 3, 7) == (
        " AND a.created_at >= now() - make_interval(days => $3::int)"
    )
    assert con_periodo(None, "x") == ("x",) and con_periodo(7, "x") == ("x", 7)


def _fila_rendimiento(**over) -> dict:
    fila = {"id": 5, "full_name": "M. Torres", "initials": "M", "team": "Alpha", "open": 2,
            "crit": 1, "resolved": 3, "mttr": Decimal("42.46"), "esc_out": 1, "esc_in": 0,
            "esc_in_sla": 0}
    fila.update(over)
    return fila


def test_el_rendimiento_por_analista() -> None:
    from services.soc_api.routers import dashboard

    pg = _Captura([_fila_rendimiento(),
                   _fila_rendimiento(id=9, full_name="Jefe de SOC", initials="J", open=0, crit=0,
                                     resolved=0, mttr=None, esc_out=0, esc_in=4, esc_in_sla=3)])
    out = run(dashboard.workload(days=30, conn=pg, _u=None, masker=None))

    torres, jefe = out["analysts"]
    assert torres == {"id": 5, "name": "M. Torres", "initials": "M", "team": "Alpha", "open": 2,
                      "critical": 1, "resolved_count": 3, "mttr_min": 42.5,
                      "escalations_out": 1, "escalations_in": 0, "escalations_in_sla": 0}
    assert jefe["mttr_min"] is None, "sin veredictos no hay promedio"
    assert (jefe["escalations_in"], jefe["escalations_in_sla"]) == (4, 3)

    (sql, args), = pg.consultas
    assert args == (30,)
    # el MTTR de cada uno sale del primer veredicto humano vigente
    assert "DISTINCT ON (r.alert_id)" in sql and "NOT r.auto AND r.reverted_at IS NULL" in sql
    assert "ORDER BY r.alert_id, r.resolved_at, r.id" in sql
    # la escalación automática no tiene quién escale
    assert "FILTER (WHERE a.escalated_by IS NULL) AS por_sla" in sql
    # quien sólo resolvió también aparece
    assert "HAVING" not in sql and "OR r.uid IS NOT NULL" in sql


def test_el_nombre_del_analista_sale_con_el_nivel_del_rol() -> None:
    from services.soc_api.routers import dashboard

    oculto = Masker(niveles={"personal_soc": "oculto"}, clave=b"k")
    out = run(dashboard.rendimiento(_Captura([_fila_rendimiento()]), oculto, None))
    assert out[0]["name"] == "M", "el personal del SOC, con sus iniciales"


def test_el_frontend_lee_los_campos_que_devuelve_el_backend() -> None:
    """`WorkloadAnalyst` y `DashboardSummary` (types.ts) enumeran lo que devuelve la API."""
    from services.soc_api.routers import dashboard

    tipos = (_RAIZ / "frontend/src/api/types.ts").read_text(encoding="utf-8")
    cuerpo = re.search(r"export interface WorkloadAnalyst \{(.*?)\n\}", tipos, re.S)
    assert cuerpo is not None
    campos_ts = set(re.findall(r"^\s+(\w+):", cuerpo.group(1), re.M))
    (fila,) = run(dashboard.rendimiento(_Captura([_fila_rendimiento()]), Masker(niveles={},
                                                                                clave=b"k")))
    assert campos_ts == set(fila)

    resumen = re.search(r"export interface DashboardSummary \{(.*?)\n\}", tipos, re.S)
    assert resumen is not None
    campos_resumen = set(re.findall(r"^\s+(\w+):", resumen.group(1), re.M))
    assert campos_resumen == set(run(dashboard.resumen(_Captura(), None)))


def test_el_listado_y_el_csv_aceptan_el_periodo() -> None:
    """El total y las exportaciones «del período» respetan `days`."""
    from services.soc_api.routers import alerts

    assert "$11::int IS NULL OR a.created_at >= now() - make_interval(days => $11::int)" in (
        alerts._WHERE
    )
    pg = _Captura()
    run(alerts.list_alerts(
        status=None, severity=None, team=None, q=None, analyst=None, include_suppressed=False,
        limit=50, offset=0, days=7, conn=pg, _u=None,
    ))
    (sql, args), = [c for c in pg.consultas if "LIMIT" in c[0]]
    assert "LIMIT $12 OFFSET $13" in sql and args[10:] == (7, 50, 0)
    (_, total), = [c for c in pg.consultas if c[0].startswith("SELECT count(*)")]
    assert total[10] == 7


def test_dominant_rel_vive_en_common_y_scoring_la_reusa() -> None:
    """El título de la alerta y su pilar en el reporte salen de la misma función."""
    from services.common import graph
    from services.inference import scoring

    assert scoring.dominant_rel is graph.dominant_rel


# --- 5) Contra PostgreSQL real ---
@pytest.mark.integration
def test_rendimiento_y_pdfs_contra_postgres_real() -> None:
    asyncio.run(_contra_postgres())


async def _contra_postgres() -> None:
    from services.common.clients import connect_postgres
    from services.soc_api.privacy import masker_completo
    from services.soc_api.rbac import load_user
    from services.soc_api.routers import alerts, dashboard, reports

    try:
        conn = await connect_postgres()
    except Exception as exc:  # noqa: BLE001
        pytest.skip(f"PostgreSQL no alcanzable: {exc}")

    # Se mide con la tabla vacía, en una transacción que siempre se revierte.
    tx = conn.transaction(isolation="repeatable_read")
    await tx.start()
    try:
        # lo que se asiente desde acá tiene esta hora o una posterior
        inicio = await conn.fetchval("SELECT now()")
        await conn.execute("DELETE FROM alerts")
        analista = await conn.fetchval("SELECT id FROM users WHERE username = 'mtorres'")
        lider = await conn.fetchval("SELECT id FROM users WHERE username = 'jefe'")
        t0 = datetime.now(UTC) - timedelta(days=2)

        async def alerta(clave: str, *, creada=t0, status="open", asignada=None, **cols) -> int:
            extra = ", ".join(cols)
            valores = ", ".join(f"${i}" for i in range(6, 6 + len(cols)))
            return await conn.fetchval(
                f"""
                INSERT INTO alerts (created_at, window_start, window_end, score, severity,
                    status, title, assigned_to, dedup_key, target_edges{', ' + extra if cols else ''})
                VALUES ($1::timestamptz, $1::timestamptz - interval '5 minutes', $1::timestamptz,
                        0.9, 'high', $2, 'M-03', $3, $4,
                        $5::jsonb{', ' + valores if cols else ''})
                RETURNING id
                """,
                creada, status, asignada, f"m03-{clave}",
                json.dumps([{"src": "usuario::a", "dst": "host:corp:b", "rel": "AUTENTICO_EN"}]),
                *cols.values(),
            )

        async def veredicto(aid: int, minutos: int, quien: int, *, revertido=False) -> None:
            en = t0 + timedelta(minutes=minutos)
            await conn.execute(
                """
                INSERT INTO alert_resolutions (alert_id, analyst_id, verdict, notes, auto,
                    reviewed, resolved_at, reverted_at, reverted_by, revert_reason)
                VALUES ($1, $2, 'true_positive', 'M-03', FALSE, TRUE, $3, $4, $5, $6)
                """,
                aid, quien, en, en + timedelta(minutes=1) if revertido else None,
                quien if revertido else None, "error" if revertido else None,
            )

        # mtorres firma el primer veredicto de dos alertas: +30 y +90 → MTTR 60;
        # el segundo veredicto del líder sobre la primera no es suyo ni la resuelve de nuevo
        a1 = await alerta("a1", status="resolved", asignada=analista)
        await veredicto(a1, 30, analista)
        await veredicto(a1, 200, lider)
        a2 = await alerta("a2", status="resolved", asignada=analista)
        await veredicto(a2, 90, analista)
        # un veredicto revertido no cuenta
        a3 = await alerta("a3", asignada=analista)
        await veredicto(a3, 5, analista, revertido=True)
        # mtorres escala al líder; otra vence por SLA y se escala sola
        await alerta("a4", asignada=analista, escalated_at=t0, escalated_by=analista,
                     escalated_to=lider)
        await alerta("a5", sla_breached=True, sla_deadline=t0, escalated_at=t0,
                     escalated_to=lider)
        # una de hace 60 días queda fuera del período
        viejo = datetime.now(UTC) - timedelta(days=60)
        a6 = await alerta("a6", creada=viejo, status="resolved", asignada=analista)
        await conn.execute(
            "INSERT INTO alert_resolutions (alert_id, analyst_id, verdict, auto, reviewed, "
            "resolved_at) VALUES ($1, $2, 'false_positive', FALSE, TRUE, $3)",
            a6, analista, viejo + timedelta(minutes=10),
        )

        filas = {a["id"]: a for a in await dashboard.rendimiento(conn, masker_completo(), 30)}
        torres, jefe = filas[analista], filas[lider]
        assert (torres["resolved_count"], torres["mttr_min"]) == (2, 60.0)
        assert (torres["open"], torres["escalations_out"]) == (2, 1)
        assert (jefe["resolved_count"], jefe["escalations_in"], jefe["escalations_in_sla"]) == (
            0, 2, 1
        )
        historia = {a["id"]: a for a in await dashboard.rendimiento(conn, masker_completo())}
        assert historia[analista]["resolved_count"] == 3, "sin período entra la de hace 60 días"

        resumen = await dashboard.resumen(conn, 30)
        assert (resumen["total"], resumen["sla_breached"], resumen["mttr_alerts"]) == (5, 1, 2)
        assert (await dashboard.resumen(conn))["total"] == 6

        severidad, pilares = await reports.distribucion(conn, 30)
        assert sum(severidad.values()) == sum(pilares.values()) == resumen["total"]
        assert pilares["identity"] == 5

        jefe_u = await load_user(conn, "jefe")
        tecnico = await alerts.report_pdf(a1, conn=conn, _u=jefe_u, masker=masker_completo())
        assert tecnico.body.startswith(b"%PDF-")
        ejecutivo = await reports.executive_pdf(days=30, conn=conn, _u=jefe_u,
                                                masker=masker_completo())
        assert ejecutivo.body.startswith(b"%PDF-")
        asentadas = {
            r["action"]: json.loads(r["payload"])["sha256"]
            for r in await conn.fetch(
                "SELECT action, payload FROM audit_log WHERE action IN "
                "('alert.report_exported', 'reports.executive_exported') AND ts >= $1",
                inicio,
            )
        }
        assert asentadas == {
            "alert.report_exported": hashlib.sha256(tecnico.body).hexdigest(),
            "reports.executive_exported": hashlib.sha256(ejecutivo.body).hexdigest(),
        }
    finally:
        await tx.rollback()
        await conn.close()
