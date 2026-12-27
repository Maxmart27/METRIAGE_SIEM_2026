"""Informes en PDF: el técnico de un incidente y el ejecutivo de un período.

Recibe los datos ya armados y enmascarados según el rol de quien descarga, y devuelve los
bytes del PDF. Los textos son plantillas fijas y la misma entrada da el mismo archivo,
así que el SHA-256 que se asienta en `audit_log` identifica el contenido. La fuente es
Helvetica (cp1252): lo que no puede dibujar se reemplaza en `texto`. Los datos se escapan
antes de llegar a `Paragraph`, que interpreta etiquetas tipo XML.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from io import BytesIO
from typing import Any
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from services.common.fusion import codigo

# --- Vocabulario ---
SEVERIDAD = {"critical": "Crítica", "high": "Alta", "medium": "Media", "low": "Baja"}
VEREDICTO = {
    "false_positive": "Falso positivo",
    "true_positive": "Amenaza confirmada",
    "inconclusive": "No concluyente",
}
#: Pilar de las alertas sin arista novedosa, que no se ubican en ninguno de los cuatro.
SIN_NOVEDAD = "sin_novedad"
PILAR = {
    "identity": "Identidad (P1)",
    "host": "Endpoint (P2)",
    "network": "Red (P3)",
    "appdb": "Aplicaciones y datos (P4)",
    SIN_NOVEDAD: "Sin novedad estructural",
}
FASE = {
    "contencion": "Contención",
    "investigacion": "Investigación",
    "erradicacion": "Erradicación",
    "cierre": "Cierre",
}
REGLA = {
    "feedback_fp_sin_novedad": "Regla determinista de supresión (FP previo sin novedad)",
    "severidad_auto_resuelta": "Propuesta de cierre por severidad (la revisa el analista)",
}
_OBJETO = {"alerts": "Alerta", "explanations": "Explicación", "alert_resolutions": "Veredicto"}
_OBJETOS = {"alerts": "alertas", "explanations": "explicaciones", "alert_resolutions": "veredictos"}

#: Filas visibles de las tablas largas; debajo se indica el total.
MAX_FILAS = 15
#: Largo máximo, en caracteres, del detalle de una fila del historial.
_MAX_DETALLE = 160

# --- Texto ---
#: Caracteres fuera de cp1252 que tienen un equivalente legible.
_EQUIVALENTES = str.maketrans(
    {
        "↔": "<->", "→": "->", "←": "<-", "⇒": "=>", "≥": ">=", "≤": "<=", "≠": "!=",
        "−": "-", "✓": "x", "✔": "x", "✗": "x", "▲": "^", "▼": "v", "●": "*",
    }
)


def texto(valor: Any) -> str:
    """`valor` como texto dibujable: sin caracteres de control y en cp1252 (el resto, `?`)."""
    if valor is None:
        return ""
    s = str(valor).translate(_EQUIVALENTES)
    s = "".join(c if c >= " " or c in "\n\t" else " " for c in s)
    return s.encode("cp1252", errors="replace").decode("cp1252")


def _e(valor: Any) -> str:
    """Texto listo para un `Paragraph`: dibujable y con el marcado escapado."""
    return escape(texto(valor)).replace("\n", "<br/>")


def fecha(valor: Any) -> str:
    """Una fecha en UTC (`2026-10-15 14:03 UTC`); `—` si no hay."""
    if not valor:
        return "—"
    if isinstance(valor, str):
        try:
            valor = datetime.fromisoformat(valor)
        except ValueError:
            return valor
    if isinstance(valor, datetime):
        if valor.tzinfo is not None:
            valor = valor.astimezone(UTC)
        return valor.strftime("%Y-%m-%d %H:%M UTC")
    return str(valor)


def _num(valor: Any, formato: str = "{:,}") -> str:
    """Un número con separador de miles español (`1.234`)."""
    if valor is None:
        return "—"
    try:
        s = formato.format(valor)
    except (TypeError, ValueError):  # un texto donde se esperaba un número
        return str(valor)
    return s.replace(",", "\0").replace(".", ",").replace("\0", ".")


def _pct(parte: int, total: int) -> str:
    return _num(100.0 * parte / total, "{:.1f}") + " %" if total else "—"


def _detalle_payload(payload: Any) -> str:
    """Los primeros campos de una fila de auditoría, en una línea corta."""
    if not isinstance(payload, Mapping) or not payload:
        return ""
    partes = []
    for clave, valor in list(payload.items())[:4]:
        if isinstance(valor, (dict, list)):
            valor = json.dumps(valor, ensure_ascii=False, default=str)
        partes.append(f"{clave}={valor}")
    s = ", ".join(partes)
    return s if len(s) <= _MAX_DETALLE else s[: _MAX_DETALLE - 3] + "..."


# --- Armado ---
_TINTA = colors.HexColor("#1f2328")
_GRIS = colors.HexColor("#59636e")
_LINEA = colors.HexColor("#d0d7de")
_FONDO = colors.HexColor("#f6f8fa")
_AVISO = colors.HexColor("#9a3412")

#: Ancho útil de la página: A4 menos los márgenes.
_ANCHO_MM = 174


def _estilos() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    cuerpo = ParagraphStyle(
        "cuerpo", parent=base["BodyText"], fontName="Helvetica", fontSize=9, leading=12,
        textColor=_TINTA,
    )
    celda = ParagraphStyle("celda", parent=cuerpo, fontSize=8, leading=10)
    return {
        "titulo": ParagraphStyle(
            "titulo", parent=cuerpo, fontName="Helvetica-Bold", fontSize=16, leading=20,
            spaceAfter=2,
        ),
        "subtitulo": ParagraphStyle(
            "subtitulo", parent=cuerpo, fontSize=10.5, leading=14, textColor=_GRIS, spaceAfter=6,
        ),
        "seccion": ParagraphStyle(
            "seccion", parent=cuerpo, fontName="Helvetica-Bold", fontSize=11.5, leading=15,
            spaceBefore=10, spaceAfter=4,
        ),
        "sub": ParagraphStyle(
            "sub", parent=cuerpo, fontName="Helvetica-Bold", fontSize=9.5, spaceBefore=6,
            spaceAfter=3,
        ),
        "cuerpo": cuerpo,
        "celda": celda,
        "celda_b": ParagraphStyle("celda_b", parent=celda, fontName="Helvetica-Bold"),
        "mono": ParagraphStyle("mono", parent=celda, fontName="Courier", fontSize=7.5),
        "nota": ParagraphStyle("nota", parent=cuerpo, fontSize=8, leading=10.5, textColor=_GRIS),
        "aviso": ParagraphStyle(
            "aviso", parent=cuerpo, fontName="Helvetica-Bold", textColor=_AVISO,
            borderColor=_AVISO, borderWidth=0.8, borderPadding=5, spaceBefore=6, spaceAfter=10,
        ),
    }


_ESTILO_TABLA = TableStyle(
    [
        ("BACKGROUND", (0, 0), (-1, 0), _FONDO),
        ("LINEBELOW", (0, 0), (-1, 0), 0.8, _LINEA),
        ("LINEBELOW", (0, 1), (-1, -1), 0.3, _LINEA),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
)
_ESTILO_FICHA = TableStyle(
    [
        ("BACKGROUND", (0, 0), (0, -1), _FONDO),
        ("LINEBELOW", (0, 0), (-1, -1), 0.3, _LINEA),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 3),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ("LEFTPADDING", (0, 0), (-1, -1), 4),
        ("RIGHTPADDING", (0, 0), (-1, -1), 4),
    ]
)


class _Documento:
    """Acumula los bloques de un informe; `pdf()` los imprime."""

    def __init__(self) -> None:
        self.estilos = _estilos()
        self.bloques: list[Any] = []

    def parrafo(self, valor: Any, estilo: str = "cuerpo") -> None:
        self.bloques.append(Paragraph(_e(valor), self.estilos[estilo]))

    def seccion(self, titulo: str) -> None:
        self.parrafo(titulo, "seccion")

    def espacio(self, alto_mm: float = 2) -> None:
        self.bloques.append(Spacer(1, alto_mm * mm))

    def ficha(self, pares: Sequence[tuple[str, Any]]) -> None:
        """Una tabla de dos columnas: rótulo y valor."""
        filas = [
            [Paragraph(_e(k), self.estilos["celda_b"]), Paragraph(_e(v), self.estilos["celda"])]
            for k, v in pares
        ]
        tabla = Table(filas, colWidths=[44 * mm, (_ANCHO_MM - 44) * mm])
        tabla.setStyle(_ESTILO_FICHA)
        self.bloques.append(tabla)

    def tabla(
        self,
        encabezado: Sequence[str],
        filas: Sequence[Sequence[Any]],
        anchos_mm: Sequence[float],
        *,
        mono: Sequence[int] = (),
        tope: int | None = MAX_FILAS,
    ) -> None:
        """Una tabla con encabezado. `mono` son las columnas en fuente monoespaciada."""
        visibles = list(filas if tope is None else filas[:tope])
        datos = [[Paragraph(_e(h), self.estilos["celda_b"]) for h in encabezado]]
        for fila in visibles:
            datos.append(
                [
                    Paragraph(_e(v), self.estilos["mono" if i in mono else "celda"])
                    for i, v in enumerate(fila)
                ]
            )
        tabla = Table(datos, colWidths=[a * mm for a in anchos_mm], repeatRows=1)
        tabla.setStyle(_ESTILO_TABLA)
        self.bloques.append(tabla)
        if len(filas) > len(visibles):
            self.parrafo(f"Se muestran {len(visibles)} de {len(filas)}.", "nota")

    def pdf(self, *, titulo: str, generado_por: str, generado_en: datetime) -> bytes:
        pie = texto(f"METRIAGE · {titulo} · generado el {fecha(generado_en)} por {generado_por}")
        if len(pie) > 150:
            pie = pie[:147] + "..."

        def _pie(canvas: Any, documento: Any) -> None:
            canvas.saveState()
            canvas.setFont("Helvetica", 7)
            canvas.setFillColor(_GRIS)
            canvas.drawString(18 * mm, 10 * mm, pie)
            canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"página {documento.page}")
            canvas.restoreState()

        buf = BytesIO()
        plantilla = SimpleDocTemplate(
            buf,
            pagesize=A4,
            leftMargin=18 * mm,
            rightMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
            title=texto(titulo),
            author=texto(generado_por),
            creator="METRIAGE",
            subject=texto(titulo),
            # mismo contenido, mismo archivo: sin fecha de creación ni id aleatorio
            invariant=1,
        )
        plantilla.build(self.bloques, onFirstPage=_pie, onLaterPages=_pie)
        return buf.getvalue()


# --- Informe técnico del incidente ---
def informe_tecnico(
    alerta: Mapping[str, Any],
    *,
    estado: str,
    terminal: bool,
    firmado_por: str | None,
    playbooks: Sequence[Mapping[str, Any]],
    huellas: Sequence[Mapping[str, Any]],
    historial: Sequence[Mapping[str, Any]] | None,
    generado_por: str,
    generado_en: datetime,
) -> bytes:
    """El informe técnico de un incidente.

    `alerta` es el detalle de `GET /alerts/{id}`. Si el estado no es `terminal`, el
    informe se rotula preliminar. `historial` es `None` si quien descarga no tiene
    `audit:read`.
    """
    d = _Documento()
    cod = codigo(int(alerta["id"]))
    d.parrafo(f"Informe técnico del incidente {cod}", "titulo")
    d.parrafo(alerta.get("title") or "Sin título", "subtitulo")

    principal = alerta.get("merged_into")
    if principal:
        d.parrafo(
            f"Esta alerta fue absorbida por {codigo(int(principal['id']))} "
            f"({principal.get('title') or 'sin título'}): el incidente se investiga y se "
            "resuelve en la principal, que tiene su propio informe.",
            "aviso",
        )
    elif not terminal:
        d.parrafo(
            f"INFORME PRELIMINAR. El incidente sigue abierto (estado: {estado}). Lo que sigue "
            "es su estado al momento de generar el informe.",
            "aviso",
        )

    _resumen_de_la_alerta(d, alerta, estado)
    _activos(d, alerta)
    _explicacion(d, alerta.get("explanation"))
    _veredicto(d, alerta, firmado_por)
    _guias(d, playbooks)
    _relacionadas(d, alerta)
    _huella(d, huellas, historial)

    if alerta.get("masked_entities"):
        d.espacio(3)
        d.parrafo(
            "Los datos personales aparecen con el nivel del rol de quien generó el informe: "
            f"{len(alerta['masked_entities'])} identidad(es) salen seudonimizadas.",
            "nota",
        )
    return d.pdf(
        titulo=f"Informe técnico {cod}", generado_por=generado_por, generado_en=generado_en
    )


def _resumen_de_la_alerta(d: _Documento, a: Mapping[str, Any], estado: str) -> None:
    d.seccion("Resumen")
    severidad = SEVERIDAD.get(a.get("severity") or "", a.get("severity") or "—")
    if a.get("severity_reason"):
        severidad += f" — {a['severity_reason']}"
    ventana = a.get("window") or {}
    mitre = ", ".join(
        f"{m.get('id')} {m.get('name') or ''}".strip() for m in a.get("mitre") or []
    )
    pares: list[tuple[str, Any]] = [
        ("Estado", estado),
        ("Severidad", severidad),
        (
            "Score del modelo",
            f"{_num(a.get('score'), '{:.3f}')} (confianza {_num(a.get('confidence'), '{:.1f}')} %)",
        ),
        ("Creada", fecha(a.get("created_at"))),
        ("Ventana analizada", f"{fecha(ventana.get('start'))} a {fecha(ventana.get('end'))}"),
        (
            "Reobservaciones",
            f"{a.get('occurrences') or 1} ventana(s) · última {fecha(a.get('last_seen_at'))}",
        ),
        ("Entorno", a.get("environment") or "—"),
        ("Equipo", a.get("team") or "—"),
        ("Analista a cargo", a.get("analyst") or "sin asignar"),
        ("Técnicas MITRE ATT&CK", mitre or "—"),
        ("SLA de atención", _sla(a)),
    ]
    if a.get("escalated_at"):
        pares.append(("Escalación", _escalacion(a)))
    if a.get("auto_close_rule"):
        regla = REGLA.get(a["auto_close_rule"], a["auto_close_rule"])
        if a.get("suppressed_reason"):
            regla += f" — {a['suppressed_reason']}"
        pares.append(("Regla determinista", regla))
    d.ficha(pares)
    if a.get("description"):
        d.parrafo("Descripción", "sub")
        d.parrafo(a["description"])


def _sla(a: Mapping[str, Any]) -> str:
    if not a.get("sla_deadline"):
        return "Sin plazo"
    s = f"Plazo {fecha(a['sla_deadline'])}"
    return s + " · VENCIDO sin respuesta" if a.get("sla_breached") else s


def _escalacion(a: Mapping[str, Any]) -> str:
    s = f"A {a.get('escalated_to_name') or 'un líder'} el {fecha(a.get('escalated_at'))}"
    s += (
        " · automática, por SLA vencido"
        if a.get("escalated_auto")
        else f" · por {a.get('escalated_by_name') or 'un analista'}"
    )
    if a.get("escalation_reason"):
        s += f" · motivo: {a['escalation_reason']}"
    return s


def _activos(d: _Documento, a: Mapping[str, Any]) -> None:
    d.seccion("Activos y conexiones")
    d.ficha([("Activos involucrados", ", ".join(a.get("target_nodes") or []) or "—")])
    aristas = list(a.get("target_edges") or [])
    if not aristas:
        d.parrafo("La alerta no trae conexiones estructuralmente novedosas.", "nota")
        return
    d.parrafo("Conexiones novedosas (no están en la topología validada)", "sub")
    d.tabla(
        ("Origen", "Destino", "Clase", "Protocolo", "Bytes"),
        [
            (e.get("src"), e.get("dst"), e.get("rel") or "CONECTO", e.get("proto") or "—",
             _num(e.get("bytes")))
            for e in aristas
        ],
        (52, 52, 26, 22, 22),
    )


def _explicacion(d: _Documento, x: Mapping[str, Any] | None) -> None:
    d.seccion("Explicación del modelo")
    if not x:
        d.parrafo("La alerta todavía no tiene explicación.", "nota")
        return
    if x.get("text"):
        d.parrafo(x["text"])
        d.espacio()
    params = x.get("params") or {}
    d.ficha(
        [
            ("Modelo", x.get("model_version") or "cold-start (sin checkpoint)"),
            ("Atribución de variables", x.get("method") or "sin atribución registrada"),
            ("Generada", fecha(x.get("generated_at"))),
        ]
    )

    sub = x.get("subgraph") or {}
    d.parrafo("Estructura: qué parte del grafo pesó (GNNExplainer)", "sub")
    if sub.get("top_peers"):
        d.parrafo("Pares más relevantes: " + ", ".join(str(p) for p in sub["top_peers"]))
    aristas = list(sub.get("edges") or [])
    if aristas:
        d.tabla(
            ("Origen", "Destino", "Clase", "Novedosa"),
            [
                (e.get("src"), e.get("dst"), e.get("rel") or "CONECTO",
                 "sí" if e.get("novel") else "no")
                for e in aristas
            ],
            (62, 62, 30, 20),
        )
    else:
        d.parrafo("Sin aristas en el subgrafo explicado.", "nota")

    ig = {k: float(v) for k, v in (x.get("feature_attribution") or {}).items()}
    mascara = {k: float(v) for k, v in (x.get("features") or {}).items()}
    d.parrafo("Variables: cuáles y con qué signo (Integrated Gradients)", "sub")
    if not ig and not mascara:
        d.parrafo("La explicación no trae atribución de variables.", "nota")
        return
    nombres = sorted(
        set(ig) | set(mascara), key=lambda n: (-abs(ig.get(n, 0.0)), -mascara.get(n, 0.0), n)
    )
    d.tabla(
        ("Variable", "Contribución IG", "Efecto en el score", "Máscara GNNExplainer"),
        [
            (
                n,
                _num(ig[n], "{:+.4f}") if n in ig else "—",
                ("lo sube" if ig[n] > 0 else "lo baja" if ig[n] < 0 else "neutro") if n in ig else "—",
                _num(mascara[n], "{:.3f}") if n in mascara else "—",
            )
            for n in nombres
        ],
        (64, 36, 38, 36),
        mono=(0,),
        tope=12,
    )
    if ig and "logit" in params and "baseline_logit" in params:
        logit, base = float(params["logit"]), float(params["baseline_logit"])
        d.parrafo(
            f"Completitud: las contribuciones suman {_num(sum(ig.values()), '{:+.4f}')}, que es "
            f"el logit de la alerta ({_num(logit, '{:.4f}')}) menos el de la referencia «sin "
            f"novedad y todo validado» ({_num(base, '{:.4f}')}). La máscara de GNNExplainer es "
            "una magnitud sin signo: dice qué miró el explicador, no hacia dónde empuja.",
            "nota",
        )


def _veredicto(d: _Documento, a: Mapping[str, Any], firmado_por: str | None) -> None:
    d.seccion("Veredicto")
    res = a.get("resolution")
    pendientes = a.get("proposals") or []
    if not res:
        d.parrafo("Sin veredicto vigente.", "nota")
    else:
        if res.get("auto"):
            origen = "regla determinista, revisada por un analista" if res.get("reviewed") else (
                "regla determinista, sin revisar"
            )
        else:
            origen = f"analista ({firmado_por})" if firmado_por else "analista"
        graduadas = res.get("graduated_edges") or []
        confirmadas = res.get("confirmed_edges") or []
        d.ficha(
            [
                ("Veredicto", VEREDICTO.get(res.get("verdict") or "", res.get("verdict"))),
                ("Fecha", fecha(res.get("resolved_at"))),
                ("Origen", origen),
                ("Notas", res.get("notes") or "—"),
                ("Graduadas al backbone", _pares_texto(graduadas)),
                ("Confirmadas maliciosas", _pares_texto(confirmadas)),
            ]
        )
    if pendientes:
        d.parrafo(
            f"{len(pendientes)} veredicto(s) propuesto(s) por terceros esperan la aprobación de "
            "personal interno (ADR-27).",
            "nota",
        )


def _pares_texto(pares: Sequence[Mapping[str, Any]]) -> str:
    if not pares:
        return "ninguna"
    s = "; ".join(f"{p.get('src')} - {p.get('dst')}" for p in pares[:MAX_FILAS])
    return f"{len(pares)}: {s}" + (" ..." if len(pares) > MAX_FILAS else "")


def _guias(d: _Documento, playbooks: Sequence[Mapping[str, Any]]) -> None:
    d.seccion("Playbook de respuesta")
    if not playbooks:
        d.parrafo("Ningún playbook aplica a las técnicas de esta alerta.", "nota")
        return
    for pb in playbooks:
        cabecera = (
            f"{pb.get('name')} · versión {pb.get('version')} · "
            f"{pb.get('done', 0)} de {pb.get('total', 0)} pasos hechos"
        )
        if pb.get("outdated"):
            cabecera += " · la plantilla cambió después de empezarlo"
        d.parrafo(cabecera, "sub")
        d.tabla(
            ("Hecho", "Fase", "Paso", "Quién", "Cuándo"),
            [
                (
                    "[x]" if p.get("done") else "[ ]",
                    FASE.get(p.get("phase") or "", p.get("phase")),
                    p.get("text"),
                    p.get("done_by") or "—",
                    fecha(p.get("done_at")) if p.get("done") else "—",
                )
                for p in pb.get("steps") or []
            ],
            (12, 24, 80, 28, 30),
            tope=None,
        )


def _relacionadas(d: _Documento, a: Mapping[str, Any]) -> None:
    absorbidas = list(a.get("merged") or [])
    if absorbidas:
        d.seccion("Alertas absorbidas en este incidente")
        d.tabla(
            ("Código", "Título", "Severidad", "Creada", "Absorbida"),
            [
                (codigo(int(m["id"])), m.get("title"), SEVERIDAD.get(m.get("severity") or "", "—"),
                 fecha(m.get("created_at")), fecha(m.get("merged_at")))
                for m in absorbidas
            ],
            (20, 78, 18, 29, 29),
        )
    correlacionadas = list(a.get("correlated") or [])
    if correlacionadas:
        d.seccion("Incidentes correlacionados (comparten activos)")
        d.tabla(
            ("Código", "Título", "Severidad", "Estado"),
            [
                (codigo(int(c["id"])), c.get("title"), SEVERIDAD.get(c.get("severity") or "", "—"),
                 c.get("status"))
                for c in correlacionadas
            ],
            (20, 104, 22, 28),
        )


def _huella(
    d: _Documento,
    huellas: Sequence[Mapping[str, Any]],
    historial: Sequence[Mapping[str, Any]] | None,
) -> None:
    d.seccion("Huella de auditoría")
    d.parrafo(
        "Huella SHA-256 de la versión de cada decisión que cita este informe, tal como quedó "
        "asentada en la cadena de auditoría. El verificador (python -m services.common.custodia) "
        "la recalcula desde la base y la compara.",
        "nota",
    )
    d.tabla(
        ("Decisión", "Asiento", "Asentada", "SHA-256"),
        [
            (
                f"{_OBJETO.get(h.get('tabla') or '', h.get('tabla'))} #{h.get('id')}",
                str(h["chain_seq"]) if h.get("chain_seq") is not None else "—",
                fecha(h.get("ts")),
                h.get("huella") or "sin asiento",
            )
            for h in huellas
        ],
        (32, 18, 30, 94),
        mono=(3,),
        tope=None,
    )
    d.parrafo("Historial de acciones sobre la alerta", "sub")
    if historial is None:
        d.parrafo("El historial de acciones requiere el permiso audit:read.", "nota")
        return
    if not historial:
        d.parrafo("Sin acciones registradas.", "nota")
        return
    d.tabla(
        ("Fecha", "Quién", "Acción", "Resultado", "Detalle"),
        [
            (fecha(f.get("ts")), f.get("actor") or "—", f.get("action"), f.get("outcome") or "—",
             _detalle_payload(f.get("payload")))
            for f in historial
        ],
        (28, 26, 34, 16, 70),
        tope=None,
    )


# --- Reporte ejecutivo del período ---
def reporte_ejecutivo(
    *,
    days: int,
    resumen: Mapping[str, Any],
    severidad: Mapping[str, int],
    pilares: Mapping[str, int],
    analistas: Sequence[Mapping[str, Any]],
    cadena: Mapping[str, Any] | None,
    generado_por: str,
    generado_en: datetime,
) -> bytes:
    """El reporte del período para la dirección.

    `resumen` y `analistas` salen de `dashboard.resumen` y `dashboard.rendimiento`;
    `cadena` es la verificación de la cadena de custodia, o `None` sin `audit:read`.
    """
    d = _Documento()
    d.parrafo(f"Reporte ejecutivo del SOC — últimos {days} días", "titulo")
    d.parrafo(
        f"Período: {fecha(generado_en - timedelta(days=days))} a {fecha(generado_en)}",
        "subtitulo",
    )

    r = resumen
    d.seccion("Indicadores")
    d.ficha(
        [
            ("Incidentes del período", _num(r.get("total"))),
            ("Abiertos ahora", _num(r.get("open"))),
            ("Críticos activos ahora", _num(r.get("critical_active"))),
            (
                "MTTR",
                f"{_num(r.get('mttr_min'), '{:.1f}')} min · sobre {_num(r.get('mttr_alerts'))} "
                "alerta(s) con veredicto humano"
                if r.get("mttr_alerts")
                else "Sin veredictos de analista en el período",
            ),
            (
                "Cerrados por regla de supresión",
                f"{_num(r.get('rule_closed_pct'), '{:.1f}')} % · {_num(r.get('rule_closed'))} de "
                f"{_num(r.get('closed_total'))} cerrados",
            ),
            ("No llegaron a la bandeja (supresión)", _num(r.get("suppressed_by_feedback"))),
            ("Cierres por severidad sin revisar", _num(r.get("rule_proposals_pending"))),
            ("SLA vencidos sin respuesta", _num(r.get("sla_breached"))),
            (
                "Conexiones graduadas / confirmadas",
                f"{_num(r.get('graduated_edges'))} al backbone validado · "
                f"{_num(r.get('confirmed_edges'))} maliciosas",
            ),
        ]
    )

    total = int(r.get("total") or 0)
    d.seccion("Incidentes por severidad")
    d.tabla(
        ("Severidad", "Incidentes", "Del total"),
        [(SEVERIDAD.get(s, s), _num(n), _pct(n, total)) for s, n in severidad.items()],
        (80, 47, 47),
        tope=None,
    )
    d.seccion("Incidentes por pilar")
    d.tabla(
        ("Pilar", "Incidentes", "Del total"),
        [(PILAR.get(p, p), _num(n), _pct(n, total)) for p, n in pilares.items()],
        (80, 47, 47),
        tope=None,
    )
    d.parrafo(
        "El pilar de un incidente es el de la clase de conexión novedosa que lo nombra; uno sin "
        "conexiones novedosas no se puede ubicar en ninguno.",
        "nota",
    )

    d.seccion("Rendimiento por analista")
    if not analistas:
        d.parrafo("Ningún analista tuvo carga, veredictos ni escalaciones en el período.", "nota")
    else:
        d.tabla(
            ("Analista", "Equipo", "Abiertos", "Críticos", "Resueltos", "MTTR (min)", "Escaló",
             "Le escalaron", "Por SLA"),
            [
                (
                    a.get("name") or "—",
                    a.get("team") or "—",
                    _num(a.get("open")),
                    _num(a.get("critical")),
                    _num(a.get("resolved_count")),
                    _num(a.get("mttr_min"), "{:.1f}"),
                    _num(a.get("escalations_out")),
                    _num(a.get("escalations_in")),
                    _num(a.get("escalations_in_sla")),
                )
                for a in analistas
            ],
            (34, 26, 15, 15, 17, 18, 15, 17, 17),
            tope=None,
        )

    _custodia(d, cadena)

    d.seccion("Cómo leer este reporte")
    d.parrafo(
        "Los incidentes se cuentan por su fecha de creación y sólo los que llegaron a la "
        "bandeja: las alertas absorbidas por una fusión cuentan en su principal y las cerradas "
        "por la regla determinista de supresión se informan aparte. «Abiertos» y «críticos "
        "activos» son el estado al generar el reporte. El MTTR es el tiempo desde que nace la "
        "alerta hasta su primer veredicto humano vigente: un veredicto revertido no cuenta. Un "
        "SLA vencido no se atribuye a ningún analista, porque el plazo sólo vence sobre alertas "
        "sin asignar; las que la escalación automática le llevó a un líder figuran en su "
        "columna «Por SLA». La plataforma cierra alertas sólo bajo la regla determinista de "
        "supresión, y los veredictos no reentrenan el modelo: cambian el grafo.",
        "nota",
    )
    return d.pdf(
        titulo=f"Reporte ejecutivo ({days} días)",
        generado_por=generado_por,
        generado_en=generado_en,
    )


def _custodia(d: _Documento, cadena: Mapping[str, Any] | None) -> None:
    d.seccion("Cadena de custodia")
    if cadena is None:
        d.parrafo("El estado de la cadena de custodia requiere el permiso audit:read.", "nota")
        return
    decisiones = cadena.get("decisiones") or {}
    sello = cadena.get("ultimo_sello")
    d.ficha(
        [
            ("Cadena de auditoría", "Íntegra" if cadena.get("integra") else "CON PROBLEMAS"),
            ("Eslabones verificados", _num(cadena.get("eslabones"))),
            ("Último hash", cadena.get("ultimo_hash") or "—"),
            (
                "Decisiones verificadas",
                " · ".join(f"{_num(n)} {_OBJETOS.get(t, t)}" for t, n in decisiones.items()) or "—",
            ),
            (
                "Último sello",
                f"#{sello.get('seq')} del {fecha(sello.get('sealed_at'))}, cubre hasta "
                f"{fecha(sello.get('hasta'))}"
                + (" · con sello de tiempo (TSA)" if sello.get("tsa") else "")
                if sello
                else "Todavía no hay sellos",
            ),
            ("Verificada", fecha(cadena.get("verified_at"))),
        ]
    )
    problemas = list(cadena.get("problemas") or [])
    if problemas:
        d.parrafo("Problemas encontrados", "sub")
        for p in problemas[:MAX_FILAS]:
            d.parrafo(f"- {p}")
        if len(problemas) > MAX_FILAS:
            d.parrafo(f"Se muestran {MAX_FILAS} de {len(problemas)}.", "nota")
    d.parrafo(
        "Se verificó la cadena de PostgreSQL al generar el reporte. Los lotes de ClickHouse y las "
        "firmas de los sellos se verifican con python -m services.common.custodia, contra las "
        "claves del acta.",
        "nota",
    )
