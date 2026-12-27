"""NLG determinista: redacta la justificación de una alerta con plantillas en español.

Cruza el subgrafo de GNNExplainer y la atribución de Integrated Gradients con la ficha del
activo. Son funciones puras, sin modelos generativos: la misma entrada da siempre el mismo
texto.
"""

from __future__ import annotations

import math
from typing import Any

from services.common.auto_close import FEEDBACK_FP_SIN_NOVEDAD, SEVERIDAD_AUTO_RESUELTA
from services.common.graph import (
    ACTIVITY_RELS,
    DEFAULT_REL,
    dominant_rel,
    lectura_de,
    nombre_visible,
)
from services.xai_nlg.explain import ATTRIBUTION_UNAVAILABLE, IG_METHOD

# Etiquetas legibles de todas las features de `loader.FEATURE_NAMES` (lo verifica un test).
_FEATURE_LABELS: dict[str, str] = {
    "out_flows": "volumen de conexiones salientes",
    "in_flows": "volumen de conexiones entrantes",
    "out_bytes_log": "bytes enviados",
    "in_bytes_log": "bytes recibidos",
    "distinct_peers": "cantidad de pares distintos contactados",
    "novel_edges": "conexiones estructuralmente novedosas",
    "validated_frac": "proporción de conexiones ya validadas",
    "degree": "grado del activo en el grafo de la ventana",
    "total_events": "eventos del activo en la ventana",
    "local_clustering": "agrupamiento local de sus vecinos",
    "k_core": "densidad de su vecindario (núcleo k)",
    "p1_auth_events": "autenticaciones originadas",
    "p1_auth_targets": "destinos de autenticación distintos",
    "p1_failed_logins": "autenticaciones fallidas",
    "p1_novel_auth": "autenticaciones nunca vistas (usuario → host)",
    "p2_exec_events": "ejecuciones de procesos",
    "p2_distinct_binaries": "binarios distintos ejecutados",
    "p2_novel_binaries": "binarios nunca ejecutados en este host",
    "p3_flow_events": "flujos de red",
    "p3_distinct_ports": "puertos distintos",
    "p3_novel_peers": "pares de red nunca vistos",
    "p4_req_events": "peticiones a aplicaciones",
    "p4_distinct_objects": "endpoints u objetos distintos pedidos",
    "p4_payload_log": "volumen de las peticiones",
    "p4_novel_objects": "endpoints u objetos nunca pedidos",
    "mask_identity": "sensor de identidad disponible",
    "mask_host": "sensor de host disponible",
    "mask_network": "sensor de red disponible",
    "mask_appdb": "sensor de aplicación y base de datos disponible",
}

# Una contribución menor no se nombra: con 2 decimales se imprimiría «+0.00».
_ATRIBUCION_MINIMA = 5e-3

_SEVERITY_ES: dict[str, str] = {
    "critical": "crítica",
    "high": "alta",
    "medium": "media",
    "low": "baja",
}


def top_features(importance: dict[str, float], k: int = 3) -> list[tuple[str, float]]:
    """Las `k` features de mayor `|valor|`, con desempate por nombre.

    Va en valor absoluto porque una feature que baja el riesgo también explica el score.
    """
    return sorted(importance.items(), key=lambda kv: (-abs(kv[1]), kv[0]))[:k]


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def _feature_phrase(
    feature_attribution: dict[str, float] | None,
    attribution_method: str,
    logit: float | None,
    baseline_logit: float | None,
    k: int = 3,
) -> str:
    """Qué variables explican el score y hacia dónde empujan (Integrated Gradients, ADR-15).

    Sin modelo servido no hay gradiente, y el texto lo dice.
    """
    if attribution_method != IG_METHOD or feature_attribution is None:
        return (
            "Atribución por feature no disponible: no hay un modelo entrenado servido, "
            "así que no hay gradiente del que derivarla (el score sale de la heurística "
            "de novedad estructural)."
        )
    contrafactico = ""
    if logit is not None and baseline_logit is not None:
        contrafactico = (
            f"Frente al mismo activo sin novedad estructural y con todas sus conexiones "
            f"validadas, el modelo pasa de un score {_sigmoid(baseline_logit):.2f} a "
            f"{_sigmoid(logit):.2f}. "
        )
    tops = [
        (name, v)
        for name, v in top_features(feature_attribution, k)
        if abs(v) >= _ATRIBUCION_MINIMA
    ]
    if not tops:
        return (
            f"{contrafactico}La novedad estructural y la falta de validación no explican "
            f"este score: sin ellas el modelo le daría prácticamente el mismo."
        )
    partes = [
        f"{_FEATURE_LABELS.get(name, name)} ({v:+.2f}, "
        f"{'aumenta' if v > 0 else 'reduce'} el riesgo)"
        for name, v in tops
    ]
    suma = ""
    if logit is not None and baseline_logit is not None:
        suma = (
            f" Las contribuciones suman {math.fsum(feature_attribution.values()):+.2f}, "
            f"que es el logit ({logit:.2f}) menos el de esa referencia ({baseline_logit:.2f})."
        )
    # «valor actual»: sin aclararlo, «proporción de conexiones ya validadas (+0.76, aumenta
    # el riesgo)» se leería como que validar sube el riesgo.
    return (
        f"{contrafactico}Lo explican (aporte del valor actual de cada variable frente a "
        f"esa referencia, Integrated Gradients): {', '.join(partes)}.{suma}"
    )


#: Cuántos pares se nombran por frase; el resto se cuenta («y 4 más»).
_MAX_PARES = 5


def _lista(nombres: list[str]) -> str:
    if len(nombres) <= _MAX_PARES:
        return ", ".join(nombres)
    return f"{', '.join(nombres[:_MAX_PARES])} y {len(nombres) - _MAX_PARES} más"


def _detalle_de_red(aristas: list[dict]) -> str:
    """` (TCP · puertos 445, 3389)`: protocolo y puertos de las aristas de red."""
    protos = sorted({e.get("proto") for e in aristas if e.get("proto")})
    puertos = sorted({int(p) for e in aristas for p in e.get("ports") or []})
    trozos = []
    if protos:
        trozos.append(", ".join(protos))
    if puertos:
        trozos.append(("puerto " if len(puertos) == 1 else "puertos ")
                      + ", ".join(str(p) for p in puertos))
    return f" ({' · '.join(trozos)})" if trozos else ""


def _novel_phrase(node_id: str, subgraph_edges: list[dict], top_peers: list[str]) -> str:
    """Qué es lo nuevo, con la lectura del pilar que lo produjo (ADR-11).

    Sólo nombra pares novedosos. `top_peers` incluye también pares validados, así que se usa
    para ordenar y no agrega ninguno.
    """
    novel = [e for e in subgraph_edges if e.get("novel")]
    if not novel:
        return (
            "No se observaron conexiones estructuralmente novedosas: la anomalía "
            "proviene de un cambio en el patrón temporal de actividad."
        )
    rango = {p: i for i, p in enumerate(top_peers or [])}

    def par(e: dict) -> str:
        return e["dst"] if e.get("src") == node_id else e["src"]

    por_rel: dict[str, list[dict]] = {}
    for e in novel:
        por_rel.setdefault(e.get("rel") or DEFAULT_REL, []).append(e)
    dominante = dominant_rel(novel)
    orden = [dominante] + sorted(
        (r for r in por_rel if r != dominante),
        key=lambda r: ACTIVITY_RELS.index(r) if r in ACTIVITY_RELS else len(ACTIVITY_RELS),
    )

    frases: list[str] = []
    for rel in orden:
        lectura = lectura_de(rel)
        for es_origen in (True, False):
            grupo = [e for e in por_rel[rel] if (e.get("src") == node_id) is es_origen]
            if not grupo:
                continue
            pares = list(dict.fromkeys(
                par(e) for e in sorted(grupo, key=lambda e: (rango.get(par(e), len(rango)), par(e)))
            ))
            plantilla = lectura.como_origen if es_origen else lectura.como_destino
            detalle = _detalle_de_red(grupo) if rel == DEFAULT_REL else ""
            frases.append(
                f"{plantilla.format(n=len(pares), detalle=detalle)}: "
                f"{_lista([nombre_visible(p) for p in pares])}"
            )
    principal, *otras = frases
    extra = f" Además, {'; '.join(otras)}." if otras else ""
    return (
        f"Respecto de la topología validada, {principal}.{extra} "
        f"{lectura_de(dominante).lectura}"
    )


def _feedback_phrase(severity_reason: str | None, suppressed_reason: str | None) -> str:
    """Frase de la escalada o la supresión, ya redactada por `scoring.apply_feedback_policy`."""
    if suppressed_reason:
        return f" Bucle de feedback — {suppressed_reason}"
    if severity_reason:
        return f" Bucle de feedback — {severity_reason}"
    return ""


def _auto_close_phrase(auto_close_rule: str | None, severity_es: str) -> str:
    """Frase de la regla de severidad, que **propone** el cierre y no cierra la alerta.

    La regla de supresión tiene su propia frase en `render_explanation`.
    """
    if auto_close_rule != SEVERIDAD_AUTO_RESUELTA:
        return ""
    return (
        f" Cierre propuesto por regla ({SEVERIDAD_AUTO_RESUELTA}): la severidad "
        f"{severity_es} está configurada para auto-resolución en el SOC. La propuesta "
        f"no cierra la alerta: confirmala o corregila con tu veredicto."
    )


def _context_phrase(asset_ctx: dict[str, Any] | None) -> str:
    """Rol, criticidad y dueño del activo.

    El dueño es texto libre: la API lo oculta a quien no ve las notas
    (`alerts._enmascarar_detalle`).
    """
    if not asset_ctx:
        return ""
    role = asset_ctx.get("role") or asset_ctx.get("labels")
    crit = asset_ctx.get("criticality")
    owner = asset_ctx.get("owner")
    trozos = []
    if role:
        trozos.append(f"rol del activo: {role}")
    if crit:
        trozos.append(f"criticidad: {crit}")
    if owner:
        trozos.append(f"dueño: {owner}")
    return f" Contexto empresarial — {'; '.join(trozos)}." if trozos else ""


def render_explanation(
    node_id: str,
    severity: str,
    score: float,
    method: str,
    subgraph_edges: list[dict],
    top_peers: list[str],
    asset_ctx: dict[str, Any] | None = None,
    severity_reason: str | None = None,
    suppressed_reason: str | None = None,
    auto_close_rule: str | None = None,
    feature_attribution: dict[str, float] | None = None,
    attribution_method: str = "unavailable",
    logit: float | None = None,
    baseline_logit: float | None = None,
    motivo: str | None = None,
) -> str:
    """Redacta la justificación determinista de una alerta.

    `method` y `attribution_method` indican si hubo GNNExplainer e Integrated Gradients; si
    faltó la atribución, el texto lo dice. `auto_close_rule` es la regla determinista que
    actuó sobre la alerta (`services.common.auto_close`). Con `method="unavailable"` no hubo
    explicación: el texto da el `motivo` y no afirma nada sobre el modelo ni la evidencia.
    """
    sev_es = _SEVERITY_ES.get(severity, severity)
    if method == ATTRIBUTION_UNAVAILABLE:
        return (
            f"El activo {nombre_visible(node_id)} generó una alerta de severidad {sev_es} "
            f"(score de anomalía {score:.2f}). No hay explicación disponible"
            f"{f': {motivo}' if motivo else ''}. No se calculó qué conexiones ni qué "
            "variables la produjeron. La detección no depende de la explicación: revisá la "
            "evidencia en el grafo y en la búsqueda de eventos."
            f"{_context_phrase(asset_ctx)}"
            f"{_feedback_phrase(severity_reason, suppressed_reason)}"
            f"{_auto_close_phrase(auto_close_rule, sev_es)}"
        )
    if method == "gnnexplainer" and attribution_method == IG_METHOD:
        metodo_txt = "GNNExplainer e Integrated Gradients sobre el STGCN"
    elif method == "gnnexplainer":
        metodo_txt = "GNNExplainer sobre el STGCN"
    else:
        metodo_txt = "atribución heurística"
    if suppressed_reason:
        recomendacion = (
            f"No requiere acción: la cerró la regla determinista de supresión "
            f"({FEEDBACK_FP_SIN_NOVEDAD}), que aplica el veredicto de falso positivo que "
            f"un analista ya había dado sobre este activo. Si el comportamiento cambia "
            f"(aparece una conexión nueva), la regla deja de aplicar y la alerta vuelve "
            f"a dispararse."
        )
    elif severity_reason:
        recomendacion = (
            "Este activo ya fue confirmado como amenaza: priorizá la contención y "
            "verificá si el alcance creció respecto del incidente anterior."
        )
    else:
        recomendacion = (
            "Si la conexión es legítima, marcá la alerta como falso positivo: el par se "
            "graduará al backbone validado y no volverá a "
            "dispararse. Si es sospechosa, marcala como amenaza confirmada: el par queda "
            "señalado y las alertas futuras sobre este activo "
            "suben de criticidad."
        )
    return (
        f"El activo {nombre_visible(node_id)} generó una alerta de severidad {sev_es} "
        f"(score de anomalía {score:.2f}). "
        f"{_novel_phrase(node_id, subgraph_edges, top_peers)} "
        f"{_feature_phrase(feature_attribution, attribution_method, logit, baseline_logit)}"
        f"{_context_phrase(asset_ctx)}"
        f"{_feedback_phrase(severity_reason, suppressed_reason)} "
        f"Método de explicación: {metodo_txt}. "
        f"{recomendacion}"
        f"{_auto_close_phrase(auto_close_rule, sev_es)}"
    )


def render_explicacion_no_disponible(node_id: str, severity: str, score: float, fallas: int) -> str:
    """Texto de una alerta cuya explicación falló `fallas` veces.

    Dice que falta la explicación, sin inventarla. El motivo técnico queda en `params`.
    """
    sev_es = _SEVERITY_ES.get(severity, severity)
    return (
        f"El activo {nombre_visible(node_id)} generó una alerta de severidad {sev_es} "
        f"(score de anomalía {score:.2f}). No hay explicación disponible: el explicador "
        f"falló {fallas} veces seguidas con esta alerta y se dejó de reintentar para no "
        "demorar a las demás. La detección no depende de la explicación: revisá la "
        "evidencia en el grafo y en la búsqueda de eventos. Si la alerta vuelve a "
        "observarse con otra evidencia, se intenta explicar de nuevo."
    )
