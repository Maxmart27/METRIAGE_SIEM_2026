"""Mapeo heurístico y determinista de una alerta a técnicas MITRE ATT&CK plausibles.

Usa las aristas novedosas y su clase (ADR-11), los puertos destino y la cantidad de
pares. Orienta al analista; no reemplaza su juicio.
"""

from __future__ import annotations

from services.common.graph import DEFAULT_REL

# Puerto destino → técnica típica. Sólo aplica a aristas de red.
_PORT_TECHNIQUE = {
    445: ("T1021.002", "Remote Services: SMB/Windows Admin Shares"),
    3389: ("T1021.001", "Remote Services: RDP"),
    22: ("T1021.004", "Remote Services: SSH"),
    5985: ("T1021.006", "Remote Services: WinRM"),
    5986: ("T1021.006", "Remote Services: WinRM"),
}

# Clase de arista (ADR-11) → técnica plausible cuando el par es novedoso. `CONECTO`
# se resuelve aparte (T1021 + puerto). El playbook de `T1213` cubre también a su
# subtécnica de bases de datos (`soc_api.playbooks.cubre`).
_REL_TECHNIQUE = {
    "AUTENTICO_EN": ("T1078", "Valid Accounts"),
    "EJECUTO": ("T1204", "User Execution"),
    "PIDIO": ("T1213", "Data from Information Repositories"),
    "CONSULTO": ("T1213.006", "Data from Information Repositories: Databases"),
}


def map_mitre(novel_edges: list[dict], distinct_peers: int = 0) -> list[dict]:
    """Devuelve `[{id, name}, ...]` de técnicas ATT&CK plausibles (deduplicado).

    `distinct_peers`: pares de red (`CONECTO`) del activo en la ventana, validados o no.
    """
    techniques: dict[str, str] = {}

    de_red = [e for e in novel_edges if (e.get("rel") or DEFAULT_REL) == DEFAULT_REL]
    if de_red:
        # conexión novedosa → movimiento lateral genérico, afinado por puerto
        techniques.setdefault("T1021", "Remote Services (movimiento lateral)")
        for e in de_red:
            for port in _edge_ports(e):
                if port in _PORT_TECHNIQUE:
                    tid, name = _PORT_TECHNIQUE[port]
                    techniques[tid] = name

    for e in novel_edges:
        rel = e.get("rel") or DEFAULT_REL
        if rel in _REL_TECHNIQUE:
            tid, name = _REL_TECHNIQUE[rel]
            techniques.setdefault(tid, name)

    # Muchos pares distintos y novedad de red → descubrimiento de servicios.
    if de_red and distinct_peers >= 10:
        techniques.setdefault("T1046", "Network Service Discovery")

    return [{"id": tid, "name": name} for tid, name in techniques.items()]


def _edge_ports(edge: dict) -> list[int]:
    """Puertos destino de la arista: la lista `ports` de la capa de actividad
    (`sinks.merge_activity`) o un puerto suelto. Vacío si no hay ninguno."""
    valores = list(edge.get("ports") or [])
    for key in ("dst_port", "dport", "port"):
        if edge.get(key) is not None:
            valores.append(edge[key])
    puertos: list[int] = []
    for val in valores:
        try:
            puertos.append(int(val))
        except (TypeError, ValueError):
            continue
    return puertos
