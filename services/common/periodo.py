"""Alcance de un período de observación y qué activo es interno (ADR-29).

Lo comparten la inferencia (retiene las alertas del alcance), mantenimiento (arma la
propuesta) y la SOC API (rechaza períodos superpuestos). Un alcance vacío es global. Un
rango CIDR sólo contiene nodos que son IPs: un usuario o un host entran a un período
acotado sólo si están en la lista de activos.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from dataclasses import dataclass

from services.common.graph import parse_node_key

Red = ipaddress.IPv4Network | ipaddress.IPv6Network
IP = ipaddress.IPv4Address | ipaddress.IPv6Address

#: Rangos internos por defecto. Los propios se suman con `soc_settings.internal_ranges`.
RFC1918: tuple[Red, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def ip_de(nodo: str) -> IP | None:
    """La IP de un nodo vivo (`10.0.0.1`, `ip::10.0.0.1`), o `None` si no es una.

    Un id con prefijo o namespace de dataset (`unsw:10.0.0.1`) también da `None`.
    """
    partes = parse_node_key(nodo)
    if partes is not None:
        tipo, namespace, ident = partes
        if tipo != "ip" or namespace:
            return None
        nodo = ident
    try:
        return ipaddress.ip_address(nodo)
    except ValueError:
        return None


def normalizar_cidrs(valores: Iterable[str]) -> list[str]:
    """Rangos validados, en forma canónica (`10.30.0.7/16` → `10.30.0.0/16`) y sin repetir.

    Lanza `ValueError` si alguno no es un rango.
    """
    out: list[str] = []
    for v in valores:
        texto = str(v).strip()
        if not texto:
            continue
        try:
            red = ipaddress.ip_network(texto, strict=False)
        except ValueError:
            raise ValueError(f"no es un rango CIDR válido: {texto!r}") from None
        if str(red) not in out:
            out.append(str(red))
    return out


def es_interno(nodo: str, rangos_propios: Iterable[Red] = ()) -> bool:
    """¿El nodo es un activo de la organización?

    Una IP lo es si cae en RFC 1918 o en un rango propio; los demás tipos, si no tienen
    namespace de dataset.
    """
    ip = ip_de(nodo)
    if ip is not None:
        return any(ip in red for red in (*RFC1918, *rangos_propios))
    partes = parse_node_key(nodo)
    if partes is not None:
        return partes[1] == ""
    # id legacy que no es IP ni clave: con prefijo de dataset (`unsw:10.0.0.1`) es externo
    return ":" not in nodo


@dataclass(frozen=True)
class Alcance:
    """Rangos y activos de un período. Los dos vacíos = global."""

    cidrs: tuple[Red, ...] = ()
    activos: frozenset[str] = frozenset()

    @classmethod
    def de(cls, cidrs: Iterable[str] = (), activos: Iterable[str] = ()) -> Alcance:
        return cls(
            cidrs=tuple(ipaddress.ip_network(c, strict=False) for c in cidrs if c),
            activos=frozenset(a for a in activos if a),
        )

    @property
    def es_global(self) -> bool:
        return not self.cidrs and not self.activos

    def contiene(self, nodo: str) -> bool:
        """¿El nodo está en el alcance?"""
        if self.es_global or nodo in self.activos:
            return True
        ip = ip_de(nodo)
        return ip is not None and any(ip in red for red in self.cidrs)

    def toca(self, a: str, b: str) -> bool:
        """¿El par tiene al menos un extremo en el alcance?"""
        return self.contiene(a) or self.contiene(b)

    def se_superpone(self, otro: Alcance) -> bool:
        """¿Comparten un activo o un rango? Un alcance global se superpone con cualquiera."""
        if self.es_global or otro.es_global:
            return True
        if self.activos & otro.activos:
            return True
        if any(a.version == b.version and a.overlaps(b) for a in self.cidrs for b in otro.cidrs):
            return True
        return any(otro.contiene(n) for n in self.activos) or any(
            self.contiene(n) for n in otro.activos
        )

    def a_dict(self) -> dict[str, list[str]]:
        return {
            "cidrs": [str(c) for c in self.cidrs],
            "activos": sorted(self.activos),
        }
