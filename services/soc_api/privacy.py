"""Enmascaramiento de datos personales según el rol, en cada salida de la API (ADR-25).

Las bases guardan el original; un `Masker` por request reescribe la respuesta según la
matriz rol × categoría (`privacy_policy`). Invariantes:

- El texto libre (título, descripción, explicación) también se enmascara, reemplazando las
  identidades conocidas de la alerta.
- Los seudónimos son estables (HMAC-SHA256): permiten correlacionar sin saber quién es.
- El nivel parcial lleva un sufijo del seudónimo (`10.20.1.x#k3j9q2m7xa`): sin él, dos IPs
  de la misma /24 se unirían en un nodo del grafo.
- La búsqueda no consulta en texto libre una categoría que el usuario no ve, porque los
  resultados delatarían la identidad. Se filtra por seudónimo.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

from services.common.config import settings
from services.common.graph import nombre_visible, parse_node_key
from services.common.identidad import normalizar_id

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

    from services.soc_api.rbac import CurrentUser

# --- Vocabulario ---
Nivel = Literal["completo", "parcial", "seudonimo", "oculto"]

#: Categorías de dato personal y los niveles que admite cada una, de mayor a menor
#: visibilidad. Una identidad del grafo nunca es `oculto`: hace falta un id para dibujarla.
NIVELES_POR_CATEGORIA: dict[str, tuple[Nivel, ...]] = {
    "usuario": ("completo", "parcial", "seudonimo"),
    "host_usuario": ("completo", "parcial", "seudonimo"),
    "host_infra": ("completo", "parcial", "seudonimo"),
    "ip_interna": ("completo", "parcial", "seudonimo"),
    "ip_externa": ("completo", "parcial", "seudonimo"),
    "url": ("completo", "parcial", "seudonimo"),
    "proceso": ("completo", "parcial", "seudonimo"),
    "linea_cruda": ("completo", "parcial", "oculto"),
    "notas": ("completo", "oculto"),
    "personal_soc": ("completo", "parcial", "oculto"),
}
CATEGORIAS: tuple[str, ...] = tuple(NIVELES_POR_CATEGORIA)

#: Prefijo de cada seudónimo: indica la clase de dato.
_PREFIJO = {
    "usuario": "usr",
    "host_usuario": "hst",
    "host_infra": "srv",
    "ip_interna": "ip",
    "ip_externa": "ipx",
    "url": "url",
    "proceso": "prc",
}

#: Forma de un seudónimo.
ALIAS_RE = re.compile(r"^(usr|hst|srv|ip|ipx|url|prc)-[a-z2-7]{10}$")
#: Un parcial lleva el cuerpo del seudónimo después de `#`, y el servidor lo resuelve por él.
PARCIAL_RE = re.compile(r"#([a-z2-7]{10})$")

OCULTO = "[oculto]"


# --- Clasificación ---
def _ip(texto: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """La IP de un id de nodo: `10.0.0.1`, `ip::10.0.0.1` o `unsw:10.0.0.1`."""
    candidatos = [texto]
    clave = parse_node_key(texto)
    if clave is not None:
        candidatos.append(clave[2])
    elif re.match(r"^[a-z0-9_-]+:[0-9.]+$", texto):
        candidatos.append(texto.split(":", 1)[1])
    for candidato in candidatos:
        try:
            return ipaddress.ip_address(candidato)
        except ValueError:
            continue
    return None


def _es_interna(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return ip.is_private or ip.is_loopback or ip.is_link_local


def categoria_de(nodo: str, infraestructura: frozenset[str] = frozenset()) -> str:
    """Categoría de dato personal de un id de nodo.

    Un host sin marcar como infraestructura en su ficha se presume un puesto de trabajo,
    que suele llevar el nombre de una persona.
    """
    if nodo in infraestructura:
        return "host_infra"
    clave = parse_node_key(nodo)
    tipo = clave[0] if clave is not None else "ip"
    if tipo in ("usuario", "cuenta"):
        return "usuario"
    if tipo == "host":
        return "host_usuario"
    if tipo in ("url", "objeto_db"):
        return "url"
    if tipo in ("proceso", "archivo"):
        return "proceso"
    ip = _ip(nodo)
    if ip is not None:
        return "ip_interna" if _es_interna(ip) else "ip_externa"
    return "host_usuario"  # un id sin tipo que no es una IP: un nombre de host


# --- Seudónimos y parciales ---
def clave_de_seudonimos(cfg=None) -> bytes:
    """`PRIVACY_PSEUDONYM_KEY` o, si está vacía, una clave derivada de `SOC_JWT_SECRET`.

    La etiqueta del HMAC separa los dos usos. Rotar la clave cambia los seudónimos.
    """
    cfg = cfg or settings
    if cfg.privacy_pseudonym_key:
        return cfg.privacy_pseudonym_key.encode("utf-8")
    return hmac.new(
        cfg.soc_jwt_secret.encode("utf-8"), b"metriage:seudonimos:v1", hashlib.sha256
    ).digest()


def seudonimo(nodo: str, categoria: str, clave: bytes) -> str:
    """Seudónimo estable (`usr-k3j9q2m7xa`), que sin la clave no se puede revertir."""
    mac = hmac.new(clave, f"{categoria}|{nodo}".encode(), hashlib.sha256).digest()
    cuerpo = base64.b32encode(mac).decode("ascii").lower()[:10]
    return f"{_PREFIJO[categoria]}-{cuerpo}"


def canonico(valor: str, como: Literal["nodo", "usuario", "host"] = "nodo") -> str:
    """El id de nodo con el que se calcula el seudónimo de un valor.

    `jperez` en un evento y `usuario::jperez` en el grafo son el mismo usuario y tienen que
    llevar el mismo seudónimo. Una IP queda como está.
    """
    if como == "nodo" or not valor:
        return valor
    if _ip(valor) is not None or parse_node_key(valor) is not None:
        return valor
    return f"{'usuario' if como == 'usuario' else 'host'}::{valor}"


def canonico_de_columna(valor: str, como: Literal["usuario", "host"]) -> str:
    """`canonico` para una columna de un evento (`user`, `host`), con la normalización viva.

    El worker normaliza las claves de nodo pero no las columnas: `user` puede guardar
    `CORP\\JPerez` y el nodo ser `usuario::jperez`. No se usa con el nombre visible de un
    activo, que no es un identificador.
    """
    if not valor or _ip(valor) is not None or parse_node_key(valor) is not None:
        return canonico(valor, como)
    return canonico(normalizar_id(como, valor), como)


def parcial(nodo: str, categoria: str, alias: str) -> str:
    """La parte visible de un id, más un sufijo del seudónimo que lo hace único."""
    sufijo = alias.split("-", 1)[1]
    ip = _ip(nodo)
    if ip is not None:
        if ip.version == 4:
            visible = ".".join(str(ip).split(".")[:3]) + ".x"
        else:
            visible = ":".join(ip.exploded.split(":")[:4]) + "::x"
        return f"{visible}#{sufijo}"
    clave = parse_node_key(nodo)
    ident = clave[2] if clave is not None else nodo
    if categoria == "url":
        ruta = ident.split("?", 1)[0]
        visible = "/".join(ruta.split("/")[:2]) + "/…" if ruta.count("/") > 1 else ruta
    elif categoria == "proceso":
        visible = "…\\" + re.split(r"[\\/]", ident)[-1]
    else:
        visible = ident[:1] + "***"
    return f"{visible}#{sufijo}"


# --- Redacción de la línea cruda ---
_RE_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
#: Candidatas a IPv6: `ipaddress` descarta las horas y las MAC, que tienen la misma forma.
_RE_IPV6 = re.compile(
    r"(?<![0-9A-Za-z_])(?:[0-9A-Fa-f]{0,4}:){2,8}"
    r"(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{1,4}|(?<=::))(?![0-9A-Za-z_])"
)
_RE_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
#: Secretos frecuentes en logs: `password=...`, `/user:x clave`, cabeceras.
_RE_SECRETOS = (
    re.compile(r"(?i)\b(pass(?:word|wd)?|pwd|secret|token|api[_-]?key)"
               r"\s*[=:]\s*(?:\"(?:[^\"\\]|\\.)*\"\S*|'(?:[^'\\]|\\.)*'\S*|\S+)"),
    re.compile(r"(?i)(/user:\S+\s+)\S+"),
    re.compile(r"(?i)(authorization:\s*)(?:basic|bearer)\s+\S+"),
)
_RE_TARJETA = re.compile(r"\b(?:\d[ -]?){13,19}\b")


def _luhn(digitos: str) -> bool:
    total, doble = 0, False
    for c in reversed(digitos):
        d = int(c)
        if doble:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
        doble = not doble
    return total % 10 == 0


def _redactar_tarjetas(texto: str) -> str:
    """Deja sólo los últimos 4 dígitos de los números de tarjeta que pasan Luhn (PCI DSS 3.4.1)."""

    def reemplazo(m: re.Match) -> str:
        digitos = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digitos) <= 19 and _luhn(digitos):
            return "[tarjeta ****" + digitos[-4:] + "]"
        return m.group(0)

    return _RE_TARJETA.sub(reemplazo, texto)


def redactar_secretos(texto: str) -> str:
    """Redacta contraseñas, tokens y números de tarjeta con formato reconocible."""
    texto = _RE_SECRETOS[0].sub(lambda m: f"{m.group(1)}=[secreto]", texto)
    texto = _RE_SECRETOS[1].sub(lambda m: f"{m.group(1)}[secreto]", texto)
    texto = _RE_SECRETOS[2].sub(lambda m: f"{m.group(1)}[secreto]", texto)
    return _redactar_tarjetas(texto)


# --- El enmascarador ---
@dataclass
class Masker:
    """Lo que un usuario puede ver, aplicado a cada salida de la API.

    Una categoría que no figura en `niveles` se ve completa. `revelados` son las identidades
    reveladas con motivo y vigentes. `alias_emitidos` junta los seudónimos de la respuesta,
    para poder resolverlos después (`registrar_alias`).
    """

    niveles: dict[str, Nivel]
    clave: bytes
    revelados: frozenset[str] = frozenset()
    infraestructura: frozenset[str] = frozenset()
    alias_emitidos: dict[str, tuple[str, str]] = field(default_factory=dict)

    # --- consultas ---
    def nivel(self, categoria: str) -> Nivel:
        return self.niveles.get(categoria, "completo")

    @property
    def ve_todo(self) -> bool:
        return all(nivel == "completo" for nivel in self.niveles.values())

    def ve_en_claro(self, categoria: str) -> bool:
        return self.nivel(categoria) == "completo"

    # --- identidades ---
    def entidad(self, nodo: str | None) -> str | None:
        """Un id de nodo tal como lo puede ver este usuario."""
        if not nodo:
            return nodo
        categoria = categoria_de(nodo, self.infraestructura)
        nivel = self.nivel(categoria)
        if nivel == "completo" or nodo in self.revelados:
            return nodo
        alias = seudonimo(nodo, categoria, self.clave)
        self.alias_emitidos[alias] = (nodo, categoria)
        return parcial(nodo, categoria, alias) if nivel == "parcial" else alias

    def entidades(self, nodos: Iterable[str]) -> list[str]:
        return [self.entidad(n) for n in nodos]

    def valor(self, valor: str | None, como: Literal["usuario", "host"]) -> str | None:
        """Una columna suelta (`user`, `host` de un evento) con el seudónimo de su nodo."""
        if not valor:
            return valor
        return self.entidad(canonico_de_columna(valor, como))

    def nombre_de_activo(self, nombre: str | None, nodo: str | None) -> str | None:
        """El nombre legible de un activo, enmascarado como dato de host.

        Un nodo cuya IP se ve en claro puede llamarse `notebook-jperez`.
        """
        if not nombre or (nodo and (nodo in self.infraestructura or nodo in self.revelados)):
            return nombre
        if self.ve_en_claro("host_usuario"):
            return nombre
        # el nombre de una IP pública o de infraestructura no identifica a una persona
        categoria = categoria_de(nodo, self.infraestructura) if nodo else None
        if categoria in ("ip_externa", "host_infra") and self.ve_en_claro(categoria):
            return nombre
        return self.entidad(canonico(nombre, "host"))

    def texto(
        self, texto: str | None, conocidas: Iterable[str] | Mapping[str, str]
    ) -> str | None:
        """Reemplaza en un texto libre las identidades conocidas de su contexto.

        `conocidas` son ids de nodo, o un mapa `{cadena en el texto: id de nodo}` si el texto
        las cita de otra forma. Reemplaza de la más larga a la más corta y sin cortar
        palabras: `10.0.0.1` no se toca dentro de `10.0.0.10`.
        """
        if not texto:
            return texto
        mapa = dict(conocidas) if isinstance(conocidas, Mapping) else {n: n for n in conocidas}
        # El título y el NLG citan los nodos por su nombre visible (`WS-CONTA-014`), que
        # también hay que reemplazar. Si dos nodos lo comparten, gana el enmascarado.
        for nodo in [n for n in mapa.values() if n]:
            nombre = nombre_visible(nodo)
            if nombre == nodo or len(nombre) < 3:
                continue
            previo = mapa.get(nombre)
            if previo is None or (self.entidad(previo) == previo and self.entidad(nodo) != nodo):
                mapa[nombre] = nodo
        reemplazos = {}
        for cadena, nodo in mapa.items():
            if cadena and nodo:
                visto = self.entidad(nodo)
                if visto != nodo:
                    reemplazos[cadena] = visto
        if not reemplazos:
            return texto
        patron = re.compile(
            r"(?<![0-9A-Za-z_])("
            + "|".join(re.escape(n) for n in sorted(reemplazos, key=len, reverse=True))
            + r")(?![0-9A-Za-z_])"
        )
        return patron.sub(lambda m: reemplazos[m.group(1)], texto)

    # --- otros datos ---
    def linea_cruda(
        self,
        linea: str | None,
        plantilla: str | None,
        conocidas: Iterable[str] | Mapping[str, str],
    ) -> str | None:
        """La línea cruda según el nivel: entera, su plantilla redactada u oculta."""
        nivel = self.nivel("linea_cruda")
        if nivel == "completo" or not linea:
            return linea
        if nivel == "oculto":
            return OCULTO
        base = plantilla or linea
        base = self.texto(base, conocidas) or ""
        # IP y correos que no son una identidad conocida del evento
        if not self.ve_en_claro("ip_interna") or not self.ve_en_claro("ip_externa"):
            base = _RE_IPV6.sub(self._ipv6, base)
            base = _RE_IPV4.sub(lambda m: self.entidad(m.group(0)) or OCULTO, base)
        if not self.ve_en_claro("usuario"):
            base = _RE_EMAIL.sub("[correo]", base)
        return redactar_secretos(base)

    def _ipv6(self, m: re.Match) -> str:
        """Una IPv6 suelta, por su forma canónica: `FE80::1` y `fe80::1` son la misma."""
        try:
            ip = ipaddress.IPv6Address(m.group(0))
        except ValueError:
            return m.group(0)
        if ip.is_unspecified:  # `::`, que también es un separador común
            return m.group(0)
        nodo = str(ip)
        visto = self.entidad(nodo)
        return m.group(0) if visto == nodo else visto or OCULTO

    def conocidas_de_evento(self, fila: Mapping[str, Any]) -> dict[str, str]:
        """`{cadena en la línea cruda: id de nodo}` de un evento.

        Con el mapa, `jperez` lleva en la línea el mismo seudónimo que en el grafo.
        """
        out: dict[str, str] = {}
        for nodo in (fila.get("src_ip"), fila.get("dst_ip")):
            if nodo:
                out[nodo] = nodo
                clave = parse_node_key(nodo)
                if clave is not None:
                    out.setdefault(clave[2], nodo)  # `jperez` → `usuario::jperez`
        if fila.get("host"):
            out.setdefault(fila["host"], canonico_de_columna(fila["host"], "host"))
        if fila.get("user"):
            out.setdefault(fila["user"], canonico_de_columna(fila["user"], "usuario"))
        return out

    def nota(self, texto: str | None) -> str | None:
        """Notas y dueño de un activo: texto libre, visible sólo con `notas` completo."""
        if not texto or self.nivel("notas") == "completo":
            return texto
        return OCULTO

    def persona_soc(self, nombre: str | None, iniciales: str | None = None) -> str | None:
        """Nombre de un integrante del SOC; con el nivel `oculto`, sus iniciales."""
        nivel = self.nivel("personal_soc")
        if nivel in ("completo", "parcial") or not nombre:
            return nombre
        return iniciales or (nombre[:1] + ".")

    def cytoscape(self, elementos: dict) -> dict:
        """Elementos de Cytoscape con ids, extremos y nombres enmascarados.

        Un nodo lleva el mismo seudónimo en sus aristas, así que la topología no cambia.
        """
        datos = elementos.get("elements", {})
        for n in datos.get("nodes", ()):
            d = n["data"]
            original = d.get("id")
            d["id"] = self.entidad(original)
            if d.get("name"):
                d["name"] = self.nombre_de_activo(d["name"], original)
            for campo in ("owner", "notes"):
                if campo in d:
                    d[campo] = self.nota(d[campo])
        for e in datos.get("edges", ()):
            d = e["data"]
            for campo in ("source", "target"):
                d[campo] = self.entidad(d.get(campo))
            if str(d.get("id", "")).startswith("evidence:"):
                d["id"] = f"evidence:{d['source']}->{d['target']}"
            for campo in ("notes", "label"):
                if campo in d:
                    d[campo] = self.nota(d[campo])
        return elementos


def masker_completo() -> Masker:
    """El `Masker` de quien ve todo."""
    return Masker(niveles={}, clave=b"")


def es_enmascarado(valor: object) -> bool:
    """Si `valor` es algo que la API emitió en lugar del dato real."""
    if not isinstance(valor, str):
        return False
    v = valor.strip()
    return v == OCULTO or bool(ALIAS_RE.match(v)) or bool(PARCIAL_RE.search(v))


def sin_valores_enmascarados(campos: dict[str, Any]) -> dict[str, Any]:
    """Quita de una edición los campos que vuelven enmascarados.

    El formulario se precarga con lo que se ve: guardarlo sin tocar pisaría el dato real con
    el seudónimo.
    """
    return {k: v for k, v in campos.items() if not es_enmascarado(v)}


def efectivo(masker: object) -> Masker:
    """El `Masker` inyectado, o el completo si un test llama al endpoint sin inyección."""
    return masker if isinstance(masker, Masker) else masker_completo()


# --- Quién leyó qué ---
#: Una fila de auditoría por (usuario, acción, objetivo) cada tantos segundos: la consola
#: consulta en forma periódica.
LECTURA_CADA_S = 600
_LECTURAS: dict[tuple, float] = {}


async def auditar_lectura(
    conn: asyncpg.Connection,
    user: CurrentUser | None,
    accion: str,
    objetivo: str,
    payload: dict[str, Any] | None = None,
) -> None:
    """Registra en la auditoría quién leyó datos personales (ISO 27001 A.8.15).

    La lectura de un tercero lleva su contrato y la referencia del DPA (ADR-27).
    """
    from services.common.auditoria import registrar

    if user is None or not getattr(user, "username", None):
        return
    if getattr(user, "party_id", None) is not None:
        payload = {**(payload or {}), "party_id": user.party_id, "dpa_ref": user.dpa_ref}
    clave = (user.id, accion, objetivo)
    ahora = time.monotonic()
    if ahora - _LECTURAS.get(clave, float("-inf")) < LECTURA_CADA_S:
        return
    if len(_LECTURAS) > 50_000:
        _LECTURAS.clear()
    _LECTURAS[clave] = ahora
    await registrar(conn, user.username, accion, objetivo, payload)


# --- Política efectiva de un usuario ---
_ORDEN: dict[str, int] = {"oculto": 0, "seudonimo": 1, "parcial": 2, "completo": 3}


def niveles_efectivos(filas: Iterable[Mapping[str, Any]]) -> dict[str, Nivel]:
    """Con varios roles rige el nivel más permisivo de cada categoría."""
    out: dict[str, Nivel] = {}
    for fila in filas:
        categoria, nivel = fila["category"], fila["level"]
        if categoria not in out or _ORDEN[nivel] > _ORDEN[out[categoria]]:
            out[categoria] = nivel
    return out


async def cargar_masker(conn: asyncpg.Connection, user: CurrentUser) -> Masker:
    """El `Masker` del usuario: política de sus roles, revelados vigentes e infraestructura.

    Un tercero (ADR-27) nunca ve la línea cruda ni usa revelados, y una categoría que su
    política no menciona le queda en el nivel mínimo. Al personal interno, en `completo`.
    """
    if user.is_superuser:
        return masker_completo()
    filas = await conn.fetch(
        """
        SELECT pp.category, pp.level
        FROM privacy_policy pp
        JOIN roles r ON r.id = pp.role_id
        WHERE r.name = ANY($1::text[])
        """,
        user.roles,
    )
    niveles = niveles_efectivos(filas)
    tercero = getattr(user, "party_id", None) is not None
    if tercero:
        for categoria, admitidos in NIVELES_POR_CATEGORIA.items():
            niveles.setdefault(categoria, admitidos[-1])
        niveles["linea_cruda"] = "oculto"
    if all(n == "completo" for n in niveles.values()):
        return Masker(niveles=niveles, clave=b"")
    revelados = [] if tercero else await conn.fetch(
        "SELECT entity_id FROM privacy_reveals WHERE user_id = $1 AND expires_at > now()",
        user.id,
    )
    infra = await conn.fetch("SELECT asset_id FROM asset_metadata WHERE infraestructura")
    return Masker(
        niveles=niveles,
        clave=clave_de_seudonimos(),
        revelados=frozenset(r["entity_id"] for r in revelados),
        infraestructura=frozenset(r["asset_id"] for r in infra),
    )


async def registrar_alias(conn: asyncpg.Connection, masker: Masker) -> None:
    """Guarda los seudónimos emitidos en la respuesta, para resolverlos después."""
    if not masker.alias_emitidos:
        return
    alias = list(masker.alias_emitidos)
    await conn.execute(
        """
        INSERT INTO privacy_aliases (alias, entity_id, category)
        SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
        ON CONFLICT (alias) DO NOTHING
        """,
        alias,
        [masker.alias_emitidos[a][0] for a in alias],
        [masker.alias_emitidos[a][1] for a in alias],
    )


async def resolver(conn: asyncpg.Connection, valor: str) -> str:
    """El id real de un seudónimo o de un parcial; cualquier otro valor pasa igual.

    Sólo resuelve lo que el servidor emitió antes (`privacy_aliases`).
    """
    if ALIAS_RE.match(valor):
        real = await conn.fetchval("SELECT entity_id FROM privacy_aliases WHERE alias = $1", valor)
        return real or valor
    if (m := PARCIAL_RE.search(valor)) is not None:
        real = await conn.fetchval(
            "SELECT entity_id FROM privacy_aliases WHERE split_part(alias, '-', 2) = $1",
            m.group(1),
        )
        return real or valor
    return valor
