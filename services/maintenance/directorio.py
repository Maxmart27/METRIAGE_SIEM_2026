"""Conector opcional del directorio LDAP/AD de la organización (ADR-29).

Sin `LDAP_URL` está apagado. Exige contraseña de bind y TLS (`ldaps://`, o `ldap://` con
StartTLS); si no, el servicio no arranca. `LDAP_PERMITIR_SIN_TLS` lo relaja sólo para desarrollo.

Toma dos cosas:

- las fichas de usuarios y equipos, en las columnas `ad_*` de `asset_metadata`; las columnas
  del analista no se tocan;
- los pares usuario–host de `userWorkstations` y `managedBy`, con las claves normalizadas de
  `services.common.identidad`.

No toma grupos ni deriva la criticidad de la OU. Los pares nuevos nunca se siembran solos:
van a una propuesta que aprueba un administrador. Uno excluido o revertido se vuelve a
proponer en la sincronización siguiente.
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Protocol
from urllib.parse import urlparse

from services.common.auditoria import registrar
from services.common.config import Settings, settings
from services.common.identidad import normalizar_host, normalizar_usuario
from services.common.logging import get_logger
from services.common.periodo import Alcance
from services.common.schemas import node_key

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg
    from neo4j import Driver

log = get_logger("maintenance.directorio")

ACTOR = "system:directorio"

#: Atributos que se piden a cada entrada.
ATRIBUTOS_USUARIO = (
    "sAMAccountName", "displayName", "title", "department", "manager", "userWorkstations",
)
ATRIBUTOS_EQUIPO = (
    "name", "sAMAccountName", "dNSHostName", "description", "managedBy",
)

#: Tamaño de página de la búsqueda (AD admite hasta 1000 por defecto).
PAGINA = 500

Entrada = tuple[str, Mapping[str, Any]]


# --- Configuración ---
class ConfiguracionInvalida(RuntimeError):
    """El directorio está configurado a medias o sin TLS: el servicio no arranca."""


@dataclass(frozen=True)
class Conexion:
    url: str
    starttls: bool
    tls: bool


def validar_configuracion(cfg: Settings = settings) -> Conexion | None:
    """La conexión a usar, o `None` si el directorio está apagado.

    Raises:
        ConfiguracionInvalida: falta la contraseña o la base, o la conexión no tiene TLS.
    """
    if not cfg.ldap_url:
        return None
    if not cfg.ldap_bind_password:
        raise ConfiguracionInvalida(
            "LDAP_URL está definida y LDAP_BIND_PASSWORD no: el directorio no se lee sin "
            "credencial, y una credencial no puede tener default"
        )
    if not cfg.ldap_base_dn:
        raise ConfiguracionInvalida("LDAP_URL está definida y LDAP_BASE_DN no")
    esquema = urlparse(cfg.ldap_url).scheme.lower()
    if esquema == "ldaps":
        return Conexion(cfg.ldap_url, starttls=False, tls=True)
    if esquema != "ldap":
        raise ConfiguracionInvalida(f"LDAP_URL tiene un esquema desconocido: {esquema!r}")
    if cfg.ldap_starttls:
        return Conexion(cfg.ldap_url, starttls=True, tls=True)
    if cfg.ldap_permitir_sin_tls:
        log.warning(
            "DIRECTORIO SIN TLS: LDAP_PERMITIR_SIN_TLS está prendido y %s no usa StartTLS. "
            "La contraseña del bind viaja en claro. Es un flag de desarrollo",
            cfg.ldap_url,
        )
        return Conexion(cfg.ldap_url, starttls=False, tls=False)
    raise ConfiguracionInvalida(
        "el directorio exige TLS: usá ldaps://, o ldap:// con LDAP_STARTTLS=true "
        "(LDAP_PERMITIR_SIN_TLS es sólo para desarrollo)"
    )


# --- Lectura ---
class Lector(Protocol):
    """Lo que el conector necesita del servidor: `(usuarios, equipos)`."""

    def leer(self) -> tuple[list[Entrada], list[Entrada]]: ...  # pragma: no cover


class LectorLdap:
    """El lector real. Importa `python-ldap` recién al conectarse."""

    def __init__(self, conexion: Conexion, cfg: Settings = settings) -> None:
        self.conexion = conexion
        self.cfg = cfg

    def _abrir(self):  # pragma: no cover - necesita un servidor
        import ldap

        con = ldap.initialize(self.conexion.url)
        con.set_option(ldap.OPT_PROTOCOL_VERSION, 3)
        con.set_option(ldap.OPT_REFERRALS, 0)
        con.set_option(ldap.OPT_NETWORK_TIMEOUT, self.cfg.ldap_timeout_sec)
        con.set_option(ldap.OPT_TIMEOUT, self.cfg.ldap_timeout_sec)
        if self.conexion.tls:
            con.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
            if self.cfg.ldap_ca_file:
                con.set_option(ldap.OPT_X_TLS_CACERTFILE, self.cfg.ldap_ca_file)
            con.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
        if self.conexion.starttls:
            con.start_tls_s()
        con.simple_bind_s(self.cfg.ldap_bind_dn, self.cfg.ldap_bind_password)
        return con

    def _buscar(self, con, filtro: str, atributos: Iterable[str]) -> list[Entrada]:
        # pragma: no cover - necesita un servidor
        import ldap
        from ldap.controls import SimplePagedResultsControl

        control = SimplePagedResultsControl(True, size=PAGINA, cookie="")
        out: list[Entrada] = []
        while True:
            msgid = con.search_ext(
                self.cfg.ldap_base_dn, ldap.SCOPE_SUBTREE, filtro, list(atributos),
                serverctrls=[control],
            )
            _, datos, _, controles = con.result3(msgid)
            out.extend((dn, attrs) for dn, attrs in datos if dn)
            paginado = [
                c for c in controles if c.controlType == SimplePagedResultsControl.controlType
            ]
            if not paginado or not paginado[0].cookie:
                return out
            control.cookie = paginado[0].cookie

    def leer(self) -> tuple[list[Entrada], list[Entrada]]:  # pragma: no cover
        con = self._abrir()
        try:
            return (
                self._buscar(con, self.cfg.ldap_filtro_usuarios, ATRIBUTOS_USUARIO),
                self._buscar(con, self.cfg.ldap_filtro_equipos, ATRIBUTOS_EQUIPO),
            )
        finally:
            con.unbind_s()


# --- Mapeo: puro ---
def _valores(attrs: Mapping[str, Any], nombre: str) -> list[str]:
    """Los valores de un atributo, decodificados. El nombre se compara sin distinguir mayúsculas."""
    for clave, valor in attrs.items():
        if clave.lower() == nombre.lower():
            lista = valor if isinstance(valor, list | tuple) else [valor]
            return [
                (v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)).strip()
                for v in lista
                if v not in (None, b"", "")
            ]
    return []


def _uno(attrs: Mapping[str, Any], nombre: str) -> str | None:
    valores = _valores(attrs, nombre)
    return valores[0] if valores else None


def cn_de(dn: str) -> str:
    """`CN=Juan Pérez,OU=…` → `Juan Pérez`. Sin CN, el DN entero."""
    primero = dn.split(",", 1)[0]
    clave, _, valor = primero.partition("=")
    return valor.strip() if clave.strip().lower() == "cn" and valor else dn


def rol_de_usuario(title: str | None, department: str | None) -> str | None:
    """`title (department)`, o el que exista."""
    if title and department:
        return f"{title} ({department})"
    return title or department


@dataclass(frozen=True)
class Ficha:
    asset_id: str
    display_name: str | None
    role: str | None
    owner: str | None
    dn: str


def clave_usuario(sam: str) -> str:
    return node_key("usuario", "", normalizar_usuario(sam))


def clave_host(nombre: str) -> str:
    return node_key("host", "", normalizar_host(nombre.rstrip("$")))


def mapear(
    usuarios: Iterable[Entrada], equipos: Iterable[Entrada]
) -> tuple[dict[str, Ficha], set[tuple[str, str, str]]]:
    """`(fichas por asset_id, pares (usuario, host, vía))` a partir de lo leído."""
    usuarios = list(usuarios)
    # DN → (clave, nombre visible), para resolver `manager` y `managedBy`
    por_dn: dict[str, tuple[str, str]] = {}
    for dn, attrs in usuarios:
        sam = _uno(attrs, "sAMAccountName")
        if sam:
            por_dn[dn.lower()] = (clave_usuario(sam), _uno(attrs, "displayName") or sam)

    def nombre_de(dn: str | None) -> str | None:
        if not dn:
            return None
        conocido = por_dn.get(dn.lower())
        return conocido[1] if conocido else cn_de(dn)

    fichas: dict[str, Ficha] = {}
    pares: set[tuple[str, str, str]] = set()
    for dn, attrs in usuarios:
        sam = _uno(attrs, "sAMAccountName")
        if not sam:
            continue
        clave = clave_usuario(sam)
        fichas[clave] = Ficha(
            asset_id=clave,
            display_name=_uno(attrs, "displayName"),
            role=rol_de_usuario(_uno(attrs, "title"), _uno(attrs, "department")),
            owner=nombre_de(_uno(attrs, "manager")),
            dn=dn,
        )
        for lista in _valores(attrs, "userWorkstations"):
            for equipo in lista.split(","):
                if equipo.strip():
                    pares.add((clave, clave_host(equipo.strip()), "userWorkstations"))

    for dn, attrs in equipos:
        nombre = (
            _uno(attrs, "dNSHostName") or _uno(attrs, "name") or _uno(attrs, "sAMAccountName")
        )
        if not nombre:
            continue
        clave = clave_host(nombre)
        gestor = _uno(attrs, "managedBy")
        fichas[clave] = Ficha(
            asset_id=clave,
            display_name=_uno(attrs, "dNSHostName") or _uno(attrs, "name"),
            role=_uno(attrs, "description"),
            owner=nombre_de(gestor),
            dn=dn,
        )
        # `managedBy` puede ser un grupo: sólo un usuario leído da par
        if gestor and gestor.lower() in por_dn:
            pares.add((por_dn[gestor.lower()][0], clave, "managedBy"))
    return fichas, pares


# --- Sincronización ---
_ABRIR_SYNC_SQL = "INSERT INTO directory_syncs (tls) VALUES ($1) RETURNING id, started_at"

_CERRAR_SYNC_SQL = """
UPDATE directory_syncs SET finished_at = now(), ok = $2, error = $3,
       users = $4, computers = $5, cards = $6, pairs = $7, new_pairs = $8
WHERE id = $1
"""

_FICHA_SQL = """
INSERT INTO asset_metadata (asset_id, ad_display_name, ad_role, ad_owner, ad_dn, ad_synced_at)
VALUES ($1, $2, $3, $4, $5, now())
ON CONFLICT (asset_id) DO UPDATE SET
    ad_display_name = EXCLUDED.ad_display_name,
    ad_role         = EXCLUDED.ad_role,
    ad_owner        = EXCLUDED.ad_owner,
    ad_dn           = EXCLUDED.ad_dn,
    ad_synced_at    = EXCLUDED.ad_synced_at
"""

# Borra de las fichas lo que el directorio ya no tiene; lo del analista queda.
_FICHAS_VIEJAS_SQL = """
UPDATE asset_metadata SET ad_display_name = NULL, ad_role = NULL, ad_owner = NULL,
       ad_dn = NULL, ad_synced_at = NULL
WHERE ad_synced_at IS NOT NULL AND ad_synced_at < $1
"""

_BORRAR_PARES_SQL = "DELETE FROM directory_pairs"

_PAR_SQL = "INSERT INTO directory_pairs (src, dst, via, sync_id) VALUES ($1, $2, $3, $4)"

_PERIODOS_ABIERTOS_SQL = (
    "SELECT scope_cidrs, scope_assets FROM observation_periods WHERE status = 'open'"
)

# Pares que ya esperan revisión en alguna propuesta
_PENDIENTES_SQL = """
SELECT pp.a, pp.b FROM backbone_proposal_pairs pp
JOIN backbone_proposals p ON p.id = pp.proposal_id
WHERE p.status = 'pending'
"""

_PROPUESTA_PENDIENTE_SQL = """
SELECT id FROM backbone_proposals WHERE origin = 'directory' AND status = 'pending'
FOR UPDATE
"""

_NUEVA_PROPUESTA_SQL = """
INSERT INTO backbone_proposals (origin, summary) VALUES ('directory', '{}'::jsonb)
RETURNING id
"""

_RESUMEN_SQL = """
UPDATE backbone_proposals p SET updated_at = now(), summary = jsonb_build_object(
    'directory', jsonb_build_object(
        'entran', (SELECT count(*) FROM backbone_proposal_pairs WHERE proposal_id = p.id),
        'filtrados', $2::jsonb),
    'ultima_sincronizacion', $3::bigint)
WHERE p.id = $1
"""


def a_proponer(
    pares: Iterable[tuple[str, str, str]],
    backbone: frozenset[tuple[str, str]],
    amenazas: frozenset[tuple[str, str]],
    periodos_abiertos: Iterable[Alcance],
    pendientes: frozenset[tuple[str, str]],
) -> tuple[dict[tuple[str, str], tuple[str, str]], dict[str, int]]:
    """Los pares que van a la propuesta del directorio, y cuántos se filtraron por motivo.

    No van los que ya son backbone, los de una amenaza confirmada, los que ya esperan en otra
    propuesta ni los que toca un período abierto: ésos los suma la propuesta del período.
    """
    from services.maintenance.observacion import par

    periodos = list(periodos_abiertos)
    out: dict[tuple[str, str], tuple[str, str]] = {}
    filtrados: dict[str, int] = {}

    def filtrar(motivo: str) -> None:
        filtrados[motivo] = filtrados.get(motivo, 0) + 1

    for src, dst, _via in sorted(pares):
        clave = par(src, dst)
        if clave in out:
            continue
        if clave in backbone:
            filtrar("ya_en_backbone")
        elif clave in amenazas:
            filtrar("amenaza")
        elif clave in pendientes:
            filtrar("ya_propuesto")
        elif any(p.toca(src, dst) for p in periodos):
            filtrar("periodo_abierto")
        else:
            out[clave] = (src, dst)
    return out, filtrados


async def sincronizar(
    conn: asyncpg.Connection,
    driver: Driver,
    lector: Lector | None = None,
    conexion: Conexion | None = None,
) -> dict[str, Any]:
    """Una sincronización completa: actualiza fichas y pares, y propone los nuevos. Nunca siembra.

    Un error no se propaga: queda registrado en `directory_syncs` y en la auditoría.
    """
    from services.maintenance.observacion import (
        ORIGEN_DIRECTORIO,
        backbone_entre,
        guardar_pares,
        pares_de_amenazas,
    )

    conexion = conexion or validar_configuracion()
    if conexion is None:
        return {"ok": False, "error": "directorio apagado"}
    lector = lector or LectorLdap(conexion)
    fila = await conn.fetchrow(_ABRIR_SYNC_SQL, conexion.tls)
    sync_id, inicio = int(fila["id"]), fila["started_at"]
    try:
        usuarios, equipos = await asyncio.to_thread(lector.leer)
        if not usuarios and not equipos:
            # Un filtro mal escrito o una cuenta sin permisos no dan error; seguir vaciaría
            # las fichas y los pares.
            raise RuntimeError("el directorio no devolvió ningún usuario ni equipo")
        fichas, pares = mapear(usuarios, equipos)
        async with conn.transaction():
            await conn.executemany(
                _FICHA_SQL,
                [(f.asset_id, f.display_name, f.role, f.owner, f.dn) for f in fichas.values()],
            )
            await conn.execute(_FICHAS_VIEJAS_SQL, inicio)
            await conn.execute(_BORRAR_PARES_SQL)
            await conn.executemany(_PAR_SQL, [(s, d, v, sync_id) for s, d, v in sorted(pares)])

            nodos = {n for s, d, _ in pares for n in (s, d)}
            nuevos, filtrados = a_proponer(
                pares,
                await asyncio.to_thread(backbone_entre, driver, nodos),
                await pares_de_amenazas(conn),
                [
                    Alcance.de(r["scope_cidrs"] or (), r["scope_assets"] or ())
                    for r in await conn.fetch(_PERIODOS_ABIERTOS_SQL)
                ],
                frozenset((r["a"], r["b"]) for r in await conn.fetch(_PENDIENTES_SQL)),
            )
            propuesta = None
            if nuevos:
                propuesta = await conn.fetchval(_PROPUESTA_PENDIENTE_SQL)
                if propuesta is None:
                    propuesta = await conn.fetchval(_NUEVA_PROPUESTA_SQL)
                await guardar_pares(
                    conn,
                    propuesta,
                    {
                        clave: {"src": s, "dst": d, "origins": [ORIGEN_DIRECTORIO], "rels": [],
                                "days": 0, "occurrences": 0}
                        for clave, (s, d) in nuevos.items()
                    },
                    sync_id,
                )
                await conn.execute(_RESUMEN_SQL, propuesta, json.dumps(filtrados), sync_id)
            await conn.execute(
                _CERRAR_SYNC_SQL, sync_id, True, None, len(usuarios), len(equipos), len(fichas),
                len(pares), len(nuevos),
            )
        resumen = {
            "ok": True, "sync_id": sync_id, "tls": conexion.tls, "usuarios": len(usuarios),
            "equipos": len(equipos), "fichas": len(fichas), "pares": len(pares),
            "nuevos": len(nuevos), "filtrados": filtrados, "propuesta": propuesta,
        }
        await registrar(conn, ACTOR, "directory.synced", str(sync_id), resumen)
        log.info(
            "directorio: %d usuario(s), %d equipo(s), %d par(es), %d nuevo(s) a propuesta",
            len(usuarios), len(equipos), len(pares), len(nuevos),
        )
        return resumen
    except Exception as exc:  # noqa: BLE001 — queda registrado; el bucle sigue
        error = f"{type(exc).__name__}: {exc}"[:500]
        await conn.execute(_CERRAR_SYNC_SQL, sync_id, False, error, 0, 0, 0, 0, 0)
        await registrar(conn, ACTOR, "directory.sync_failed", str(sync_id), {"error": error},
                        resultado="failure")
        log.error("sincronización del directorio fallida: %s", error)
        return {"ok": False, "sync_id": sync_id, "error": error,
                "at": datetime.now(UTC).isoformat()}
