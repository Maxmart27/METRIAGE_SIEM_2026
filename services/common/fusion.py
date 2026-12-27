"""Fusión de alertas en un solo incidente (`POST /alerts/merge`).

La usan la SOC API, que fusiona y desagrupa, y la inferencia, que sigue reobservando los
activos del grupo.

- Las absorbidas pasan al estado terminal `merged` y recuerdan el anterior: salen de la
  bandeja, del SLA y de la deduplicación, y no cuentan como abiertas ni cerradas.
- La principal guarda su evidencia propia en `merge_base`; sus activos, conexiones y
  técnicas pasan a ser la unión del grupo, con la severidad máxima. Así un veredicto sobre
  ella cubre a todas. El score y la explicación siguen siendo los suyos.
- Desagrupar recalcula la unión desde `merge_base`, sin la liberada.
- El plazo de atención sigue a la severidad consolidada mientras no haya vencido.
- No se anidan: una alerta que ya agrupa otras sólo puede ser principal.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from services.common.auditoria import registrar
from services.common.escalacion import minutos_de, plazos_sla

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

#: De menor a mayor: la consolidada es la máxima del grupo.
ORDEN_SEVERIDAD: tuple[str, ...] = ("low", "medium", "high", "critical")

#: Estado terminal de una alerta absorbida (sembrado por la migración 0025).
ESTADO_FUSIONADA = "merged"

#: Tope de alertas por fusión: la principal más 49.
MAX_ABSORBIDAS = 49


def codigo(alert_id: int) -> str:
    """El código con el que la consola muestra una alerta."""
    return f"INC-{alert_id:04d}"


# Consolidación (pura)
def cargar(valor: Any, default: Any = None) -> Any:
    """Un JSONB como lo devuelve asyncpg (texto), o ya decodificado."""
    if valor is None:
        return default
    if isinstance(valor, (list, dict)):
        return valor
    try:
        return json.loads(valor)
    except (TypeError, ValueError):
        return default


def rango(severidad: str | None) -> int:
    """Posición en `ORDEN_SEVERIDAD`; -1 para una desconocida o vacía."""
    return ORDEN_SEVERIDAD.index(severidad) if severidad in ORDEN_SEVERIDAD else -1


def severidad_maxima(severidades: Iterable[str | None]) -> str | None:
    """La más alta del grupo; `None` si ninguna es conocida."""
    mejor: str | None = None
    for sev in severidades:
        if rango(sev) > rango(mejor):
            mejor = sev
    return mejor


def unir_nodos(*listas: Iterable[str]) -> list[str]:
    """Unión en orden de aparición: la principal primero."""
    vistos: dict[str, None] = {}
    for lista in listas:
        for nodo in lista or ():
            if nodo:
                vistos.setdefault(nodo, None)
    return list(vistos)


def _clave_arista(e: Mapping[str, Any]) -> tuple[str, str, str]:
    return (str(e.get("src")), str(e.get("dst")), str(e.get("rel") or ""))


def unir_aristas(*listas: Iterable[Mapping[str, Any]]) -> list[dict]:
    """Unión por `(src, dst, rel)`; ante un repetido queda la primera."""
    vistas: dict[tuple[str, str, str], dict] = {}
    for lista in listas:
        for e in lista or ():
            vistas.setdefault(_clave_arista(e), dict(e))
    return list(vistas.values())


def unir_mitre(*listas: Iterable[Mapping[str, Any]]) -> list[dict]:
    """Unión de técnicas por `id`."""
    vistas: dict[str, dict] = {}
    for lista in listas:
        for t in lista or ():
            if t.get("id"):
                vistas.setdefault(str(t["id"]), dict(t))
    return list(vistas.values())


def evidencia(fila: Mapping[str, Any]) -> dict:
    """La evidencia propia de una alerta: lo que se une al consolidar."""
    return {
        "target_nodes": list(cargar(fila.get("target_nodes"), [])),
        "target_edges": list(cargar(fila.get("target_edges"), [])),
        "mitre": list(cargar(fila.get("mitre"), [])),
        "severity": fila.get("severity"),
    }


def consolidar(base: Mapping[str, Any], absorbidas: Sequence[Mapping[str, Any]]) -> dict:
    """La principal como unión de su evidencia y la de sus absorbidas."""
    partes = [evidencia(base), *(evidencia(a) for a in absorbidas)]
    return {
        "target_nodes": unir_nodos(*(p["target_nodes"] for p in partes)),
        "target_edges": unir_aristas(*(p["target_edges"] for p in partes)),
        "mitre": unir_mitre(*(p["mitre"] for p in partes)),
        "severity": severidad_maxima(p["severity"] for p in partes),
    }


def base_reobservada(
    base: Mapping[str, Any], alerta: Mapping[str, Any], score_anterior: float
) -> dict:
    """La evidencia propia de la principal tras reobservar su activo.

    Misma regla que `scoring._ABSORB_SQL`: conexiones y técnicas de la última ventana, y la
    severidad sube (nunca baja) sólo si también sube el score.
    """
    nueva = dict(base)
    nueva["target_edges"] = list(alerta.get("novel_edges") or [])
    nueva["mitre"] = list(alerta.get("mitre") or [])
    if float(alerta["score"]) > score_anterior and rango(alerta["severity"]) > rango(
        base.get("severity")
    ):
        nueva["severity"] = alerta["severity"]
    return nueva


# Con la base
class NoFusionable(Exception):
    """La fusión no se puede hacer. La API traduce `codigo` a 404, 409 o 422."""

    def __init__(self, codigo: str, motivo: str) -> None:
        super().__init__(motivo)
        self.codigo = codigo
        self.motivo = motivo


@dataclass(frozen=True)
class Consolidacion:
    principal: int
    absorbidas: list[int]
    severidad_antes: str | None
    severidad: str | None
    activos: int


# Bloquea en orden de id, para que fusión, desagrupe y reobservación no se traben entre sí.
_FILAS_SQL = """
SELECT a.id, a.status, a.severity, a.score, a.dedup_key, a.created_at,
       a.target_nodes, a.target_edges, a.mitre, a.merge_base, a.merged_into_id,
       a.merge_base IS NOT NULL AS es_principal,
       COALESCE((SELECT s.is_terminal FROM alert_statuses s WHERE s.name = a.status), FALSE)
           AS terminal
FROM alerts a
WHERE a.id = ANY($1::bigint[])
ORDER BY a.id
FOR UPDATE OF a
"""

_ABSORBIDAS_SQL = """
SELECT id, target_nodes, target_edges, mitre, severity
FROM alerts
WHERE merged_into_id = $1
ORDER BY id
"""

_PRINCIPAL_SQL = "SELECT id, severity, merge_base FROM alerts WHERE id = $1"

_PLAZOS_SQL = "SELECT sla_minutes_by_severity FROM soc_settings WHERE id = 1"

_FIJAR_BASE_SQL = "UPDATE alerts SET merge_base = $2::jsonb WHERE id = $1"

# En el SET, `status` es el valor anterior al UPDATE.
_ABSORBER_SQL = """
UPDATE alerts SET
    merged_prev_status = status,
    status             = 'merged',
    merged_into_id     = $1,
    merged_at          = now(),
    merged_by          = $3
WHERE id = ANY($2::bigint[])
"""

_LIBERAR_SQL = """
UPDATE alerts SET
    status             = COALESCE(merged_prev_status, 'open'),
    merged_into_id     = NULL,
    merged_prev_status = NULL,
    merged_at          = NULL,
    merged_by          = NULL
WHERE id = $1
"""

# `merge_base` llega NULL si no quedan absorbidas; `$6`, si la severidad no cambió.
_CONSOLIDAR_SQL = """
UPDATE alerts SET
    target_nodes = $2::jsonb,
    target_edges = $3::jsonb,
    mitre        = $4::jsonb,
    severity     = $5,
    merge_base   = $7::jsonb,
    sla_deadline = CASE
        WHEN $6::int IS NOT NULL AND sla_deadline IS NOT NULL AND NOT sla_breached
        THEN created_at + make_interval(mins => $6::int)
        ELSE sla_deadline
    END
WHERE id = $1
"""


async def bloquear(conn: asyncpg.Connection, ids: Iterable[int]) -> dict[int, Any]:
    """Las filas pedidas, por id y bloqueadas con `FOR UPDATE`; las inexistentes faltan."""
    filas = await conn.fetch(_FILAS_SQL, sorted(set(ids)))
    return {int(f["id"]): f for f in filas}


async def reconsolidar(conn: asyncpg.Connection, principal_id: int) -> Consolidacion | None:
    """Recalcula la principal desde su `merge_base` y sus absorbidas vigentes.

    Sin absorbidas deja de ser principal. Devuelve `None` si no lo era. Quien llama ya
    tiene la fila bloqueada.
    """
    fila = await conn.fetchrow(_PRINCIPAL_SQL, principal_id)
    if fila is None or fila["merge_base"] is None:
        return None
    base = cargar(fila["merge_base"], {})
    absorbidas = list(await conn.fetch(_ABSORBIDAS_SQL, principal_id))
    c = consolidar(base, absorbidas)

    minutos = None
    if c["severity"] != fila["severity"]:
        minutos = minutos_de(plazos_sla(await conn.fetchval(_PLAZOS_SQL)), c["severity"])
    await conn.execute(
        _CONSOLIDAR_SQL,
        principal_id,
        json.dumps(c["target_nodes"]),
        json.dumps(c["target_edges"]),
        json.dumps(c["mitre"]),
        c["severity"],
        minutos,
        json.dumps(base) if absorbidas else None,
    )
    return Consolidacion(
        principal=principal_id,
        absorbidas=[int(a["id"]) for a in absorbidas],
        severidad_antes=fila["severity"],
        severidad=c["severity"],
        activos=len(c["target_nodes"]),
    )


async def fusionar(
    conn: asyncpg.Connection,
    principal_id: int,
    absorber: Sequence[int],
    *,
    actor: str,
    actor_id: int | None,
) -> Consolidacion:
    """Absorbe `absorber` en `principal_id`, consolida y lo deja en `audit_log`.

    Lanza `NoFusionable` si alguna no existe, está cerrada o ya agrupa otras. El alcance
    del usuario lo valida antes la API.
    """
    absorber = list(dict.fromkeys(int(i) for i in absorber))
    if not absorber:
        raise NoFusionable("invalida", "elegí al menos una alerta para fusionar")
    if principal_id in absorber:
        raise NoFusionable("invalida", "la principal no puede absorberse a sí misma")
    if len(absorber) > MAX_ABSORBIDAS:
        raise NoFusionable("invalida", f"a lo sumo {MAX_ABSORBIDAS + 1} alertas por fusión")

    async with conn.transaction():
        filas = await bloquear(conn, [principal_id, *absorber])
        for i in (principal_id, *absorber):
            f = filas.get(i)
            if f is None:
                raise NoFusionable("no_encontrada", f"{codigo(i)} no existe")
            if f["terminal"]:
                raise NoFusionable(
                    "cerrada", f"{codigo(i)} ya está cerrada o fusionada: no se puede fusionar"
                )
        for i in absorber:
            if filas[i]["es_principal"]:
                raise NoFusionable(
                    "anidada",
                    f"{codigo(i)} ya agrupa otras alertas: elegila como principal",
                )

        principal = filas[principal_id]
        if principal["merge_base"] is None:
            await conn.execute(_FIJAR_BASE_SQL, principal_id, json.dumps(evidencia(principal)))
        await conn.execute(_ABSORBER_SQL, principal_id, absorber, actor_id)
        c = await reconsolidar(conn, principal_id)
        assert c is not None  # `merge_base` ya está fijado

        await registrar(
            conn,
            actor,
            "alert.merged",
            str(principal_id),
            {
                "absorbidas": absorber,
                "grupo": c.absorbidas,
                "severidad_antes": c.severidad_antes,
                "severidad": c.severidad,
                "activos": c.activos,
            },
        )
        for i in absorber:
            await registrar(
                conn,
                actor,
                "alert.absorbed",
                str(i),
                {"principal": principal_id, "estado_anterior": filas[i]["status"]},
            )
    return c


async def desagrupar(conn: asyncpg.Connection, alert_id: int, *, actor: str) -> Consolidacion:
    """Libera una absorbida: vuelve a su estado anterior y la principal se recalcula.

    No se puede si la principal está cerrada: su veredicto ya cubrió a la absorbida.
    """
    principal_id = await conn.fetchval(
        "SELECT merged_into_id FROM alerts WHERE id = $1", alert_id
    )
    if principal_id is None:
        existe = await conn.fetchval("SELECT 1 FROM alerts WHERE id = $1", alert_id)
        if not existe:
            raise NoFusionable("no_encontrada", "alerta no encontrada")
        raise NoFusionable("no_fusionada", f"{codigo(alert_id)} no está fusionada")

    async with conn.transaction():
        filas = await bloquear(conn, [alert_id, principal_id])
        hija, principal = filas.get(alert_id), filas.get(principal_id)
        if hija is None or principal is None or hija["merged_into_id"] != principal_id:
            raise NoFusionable("no_fusionada", f"{codigo(alert_id)} ya no está fusionada")
        if principal["terminal"]:
            raise NoFusionable(
                "principal_cerrada",
                f"{codigo(principal_id)} ya está cerrada: su veredicto cubrió a "
                f"{codigo(alert_id)}. Para desagrupar, primero revertí el veredicto",
            )

        await conn.execute(_LIBERAR_SQL, alert_id)
        c = await reconsolidar(conn, principal_id)
        assert c is not None  # `merge_base` sigue fijado

        await registrar(
            conn,
            actor,
            "alert.unmerged",
            str(principal_id),
            {
                "liberada": alert_id,
                "grupo": c.absorbidas,
                "severidad_antes": c.severidad_antes,
                "severidad": c.severidad,
                "activos": c.activos,
            },
        )
        await registrar(conn, actor, "alert.released", str(alert_id), {"principal": principal_id})
    return c
