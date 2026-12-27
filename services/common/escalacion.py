"""Escalación al líder, plazos de SLA y avisos dentro de la consola.

La usan la inferencia (plazo al crear la alerta), la SOC API (`POST /alerts/{id}/escalate`)
y `graph-maintenance` (pasada de SLA vencidos).

- El analista asignado sigue a cargo y un `lead` queda como corresponsable
  (`alerts.escalated_to`). Sin asignado, la alerta queda para quien la escala.
- Se elige al líder del equipo del asignado (o de quien escala); si no hay, al que tiene
  menos escalaciones abiertas. Nunca a quien escala ni a un tercero (ADR-27).
- Cada alerta se escala una sola vez.
- Un aviso guarda tipo, alerta y actor, sin datos personales: el texto lo arma la SOC API
  al leerlo, con el enmascaramiento del rol (ADR-25).
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal

from services.common.auditoria import registrar

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

#: Severidades con plazo, de mayor a menor: las que valida la migración 0024.
SEVERIDADES: tuple[str, ...] = ("critical", "high", "medium", "low")

#: Plazos por defecto en minutos, iguales al DEFAULT de `soc_settings` (migración 0024).
SLA_POR_DEFECTO: dict[str, int] = {"critical": 15, "high": 60, "medium": 240, "low": 1440}

#: Actor de `audit_log` de lo que hace la pasada de SLA.
ACTOR_SLA = "sla"

ESCALACION = "escalation"
SLA_VENCIDO = "sla_breach"
TipoDeAviso = Literal["escalation", "sla_breach"]

#: Largo máximo del motivo, que es texto libre.
MAX_MOTIVO = 500


def plazos_sla(valor: Any) -> dict[str, int]:
    """Los minutos por severidad que guarda `soc_settings`.

    asyncpg devuelve el JSONB como texto. Un valor ilegible cae al default, para no dejar
    alertas sin plazo.
    """
    if isinstance(valor, str):
        try:
            valor = json.loads(valor)
        except ValueError:
            valor = None
    if not isinstance(valor, Mapping):
        return dict(SLA_POR_DEFECTO)
    plazos = dict(SLA_POR_DEFECTO)
    for sev in SEVERIDADES:
        minutos = valor.get(sev)
        if isinstance(minutos, int) and not isinstance(minutos, bool) and minutos >= 1:
            plazos[sev] = minutos
    return plazos


def minutos_de(plazos: Mapping[str, int], severidad: str | None) -> int | None:
    """Minutos de atención de una severidad; `None` si no tiene plazo."""
    if severidad is None:
        return None
    return plazos.get(severidad)


# Escalación
class NoEscalable(Exception):
    """La alerta no se puede escalar. La API traduce `codigo` a 404 o 409."""

    def __init__(self, codigo: str, motivo: str) -> None:
        super().__init__(motivo)
        self.codigo = codigo
        self.motivo = motivo


@dataclass(frozen=True)
class Escalacion:
    alert_id: int
    escalated_to: int
    assigned_to: int | None
    autoasignada: bool
    automatica: bool


# La alerta y el equipo con el que se elige al líder. `FOR UPDATE`: el botón y la pasada
# de SLA no pueden escalar la misma a la vez.
_ALERTA_SQL = """
SELECT a.id, a.status, a.assigned_to, a.escalated_at,
       COALESCE((SELECT s.is_terminal FROM alert_statuses s WHERE s.name = a.status), FALSE)
           AS terminal,
       COALESCE(ua.team_id, ue.team_id) AS team_id
FROM alerts a
LEFT JOIN users ua ON ua.id = a.assigned_to
LEFT JOIN users ue ON ue.id = $2::int
WHERE a.id = $1
FOR UPDATE OF a
"""

# Personal interno activo con rol `lead`.
_LIDERES_FROM = """
FROM users u
JOIN user_roles ur ON ur.user_id = u.id
JOIN roles r ON r.id = ur.role_id AND r.name = 'lead'
WHERE u.is_active
  AND u.party_id IS NULL
  AND (u.access_expires_at IS NULL OR u.access_expires_at > now())
"""

# Primero el del equipo (el COALESCE evita que un NULL quede adelante en el DESC), después
# el de menos escalaciones abiertas; el id desempata.
_ELEGIR_LIDER_SQL = (
    "SELECT u.id "
    + _LIDERES_FROM
    + """
  AND ($2::int IS NULL OR u.id <> $2::int)
ORDER BY COALESCE(u.team_id = $1::int, FALSE) DESC,
         (SELECT count(*) FROM alerts x
           WHERE x.escalated_to = u.id
             AND x.status NOT IN (SELECT name FROM alert_statuses WHERE is_terminal)) ASC,
         u.id
LIMIT 1
"""
)

_LIDERES_SQL = "SELECT DISTINCT u.id " + _LIDERES_FROM + " ORDER BY u.id"

_ESCALAR_SQL = """
UPDATE alerts SET
    escalated_at      = now(),
    escalated_by      = $2,
    escalated_to      = $3,
    escalation_reason = $4,
    assigned_to       = $5
WHERE id = $1 AND escalated_at IS NULL
RETURNING id
"""

_AVISO_SQL = (
    "INSERT INTO notifications (user_id, kind, alert_id, actor_id) VALUES ($1, $2, $3, $4)"
)


def motivo_limpio(motivo: str | None) -> str | None:
    """El motivo recortado; `None` si está vacío."""
    if motivo is None:
        return None
    motivo = motivo.strip()
    return motivo[:MAX_MOTIVO] or None


async def lideres(conn: asyncpg.Connection) -> list[int]:
    """Los líderes que reciben el aviso de un SLA vencido."""
    return [int(r["id"]) for r in await conn.fetch(_LIDERES_SQL)]


async def notificar(
    conn: asyncpg.Connection,
    destinatarios: Iterable[int],
    tipo: TipoDeAviso,
    alert_id: int,
    actor_id: int | None,
) -> list[int]:
    """Un aviso por destinatario (sin repetir). Devuelve a quiénes se avisó."""
    avisados: list[int] = []
    for uid in destinatarios:
        if uid is None or uid in avisados:
            continue
        await conn.execute(_AVISO_SQL, uid, tipo, alert_id, actor_id)
        avisados.append(uid)
    return avisados


async def escalar(
    conn: asyncpg.Connection,
    alert_id: int,
    *,
    actor: str,
    actor_id: int | None,
    motivo: str | None = None,
    automatica: bool = False,
) -> Escalacion:
    """Escala la alerta a un líder corresponsable, avisa y lo deja en `audit_log`.

    Con `automatica=True` (la pasada de SLA) no autoasigna a nadie y avisa a todos los
    líderes. Lanza `NoEscalable` si la alerta no existe, está cerrada, ya se escaló o no
    hay líder disponible.
    """
    motivo = motivo_limpio(motivo)
    async with conn.transaction():
        fila = await conn.fetchrow(_ALERTA_SQL, alert_id, actor_id)
        if fila is None:
            raise NoEscalable("no_encontrada", "alerta no encontrada")
        if fila["terminal"]:
            raise NoEscalable("cerrada", "la alerta ya está cerrada")
        if fila["escalated_at"] is not None:
            raise NoEscalable("ya_escalada", "la alerta ya fue escalada")

        lider = await conn.fetchval(_ELEGIR_LIDER_SQL, fila["team_id"], actor_id)
        if lider is None:
            raise NoEscalable("sin_lider", "no hay otro líder activo a quien escalar")

        asignado = fila["assigned_to"]
        autoasignada = asignado is None and actor_id is not None and not automatica
        if autoasignada:
            asignado = actor_id

        hecho = await conn.fetchval(
            _ESCALAR_SQL,
            alert_id,
            None if automatica else actor_id,
            int(lider),
            motivo,
            asignado,
        )
        if hecho is None:  # otro la escaló entre el SELECT y el UPDATE
            raise NoEscalable("ya_escalada", "la alerta ya fue escalada")

        if automatica:
            avisados = await notificar(
                conn, [int(lider), *await lideres(conn)], SLA_VENCIDO, alert_id, None
            )
        else:
            avisados = await notificar(conn, [int(lider)], ESCALACION, alert_id, actor_id)

        await registrar(
            conn,
            actor,
            "alert.escalated",
            str(alert_id),
            {
                "escalated_to": int(lider),
                "assigned_to": asignado,
                "autoasignada": autoasignada,
                "automatica": automatica,
                "motivo": motivo,
                "avisados": avisados,
            },
        )
    return Escalacion(
        alert_id=alert_id,
        escalated_to=int(lider),
        assigned_to=asignado,
        autoasignada=autoasignada,
        automatica=automatica,
    )
