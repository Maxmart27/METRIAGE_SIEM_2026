"""SLA vencidos: marca la alerta sin respuesta, avisa a los líderes y la escala.

Cada alerta nace con un plazo según su severidad (`soc_settings.sla_minutes_by_severity`). El
reloj se detiene con la primera acción humana: asignación, cambio de estado, veredicto o
escalación. Cada pasada busca las vencidas y:

1. las marca (`alerts.sla_breached`) y lo audita (`alert.sla_breached`);
2. con `soc_settings.sla_auto_escalate`, las escala como el botón
   (`services.common.escalacion.escalar`); sin él, sólo avisa a los líderes.

Corre en `graph-maintenance` cada `SLA_CHECK_INTERVAL_SEC` (60 s).

    python -m services.maintenance.sla --once
"""

from __future__ import annotations

import argparse
import asyncio
import json
from typing import TYPE_CHECKING, Any

from services.common.auditoria import registrar
from services.common.config import settings
from services.common.escalacion import (
    ACTOR_SLA,
    SLA_VENCIDO,
    NoEscalable,
    escalar,
    lideres,
    notificar,
)
from services.common.logging import get_logger
from services.maintenance.pulso import dormir, latido_de

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

log = get_logger("maintenance.sla")

#: Tope de alertas por pasada; la siguiente sigue con el resto.
LOTE = 200
#: Piso del intervalo (segundos).
MIN_INTERVALO_SEC = 10

#: «Sin respuesta humana». Se evalúa otra vez en el `UPDATE` que marca: si un analista toma
#: la alerta entre la lectura y la marca, gana el analista.
_SIN_RESPUESTA = """
      a.status = 'open'
  AND a.assigned_to IS NULL
  AND a.escalated_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM alert_resolutions r WHERE r.alert_id = a.id AND NOT r.auto
  )"""

_VENCIDAS_SQL = (
    """
SELECT a.id
FROM alerts a
WHERE a.sla_deadline IS NOT NULL
  AND NOT a.sla_breached
  AND a.sla_deadline <= now()
  AND"""
    + _SIN_RESPUESTA
    + """
ORDER BY a.sla_deadline
LIMIT $1
"""
)

_MARCAR_SQL = (
    """
UPDATE alerts a SET sla_breached = TRUE
WHERE a.id = $1
  AND NOT a.sla_breached
  AND a.sla_deadline <= now()
  AND"""
    + _SIN_RESPUESTA
    + """
RETURNING a.severity, a.sla_deadline
"""
)


async def _auto_escalar(conn: asyncpg.Connection) -> bool:
    valor = await conn.fetchval("SELECT sla_auto_escalate FROM soc_settings WHERE id = 1")
    return True if valor is None else bool(valor)


async def revisar(conn: asyncpg.Connection, *, lote: int = LOTE) -> dict[str, Any]:
    """Una pasada: marca las vencidas sin respuesta y las escala o avisa. Devuelve el resumen."""
    auto = await _auto_escalar(conn)
    candidatas = [int(r["id"]) for r in await conn.fetch(_VENCIDAS_SQL, lote)]
    vencidas: list[int] = []
    escaladas: list[int] = []
    sin_lider: list[int] = []

    for alert_id in candidatas:
        async with conn.transaction():
            fila = await conn.fetchrow(_MARCAR_SQL, alert_id)
            if fila is None:  # la atendieron entre la lectura y la marca
                continue
            vencidas.append(alert_id)
            payload: dict[str, Any] = {
                "severity": fila["severity"],
                "sla_deadline": fila["sla_deadline"],
                "auto_escalate": auto,
            }
            if auto:
                try:
                    hecha = await escalar(
                        conn, alert_id, actor=ACTOR_SLA, actor_id=None, automatica=True,
                        motivo=f"SLA vencido sin respuesta (severidad {fila['severity']})",
                    )
                    escaladas.append(alert_id)
                    payload["escalated_to"] = hecha.escalated_to
                except NoEscalable as exc:
                    # sin líder activo, la marca de vencimiento queda igual
                    sin_lider.append(alert_id)
                    payload["no_escalada"] = exc.codigo
            else:
                payload["avisados"] = await notificar(
                    conn, await lideres(conn), SLA_VENCIDO, alert_id, None
                )
            await registrar(conn, ACTOR_SLA, "alert.sla_breached", str(alert_id), payload)

    if vencidas:
        log.info(
            "SLA: %d vencida(s), %d escalada(s), %d sin líder disponible",
            len(vencidas), len(escaladas), len(sin_lider),
        )
    return {
        "auto_escalate": auto,
        "vencidas": vencidas,
        "escaladas": escaladas,
        "sin_lider": sin_lider,
    }


def intervalo_sec() -> int:
    return max(int(settings.sla_check_interval_sec), MIN_INTERVALO_SEC)


async def run_once() -> dict[str, Any]:
    from services.common.clients import connect_postgres

    conn = await connect_postgres()
    try:
        return await revisar(conn)
    finally:
        await conn.close()


async def bucle() -> None:
    """Repite `run_once`. Una pasada que falla no corta el bucle."""
    latido = latido_de("sla")
    while True:
        latido.marcar()
        try:
            await run_once()
        except Exception as exc:  # noqa: BLE001 — no morir por una pasada
            log.error("error en la pasada de SLA: %s", exc)
        await dormir(intervalo_sec(), latido)


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM Cognitivo — SLA vencidos")
    parser.add_argument("--once", action="store_true", help="una pasada y sale")
    parser.parse_args()
    print(json.dumps(asyncio.run(run_once()), indent=2, ensure_ascii=False, default=str))


if __name__ == "__main__":
    main()
