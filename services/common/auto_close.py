"""Las dos reglas deterministas que cierran una alerta o proponen cerrarla.

- `feedback_fp_sin_novedad`: un analista ya declaró falso positivo al activo y la
  ventana no trae conexiones nuevas. La alerta nace cerrada y suprimida, sin revisión.
- `severidad_auto_resuelta`: la severidad está en `soc_settings.auto_resolve_severities`
  (por defecto, sólo `low`). La alerta queda abierta con un veredicto `inconclusive`
  propuesto, y la cierra un analista. A pesar del nombre, propone y no cierra.

La inferencia escribe la regla (`scoring.persist_alerts`) y la SOC API la lee. Los
mismos valores están en el CHECK de la migración 0011 y en
`frontend/src/lib/autoClose.ts`; `tests/test_backend.py` verifica que coincidan.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping
from typing import Any

FEEDBACK_FP_SIN_NOVEDAD = "feedback_fp_sin_novedad"
SEVERIDAD_AUTO_RESUELTA = "severidad_auto_resuelta"

#: Las dos reglas, en orden de precedencia (la supresión gana).
AUTO_CLOSE_RULES: tuple[str, ...] = (FEEDBACK_FP_SIN_NOVEDAD, SEVERIDAD_AUTO_RESUELTA)

#: Las que cierran sin revisión de un analista. La de severidad no está: sólo propone.
CLOSING_RULES: frozenset[str] = frozenset({FEEDBACK_FP_SIN_NOVEDAD})


def auto_close_rule(
    alert: Mapping[str, Any], auto_resolve_severities: Collection[str]
) -> str | None:
    """Regla que cierra (o propone cerrar) `alert`, o `None` si ninguna aplica.

    Espera la alerta ya pasada por `scoring.apply_feedback_policy`, con `suppressed` y
    la severidad final decididos.
    """
    if alert.get("suppressed"):
        return FEEDBACK_FP_SIN_NOVEDAD
    if alert.get("severity") in auto_resolve_severities:
        return SEVERIDAD_AUTO_RESUELTA
    return None
