"""Bloqueo temporal de una cuenta tras intentos fallidos de login (PCI DSS 8.3.4).

Al llegar a `SOC_LOGIN_MAX_FAILURES` fallos seguidos, la cuenta queda bloqueada
`SOC_LOGIN_LOCKOUT_MIN` minutos, también para la clave correcta: si no, el bloqueo le
avisaría a quien prueba claves cuándo acertó. Los usuarios inexistentes se bloquean
igual, para que el bloqueo no revele qué cuentas existen.
"""

from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timedelta

#: Tope de nombres inexistentes con contador vivo. Pasado el tope se descarta el más
#: antiguo, que recupera sus intentos.
MAX_NOMBRES_FANTASMA = 10_000


def segundos_de_bloqueo(locked_until: datetime | None, ahora: datetime) -> int:
    """Segundos que le quedan al bloqueo, redondeados hacia arriba (0 = no bloqueada)."""
    if locked_until is None or locked_until <= ahora:
        return 0
    restante = (locked_until - ahora).total_seconds()
    return max(1, int(restante) + (0 if restante.is_integer() else 1))


@dataclass
class _Contador:
    fallos: int = 0
    bloqueado_hasta: datetime | None = None


class IntentosFantasma:
    """Contador en memoria de fallos para nombres de usuario que no existen.

    Replica la regla de las cuentas reales, cuyo contador vive en PostgreSQL. Se pierde
    al reiniciar la API.
    """

    def __init__(self, tope: int = MAX_NOMBRES_FANTASMA) -> None:
        self._tope = tope
        self._contadores: OrderedDict[str, _Contador] = OrderedDict()

    def __len__(self) -> int:
        return len(self._contadores)

    def segundos_de_bloqueo(self, usuario: str, ahora: datetime) -> int:
        contador = self._contadores.get(usuario)
        if contador is None:
            return 0
        return segundos_de_bloqueo(contador.bloqueado_hasta, ahora)

    def registrar_fallo(
        self, usuario: str, ahora: datetime, *, maximo: int, minutos: int
    ) -> datetime | None:
        """Suma un fallo. Devuelve hasta cuándo queda bloqueado si éste lo bloqueó."""
        contador = self._contadores.pop(usuario, None) or _Contador()
        self._contadores[usuario] = contador  # al final: el más reciente
        if len(self._contadores) > self._tope:
            self._contadores.popitem(last=False)

        contador.fallos += 1
        if contador.fallos >= maximo:
            contador.fallos = 0
            contador.bloqueado_hasta = ahora + timedelta(minutes=minutos)
            return contador.bloqueado_hasta
        return None


#: Instancia del proceso. Con varios workers de uvicorn, cada uno lleva la suya.
INTENTOS_FANTASMA = IntentosFantasma()
