"""Latido del bucle de un servicio y vigilante que lo termina si se cuelga (ADR-32).

`restart: unless-stopped` actúa cuando el proceso termina, no cuando se cuelga. `marcar()`
actualiza en cada vuelta un archivo (`LATIDO_ARCHIVO`) que mira el healthcheck del compose;
`vigilar()` termina el proceso si el bucle deja de latir, y el daemon lo relanza. El
vigilante lo usa sólo el worker: una pasada de inferencia o de XAI puede ser larga sin
estar colgada.
"""

from __future__ import annotations

import os
import threading
import time
from collections.abc import Callable
from pathlib import Path

from services.common.logging import get_logger

log = get_logger("latido")

#: Código de salida del vigilante (EX_SOFTWARE de sysexits.h).
SALIDA_SIN_LATIDO = 70


class Latido:
    """Cuándo latió por última vez el bucle. Sin `ruta`, sólo en memoria."""

    def __init__(
        self, ruta: str | Path | None = None, *, reloj: Callable[[], float] = time.monotonic
    ) -> None:
        self._ruta = Path(ruta) if ruta else None
        self._reloj = reloj
        self._ultimo = reloj()
        self._avisado = False

    def marcar(self) -> None:
        """El bucle sigue vivo. Si el archivo no se puede tocar, avisa una vez y sigue."""
        self._ultimo = self._reloj()
        if self._ruta is None:
            return
        try:
            self._ruta.touch()
        except OSError as exc:
            if not self._avisado:
                log.warning("no se pudo marcar el latido en %s: %s", self._ruta, exc)
                self._avisado = True

    def atrasado(self, umbral_s: float) -> bool:
        """¿Pasaron más de `umbral_s` segundos sin latido?"""
        return self._reloj() - self._ultimo > umbral_s

    def vigilar(
        self,
        umbral_s: float,
        *,
        cada_s: float | None = None,
        salir: Callable[[int], object] = os._exit,
    ) -> threading.Event:
        """Arranca el vigilante y devuelve el evento que lo detiene (`umbral_s <= 0`: no vigila).

        Usa `os._exit` y no `sys.exit`: el hilo principal está trabado y una excepción en
        otro hilo no lo destraba.
        """
        alto = threading.Event()
        if umbral_s <= 0:
            return alto
        intervalo = cada_s if cada_s is not None else max(1.0, umbral_s / 10)

        def _vigilar() -> None:
            while not alto.wait(intervalo):
                if self.atrasado(umbral_s):
                    log.critical(
                        "el bucle no late hace más de %.0f s: el proceso sale (código %d) "
                        "para que el daemon lo relance",
                        umbral_s,
                        SALIDA_SIN_LATIDO,
                    )
                    salir(SALIDA_SIN_LATIDO)
                    return

        threading.Thread(target=_vigilar, name="vigilante-del-latido", daemon=True).start()
        return alto
