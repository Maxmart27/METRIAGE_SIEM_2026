"""La espera de arranque reintenta la sonda hasta agotar el plazo y recién ahí falla.

Es el contrato que usan la SOC API y los workers para no quedar en un bucle de reinicios
mientras su base se recupera.
"""

from __future__ import annotations

import asyncio

import pytest
from services.common.clients import await_until_ready, wait_until_ready


class _Sonda:
    def __init__(self, fallos: int, valor: str = "pool") -> None:
        self.fallos, self.valor, self.llamadas = fallos, valor, 0

    def __call__(self) -> str:
        self.llamadas += 1
        if self.llamadas <= self.fallos:
            raise ConnectionError(f"intento {self.llamadas}")
        return self.valor

    async def corutina(self) -> str:
        return self()


def test_devuelve_el_valor_tras_reintentar() -> None:
    sonda = _Sonda(fallos=2)
    assert wait_until_ready(sonda, name="x", timeout_sec=5, interval_sec=0.001) == "pool"
    assert sonda.llamadas == 3


class _Reloj:
    """Reloj simulado: `sleep(s)` avanza exactamente `s`.

    Con el reloj real, la resolución del timer del sistema cambia la cantidad de intentos que
    entran en un plazo corto.
    """

    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


def test_agotado_el_plazo_relanza_la_ultima_excepcion(monkeypatch) -> None:
    import services.common.clients as clients

    reloj = _Reloj()
    monkeypatch.setattr(clients.time, "monotonic", reloj.monotonic)
    monkeypatch.setattr(clients.time, "sleep", reloj.sleep)
    sonda = _Sonda(fallos=10_000)
    with pytest.raises(ConnectionError, match="intento 3"):
        wait_until_ready(sonda, name="x", timeout_sec=0.025, interval_sec=0.01)
    assert sonda.llamadas == 3
    assert reloj.t == pytest.approx(0.02), "durmió dos intervalos: t=0 → 0,01 → 0,02"


def test_sin_fallos_no_espera() -> None:
    sonda = _Sonda(fallos=0)
    assert wait_until_ready(sonda, name="x", timeout_sec=0, interval_sec=10) == "pool"
    assert sonda.llamadas == 1


def test_variante_async() -> None:
    sonda = _Sonda(fallos=2)
    valor = asyncio.run(
        await_until_ready(sonda.corutina, name="x", timeout_sec=5, interval_sec=0.001)
    )
    assert valor == "pool" and sonda.llamadas == 3

    agotada = _Sonda(fallos=10_000)
    with pytest.raises(ConnectionError):
        asyncio.run(
            await_until_ready(agotada.corutina, name="x", timeout_sec=0.02, interval_sec=0.01)
        )
