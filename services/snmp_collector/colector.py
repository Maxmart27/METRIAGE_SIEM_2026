"""Entrypoint del colector SNMPv3: valida la configuración y corre receptor, poller y emisor.

    python -m services.snmp_collector.colector

Los tres comparten el loop de asyncio y un buffer: el receptor y el poller dejan eventos y el
emisor los entrega al gateway. Sin clave de agente, usuario USM o frases, no arranca. Si una
tarea falla, el proceso sale con error y el daemon lo relanza.

Una vez por intervalo de polling registra un resumen con los contadores, incluido lo
descartado por nivel, equipo desconocido, tasa o buffer lleno.
"""

from __future__ import annotations

import asyncio
import signal

from services.common.config import settings
from services.common.latido import Latido
from services.common.logging import get_logger
from services.snmp_collector.configuracion import (
    ConfiguracionInvalida,
    ConfiguracionSnmp,
    validar_configuracion,
)
from services.snmp_collector.emisor import BufferAcotado, Emisor, Limitador, esperar

log = get_logger("snmp-collector")

#: Cuánto se intenta entregar lo que quedó en el buffer al apagarse (segundos).
PLAZO_DE_CIERRE_S = 5.0
#: Cada cuánto se marca el latido (segundos).
LATIDO_CADA_S = 30.0


def _instalar_senales(detener: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for senal in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(senal, detener.set)
        except (NotImplementedError, RuntimeError):  # pragma: no cover - Windows
            signal.signal(senal, lambda *_: loop.call_soon_threadsafe(detener.set))


async def _resumen(detener: asyncio.Event, intervalo_s: int, receptor, poller, emisor, limitador):
    while not detener.is_set():
        await esperar(detener, intervalo_s)
        c = receptor.contadores
        log.info(
            "resumen: notificaciones %d (aceptadas %d, no authPriv %d, equipo desconocido %d, "
            "por tasa %d, ilegibles %d, reintentos de INFORM %d) · equipos sin respuesta %d · "
            "entregados %d, rechazados por el gateway %d, en buffer %d, descartados por "
            "buffer lleno %d · descartados por tasa por equipo %s",
            c.recibidas, c.aceptadas, c.nivel_insuficiente, c.equipo_desconocido, c.por_tasa,
            c.ilegibles, c.duplicadas, poller.sin_respuesta, emisor.enviados, emisor.rechazados,
            len(emisor.buffer), emisor.buffer.descartados, limitador.descartados or "{}",
        )


async def _latir(detener: asyncio.Event, latido: Latido) -> None:
    while not detener.is_set():
        latido.marcar()
        await esperar(detener, LATIDO_CADA_S)


async def _supervisar(tareas: list[asyncio.Task], detener: asyncio.Event) -> bool:
    """Espera la señal de salida o la primera falla y detiene todo. `True` si ninguna falló."""
    await asyncio.wait(tareas, return_when=asyncio.FIRST_EXCEPTION)
    detener.set()
    fallas = [
        (tarea.get_name(), r)
        for tarea, r in zip(
            tareas, await asyncio.gather(*tareas, return_exceptions=True), strict=True
        )
        if isinstance(r, BaseException)
    ]
    for nombre, exc in fallas:
        log.critical("la tarea %s falló: el colector se detiene", nombre, exc_info=exc)
    return not fallas


async def correr(cfg: ConfiguracionSnmp) -> bool:
    """Corre las tareas hasta SIGTERM/SIGINT y entrega lo que quedó en el buffer.

    Devuelve `False` si se detuvo porque una tarea falló.
    """
    import httpx

    from services.snmp_collector.poller import ConsultorSnmp, Poller
    from services.snmp_collector.receptor import Receptor, armar_motor

    detener = asyncio.Event()
    _instalar_senales(detener)

    buffer = BufferAcotado(cfg.buffer_max)
    limitador = Limitador(cfg.traps_por_seg, cfg.rafaga)
    motor = armar_motor(cfg.credenciales, cfg.inventario, puerto=cfg.puerto_de_traps)
    receptor = Receptor(motor, cfg.inventario, entregar=buffer.agregar, limitador=limitador)
    consultor = ConsultorSnmp(cfg.credenciales)
    poller = Poller(
        cfg.inventario, consultor, entregar=buffer.agregar, intervalo_s=cfg.intervalo_s,
        usuario_usm=cfg.credenciales.usuario,
    )
    log.info(
        "colector SNMPv3 como agente %s: %d equipo(s), %d alarma(s) declarada(s), traps en "
        "UDP %d, polling cada %d s, %s/%s authPriv",
        cfg.agente, len(cfg.inventario.equipos), len(cfg.inventario.alarmas),
        cfg.puerto_de_traps, cfg.intervalo_s, cfg.credenciales.auth_protocolo,
        cfg.credenciales.priv_protocolo,
    )
    sin_engine_id = [e.nombre for e in cfg.inventario.equipos if not e.engine_id]
    if sin_engine_id:
        log.info("sin engine_id (sólo se aceptan sus INFORM, no sus TRAP): %s", sin_engine_id)

    async with httpx.AsyncClient(timeout=10.0) as cliente:
        emisor = Emisor(
            buffer, cliente, url=cfg.url_del_gateway, clave=cfg.clave_de_ingesta,
            lote_max=cfg.lote_max,
        )
        tareas = [
            asyncio.create_task(emisor.correr(detener), name="emisor"),
            asyncio.create_task(poller.correr(detener), name="poller"),
            asyncio.create_task(
                _resumen(detener, cfg.intervalo_s, receptor, poller, emisor, limitador),
                name="resumen",
            ),
            asyncio.create_task(_latir(detener, Latido(settings.latido_archivo)), name="latido"),
        ]
        sin_fallas = await _supervisar(tareas, detener)
        try:
            await emisor.vaciar(PLAZO_DE_CIERRE_S)
        except Exception as exc:  # noqa: BLE001 — se sale igual; que no tape la falla original
            log.error("se apaga con %d evento(s) sin entregar (%s)", len(buffer), exc)
    motor.close_dispatcher()
    consultor.cerrar()
    return sin_fallas


def main() -> int:  # pragma: no cover - servicio
    try:
        cfg = validar_configuracion()
    except ConfiguracionInvalida as exc:
        log.error("el colector SNMPv3 no arranca: %s", exc)
        return 2
    return 0 if asyncio.run(correr(cfg)) else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
