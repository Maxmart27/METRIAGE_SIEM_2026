"""Polling SNMPv3 de los equipos del inventario: emite sólo lo que cambió.

Cada `SNMP_POLL_INTERVAL_SEC` lee `sysUpTime` y los `usmStats` con un `GET`, y `ifOperStatus` e
`ifName` con `GETBULK`. Compara con la última lectura buena (`traductor.diferencias`): una que
falla no la pisa, así un reinicio en el medio igual se ve.

No lee contadores de tráfico (`ifHCInOctets`…): se sumarían a las features de flujos del modelo.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Protocol

from services.common.logging import get_logger
from services.common.schemas import EventoEntrante
from services.snmp_collector.catalogo import (
    IF_NAME,
    IF_OPER_STATUS,
    SYS_UPTIME,
    USM_STATS,
    columna_de,
)
from services.snmp_collector.configuracion import CredencialesUsm
from services.snmp_collector.emisor import esperar
from services.snmp_collector.inventario import Equipo, Inventario
from services.snmp_collector.traductor import Enlace, Muestra, diferencias

log = get_logger("snmp-collector.poller")

#: Tope de interfaces por equipo; las que exceden no se leen.
MAX_INTERFACES = 4_096
#: Equipos consultados a la vez.
CONCURRENCIA = 32


class Consultor(Protocol):
    """Lee una muestra de un equipo; `None` si no respondió."""

    async def __call__(self, equipo: Equipo) -> Muestra | None: ...


class ConsultorSnmp:
    """El `Consultor` real, sobre pysnmp, con el usuario USM global."""

    def __init__(
        self, credenciales: CredencialesUsm, *, timeout: float = 2.0, reintentos: int = 1
    ) -> None:
        from pysnmp.hlapi.v3arch.asyncio import SnmpEngine, UsmUserData

        from services.snmp_collector.receptor import protocolos

        auth, priv = protocolos(credenciales)
        # Un solo motor: el engineID de cada equipo se descubre una vez y queda en caché. Cada
        # descubrimiento le suma un `usmStatsUnknownEngineIDs` al equipo.
        self._motor = SnmpEngine()
        self._usm = UsmUserData(
            credenciales.usuario,
            authKey=credenciales.auth_frase,
            privKey=credenciales.priv_frase,
            authProtocol=auth,
            privProtocol=priv,
        )
        self._timeout, self._reintentos = timeout, reintentos

    async def __call__(self, equipo: Equipo) -> Muestra | None:
        from pysnmp.hlapi.v3arch.asyncio import (
            ContextData,
            ObjectIdentity,
            ObjectType,
            UdpTransportTarget,
            get_cmd,
        )

        destino = await UdpTransportTarget.create(
            (equipo.direccion, equipo.puerto), timeout=self._timeout, retries=self._reintentos
        )
        indicacion, estado, _indice, varbinds = await get_cmd(
            self._motor, self._usm, destino, ContextData(),
            *(ObjectType(ObjectIdentity(oid)) for oid in (SYS_UPTIME, *USM_STATS)),
        )
        if indicacion or int(estado):
            log.warning("%s no respondió al GET: %s", equipo.nombre, indicacion or estado)
            return None
        uptime: int | None = None
        usm: dict[str, int] = {}
        for oid, valor in varbinds:
            numero = _entero(valor)
            if numero is None:  # noSuchObject / noSuchInstance: el equipo no lo expone
                continue
            if str(oid) == SYS_UPTIME:
                uptime = numero
            elif (nombre := USM_STATS.get(str(oid))) is not None:
                usm[nombre] = numero

        estados = await self._columna(destino, IF_OPER_STATUS, equipo)
        nombres = await self._columna(destino, IF_NAME, equipo)
        if estados is None or nombres is None:
            return None
        enlaces = {
            indice: Enlace(numero, nombres.get(indice, ""))
            for indice, valor in estados.items()
            if (numero := _entero(valor)) is not None
        }
        return Muestra(uptime=uptime, usm=usm, enlaces=enlaces)

    async def _columna(self, destino, columna: str, equipo: Equipo) -> dict[int, str] | None:
        from pysnmp.hlapi.v3arch.asyncio import (
            ContextData,
            ObjectIdentity,
            ObjectType,
            bulk_walk_cmd,
        )

        filas: dict[int, str] = {}
        async for indicacion, estado, _indice, varbinds in bulk_walk_cmd(
            self._motor, self._usm, destino, ContextData(), 0, 25,
            ObjectType(ObjectIdentity(columna)), lexicographicMode=False,
        ):
            if indicacion or int(estado):
                log.warning("%s no respondió al GETBULK de %s: %s",
                            equipo.nombre, columna, indicacion or estado)
                return None
            for oid, valor in varbinds:
                if (fila := columna_de(str(oid), (columna,))) and fila[1].isdigit():
                    filas[int(fila[1])] = valor.prettyPrint()
            if len(filas) >= MAX_INTERFACES:
                log.warning("%s: más de %d interfaces, se leen las primeras",
                            equipo.nombre, MAX_INTERFACES)
                break
        return filas

    def cerrar(self) -> None:
        self._motor.close_dispatcher()


def _entero(valor) -> int | None:
    try:
        return int(valor)
    except (TypeError, ValueError):
        return None


class Poller:
    """Consulta cada equipo y entrega las diferencias contra su última muestra."""

    def __init__(
        self,
        inventario: Inventario,
        consultor: Consultor,
        *,
        entregar: Callable[[EventoEntrante], None],
        intervalo_s: int,
        usuario_usm: str,
        reloj: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.inventario = inventario
        self._consultor = consultor
        self._entregar = entregar
        self.intervalo_s = intervalo_s
        self._usuario = usuario_usm
        self._reloj = reloj
        self._muestras: dict[str, Muestra] = {}
        self.sin_respuesta = 0

    async def _uno(self, equipo: Equipo, turno: asyncio.Semaphore) -> int:
        async with turno:
            try:
                muestra = await self._consultor(equipo)
            except Exception as exc:  # noqa: BLE001 — un equipo no frena a los demás
                log.warning("%s: la consulta falló (%s)", equipo.nombre, exc)
                muestra = None
        if muestra is None:
            self.sin_respuesta += 1
            return 0
        eventos = diferencias(
            self._muestras.get(equipo.nombre), muestra, equipo,
            cuando=self._reloj(), intervalo_s=self.intervalo_s, usuario_usm=self._usuario,
        )
        self._muestras[equipo.nombre] = muestra
        for evento in eventos:
            self._entregar(evento)
        return len(eventos)

    async def una_pasada(self) -> int:
        """Consulta una vez a todos los equipos. Devuelve cuántos eventos entregó."""
        turno = asyncio.Semaphore(CONCURRENCIA)
        return sum(await asyncio.gather(*(self._uno(e, turno) for e in self.inventario.equipos)))

    async def correr(self, detener: asyncio.Event) -> None:
        while not detener.is_set():
            inicio = time.monotonic()
            emitidos = await self.una_pasada()
            if emitidos:
                log.info("polling: %d evento(s) por cambios de estado", emitidos)
            await esperar(detener, max(0.0, self.intervalo_s - (time.monotonic() - inicio)))
