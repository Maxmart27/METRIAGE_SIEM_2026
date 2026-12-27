"""Verificador independiente de la cadena de `audit_log` (migración 0017, ADR-26).

Recalcula en Python, sin usar la función SQL `audit_log_encadenar`, la cadena que arma
la base: el génesis (hash de los hashes de las filas previas a 0017), cada eslabón
(`row_hash = sha256(prev_hash || forma_canonica(fila))`, con `chain_seq` contiguo) y
la cabeza (`audit_chain_head`).

    python -m services.common.audit_chain    # sale con 0 (íntegra) o 1

Detecta filas reescritas, borradas o intercaladas y las insertadas con el trigger
apagado. No detecta una reescritura completa hecha por quien controla la base: para
eso están los sellos firmados (`services.common.sellos`), que anclan la cabeza afuera.
"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

GENESIS_PREFIJO = "audit_log:genesis:"

#: Columnas de la forma canónica, en el mismo orden que `audit_log_canonica` en la
#: migración 0017 (lo fija un test).
CAMPOS_CANONICOS: tuple[str, ...] = (
    "id",
    "ts",
    "actor",
    "action",
    "target",
    "payload",
    "source_ip",
    "forwarded_for",
    "user_agent",
    "outcome",
)

#: Tope de problemas que se reportan: roto un eslabón, suelen caer los siguientes.
MAX_PROBLEMAS = 20

_SELECT = (
    "SELECT id, ts, actor, action, target, payload::text AS payload, source_ip, "
    "forwarded_for, user_agent, outcome, chain_seq, prev_hash, row_hash FROM audit_log "
)


def _ts(valor: datetime) -> str:
    """Igual que `to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')`."""
    return valor.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def forma_canonica(fila: Mapping[str, Any]) -> str:
    """`<largo>:<valor>` por campo, sin ambigüedad entre campos vecinos.

    `payload` llega como `payload::text` (el jsonb normalizado); NULL es cadena vacía.
    """
    partes = []
    for campo in CAMPOS_CANONICOS:
        valor = fila[campo]
        if campo == "ts":
            texto = _ts(valor)
        elif valor is None:
            texto = ""
        else:
            texto = str(valor)
        partes.append(f"{len(texto)}:{texto}")
    return "".join(partes)


def huella_eslabon(prev_hash: str, canonica: str) -> str:
    return hashlib.sha256((prev_hash + canonica).encode("utf-8")).hexdigest()


def huella_genesis(canonicas: Iterable[str]) -> str:
    """Hash de los hashes de las filas anteriores a la cadena, en orden de id."""
    h = hashlib.sha256(GENESIS_PREFIJO.encode("utf-8"))
    for canonica in canonicas:
        h.update(hashlib.sha256(canonica.encode("utf-8")).hexdigest().encode("ascii"))
    return h.hexdigest()


@dataclass
class ResultadoVerificacion:
    filas_genesis: int = 0
    eslabones: int = 0
    ultimo_hash: str | None = None
    problemas: list[str] = field(default_factory=list)

    @property
    def integra(self) -> bool:
        return not self.problemas

    def anotar(self, problema: str) -> None:
        if len(self.problemas) < MAX_PROBLEMAS:
            self.problemas.append(problema)


def verificar_filas(
    cabeza: Mapping[str, Any] | None,
    previas: Iterable[Mapping[str, Any]],
    encadenadas: Iterable[Mapping[str, Any]],
) -> ResultadoVerificacion:
    """Verificación pura: `previas` en orden de id y `encadenadas` en orden de `chain_seq`."""
    res = ResultadoVerificacion()
    if cabeza is None:
        res.anotar("no hay audit_chain_head: la migración 0017 no está aplicada")
        return res

    # génesis
    canonicas = []
    for fila in previas:
        res.filas_genesis += 1
        if cabeza["genesis_max_id"] is not None and fila["id"] > cabeza["genesis_max_id"]:
            res.anotar(
                f"fila id={fila['id']} sin eslabón y posterior al génesis: se insertó "
                "con el trigger desactivado"
            )
            continue
        canonicas.append(forma_canonica(fila))
    if len(canonicas) != cabeza["genesis_count"]:
        res.anotar(
            f"el génesis selló {cabeza['genesis_count']} filas y hoy hay {len(canonicas)}"
        )
    if huella_genesis(canonicas) != cabeza["genesis_hash"]:
        res.anotar("la huella del génesis no coincide: se alteró una fila anterior a la cadena")

    # eslabones
    previo = cabeza["genesis_hash"]
    esperado = 1
    for fila in encadenadas:
        seq = fila["chain_seq"]
        if seq != esperado:
            res.anotar(f"falta el eslabón {esperado} (sigue el {seq}): se borró una fila")
            esperado = seq
        if fila["prev_hash"] != previo:
            res.anotar(f"eslabón {seq}: prev_hash no es el hash del eslabón anterior")
        calculado = huella_eslabon(fila["prev_hash"] or "", forma_canonica(fila))
        if calculado != fila["row_hash"]:
            res.anotar(f"eslabón {seq} (id={fila['id']}): el contenido no coincide con su huella")
        previo = fila["row_hash"]
        res.eslabones += 1
        esperado += 1
    res.ultimo_hash = previo

    # cabeza
    if cabeza["last_seq"] != res.eslabones:
        res.anotar(
            f"la cabeza dice {cabeza['last_seq']} eslabones y hay {res.eslabones}: "
            "se borraron o agregaron filas por fuera de la cadena"
        )
    if cabeza["last_hash"] != previo:
        res.anotar("la cabeza no apunta al último eslabón")
    return res


async def _leer_y_verificar(conn: asyncpg.Connection) -> ResultadoVerificacion:
    cabeza = await conn.fetchrow(
        "SELECT genesis_hash, genesis_count, genesis_max_id, last_seq, last_hash "
        "FROM audit_chain_head WHERE id = 1"
    )
    previas = [
        dict(r) async for r in conn.cursor(_SELECT + "WHERE chain_seq IS NULL ORDER BY id")
    ]
    encadenadas = [
        dict(r)
        async for r in conn.cursor(_SELECT + "WHERE chain_seq IS NOT NULL ORDER BY chain_seq")
    ]
    return verificar_filas(dict(cabeza) if cabeza else None, previas, encadenadas)


async def verificar(conn: asyncpg.Connection) -> ResultadoVerificacion:
    """Lee la cadena de la base y la verifica sobre una foto consistente de sólo lectura.

    Si quien llama ya abrió una transacción, usa esa y su nivel de aislamiento.
    """
    if conn.is_in_transaction():
        return await _leer_y_verificar(conn)
    async with conn.transaction(isolation="repeatable_read", readonly=True):
        return await _leer_y_verificar(conn)


def main() -> int:  # pragma: no cover - CLI
    import asyncio

    from services.common.clients import connect_postgres

    async def _run() -> ResultadoVerificacion:
        conn = await connect_postgres()
        try:
            return await verificar(conn)
        finally:
            await conn.close()

    res = asyncio.run(_run())
    print(
        f"audit_log: {res.filas_genesis} fila(s) selladas por el génesis, "
        f"{res.eslabones} eslabón(es) encadenado(s)"
    )
    if res.integra:
        print(f"ÍNTEGRA — cabeza {res.ultimo_hash}")
        return 0
    print("ALTERADA:")
    for problema in res.problemas:
        print(f"  - {problema}")
    return 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
