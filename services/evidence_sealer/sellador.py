"""Sellador de épocas de la cadena de custodia (ADR-26, `docs/custodia.md`).

    python -m services.evidence_sealer.sellador --loop     # el servicio
    python -m services.evidence_sealer.sellador --once     # una época y sale

Cada `EVIDENCE_EPOCH_SEC` arma una declaración (`services.common.sellos`) con la cabeza de la
cadena de `audit_log` y las raíces de Merkle de los lotes escritos desde el sello anterior. La
firma con Ed25519, le suma un token de la TSA interna si hay una, y la guarda en
`evidence_seals`. Una época sin novedades no se sella: la siguiente cubre el intervalo.

El reloj es el de ClickHouse, el mismo de `written_at`. Un lote se sella cuando tiene
`EVIDENCE_SEAL_DELAY_SEC` de antigüedad, y cada consulta mira cinco minutos hacia atrás para
levantar rezagados. Si alguno queda afuera, el verificador lo reporta «sin sellar».

Una vez por día copia a `EVIDENCE_WORM_DIR` la cabeza de cada día anterior que no tenga copia,
también los de una caída. Sin clave, o con una TSA que resuelva fuera de la red, no arranca.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import os
import signal
import time
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from services.common import merkle, tsa
from services.common.config import settings
from services.common.logging import get_logger
from services.common.sellos import armar_declaracion, canonico, firmar, huella
from services.evidence_sealer.claves import ClaveDelSellador, cargar

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

log = get_logger("evidence-sealer")

#: Cuánto mira hacia atrás la consulta de lotes, para los rezagados.
MARGEN_REZAGADOS = timedelta(minutes=5)
#: El primer sello cubre todo lo anterior.
INICIO = datetime(1970, 1, 1, tzinfo=UTC)

_STOP = False
#: Día en que ya se revisó la carpeta WORM: alcanza con una pasada por día.
_worm_revisado: date | None = None


def _detener(*_: Any) -> None:
    global _STOP
    _STOP = True


def _ch_instante(valor: datetime) -> str:
    return valor.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def reloj_de_clickhouse(ch: Any) -> datetime:
    valor = ch.query("SELECT now64(3, 'UTC')").result_rows[0][0]
    return valor if valor.tzinfo else valor.replace(tzinfo=UTC)


def lotes_entre(ch: Any, desde: datetime, hasta: datetime) -> list[tuple[str, str]]:
    """`(batch_id, merkle_root)` escritos en `[desde − margen, hasta)`."""
    inicio = max(INICIO, desde - MARGEN_REZAGADOS)
    filas = ch.query(
        "SELECT batch_id, argMin(merkle_root, written_at) FROM siem.evidence_batches "
        "WHERE written_at >= toDateTime64({d:String}, 3, 'UTC') "
        "AND written_at < toDateTime64({h:String}, 3, 'UTC') GROUP BY batch_id",
        parameters={"d": _ch_instante(inicio), "h": _ch_instante(hasta)},
    ).result_rows
    return [(str(r[0]), str(r[1])) for r in filas]


async def sellar_una_epoca(
    conn: asyncpg.Connection,
    ch: Any,
    clave: ClaveDelSellador,
    *,
    tsa_url: str = "",
    ahora: datetime | None = None,
) -> dict[str, Any] | None:
    """Sella la época que termina ahora. Devuelve la declaración, o `None` si no hay nada nuevo."""
    ahora = ahora or reloj_de_clickhouse(ch)
    hasta = ahora - timedelta(seconds=settings.evidence_seal_delay_sec)
    ultimo = await conn.fetchrow(
        "SELECT seq, hasta, statement_sha256, audit_seq FROM evidence_seals "
        "ORDER BY seq DESC LIMIT 1"
    )
    desde = ultimo["hasta"] if ultimo else INICIO
    if hasta <= desde:
        return None

    candidatos = lotes_entre(ch, desde, hasta)
    ya_sellados = {
        r["batch_id"]
        for r in await conn.fetch(
            "SELECT batch_id FROM evidence_sealed_batches WHERE batch_id = ANY($1::text[])",
            [b for b, _ in candidatos],
        )
    }
    lotes = [(b, r) for b, r in candidatos if b not in ya_sellados]
    auditoria = await auditoria_de_la_epoca(conn, int(ultimo["audit_seq"] or 0) if ultimo else 0)
    if ultimo is not None and not lotes and auditoria["seq"] == ultimo["audit_seq"]:
        return None  # nada nuevo: el sello siguiente cubre este intervalo

    seq = int(ultimo["seq"]) + 1 if ultimo else 1
    declaracion = armar_declaracion(
        seq=seq,
        desde=desde,
        hasta=hasta,
        auditoria=auditoria,
        lotes=lotes,
        anterior=ultimo["statement_sha256"] if ultimo else None,
        clave=clave.key_id,
    )
    texto = canonico(declaracion)
    huella_texto = huella(texto)
    token = None
    if tsa_url:
        try:
            token = base64.b64encode(tsa.sellar(tsa_url, bytes.fromhex(huella_texto))).decode()
        except Exception as exc:  # noqa: BLE001 - la TSA caída no frena el sellado
            log.warning("la TSA interna no selló la época %d: %s", seq, exc)

    async with conn.transaction():
        await conn.execute(
            """
            INSERT INTO evidence_seals
                (seq, desde, hasta, audit_seq, audit_hash, batches, statement,
                 statement_sha256, prev_sha256, key_id, signature, tsa_token)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
            """,
            seq,
            desde,
            hasta,
            auditoria["seq"],
            auditoria["huella"],
            len(lotes),
            texto.decode("utf-8"),
            huella_texto,
            ultimo["statement_sha256"] if ultimo else None,
            clave.key_id,
            firmar(clave.privada, texto),
            token,
        )
        if lotes:
            await conn.executemany(
                "INSERT INTO evidence_sealed_batches (batch_id, seal_seq) VALUES ($1, $2) "
                "ON CONFLICT (batch_id) DO NOTHING",
                [(b, seq) for b, _ in lotes],
            )
    return declaracion


async def auditoria_de_la_epoca(conn: asyncpg.Connection, previo: int) -> dict[str, Any]:
    """Resume las filas de `audit_log` posteriores al eslabón `previo`.

    El rango puede estar vacío (`desde > seq`): hubo lotes nuevos sin auditoría nueva.
    """
    cabeza = await conn.fetchrow(
        "SELECT last_seq, last_hash, genesis_hash FROM audit_chain_head WHERE id = 1"
    )
    ultimo = int(cabeza["last_seq"]) if cabeza is not None else 0
    filas = await conn.fetch(
        "SELECT row_hash FROM audit_log WHERE chain_seq > $1 AND chain_seq <= $2 "
        "ORDER BY chain_seq",
        previo,
        ultimo,
    )
    if len(filas) != ultimo - previo:
        log.error("la cadena de audit_log tiene huecos entre %d y %d", previo, ultimo)
    return {
        "desde": previo + 1,
        "seq": ultimo,
        "huella": cabeza["last_hash"] if cabeza is not None else "",
        "raiz": merkle.raiz([bytes.fromhex(r["row_hash"]) for r in filas]).hex(),
        "genesis": cabeza["genesis_hash"] if cabeza is not None else "",
    }


async def registrar_clave(conn: asyncpg.Connection, clave: ClaveDelSellador) -> None:
    await conn.execute(
        "INSERT INTO evidence_keys (key_id, public_key) VALUES ($1, $2) "
        "ON CONFLICT (key_id) DO NOTHING",
        clave.key_id,
        clave.publica_pem,
    )


# --- Copia WORM ---
def escribir_una_vez(ruta: Path, datos: bytes) -> bool:
    """Crea el archivo en sólo lectura. Si ya existe, no lo toca y devuelve `False`."""
    try:
        with open(ruta, "xb") as f:
            f.write(datos)
            f.flush()
            os.fsync(f.fileno())
    except FileExistsError:
        return False
    os.chmod(ruta, 0o444)
    return True


async def cerrar_dia_en_worm(
    conn: asyncpg.Connection, carpeta: str, dia: date
) -> Path | None:
    """Copia el primer y el último sello de `dia` (UTC) a la carpeta WORM, una sola vez."""
    ruta = Path(carpeta) / f"sellos-{dia.isoformat()}.json"
    if ruta.exists():
        return None
    inicio = datetime(dia.year, dia.month, dia.day, tzinfo=UTC)
    filas = await conn.fetch(
        "SELECT seq, statement_sha256, signature, key_id FROM evidence_seals "
        "WHERE hasta >= $1 AND hasta < $2 ORDER BY seq",
        inicio,
        inicio + timedelta(days=1),
    )
    if not filas:
        return None
    primero, ultimo = filas[0], filas[-1]
    contenido = canonico(
        {
            "dia": dia.isoformat(),
            "sellos": len(filas),
            "primero": {"seq": primero["seq"], "statement_sha256": primero["statement_sha256"]},
            "ultimo": {
                "seq": ultimo["seq"],
                "statement_sha256": ultimo["statement_sha256"],
                "signature": ultimo["signature"],
                "key_id": ultimo["key_id"],
            },
        }
    )
    return ruta if escribir_una_vez(ruta, contenido + b"\n") else None


async def copiar_dias_pendientes(conn: asyncpg.Connection, carpeta: str, hoy: date) -> list[Path]:
    """Copia al WORM cada día anterior a `hoy` (UTC) que tenga sellos y no tenga archivo."""
    filas = await conn.fetch(
        "SELECT DISTINCT (hasta AT TIME ZONE 'UTC')::date AS dia FROM evidence_seals "
        "WHERE hasta < $1 ORDER BY dia",
        datetime(hoy.year, hoy.month, hoy.day, tzinfo=UTC),
    )
    rutas = [await cerrar_dia_en_worm(conn, carpeta, f["dia"]) for f in filas]
    return [r for r in rutas if r is not None]


# --- Servicio ---
async def _iteracion(clave: ClaveDelSellador) -> None:
    from services.common.clients import connect_postgres, get_clickhouse_client

    global _worm_revisado
    conn = await connect_postgres()
    try:
        ch = get_clickhouse_client()
        declaracion = await sellar_una_epoca(conn, ch, clave, tsa_url=settings.evidence_tsa_url)
        if declaracion is not None:
            log.info(
                "época %d sellada: %d lote(s), audit_log hasta el eslabón %s",
                declaracion["seq"],
                len(declaracion["lotes"]),
                (declaracion["auditoria"] or {}).get("seq"),
            )
        hoy = datetime.now(UTC).date()
        if settings.evidence_worm_dir and _worm_revisado != hoy:
            for ruta in await copiar_dias_pendientes(conn, settings.evidence_worm_dir, hoy):
                log.info("cabeza del día copiada a %s", ruta)
            _worm_revisado = hoy
    finally:
        await conn.close()


async def _preparar(clave: ClaveDelSellador) -> None:
    from services.common.clients import connect_postgres

    conn = await connect_postgres()
    try:
        await registrar_clave(conn, clave)
    finally:
        await conn.close()
    if settings.evidence_worm_dir:
        Path(settings.evidence_worm_dir).mkdir(parents=True, exist_ok=True)
        escribir_una_vez(
            Path(settings.evidence_worm_dir) / f"clave-{clave.key_id}.pub.pem",
            clave.publica_pem.encode("ascii"),
        )


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - servicio
    parser = argparse.ArgumentParser(description="Sellador de épocas (ADR-26)")
    modo = parser.add_mutually_exclusive_group(required=True)
    modo.add_argument("--loop", action="store_true")
    modo.add_argument("--once", action="store_true")
    args = parser.parse_args(argv)

    try:
        clave = cargar(settings.evidence_signing_key_file, settings.evidence_signing_key_passphrase)
    except (RuntimeError, OSError, ValueError) as exc:
        log.error("%s", exc)
        return 2
    if settings.evidence_tsa_url and not tsa.es_interna(settings.evidence_tsa_url):
        log.error(
            "EVIDENCE_TSA_URL no resuelve a una dirección interna: una TSA fuera de la red es "
            "un servicio externo. El sellador no arranca."
        )
        return 2
    log.info("sellador con la clave %s (época de %d s)", clave.key_id, settings.evidence_epoch_sec)
    asyncio.run(_preparar(clave))

    signal.signal(signal.SIGINT, _detener)
    signal.signal(signal.SIGTERM, _detener)
    while not _STOP:
        try:
            asyncio.run(_iteracion(clave))
        except Exception as exc:  # noqa: BLE001 - una época fallida no tira el servicio
            log.error("época no sellada: %s", exc)
        if args.once:
            break
        for _ in range(settings.evidence_epoch_sec):
            if _STOP:
                break
            time.sleep(1)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
