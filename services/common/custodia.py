"""Verifica la cadena de custodia desde las bases (ADR-26); sale con 1 si algo no cierra.

    python -m services.common.custodia [--clave sellador.pub.pem] [--worm carpeta]
                                       [--desde 2026-10-01] [--sin-clickhouse]

1. La cadena de `audit_log` (`services.common.audit_chain`).
2. Las decisiones: la huella de cada alerta, resolución y explicación contra la última
   asentada en `audit_log`. Encuentra lo alterado, creado o borrado sin asiento.
3. Los lotes de ClickHouse: la raíz de Merkle recalculada contra la guardada, y cada
   sobre contra su huella.
4. Los sellos: su cadena, las firmas, que lo sellado siga igual y no falte antes de vencer,
   que no queden lotes sin sellar y los tokens de la TSA.
5. La copia WORM: la cabeza de cada día contra la base. Un día sin copia es un aviso.

No confía en la base que verifica: usa su propia consulta y su propia lista de columnas.
Las claves se anclan con `--clave` (las del acta de la ceremonia); sin eso usa las de la
base y lo avisa. Un borrado deliberado de eventos también aparece como hallazgo.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
from collections.abc import Collection, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from typing import TYPE_CHECKING, Any

from services.common import merkle, sellos, tsa
from services.common.audit_chain import MAX_PROBLEMAS
from services.common.streams import orden_de_cola

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

#: Columnas de decisión de cada tabla. Es una copia propia a propósito: si
#: `evidencia_columnas` difiere en la base, es un hallazgo.
COLUMNAS_DE_DECISION: dict[str, tuple[str, ...]] = {
    "alerts": (
        "id", "created_at", "window_start", "window_end", "score", "severity", "title",
        "description", "environment", "mitre", "target_nodes", "target_edges", "model_id",
        "suppressed", "suppressed_reason", "severity_reason", "prior_alert_id",
        "auto_close_rule", "dedup_key",
    ),
    "alert_resolutions": (
        "id", "alert_id", "analyst_id", "verdict", "notes", "graduated_edges",
        "confirmed_edges", "resolved_at", "auto", "reviewed", "reverted_at", "reverted_by",
        "revert_reason", "approved_by",
    ),
    "explanations": (
        "id", "alert_id", "subgraph", "features", "nlg_text", "generated_at", "method",
        "params", "model_version", "feature_attribution",
    ),
}


@dataclass
class Hallazgos:
    """Resultado de una verificación: cuánto se revisó y qué no cerró."""

    revisados: int = 0
    problemas: list[str] = field(default_factory=list)
    omitidos: int = 0

    @property
    def ok(self) -> bool:
        return not self.problemas and not self.omitidos

    def anotar(self, problema: str) -> None:
        if len(self.problemas) < MAX_PROBLEMAS:
            self.problemas.append(problema)
        else:
            self.omitidos += 1


# Decisiones (PostgreSQL)

#: Misma forma canónica que `evidencia_huella` (migración 0021), con consulta propia.
_SQL_HUELLAS = """
SELECT t.id::text AS objeto,
       encode(sha256(convert_to(coalesce(
           (SELECT jsonb_object_agg(e.k, e.v)
            FROM jsonb_each(to_jsonb(t)) AS e(k, v)
            WHERE e.k = ANY($1::text[])),
           '{{}}'::jsonb)::text, 'UTF8')), 'hex') AS huella
FROM {tabla} t
"""

_SQL_ASIENTOS = """
SELECT target AS objeto, action, payload->>'huella' AS huella
FROM audit_log
WHERE action LIKE $1
ORDER BY chain_seq NULLS FIRST, id
"""


def estado_asentado(asientos: Iterable[Mapping[str, Any]]) -> dict[str, tuple[str, str | None]]:
    """Último estado de cada objeto, `(operación, huella)`, según los asientos en orden.

    Un `truncate` deja todo lo anterior como borrado.
    """
    estado: dict[str, tuple[str, str | None]] = {}
    for a in asientos:
        op = str(a["action"]).rsplit(".", 1)[-1]
        if op == "truncate":
            estado = {k: ("delete", None) for k in estado}
            continue
        if a["objeto"] is not None:
            estado[str(a["objeto"])] = (op, a["huella"])
    return estado


def comparar_decisiones(
    tabla: str, estado: Mapping[str, tuple[str, str | None]], actuales: Mapping[str, str]
) -> Hallazgos:
    """Las filas de hoy contra lo último asentado de cada una."""
    h = Hallazgos(revisados=len(actuales))
    for objeto, huella in sorted(actuales.items(), key=lambda kv: _orden_id(kv[0])):
        op, asentada = estado.get(objeto, (None, None))
        if op is None or op == "delete":
            h.anotar(f"{tabla} {objeto}: existe sin asiento (escrita o restaurada por fuera del trigger)")
        elif huella != asentada:
            h.anotar(f"{tabla} {objeto}: alterada sin asiento (no es la versión asentada)")
    for objeto, (op, _) in sorted(estado.items(), key=lambda kv: _orden_id(kv[0])):
        if op != "delete" and objeto not in actuales:
            h.anotar(f"{tabla} {objeto}: borrada sin asiento")
    return h


def _orden_id(objeto: str) -> tuple[int, str]:
    return (int(objeto), "") if objeto.isdigit() else (0, objeto)


async def _verificar_decisiones(conn: asyncpg.Connection) -> dict[str, Hallazgos]:
    # Fijadas como en el trigger: si no, la sesión cambiaría el texto canónico.
    await conn.execute("SET LOCAL timezone = 'UTC'")
    await conn.execute("SET LOCAL extra_float_digits = 1")
    en_base = {
        r["tabla"]: tuple(r["columnas"])
        for r in await conn.fetch("SELECT tabla, columnas FROM evidencia_columnas")
    }
    out: dict[str, Hallazgos] = {}
    for tabla, columnas in COLUMNAS_DE_DECISION.items():
        actuales = {
            r["objeto"]: r["huella"]
            for r in await conn.fetch(_SQL_HUELLAS.format(tabla=tabla), list(columnas))
        }
        asientos = await conn.fetch(_SQL_ASIENTOS, f"evidence.{tabla}.%")
        h = comparar_decisiones(tabla, estado_asentado(asientos), actuales)
        if en_base.get(tabla) != columnas:
            h.anotar(
                f"{tabla}: la base asienta otras columnas que las del verificador "
                f"({sorted(set(en_base.get(tabla) or ()) ^ set(columnas))})"
            )
        out[tabla] = h
    return out


async def verificar_decisiones(conn: asyncpg.Connection) -> dict[str, Hallazgos]:
    """Compara sobre una foto consistente de sólo lectura, o la transacción de quien llama."""
    if conn.is_in_transaction():
        return await _verificar_decisiones(conn)
    async with conn.transaction(isolation="repeatable_read", readonly=True):
        return await _verificar_decisiones(conn)


# Lotes (ClickHouse)
def comparar_lotes(
    raices: Mapping[str, tuple[str, int]],
    eventos: Iterable[tuple[str, str, str, bool]],
    vencidos: Collection[str] = (),
) -> Hallazgos:
    """Recalcula la raíz de cada lote y la compara con la guardada.

    `raices`: `batch_id → (merkle_root, eventos)`. `eventos`: filas `(batch_id, stream_id,
    content_sha256, sobre_ok)`; un evento repetido por un reproceso cuenta una vez.
    `vencidos`: lotes con la retención cumplida, que pueden estar a medio borrar.
    """
    por_lote: dict[str, dict[str, str]] = {}
    h = Hallazgos(revisados=len(raices))
    for batch_id, stream_id, huella, sobre_ok in eventos:
        por_lote.setdefault(batch_id, {})[stream_id] = huella
        if not sobre_ok:
            h.anotar(f"evento {stream_id} (lote {batch_id}): el sobre ya no da su huella")
    for batch_id in sorted(set(por_lote) - set(raices) - set(vencidos)):
        h.anotar(f"lote {batch_id}: tiene eventos pero no tiene raíz guardada")
    for batch_id, (raiz_guardada, cantidad) in sorted(raices.items()):
        if batch_id in vencidos:
            continue
        hojas = por_lote.get(batch_id, {})
        orden = sorted(hojas, key=orden_de_cola)
        raiz = merkle.raiz([bytes.fromhex(hojas[s]) for s in orden]).hex()
        if raiz != raiz_guardada:
            h.anotar(
                f"lote {batch_id}: la raíz no coincide ({len(hojas)} de {cantidad} eventos): "
                "se alteró, agregó o borró algún evento"
            )
    return h


def verificar_lotes(
    ch: Any,
    desde: datetime | None = None,
    batch_ids: Iterable[str] | None = None,
    vencidos: Collection[str] = (),
) -> Hallazgos:
    """Lee raíces y eventos de ClickHouse y los compara (cliente síncrono).

    `desde` limita por fecha de escritura del lote; `batch_ids`, a esos lotes. `vencidos`
    sale de los sellos firmados y no de `written_at`, que se puede editar en la base.
    """
    condiciones, params = [], {}
    if desde is not None:
        condiciones.append("written_at >= %(desde)s")
        params["desde"] = desde
    if batch_ids is not None:
        condiciones.append("batch_id IN %(lotes)s")
        params["lotes"] = tuple(batch_ids) or ("",)
    filtro = (" WHERE " + " AND ".join(condiciones)) if condiciones else ""
    raices = {
        r[0]: (r[1], int(r[2]))
        for r in ch.query(
            "SELECT batch_id, argMin(merkle_root, written_at), argMin(events, written_at) "
            "FROM siem.evidence_batches" + filtro + " GROUP BY batch_id",
            parameters=params,
        ).result_rows
    }
    eventos_de = (
        " AND batch_id IN (SELECT batch_id FROM siem.evidence_batches" + filtro + ")"
        if condiciones
        else ""
    )
    eventos = ch.query(
        "SELECT batch_id, stream_id, content_sha256, "
        "lower(hex(SHA256(envelope))) = lower(content_sha256) "
        "FROM siem.events WHERE batch_id != ''" + eventos_de,
        parameters=params,
    ).result_rows
    return comparar_lotes(raices, [(r[0], r[1], r[2], bool(r[3])) for r in eventos], vencidos)


# Sellos (PostgreSQL + ClickHouse)

#: Margen en segundos para un lote recién escrito, que todavía no tuvo su época.
GRACIA_DE_SELLADO_S = 600

#: Retención de los lotes: el TTL de `db/clickhouse/08_lotes.sql`.
RETENCION = timedelta(days=365)
#: Margen de la retención: los eventos y su lote vencen por separado y con distinta fecha.
MARGEN_DE_RETENCION = timedelta(days=2)


def vigentes_desde(ahora: datetime | None = None) -> datetime:
    """Un lote escrito después de este instante todavía no pudo vencer."""
    return (ahora or datetime.now(UTC)) - RETENCION + MARGEN_DE_RETENCION


def tokens_tsa(filas: Iterable[Mapping[str, Any]]) -> list[str]:
    """Cada token RFC 3161 tiene que estar concedido y traer la huella de su declaración."""
    problemas = []
    for f in filas:
        if not f.get("tsa_token"):
            continue
        try:
            der = base64.b64decode(f["tsa_token"])
            ok = tsa.estado(der) in tsa.CONCEDIDO and bytes.fromhex(f["statement_sha256"]) in der
        except (ValueError, IndexError):
            ok = False
        if not ok:
            problemas.append(f"sello {f['seq']}: el token de la TSA no corresponde a su declaración")
    return problemas


def comparar_worm(copias: Iterable[Mapping[str, Any]], en_base: Mapping[int, Mapping[str, Any]]) -> list[str]:
    """La cabeza de cada día copiada al WORM contra el sello que hoy tiene la base."""
    problemas = []
    for c in copias:
        ultimo = c.get("ultimo") or {}
        fila = en_base.get(int(ultimo.get("seq", -1)))
        if fila is None:
            problemas.append(f"WORM {c.get('dia')}: el sello {ultimo.get('seq')} ya no está en la base")
        elif (
            fila["statement_sha256"] != ultimo.get("statement_sha256")
            or fila["signature"] != ultimo.get("signature")
        ):
            problemas.append(f"WORM {c.get('dia')}: el sello {ultimo.get('seq')} cambió en la base")
    return problemas


def dias_sin_copia(
    copias: Iterable[Mapping[str, Any]], filas: Iterable[Mapping[str, Any]], hoy: date
) -> list[str]:
    """Días cerrados (UTC, anteriores a `hoy`) con sellos en la base y sin copia en el WORM."""
    con_sellos = {f["hasta"].astimezone(UTC).date() for f in filas}
    copiados = {c.get("dia") for c in copias}
    return [d.isoformat() for d in sorted(con_sellos) if d < hoy and d.isoformat() not in copiados]


async def verificar_sellos(
    conn: asyncpg.Connection,
    ch: Any | None,
    claves: Mapping[str, str] | None = None,
    worm: str | None = None,
    ahora: datetime | None = None,
) -> tuple[Hallazgos, list[str]]:
    """Verifica los sellos de la base. Devuelve los hallazgos y los avisos (no son fallas).

    Un lote sellado que ya no está en ClickHouse es un hallazgo, salvo que haya vencido.
    """
    from pathlib import Path

    ahora = ahora or datetime.now(UTC)
    filas = await conn.fetch(
        "SELECT seq, hasta, statement, statement_sha256, prev_sha256, key_id, signature, "
        "tsa_token FROM evidence_seals ORDER BY seq"
    )
    h = Hallazgos(revisados=len(filas))
    avisos: list[str] = []
    if not filas:
        avisos.append("no hay sellos: el sellador (perfil `custodia`) no está corriendo")
        return h, avisos
    if claves is None:
        claves = {
            r["key_id"]: r["public_key"]
            for r in await conn.fetch("SELECT key_id, public_key FROM evidence_keys")
        }
        avisos.append(
            "claves tomadas de la base: anclalas con --clave (las del acta de la ceremonia)"
        )
    declaraciones = [json.loads(f["statement"]) for f in filas]
    hasta_eslabon = max(
        (int(d["auditoria"]["seq"]) for d in declaraciones if d.get("auditoria")), default=0
    )
    eslabones = {
        int(r["chain_seq"]): r["row_hash"]
        for r in await conn.fetch(
            "SELECT chain_seq, row_hash FROM audit_log "
            "WHERE chain_seq IS NOT NULL AND chain_seq <= $1",
            hasta_eslabon,
        )
    }

    def raiz_de_auditoria(desde: int, seq: int) -> str | None:
        hojas = [eslabones.get(i) for i in range(desde, seq + 1)]
        if any(h is None for h in hojas):
            return None
        return merkle.raiz([bytes.fromhex(h) for h in hojas]).hex()

    raices: dict[str, str] = {}
    if ch is not None:
        raices = {
            str(r[0]): str(r[1])
            for r in ch.query(
                "SELECT batch_id, argMin(merkle_root, written_at) FROM siem.evidence_batches "
                "GROUP BY batch_id"
            ).result_rows
        }
    for problema in sellos.verificar_sellos(
        filas,
        claves,
        huella_de_eslabon=eslabones.get,
        raiz_de_auditoria=raiz_de_auditoria,
        raiz_de_lote=raices.get if ch is not None else None,
        lotes_vigentes_desde=vigentes_desde(ahora),
    ):
        h.anotar(problema)
    for problema in tokens_tsa(filas):
        h.anotar(problema)

    if ch is not None:
        sellados = sellos.lotes_sellados(filas)
        corte = filas[-1]["hasta"]
        for r in ch.query(
            "SELECT batch_id, min(written_at) FROM siem.evidence_batches GROUP BY batch_id"
        ).result_rows:
            escrito = r[1] if r[1].tzinfo else r[1].replace(tzinfo=corte.tzinfo)
            if str(r[0]) not in sellados and (corte - escrito).total_seconds() > GRACIA_DE_SELLADO_S:
                h.anotar(f"lote {r[0]}: escrito antes del último sello y sin sellar")
    if worm:
        copias = [
            json.loads(f.read_text(encoding="utf-8"))
            for f in sorted(Path(worm).glob("sellos-*.json"))
        ]
        por_seq = {int(f["seq"]): f for f in filas}
        for problema in comparar_worm(copias, por_seq):
            h.anotar(problema)
        if not copias:
            avisos.append(f"la carpeta WORM {worm} no tiene copias diarias todavía")
        elif faltan := dias_sin_copia(copias, filas, ahora.astimezone(UTC).date()):
            avisos.append(
                f"WORM: {len(faltan)} día(s) con sellos y sin copia: {', '.join(faltan[:10])}"
                + ("…" if len(faltan) > 10 else "")
            )
    return h, avisos


# CLI
def _imprimir(titulo: str, h: Hallazgos, unidad: str) -> None:
    marca = "✓" if h.ok else "✗"
    print(f"{marca} {titulo}: {h.revisados} {unidad}")
    for p in h.problemas:
        print(f"    - {p}")
    if h.omitidos:
        print(f"    … y {h.omitidos} problema(s) más")


def main(argv: list[str] | None = None) -> int:  # pragma: no cover - CLI
    parser = argparse.ArgumentParser(description="Verifica la cadena de custodia (ADR-26)")
    parser.add_argument("--desde", type=datetime.fromisoformat, default=None,
                        help="sólo los lotes escritos desde esta fecha (ISO 8601)")
    parser.add_argument("--sin-clickhouse", action="store_true",
                        help="no revisar los lotes de ClickHouse")
    parser.add_argument("--clave", action="append", default=[], metavar="PEM",
                        help="clave pública confiable del sellador (repetible)")
    parser.add_argument("--worm", default=None, metavar="CARPETA",
                        help="carpeta con las copias diarias de la cabeza de los sellos")
    args = parser.parse_args(argv)
    from pathlib import Path

    claves = None
    if args.clave:
        claves = {}
        for ruta in args.clave:
            pem = Path(ruta).read_text(encoding="ascii")
            claves[sellos.id_de_clave(pem)] = pem

    from services.common import audit_chain
    from services.common.clients import connect_postgres, get_clickhouse_client

    ch = None if args.sin_clickhouse else get_clickhouse_client()

    async def _pg():
        conn = await connect_postgres()
        try:
            return (
                await audit_chain.verificar(conn),
                await verificar_decisiones(conn),
                await verificar_sellos(conn, ch, claves, args.worm),
                sellos.lotes_vencidos(
                    await conn.fetch("SELECT statement FROM evidence_seals"), vigentes_desde()
                ),
            )
        finally:
            await conn.close()

    cadena, decisiones, (sellado, avisos), vencidos = asyncio.run(_pg())
    ok = cadena.integra
    print(f"{'✓' if cadena.integra else '✗'} audit_log: {cadena.filas_genesis} fila(s) de "
          f"génesis y {cadena.eslabones} eslabón(es); cabeza {cadena.ultimo_hash}")
    for p in cadena.problemas:
        print(f"    - {p}")
    for tabla, h in decisiones.items():
        _imprimir(f"decisiones · {tabla}", h, "fila(s)")
        ok &= h.ok
    if ch is not None:
        lotes = verificar_lotes(ch, args.desde, vencidos=vencidos)
        _imprimir("lotes de ClickHouse", lotes, "lote(s)")
        ok &= lotes.ok
    _imprimir("sellos", sellado, "sello(s)")
    ok &= sellado.ok
    for aviso in avisos:
        print(f"  ! {aviso}")
    print("ÍNTEGRA" if ok else "HAY HALLAZGOS")
    return 0 if ok else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
