"""Preservación legal: copia de eventos a la bóveda y armado del paquete pericial (ADR-26).

La prueba de inclusión de cada evento se calcula al copiar: el resto de su lote vence al
año y después ya no se podría construir. Las funciones de ClickHouse son síncronas.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from services.common import audit_chain, merkle
from services.common.custodia import COLUMNAS_DE_DECISION
from services.common.streams import orden_de_cola

if TYPE_CHECKING:  # pragma: no cover
    import asyncpg

#: Margen a cada lado de las ventanas de las alertas cuando no se da un rango.
MARGEN = timedelta(hours=1)

#: Columna que filtra cada tabla de decisión por alerta.
_POR_ALERTA = {"alerts": "id", "explanations": "alert_id", "alert_resolutions": "alert_id"}


def _ch_instante(valor: datetime) -> str:
    return valor.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _cargar(valor: Any) -> Any:
    if isinstance(valor, (list, dict)):
        return valor
    try:
        return json.loads(valor) if valor else []
    except (TypeError, ValueError):
        return []


def _jsonl(filas: list[dict[str, Any]]) -> bytes:
    return "".join(
        json.dumps(f, ensure_ascii=False, sort_keys=True, default=str) + "\n" for f in filas
    ).encode("utf-8")


# --- Qué se preserva ---
async def nodos_y_ventana(
    conn: asyncpg.Connection,
    alert_ids: list[int],
    nodos: list[str],
    desde: datetime | None,
    hasta: datetime | None,
) -> tuple[list[str], datetime, datetime, list[int]]:
    """Los activos, el rango a preservar y los ids de alerta que no existen."""
    filas = await conn.fetch(
        "SELECT id, target_nodes, target_edges, window_start, window_end FROM alerts "
        "WHERE id = ANY($1::bigint[])",
        alert_ids,
    )
    faltan = sorted(set(alert_ids) - {int(f["id"]) for f in filas})
    todos = {n.strip() for n in nodos if n and n.strip()}
    for f in filas:
        todos |= {str(n) for n in _cargar(f["target_nodes"])}
        for e in _cargar(f["target_edges"]):
            todos |= {str(e[k]) for k in ("src", "dst") if isinstance(e, dict) and e.get(k)}
    if filas:
        desde = desde or min(f["window_start"] for f in filas) - MARGEN
        hasta = hasta or max(f["window_end"] for f in filas) + MARGEN
    if desde is None or hasta is None:
        raise ValueError("sin alertas, el rango (desde/hasta) es obligatorio")
    return sorted(todos), desde, hasta, faltan


# --- Bóveda ---
def _columnas(ch: Any, tabla: str) -> list[str]:
    return [
        r[0]
        for r in ch.query(
            "SELECT name FROM system.columns WHERE database = 'siem' AND table = {t:String} "
            "AND default_kind NOT IN ('MATERIALIZED', 'ALIAS') ORDER BY position",
            parameters={"t": tabla},
        ).result_rows
    ]


def _comunes(ch: Any, origen: str, destino: str) -> str:
    """Columnas de `destino` que también tiene `origen`, sin las propias de la bóveda."""
    en_origen = set(_columnas(ch, origen))
    return ", ".join(
        f"`{c}`"
        for c in _columnas(ch, destino)
        if c in en_origen and c not in ("hold_id", "copied_at")
    )


def copiar_a_boveda(
    ch: Any, hold_id: int, nodos: list[str], desde: datetime, hasta: datetime
) -> dict[str, Any]:
    """Copia eventos, lotes y pruebas de una preservación. Repetirla no duplica filas.

    Informa en `lotes_que_no_verifican` los lotes cuya raíz ya no coincide con la guardada.
    """
    cols = _comunes(ch, "events", "evidence_vault")
    ch.command(
        "INSERT INTO siem.evidence_vault (hold_id, copied_at, " + cols + ") "
        "SELECT {h:UInt64}, now64(3, 'UTC'), " + cols + " FROM siem.events "
        "WHERE event_time >= toDateTime64({d:String}, 3, 'UTC') "
        "AND event_time < toDateTime64({ha:String}, 3, 'UTC') "
        "AND (has({n:Array(String)}, src_ip) OR has({n:Array(String)}, dst_ip))",
        parameters={"h": hold_id, "n": nodos, "d": _ch_instante(desde), "ha": _ch_instante(hasta)},
    )
    cols_lote = _comunes(ch, "evidence_batches", "evidence_vault_batches")
    ch.command(
        "INSERT INTO siem.evidence_vault_batches (hold_id, " + cols_lote + ") "
        "SELECT {h:UInt64}, " + cols_lote + " FROM siem.evidence_batches "
        "WHERE batch_id IN (SELECT DISTINCT batch_id FROM siem.evidence_vault "
        "WHERE hold_id = {h:UInt64} AND batch_id != '')",
        parameters={"h": hold_id},
    )

    por_lote: dict[str, list[tuple[Any, str]]] = defaultdict(list)
    for event_id, batch_id, stream_id in ch.query(
        "SELECT event_id, batch_id, stream_id FROM siem.evidence_vault FINAL "
        "WHERE hold_id = {h:UInt64} AND batch_id != ''",
        parameters={"h": hold_id},
    ).result_rows:
        por_lote[str(batch_id)].append((event_id, str(stream_id)))
    raices = {
        str(r[0]): str(r[1])
        for r in ch.query(
            "SELECT batch_id, argMin(merkle_root, written_at) FROM siem.evidence_batches "
            "WHERE batch_id IN {b:Array(String)} GROUP BY batch_id",
            parameters={"b": list(por_lote) or [""]},
        ).result_rows
    }
    pruebas, no_verifican = [], []
    for batch_id, eventos in sorted(por_lote.items()):
        hojas = ch.query(
            "SELECT stream_id, any(content_sha256) FROM siem.events "
            "WHERE batch_id = {b:String} GROUP BY stream_id",
            parameters={"b": batch_id},
        ).result_rows
        orden = sorted(hojas, key=lambda r: orden_de_cola(str(r[0])))
        indice = {str(sid): i for i, (sid, _) in enumerate(orden)}
        datos = [bytes.fromhex(str(h)) for _, h in orden]
        calculada = merkle.raiz(datos).hex()
        guardada = raices.get(batch_id, calculada)
        if calculada != guardada:
            no_verifican.append(batch_id)
        for event_id, stream_id in eventos:
            i = indice[stream_id]
            camino = [p.hex() for p in merkle.prueba(datos, i)]
            pruebas.append([hold_id, event_id, batch_id, i, len(datos), camino, guardada])
    if pruebas:
        ch.insert(
            "siem.evidence_vault_proofs",
            pruebas,
            column_names=[
                "hold_id", "event_id", "batch_id", "leaf_index", "tree_size", "path",
                "merkle_root",
            ],
        )
    copiados = ch.query(
        "SELECT count() FROM siem.evidence_vault FINAL WHERE hold_id = {h:UInt64}",
        parameters={"h": hold_id},
    ).result_rows[0][0]
    return {
        "eventos": int(copiados),
        "lotes": len(por_lote),
        "pruebas": len(pruebas),
        "lotes_que_no_verifican": sorted(no_verifican),
    }


# --- Paquete pericial ---
def _de_boveda(ch: Any, tabla: str, hold_id: int, orden: str) -> list[dict[str, Any]]:
    res = ch.query(
        f"SELECT * FROM siem.{tabla} FINAL WHERE hold_id = {{h:UInt64}} ORDER BY {orden}",
        parameters={"h": hold_id},
    )
    return [dict(zip(res.column_names, fila, strict=True)) for fila in res.result_rows]


_SQL_CANONICA = """
SELECT t.id::text AS objeto,
       coalesce((SELECT jsonb_object_agg(e.k, e.v)
                 FROM jsonb_each(to_jsonb(t)) AS e(k, v)
                 WHERE e.k = ANY($1::text[])), '{{}}'::jsonb)::text AS canonica
FROM {tabla} t
WHERE t.{columna} = ANY($2::bigint[])
ORDER BY t.id
"""

_SQL_AUDITORIA = """
SELECT id, ts, actor, action, target, payload::text AS payload, source_ip, forwarded_for,
       user_agent, outcome, chain_seq, prev_hash, row_hash
FROM audit_log
WHERE chain_seq IS NOT NULL AND (
       (action LIKE 'evidence.alerts.%' AND target = ANY($1::text[]))
    OR (action LIKE 'evidence.explanations.%' AND target = ANY($2::text[]))
    OR (action LIKE 'evidence.alert_resolutions.%' AND target = ANY($3::text[]))
    OR ((action LIKE 'alert.%' OR action LIKE 'feedback.%') AND target = ANY($1::text[]))
    OR (action LIKE 'hold.%' AND target = $4))
ORDER BY chain_seq
"""


async def _decisiones(
    conn: asyncpg.Connection, alert_ids: list[int]
) -> dict[str, list[dict[str, Any]]]:
    import hashlib

    out: dict[str, list[dict[str, Any]]] = {}

    async def _leer() -> None:
        # UTC y precisión de los reales: la forma canónica del trigger (migración 0021)
        await conn.execute("SET LOCAL timezone = 'UTC'")
        await conn.execute("SET LOCAL extra_float_digits = 1")
        for tabla, columnas in COLUMNAS_DE_DECISION.items():
            filas = await conn.fetch(
                _SQL_CANONICA.format(tabla=tabla, columna=_POR_ALERTA[tabla]),
                list(columnas),
                alert_ids,
            )
            out[tabla] = [
                {
                    "tabla": tabla,
                    "id": f["objeto"],
                    "canonica": f["canonica"],
                    "huella": hashlib.sha256(f["canonica"].encode("utf-8")).hexdigest(),
                }
                for f in filas
            ]

    if conn.is_in_transaction():
        await _leer()
    else:
        async with conn.transaction(readonly=True):
            await _leer()
    return out


async def _pruebas_de_auditoria(
    conn: asyncpg.Connection, seqs: list[int]
) -> tuple[dict[int, dict[str, Any]], set[int]]:
    """`chain_seq → {sello, camino}` de las filas ya selladas, y los sellos usados."""
    if not seqs:
        return {}, set()
    sellos = await conn.fetch(
        "SELECT seq, statement FROM evidence_seals WHERE audit_seq >= $1 ORDER BY seq",
        min(seqs),
    )
    pendientes = sorted(seqs)
    out: dict[int, dict[str, Any]] = {}
    usados: set[int] = set()
    for s in sellos:
        aud = (json.loads(s["statement"]).get("auditoria")) or {}
        desde, hasta = int(aud.get("desde", 1)), int(aud.get("seq", 0))
        cubiertas = [q for q in pendientes if desde <= q <= hasta]
        if not cubiertas:
            continue
        hojas = [
            bytes.fromhex(r["row_hash"])
            for r in await conn.fetch(
                "SELECT row_hash FROM audit_log WHERE chain_seq BETWEEN $1 AND $2 "
                "ORDER BY chain_seq",
                desde,
                hasta,
            )
        ]
        for q in cubiertas:
            out[q] = {
                "sello": int(s["seq"]),
                "camino": [p.hex() for p in merkle.prueba(hojas, q - desde)],
            }
        usados.add(int(s["seq"]))
        pendientes = [q for q in pendientes if q > hasta]
        if not pendientes:
            break
    return out, usados


async def reunir_paquete(
    conn: asyncpg.Connection, ch: Any, hold: dict[str, Any]
) -> dict[str, bytes]:
    """Los archivos del paquete pericial; `services.common.paquete` los empaqueta."""
    hold_id = int(hold["id"])
    alert_ids = [int(a) for a in hold["alert_ids"] or []]

    eventos = _de_boveda(ch, "evidence_vault", hold_id, "event_time, event_id")
    pruebas = _de_boveda(ch, "evidence_vault_proofs", hold_id, "event_id")
    lotes = _de_boveda(ch, "evidence_vault_batches", hold_id, "batch_id")

    decisiones = await _decisiones(conn, alert_ids)
    ids_por_tabla = {t: [d["id"] for d in filas] for t, filas in decisiones.items()}
    auditoria = [
        dict(f)
        for f in await conn.fetch(
            _SQL_AUDITORIA,
            ids_por_tabla.get("alerts", []),
            ids_por_tabla.get("explanations", []),
            ids_por_tabla.get("alert_resolutions", []),
            str(hold_id),
        )
    ]
    asiento: dict[tuple[str, str], int] = {}
    for f in auditoria:
        f["canonica"] = audit_chain.forma_canonica(f)
        partes = str(f["action"]).split(".")
        if partes[0] == "evidence" and len(partes) == 3:
            asiento[(partes[1], str(f["target"]))] = int(f["chain_seq"])
    pruebas_aud, sellos_aud = await _pruebas_de_auditoria(
        conn, [int(f["chain_seq"]) for f in auditoria]
    )
    for f in auditoria:
        f["prueba"] = pruebas_aud.get(int(f["chain_seq"]))
    filas_decision = []
    for tabla, filas in decisiones.items():
        for d in filas:
            filas_decision.append({**d, "asiento": asiento.get((tabla, d["id"]))})

    sellos_lotes = {
        int(r["seal_seq"])
        for r in await conn.fetch(
            "SELECT seal_seq FROM evidence_sealed_batches WHERE batch_id = ANY($1::text[])",
            [str(lo["batch_id"]) for lo in lotes],
        )
    }
    sellos = [
        dict(r)
        for r in await conn.fetch(
            "SELECT seq, sealed_at, desde, hasta, statement, statement_sha256, prev_sha256, "
            "key_id, signature, tsa_token FROM evidence_seals WHERE seq = ANY($1::bigint[]) "
            "ORDER BY seq",
            sorted(sellos_lotes | sellos_aud),
        )
    ]
    claves = await conn.fetch(
        "SELECT key_id, public_key FROM evidence_keys WHERE key_id = ANY($1::text[])",
        sorted({s["key_id"] for s in sellos}),
    )

    archivos = {
        "retencion.json": json.dumps(hold, ensure_ascii=False, indent=2, default=str).encode(),
        "eventos.jsonl": _jsonl(eventos),
        "pruebas.jsonl": _jsonl(pruebas),
        "lotes.jsonl": _jsonl(lotes),
        "sellos.jsonl": _jsonl(sellos),
        "decisiones.jsonl": _jsonl(filas_decision),
        "auditoria.jsonl": _jsonl(auditoria),
    }
    for c in claves:
        archivos[f"claves/{c['key_id']}.pem"] = str(c["public_key"]).encode("ascii")
    return archivos
