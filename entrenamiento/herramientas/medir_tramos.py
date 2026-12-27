"""Mide en ClickHouse cada dataset del corpus: lo que va al bloque `medido` de una ficha del manifiesto.

Eventos, ataques, pilares, rango cargado, ventanas disjuntas de 5 min con actividad y
nodos-ventana positivos (sólo sujetos), alineados al primer evento de cada dataset.
Sin argumentos mide todos los datasets cargados. La salida es la entrada de
`manifest_v2` y `manifest_v3`::

    python -m entrenamiento.herramientas.medir_tramos <dataset>,<dataset> > medido.json
"""

from __future__ import annotations

import json
import sys
from typing import Any


def medir(datasets: list[str] | None = None) -> dict[str, Any]:
    from services.common.clients import get_clickhouse_client
    from services.common.graph import is_subject

    ch = get_clickhouse_client()
    if not datasets:
        datasets = [
            r[0] for r in ch.query(
                "SELECT DISTINCT dataset FROM siem.events WHERE dataset != '' ORDER BY dataset"
            ).result_rows
        ]
    out: dict[str, Any] = {}
    for d in datasets:
        n, pos, t0, t1, pilares = ch.query(
            "SELECT count(), sum(label), min(event_time), max(event_time), groupUniqArray(pillar) "
            "FROM siem.events WHERE dataset = {d:String}", parameters={"d": d},
        ).result_rows[0]
        if not n:
            out[d] = {"eventos": 0}
            continue
        ventanas = ch.query(
            "SELECT uniqExact(intDiv(toUnixTimestamp(event_time) - toUnixTimestamp({t0:DateTime64(3)}), 300)) "
            "FROM siem.events WHERE dataset = {d:String} AND src_ip != '' AND dst_ip != ''",
            parameters={"d": d, "t0": t0},
        ).result_rows[0][0]
        filas = ch.query(
            "SELECT DISTINCT w, node FROM ("
            " SELECT intDiv(toUnixTimestamp(event_time) - toUnixTimestamp({t0:DateTime64(3)}), 300) AS w,"
            " src_ip AS node FROM siem.events WHERE dataset = {d:String} AND label = 1 AND src_ip != ''"
            " UNION ALL"
            " SELECT intDiv(toUnixTimestamp(event_time) - toUnixTimestamp({t0:DateTime64(3)}), 300) AS w,"
            " dst_ip AS node FROM siem.events WHERE dataset = {d:String} AND label = 1 AND dst_ip != '')",
            parameters={"d": d, "t0": t0},
        ).result_rows
        out[d] = {
            "eventos": int(n), "eventos_ataque": int(pos), "pilares": sorted(pilares),
            "rango_cargado": [t0.isoformat(), t1.isoformat()],
            "ventanas_5m_con_actividad": int(ventanas),
            "nodos_ventana_positivos": sum(1 for _, node in filas if is_subject(node)),
        }
    return out


if __name__ == "__main__":
    pedidos = sys.argv[1].split(",") if len(sys.argv) > 1 else None
    print(json.dumps(medir(pedidos), indent=1, ensure_ascii=False, default=str))
