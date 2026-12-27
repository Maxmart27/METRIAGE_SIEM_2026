"""Carga masiva de un dataset NF-* (CSV o Parquet) a ClickHouse para entrenar el STGCN.

Usa el pipeline de los workers en el mismo proceso, sin pasar por el gateway: Drain3 →
ClickHouse (`events` + `log_keys`). Los eventos conservan `label`/`attack`, que son las
etiquetas de entrenamiento. Sólo escribe aristas en Neo4j con `--graph-activity` (ADR-19).

**La carga tiene que ser disjunta del baseline** que sembró `seed_backbone.py`, o hay fuga
temporal (`entrenamiento/training.md`):

- NF-*-**v3** (trae `FLOW_START_MILLISECONDS`): `--since-baseline-frac 0.3`, o `--since <ISO>`.
  El corte coincide con el del seed sólo si los dos calculan el rango sobre las mismas
  filas: `--scan-limit` acá, `--limit` en el seed.
- NF-*-**v2** (sin tiempo): `--offset N`, emparejado con `--seed-rows N` del seed. Necesita
  `--synthetic-time`: sin él, todos los eventos caen en el mismo instante.

**La v3 se carga con `--rebase-time`**: sus fechas son de 2015 a 2019. El desplazamiento es
constante: conserva el orden y los intervalos.

**Tramos de validación y prueba (ADR-22):** `--since`/`--until` acotan en tiempo nativo, con
una etiqueta `--dataset` propia y `--rebase-end` en el pasado para que el tramo quede fuera
de la ventana viva de la inferencia. `--until-baseline-frac 0.3 --solo-benignos` carga el
período de baseline como dataset. `--dry-run` cuenta sin escribir.

Ejemplos:
    # v3: tiempo real, disjunto del baseline
    python -m entrenamiento.datos.nf_bulk_load --path .../NF-UNSW-NB15-v3.csv \
        --namespace unsw --dataset unsw --since-baseline-frac 0.3 --rebase-time --limit 300000

    # v2: tiempo sintético, disjunto por filas
    python -m entrenamiento.datos.nf_bulk_load --path .../NF-UNSW-NB15-v2.parquet \
        --namespace unsw --dataset unsw --offset 300000 --limit 200000 \
        --synthetic-time --minutes 240 --shuffle
"""

from __future__ import annotations

# La redirección va ANTES de importar `services.*`: `services.common.config` congela los
# hosts del .env, que desde el host no resuelven. Sólo bajo `__main__`, para no afectar a
# quien importa el módulo.
if __name__ == "__main__":  # pragma: no cover
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))

    from herramientas_dev.db_hosts import redirigir_bases_a_localhost

    redirigir_bases_a_localhost()

import argparse  # noqa: E402  (ver el bloque de arriba)
import random  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402
from pathlib import Path  # noqa: E402

from services.common.schemas import nf_row_time, nf_row_to_event  # noqa: E402

from entrenamiento.nfdata import (  # noqa: E402
    flow_time_range,
    has_time_column,
    iter_nf_rows,
    parse_utc,
    require_ip_columns,
)


def bulk_load(
    path: Path,
    limit: int | None,
    batch_size: int,
    synthetic_time: bool,
    minutes: float,
    shuffle: bool = False,
    seed: int = 0,
    offset: int = 0,
    since: datetime | None = None,
    namespace: str = "",
    dataset: str = "",
    shift: timedelta | None = None,
    graph_activity: bool = False,
    until: datetime | None = None,
    dry_run: bool = False,
    solo_benignos: bool = False,
) -> dict:
    # `--graph-activity` apagado (ADR-19): el worker marca `last_seen = ahora` y el dataset
    # entraría en la ventana viva de la inferencia. El entrenamiento lee de ClickHouse.
    sinks = process_batch = None
    if not dry_run:
        from services.common.clients import get_clickhouse_client, get_neo4j_driver
        from services.workers.pipeline import Sinks, process_batch

        sinks = Sinks(
            clickhouse=get_clickhouse_client(),
            neo4j=get_neo4j_driver(),
            graph_activity=graph_activity,
        )

    # línea temporal simulada: `limit` flujos repartidos en `minutes`, hasta ahora
    base_start = datetime.now(UTC) - timedelta(minutes=minutes)
    total = limit or 0
    delta = (minutes * 60.0 / total) if (synthetic_time and total) else 0.0

    # Los NF-*-v2 vienen agrupados por tipo de tráfico. Sin barajar, los ataques caen en un
    # solo tramo del tiempo sintético y la validación temporal queda sin positivos.
    slots = list(range(total)) if (synthetic_time and shuffle and total) else None
    if slots is not None:
        random.Random(seed).shuffle(slots)

    batch = []
    sent = attacks = descartados = posteriores = ataques_fuera = 0
    t_min = t_max = None
    for i, row in enumerate(iter_nf_rows(path, limit, offset=offset)):
        if since is not None or until is not None:
            ts = nf_row_time(row)
            if ts is not None and since is not None and ts < since:
                descartados += 1
                continue
            if ts is not None and until is not None and ts >= until:
                # `--until` es exclusivo. No se corta la lectura porque las filas no
                # están estrictamente ordenadas por tiempo.
                posteriores += 1
                continue
        ev = nf_row_to_event(row, namespace=namespace, dataset=dataset)
        if solo_benignos and ev.label == 1:
            # misma regla que el backbone (`seed_backbone.collect_benign_pairs`)
            ataques_fuera += 1
            continue
        if shift is not None:
            ev.event_time = ev.event_time + shift
        elif synthetic_time:
            pos = slots[i] if slots is not None else i
            ev.event_time = base_start + timedelta(seconds=pos * delta)
        batch.append(ev)
        attacks += 1 if ev.label == 1 else 0
        t_min = ev.event_time if t_min is None or ev.event_time < t_min else t_min
        t_max = ev.event_time if t_max is None or ev.event_time > t_max else t_max
        if len(batch) >= batch_size:
            if sinks is not None:
                process_batch(batch, sinks)
            sent += len(batch)
            verbo = "leídos" if dry_run else "cargados"
            print(f"  {verbo} {sent} flujos (ataques acumulados: {attacks})")
            batch = []
    if batch:
        if sinks is not None:
            process_batch(batch, sinks)
        sent += len(batch)

    verbo = "lectura en seco (--dry-run, nada escrito)" if dry_run else "carga terminada"
    print(f"{verbo}: flujos={sent} ataques={attacks} benignos={sent - attacks}")
    if t_min is not None:
        print(f"rango del tramo (con rebase si lo hubo): [{t_min.isoformat()} … {t_max.isoformat()}]")
    print(
        "actividad en Neo4j: "
        + ("sí (--graph-activity)" if graph_activity else "no (ADR-19: sólo ClickHouse)")
    )
    if descartados:
        print(f"descartados por ser anteriores al corte (--since / baseline): {descartados}")
    if posteriores:
        print(f"descartados por ser posteriores a --until: {posteriores}")
    if ataques_fuera:
        print(f"descartados por ser ataques (--solo-benignos): {ataques_fuera}")
    if synthetic_time:
        print(f"ventana temporal simulada: [{base_start.isoformat()} … ahora]")
    return {
        "flujos": sent, "ataques": attacks, "descartados_antes": descartados,
        "descartados_despues": posteriores, "ataques_descartados": ataques_fuera,
        "t_min": t_min.isoformat() if t_min else None,
        "t_max": t_max.isoformat() if t_max else None,
    }


def _resolve_time(args, parser) -> tuple[datetime | None, timedelta | None]:
    """`(corte de baseline, desplazamiento temporal)`, del mismo escaneo del rango."""
    if args.rebase_end and not args.rebase_time:
        parser.error("--rebase-end requiere --rebase-time")
    if (args.since or args.until) and not has_time_column(args.path):
        parser.error(
            f"'{args.path.name}' no trae columna temporal: --since/--until no descartarían "
            "ninguna fila. Usá --offset N."
        )
    hasta_frac = getattr(args, "until_baseline_frac", None)
    necesita_rango = args.since_baseline_frac is not None or hasta_frac is not None or (
        args.rebase_time and not (args.rebase_end and args.until)
    )
    if necesita_rango and not has_time_column(args.path):
        parser.error(
            f"'{args.path.name}' no trae columna temporal: usá --offset N y "
            "--synthetic-time (ver entrenamiento/datasets.md)."
        )

    rng = None
    if necesita_rango:
        print(f"escaneando el rango temporal (hasta {args.scan_limit} filas)…")
        rng = flow_time_range(args.path, args.scan_limit)
        if rng is None:
            parser.error("no se pudo determinar el rango temporal del dataset")
        print(f"rango del dataset: {rng[0].isoformat()} … {rng[1].isoformat()}")

    since = parse_utc(args.since) if args.since else None
    if since is None and args.since_baseline_frac is not None:
        lo, hi = rng
        since = lo + (hi - lo) * max(0.0, min(1.0, args.since_baseline_frac))
        print(f"corte de baseline: se descartan los flujos anteriores a {since.isoformat()}")
    if hasta_frac is not None:
        # El tramo de baseline es `[inicio, corte)`. Va en `args.until` para que el rebase
        # ancle el final del tramo, igual que con un `--until` explícito.
        lo, hi = rng
        corte = lo + (hi - lo) * max(0.0, min(1.0, hasta_frac))
        args.until = corte.isoformat()
        print(f"tramo de baseline: se descartan los flujos desde {args.until}")

    shift = None
    if args.rebase_time:
        # El final del tramo (`--until`, o el del rango escaneado) cae en `--rebase-end`;
        # sin él, en «ahora».
        fin_nativo = parse_utc(args.until) if args.until else rng[1]
        destino = parse_utc(args.rebase_end) if args.rebase_end else datetime.now(UTC)
        shift = destino - fin_nativo
        print(f"rebase temporal: {shift} (el tramo termina en {destino.isoformat()})")
    return since, shift


def main() -> None:
    parser = argparse.ArgumentParser(description="Carga masiva NF-* → ClickHouse/Neo4j (training)")
    parser.add_argument(
        "--path", "--csv", dest="path", type=Path, required=True,
        help="ruta al dataset NF-* (.csv o .parquet)",
    )
    parser.add_argument("--limit", type=int, default=None, help="máximo de flujos a cargar")
    parser.add_argument("--batch", type=int, default=2000, help="tamaño de lote del pipeline")
    parser.add_argument(
        "--offset", type=int, default=0,
        help="saltea las primeras N filas (emparejar con --seed-rows N del seed)",
    )
    parser.add_argument(
        "--since", default=None, help="descarta flujos anteriores a este ISO datetime"
    )
    parser.add_argument(
        "--until", default=None,
        help="descarta flujos desde este ISO datetime (exclusivo, tiempo NATIVO del "
             "dataset): con --since acota un tramo [since, until) del protocolo de partición",
    )
    parser.add_argument(
        "--since-baseline-frac", type=float, default=None,
        help="descarta la fracción inicial de la línea temporal (emparejar con --baseline-frac "
             "del seed, corrido con --limit igual a --scan-limit para que el corte coincida)",
    )
    parser.add_argument(
        "--until-baseline-frac", type=float, default=None,
        help="carga SÓLO la fracción inicial de la línea temporal (el período de baseline; "
             "complemento de --since-baseline-frac)",
    )
    parser.add_argument(
        "--solo-benignos", action="store_true",
        help="descarta los flujos de ataque (Label == 1): la regla del backbone, para el baseline",
    )
    parser.add_argument(
        "--namespace", default="",
        help="prefijo del id de nodo (p.ej. 'unsw'); evita fusionar datasets con IPs solapadas",
    )
    parser.add_argument(
        "--dataset", default="",
        help="etiqueta de procedencia en siem.events (para --train-datasets/--val-datasets)",
    )
    parser.add_argument(
        "--rebase-time", action="store_true",
        help="desplaza los timestamps reales para que el dataset termine ahora "
             "(las fechas de la v3 son de 2015 a 2019)",
    )
    parser.add_argument(
        "--rebase-end", default=None,
        help="con --rebase-time: ISO datetime donde cae el final del tramo (--until, o el "
             "del rango escaneado) en vez de «ahora». Para cargar val/test en el pasado, "
             "fuera de la ventana viva de la inferencia",
    )
    parser.add_argument(
        "--dry-run", action="store_true",
        help="lee el tramo y cuenta flujos, ataques y rango, sin escribir en ninguna base",
    )
    parser.add_argument(
        "--scan-limit", type=int, default=2_000_000,
        help="filas a escanear para calcular el rango temporal (default 2M)",
    )
    parser.add_argument(
        "--synthetic-time", action="store_true",
        help="reparte los flujos en una línea temporal simulada (sólo necesario en v2)",
    )
    parser.add_argument(
        "--minutes", type=float, default=240.0, help="span de la línea temporal simulada (min)"
    )
    parser.add_argument(
        "--shuffle", action="store_true",
        help="baraja los flujos sobre la línea temporal (evita concentrar los ataques; "
        "necesario para un split temporal train/val balanceado en v2)",
    )
    parser.add_argument("--seed", type=int, default=0, help="semilla del barajado (reproducible)")
    parser.add_argument(
        "--graph-activity", dest="graph_activity", action="store_true",
        help="escribir también las aristas de actividad en Neo4j. Apagado por defecto "
             "(ADR-19): el worker las marca con last_seen=ahora y el dataset entero "
             "entraría en la ventana viva de la inferencia; el entrenamiento no las necesita",
    )
    args = parser.parse_args()

    if not args.path.exists():
        parser.error(f"no existe el dataset: {args.path} (ver entrenamiento/datasets.md)")
    if args.synthetic_time and not args.limit:
        parser.error("--synthetic-time requiere --limit (para repartir los flujos)")
    if args.shuffle and not args.synthetic_time:
        parser.error("--shuffle requiere --synthetic-time")
    if args.since and args.since_baseline_frac is not None:
        parser.error("--since y --since-baseline-frac son excluyentes")
    if args.until_baseline_frac is not None and (args.until or args.since_baseline_frac is not None):
        parser.error("--until-baseline-frac excluye --until y --since-baseline-frac")
    if args.rebase_time and args.synthetic_time:
        parser.error("--rebase-time y --synthetic-time son excluyentes")
    require_ip_columns(args.path)  # falla temprano si el dataset no trae IPs

    if args.until and args.synthetic_time:
        parser.error("--until corta por tiempo nativo: no aplica con --synthetic-time")
    since, shift = _resolve_time(args, parser)
    if args.namespace and not args.dataset:
        print(f"AVISO: --namespace sin --dataset; usá --dataset {args.namespace} para poder filtrar")
    if has_time_column(args.path) and not args.rebase_time and not args.synthetic_time:
        print(
            "AVISO: el dataset trae timestamps reales (posiblemente viejos) y no pasaste "
            "--rebase-time: los eventos quedan con su fecha original."
        )

    bulk_load(
        args.path, args.limit, args.batch, args.synthetic_time, args.minutes,
        shuffle=args.shuffle, seed=args.seed, offset=args.offset, since=since,
        namespace=args.namespace, dataset=args.dataset, shift=shift,
        graph_activity=args.graph_activity,
        until=parse_utc(args.until) if args.until else None,
        dry_run=args.dry_run,
        solo_benignos=args.solo_benignos,
    )


if __name__ == "__main__":
    main()
