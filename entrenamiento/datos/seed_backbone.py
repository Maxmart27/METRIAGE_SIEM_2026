"""Siembra el backbone de Neo4j con los pares benignos del período de baseline de un NF-*.

Crea `[:VALIDADO]` entre los pares (origen, destino) con flujos de `Label == 0`. En un
despliegue real el backbone sale del período de observación (ADR-29).

**Corte obligatorio (fuga temporal).** El backbone es lo que la organización ya conocía. Si se
siembra con las filas que después se entrenan, todo par benigno en algún punto del archivo
deja de ser novedad en todas las ventanas y `novel_edges` queda en ≈ 0
(`entrenamiento/training.md`). El corte se elige con:

- `--baseline-frac 0.3` (default) o `--baseline-until <ISO>`: por tiempo. Requiere NF-*-**v3**.
  El rango se calcula sobre las filas leídas (`--limit`).
- `--seed-rows N`: las primeras N filas, para NF-*-v2, que no trae tiempo. Se empareja con
  `nf_bulk_load.py --offset N`.
- `--no-cutoff`: todo el dataset. **Reintroduce la fuga.**

Ejemplos:
    # v3 (con tiempo): baseline = primer 30 % de la línea temporal
    python -m entrenamiento.datos.seed_backbone --path .../NF-UNSW-NB15-v3.csv \
        --namespace unsw --baseline-frac 0.3 --limit 2000000 --reset-namespace

    # v2 (sin tiempo): baseline = primeras 300k filas
    python -m entrenamiento.datos.seed_backbone --path .../NF-UNSW-NB15-v2.parquet \
        --namespace unsw --seed-rows 300000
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
from datetime import datetime  # noqa: E402
from pathlib import Path  # noqa: E402

from services.common.clients import get_neo4j_driver  # noqa: E402
from services.common.graph import label_set_suffix  # noqa: E402
from services.common.schemas import nf_row_time, nf_row_to_event  # noqa: E402

from entrenamiento.nfdata import (  # noqa: E402
    baseline_cutoff,
    has_time_column,
    iter_nf_rows,
    parse_utc,
    require_ip_columns,
)

# Ancla `:Host` y etiquetas del ADR-10 en un `SET` aparte, como el worker: así el seed no
# duplica nodos.
_IP_LABELS = label_set_suffix("ip")

_SEED_CYPHER = f"""
UNWIND $pairs AS p
MERGE (s:Host {{id: p.src}})
SET s{_IP_LABELS}
MERGE (d:Host {{id: p.dst}})
SET d{_IP_LABELS}
MERGE (s)-[r:VALIDADO]->(d)
ON CREATE SET r.since = datetime(), r.source = $source
"""

# Borra sólo los nodos del namespace.
_RESET_CYPHER = """
MATCH (n) WHERE n.id STARTS WITH $prefix DETACH DELETE n
"""


def collect_benign_pairs(
    path: Path,
    limit: int | None,
    namespace: str = "",
    until: datetime | None = None,
) -> list[dict[str, str]]:
    """Pares benignos del período de baseline.

    Con `until` se descartan los flujos posteriores al corte; los que no traen marca de
    tiempo se **incluyen** (un dataset sin tiempo se corta por filas, con `limit`).
    """
    pairs: set[tuple[str, str]] = set()
    leidas = usadas = 0
    for row in iter_nf_rows(path, limit):
        leidas += 1
        if until is not None:
            ts = nf_row_time(row)
            if ts is not None and ts >= until:
                continue
        event = nf_row_to_event(row, namespace=namespace)
        if event.label == 0 and event.src_ip and event.dst_ip:
            pairs.add((event.src_ip, event.dst_ip))
            usadas += 1
    print(f"filas leídas: {leidas} · flujos benignos en baseline: {usadas}")
    return [{"src": s, "dst": d} for s, d in pairs]


def seed(
    path: Path,
    limit: int | None,
    batch: int,
    namespace: str = "",
    until: datetime | None = None,
    reset: bool = False,
) -> None:
    pairs = collect_benign_pairs(path, limit, namespace, until)
    print(f"pares benignos distintos: {len(pairs)}")

    source = f"seed:nf-benign:{namespace or 'default'}"
    driver = get_neo4j_driver()
    try:
        with driver.session() as session:
            if reset:
                if not namespace:
                    raise SystemExit("--reset-namespace requiere --namespace")
                session.run(_RESET_CYPHER, prefix=f"{namespace}:")
                print(f"namespace '{namespace}' borrado de Neo4j")
            for i in range(0, len(pairs), batch):
                chunk = pairs[i : i + batch]
                session.run(_SEED_CYPHER, pairs=chunk, source=source)
                print(f"  sembrados {min(i + batch, len(pairs))}/{len(pairs)}")
    finally:
        driver.close()
    print("backbone sembrado (aristas [:VALIDADO]).")


def _resolve_cutoff(args: argparse.Namespace, parser: argparse.ArgumentParser):
    """Traduce los flags de corte a `(limit_de_lectura, corte_temporal)`."""
    if args.no_cutoff:
        print(
            "AVISO: --no-cutoff siembra el backbone con TODO el dataset. "
            "Reintroduce la fuga temporal (ver entrenamiento/training.md)."
        )
        return args.limit, None

    if args.seed_rows is not None:
        return args.seed_rows, None

    if not has_time_column(args.path):
        parser.error(
            f"'{args.path.name}' no trae columna temporal (los NF-*-v2 no la tienen), "
            "así que no se puede cortar por fecha. Usá --seed-rows N (y pasale "
            "--offset N a nf_bulk_load.py), o migrá a la v3 (ver entrenamiento/datasets.md)."
        )

    if args.baseline_until:
        return args.limit, parse_utc(args.baseline_until)

    cutoff = baseline_cutoff(args.path, args.baseline_frac, args.limit)
    if cutoff is None:
        parser.error("no se pudo determinar el rango temporal del dataset")
    print(f"corte de baseline ({args.baseline_frac:.0%} de la línea temporal): {cutoff.isoformat()}")
    return args.limit, cutoff


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Siembra del backbone Neo4j desde el período de baseline de un NF-*"
    )
    parser.add_argument(
        "--path", "--csv", dest="path", type=Path, required=True,
        help="ruta al dataset NF-* (.csv o .parquet)",
    )
    parser.add_argument("--limit", type=int, default=None, help="máximo de filas a leer")
    parser.add_argument("--batch", type=int, default=5000, help="tamaño de lote del MERGE")
    parser.add_argument(
        "--namespace", default="",
        help="prefijo del id de nodo (p.ej. 'unsw'); evita fusionar datasets con IPs solapadas",
    )
    parser.add_argument(
        "--reset-namespace", dest="reset", action="store_true",
        help="borra el namespace antes de sembrar (el MERGE es acumulativo)",
    )
    corte = parser.add_mutually_exclusive_group()
    corte.add_argument(
        "--baseline-frac", type=float, default=0.3,
        help="fracción inicial de la línea temporal que forma el baseline (default 0.3)",
    )
    corte.add_argument(
        "--baseline-until", default=None, help="corte temporal explícito (ISO datetime; sin zona = UTC)"
    )
    corte.add_argument(
        "--seed-rows", type=int, default=None,
        help="baseline = primeras N filas (para datasets sin columna temporal)",
    )
    corte.add_argument(
        "--no-cutoff", action="store_true",
        help="sembrar con TODO el dataset (reintroduce la fuga temporal)",
    )
    args = parser.parse_args()

    if not args.path.exists():
        parser.error(f"no existe el dataset: {args.path} (ver entrenamiento/datasets.md)")
    require_ip_columns(args.path)  # falla temprano si el dataset no trae IPs

    limit, until = _resolve_cutoff(args, parser)
    seed(args.path, limit, args.batch, args.namespace, until, args.reset)


if __name__ == "__main__":
    main()
