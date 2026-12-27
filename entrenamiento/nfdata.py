"""Lectura de los datasets NF-* (CSV o Parquet) como filas `dict`.

Unifica los dos formatos en que se distribuye la familia (Sarhan et al.) para
`services.common.schemas.nf_row_to_event`. El archivo se lee por partes: `limit`
corta sin cargarlo entero.
"""

from __future__ import annotations

import csv
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Columnas que identifican los nodos del grafo.
IP_COLUMNS = ("IPV4_SRC_ADDR", "IPV4_DST_ADDR")


def parse_utc(valor: str) -> datetime:
    """ISO datetime → UTC con zona; un ISO sin zona se toma como UTC, no como hora local."""
    dt = datetime.fromisoformat(valor)
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)


def iter_nf_rows(
    path: Path, limit: int | None = None, offset: int = 0
) -> Iterator[dict[str, Any]]:
    """Itera las filas de un dataset NF-* como dicts, sea CSV o Parquet.

    `offset` saltea las primeras N filas y `limit` acota las que se emiten después
    del salto. Juntos cortan el dataset en tramos disjuntos: las filas del backbone
    no pueden ser las del entrenamiento (`entrenamiento/training.md` §2).
    """
    suffix = path.suffix.lower()
    if suffix in (".parquet", ".pq"):
        yield from _iter_parquet(path, limit, offset)
    elif suffix in (".csv", ".tsv", ".txt", ""):
        yield from _iter_csv(path, limit, offset)
    else:
        raise ValueError(
            f"formato no soportado: '{path.suffix}' (usar .csv o .parquet)"
        )


def _iter_csv(path: Path, limit: int | None, offset: int = 0) -> Iterator[dict[str, Any]]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        emitted = 0
        for i, row in enumerate(reader):
            if i < offset:
                continue
            if limit is not None and emitted >= limit:
                break
            yield row
            emitted += 1


def _iter_parquet(path: Path, limit: int | None, offset: int = 0) -> Iterator[dict[str, Any]]:
    import pyarrow.parquet as pq  # perezoso: sólo hace falta con Parquet

    pf = pq.ParquetFile(path)
    seen = emitted = 0
    for batch in pf.iter_batches(batch_size=8192):
        if seen + batch.num_rows <= offset:  # el lote entero cae antes del offset
            seen += batch.num_rows
            continue
        columns = {name: batch.column(name).to_pylist() for name in batch.schema.names}
        for r in range(batch.num_rows):
            if seen < offset:
                seen += 1
                continue
            if limit is not None and emitted >= limit:
                return
            yield {name: columns[name][r] for name in columns}
            seen += 1
            emitted += 1


def dataset_columns(path: Path) -> list[str]:
    """Nombres de columna del dataset, sin recorrerlo entero."""
    suffix = path.suffix.lower()
    if suffix in (".parquet", ".pq"):
        import pyarrow.parquet as pq

        return list(pq.ParquetFile(path).schema_arrow.names)
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.reader(fh)
        return next(reader, [])


# Columnas de tiempo de la familia NF-*: sólo las trae la v3.
TIME_COLUMNS = ("FLOW_START_MILLISECONDS", "FIRST_SWITCHED")


def has_time_column(path: Path) -> bool:
    """`True` si el dataset trae marca temporal por flujo (NF-*-v3).

    Los NF-*-v2 no la traen: su backbone se corta por filas (`--seed-rows`) y no por
    tiempo (`--baseline-frac`).
    """
    cols = set(dataset_columns(path))
    return any(c in cols for c in TIME_COLUMNS)


def flow_time_range(path: Path, limit: int | None = None) -> tuple[Any, Any] | None:
    """Rango `[min, max]` del inicio de los flujos en UTC, o `None` si no hay tiempo.

    Recorre el archivo entero, o sus primeras `limit` filas.
    """
    from services.common.schemas import nf_row_time

    lo = hi = None
    for row in iter_nf_rows(path, limit):
        ts = nf_row_time(row)
        if ts is None:
            continue
        if lo is None or ts < lo:
            lo = ts
        if hi is None or ts > hi:
            hi = ts
    return (lo, hi) if lo is not None and hi is not None else None


def baseline_cutoff(path: Path, frac: float, limit: int | None = None) -> Any | None:
    """Instante que deja atrás la fracción `frac` inicial de la línea temporal.

    Separa el período de baseline, con el que se siembra el backbone, del tráfico con
    que se entrena. Un backbone sembrado con tráfico posterior a los ataques los
    valida, y la novedad estructural nunca dispara.
    """
    rng = flow_time_range(path, limit)
    if rng is None:
        return None
    lo, hi = rng
    return lo + (hi - lo) * max(0.0, min(1.0, frac))


def require_ip_columns(path: Path) -> None:
    """Corta con un mensaje claro si el dataset no trae las IPs que identifican los nodos.

    Algunas redistribuciones de NF-* las eliminan por anonimización.
    """
    cols = set(dataset_columns(path))
    missing = [c for c in IP_COLUMNS if c not in cols]
    if missing:
        raise SystemExit(
            f"El dataset '{path.name}' no tiene columnas de IP {missing}. "
            "Los loaders NF-* necesitan IPV4_SRC_ADDR e IPV4_DST_ADDR para "
            "identificar los nodos (hosts). Usá la release oficial de la familia "
            "NF-* (UQ NIDS, v2 o v3), que incluye las IPs, no una redistribución "
            "anonimizada."
        )
