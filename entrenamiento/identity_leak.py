"""Mide la fuga de identidad por feature: qué columnas permiten reconocer al nodo (ADR-13).

    ratio(f) = varianza INTRA-nodo(f) / varianza ENTRE-nodos(f)

Un ratio cercano a 0 es un id disfrazado: el modelo puede aprender «ese host es malo».
Se calcula sobre las features crudas del loader y es invariante a escala.

Las features estructurales (`degree`, `k_core`…) dan ratio bajo en una topología estable
sin que eso las invalide: el reporte se lee junto a la validación sobre otro dataset.
Con `--stride` menor que `--window` las observaciones no son independientes::

    python -m entrenamiento.identity_leak --datasets lanl-auth --window 5m --stride 5m
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from services.common.logging import get_logger

if TYPE_CHECKING:  # pragma: no cover - sólo para tipos
    from collections.abc import Iterable

log = get_logger("entrenamiento.identity_leak")

#: Por debajo de esto la columna se declara fuga. Es un corte de lectura, sin teoría
#: detrás: por eso se informa siempre el ratio crudo.
UMBRAL_FUGA = 0.10

#: Observaciones mínimas por nodo. Con una sola la varianza intra es 0 y sesgaría el
#: cociente hacia «fuga».
MIN_OBS_POR_NODO = 2


@dataclass
class FeatureLeak:
    """Veredicto de una columna. `ratio = var_intra / var_entre`."""

    name: str
    ratio: float
    var_intra: float
    var_entre: float
    n_nodos: int
    n_obs: int

    @property
    def fuga(self) -> bool:
        """`True` si la columna se comporta como un identificador del nodo."""
        return self.ratio < UMBRAL_FUGA

    @property
    def veredicto(self) -> str:
        if self.ratio != self.ratio:  # NaN: ver `variance_ratio`
            return "sin-datos"
        if self.var_entre == 0.0:
            # constante entre nodos: no identifica a nadie, pero tampoco aporta al modelo
            return "sin-señal"
        return "FUGA" if self.fuga else "ok"

    def render(self) -> str:
        ratio = "     inf" if self.ratio == float("inf") else f"{self.ratio:8.3f}"
        return (
            f"[{self.veredicto:>9}] {self.name:<22} ratio={ratio}  "
            f"intra={self.var_intra:.4g} entre={self.var_entre:.4g}  "
            f"nodos={self.n_nodos} obs={self.n_obs}"
        )


# Cálculo (puro: listas de floats, sin torch ni bases)
def variance_ratio(por_nodo: dict[str, list[float]]) -> tuple[float, float, float, int, int]:
    """Descompone la varianza de una columna agrupando por nodo.

    Args:
        por_nodo: `{node_id: [valor en cada ventana donde aparece]}`.

    Returns:
        `(ratio, var_intra, var_entre, n_nodos, n_obs)` sobre los nodos con al
        menos `MIN_OBS_POR_NODO` observaciones. El ratio es `nan` si no hay datos
        suficientes e `inf` si la columna es constante entre nodos.
    """
    grupos = [v for v in por_nodo.values() if len(v) >= MIN_OBS_POR_NODO]
    n_nodos = len(grupos)
    n_obs = sum(len(v) for v in grupos)
    if n_nodos < 2 or n_obs - n_nodos < 1:
        return float("nan"), float("nan"), float("nan"), n_nodos, n_obs

    medias = [sum(v) / len(v) for v in grupos]
    global_ = sum(sum(v) for v in grupos) / n_obs

    ss_intra = sum((x - m) ** 2 for v, m in zip(grupos, medias, strict=True) for x in v)
    ss_entre = sum(len(v) * (m - global_) ** 2 for v, m in zip(grupos, medias, strict=True))

    var_intra = ss_intra / (n_obs - n_nodos)
    var_entre = ss_entre / (n_nodos - 1)
    ratio = float("inf") if var_entre == 0.0 else var_intra / var_entre
    return ratio, var_intra, var_entre, n_nodos, n_obs


def observations_by_node(samples: Iterable[Any]) -> dict[str, dict[str, list[float]]]:
    """`{feature: {node_id: [valores]}}` desde las muestras del entrenamiento.

    Cada `Sample` aporta una observación por nodo y feature: el promedio sobre los
    buckets de la ventana. Un bucket vacío no es una observación aparte.
    """
    from services.inference.loader import FEATURE_NAMES

    fuera: dict[str, dict[str, list[float]]] = {
        n: defaultdict(list) for n in FEATURE_NAMES
    }
    for s in samples:
        if not s.node_ids:
            continue
        medias = s.features.mean(dim=0)  # (N, F)
        for i, nid in enumerate(s.node_ids):
            fila = medias[i]
            for k, nombre in enumerate(FEATURE_NAMES):
                fuera[nombre][nid].append(float(fila[k]))
    return {k: dict(v) for k, v in fuera.items()}


def identity_leak(samples: Iterable[Any]) -> list[FeatureLeak]:
    """Reporte completo, de la columna más sospechosa a la menos."""
    from services.inference.loader import FEATURE_NAMES

    obs = observations_by_node(samples)
    filas = [
        FeatureLeak(nombre, *variance_ratio(obs[nombre])) for nombre in FEATURE_NAMES
    ]
    # `nan` al final: son columnas sin datos suficientes, no columnas limpias
    return sorted(filas, key=lambda f: (f.ratio != f.ratio, f.ratio))


def summarize(filas: list[FeatureLeak]) -> str:
    """Informe de texto, una línea por columna y el resumen al final."""
    lineas = ["== fuga de identidad por feature =="]
    lineas += [f.render() for f in filas]
    sospechosas = [f.name for f in filas if f.veredicto == "FUGA"]
    sin_senal = [f.name for f in filas if f.veredicto == "sin-señal"]
    sin_datos = [f.name for f in filas if f.veredicto == "sin-datos"]
    lineas.append(
        f"-- {len(sospechosas)} columna(s) por debajo de {UMBRAL_FUGA}: "
        f"{', '.join(sospechosas) or 'ninguna'}"
    )
    if sin_senal:
        lineas.append(
            f"-- {len(sin_senal)} columna(s) constantes en todo el corpus (no "
            f"identifican, pero tampoco aportan): {', '.join(sin_senal)}"
        )
    if sin_datos:
        lineas.append(
            f"-- {len(sin_datos)} columna(s) sin observaciones suficientes para medir: "
            f"{', '.join(sin_datos)}"
        )
    return "\n".join(lineas)


# CLI
def _build_parser() -> argparse.ArgumentParser:
    from services.common.config import settings

    p = argparse.ArgumentParser(
        prog="python -m entrenamiento.identity_leak",
        description="Varianza intra-nodo / entre nodos por feature (ADR-13).",
    )
    p.add_argument("--datasets", default=None, help="coma-separados; vacío = todos")
    p.add_argument("--start", default=None, help="ISO datetime inicio")
    p.add_argument("--end", default=None, help="ISO datetime fin")
    p.add_argument("--window", default=settings.inference_window)
    p.add_argument("--stride", default=settings.time_bucket)
    p.add_argument(
        "--max-windows",
        type=int,
        default=0,
        help="corta después de N ventanas por dataset (0 = sin límite). Una "
        "medición acotada es preliminar y hay que rotularla así.",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.common.config import settings

    from entrenamiento import dataset as ds
    from entrenamiento.train import _resolve_range, _split_list

    args = _build_parser().parse_args(argv)
    datasets = _split_list(args.datasets)
    window_s = settings._duration_to_seconds(args.window)
    stride_s = settings._duration_to_seconds(args.stride)

    neo4j = get_neo4j_driver()
    clickhouse = get_clickhouse_client()
    muestras: list[Any] = []
    try:
        # Una ventana = una red: los datasets se recorren por separado porque cada uno
        # tiene su propio rebase temporal.
        for d in datasets or [None]:
            uno = [d] if d else None
            start, end = _resolve_range(args, clickhouse, ds, uno)
            log.info("rango [%s, %s) datasets=%s", start.isoformat(), end.isoformat(), d or "todos")
            for n, s in enumerate(
                ds.build_samples(
                    neo4j, clickhouse, start, end,
                    window_seconds=window_s, stride_seconds=stride_s, datasets=uno,
                ),
                start=1,
            ):
                muestras.append(s)
                if args.max_windows and n >= args.max_windows:
                    log.warning(
                        "corte en %d ventanas de %s (--max-windows): la medición "
                        "es PRELIMINAR", n, d or "todos",
                    )
                    break
    finally:
        neo4j.close()
        clickhouse.close()

    if not muestras:
        log.error("no se generaron muestras; ¿hay eventos en ClickHouse en el rango?")
        return 1

    nodos = len({nid for s in muestras for nid in s.node_ids})
    log.info("%d ventanas · %d nodos distintos", len(muestras), nodos)
    for linea in summarize(identity_leak(muestras)).splitlines():
        log.info("%s", linea)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
