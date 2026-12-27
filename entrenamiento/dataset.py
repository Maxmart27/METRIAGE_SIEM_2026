"""Construye las muestras `(X, A, y)` del entrenamiento desde ClickHouse.

- **X, A**: las arma `services.inference.loader.build_window_graph`, el mismo
  ensamblado que usa la inferencia. La actividad sale de `siem.events`, que es
  durable; la de Neo4j expira.
- **y**: 1 si el nodo es sujeto (`graph.is_subject`) y extremo de un evento con
  `label = 1` en la ventana; 0 si no.
"""

from __future__ import annotations

import math
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from services.common.config import settings
from services.common.graph import PILLARS, is_subject
from services.common.logging import get_logger
from services.inference import loader

if TYPE_CHECKING:  # pragma: no cover
    import torch
    from clickhouse_connect.driver.client import Client as CHClient
    from neo4j import Driver

log = get_logger("inference.dataset")


@dataclass
class Sample:
    """Una ventana lista para entrenar.

    La adyacencia se guarda dispersa (`edge_index` + `edge_type`) y se densifica al
    usarla (ADR-18): densa, una ventana de unos 3.000 nodos ocupa 39 MB y `train.py`
    tiene cientos en memoria. Al densificar por relación, cada ventana ocupa seis
    veces eso, pero de forma transitoria.
    """

    features: torch.Tensor      # (T, N, F)
    edge_index: torch.Tensor    # (2, E) int64; aristas de A (no dirigidas, una vez)
    num_nodes: int
    labels: torch.Tensor        # (N,) float {0,1}
    node_ids: list[str]
    window_start: datetime
    #: `(E,)` int64: canal de relación de cada arista (índice en `graph.REL_CHANNELS`).
    #: `None` = muestra sin tipos: una sola clase de arista.
    edge_type: torch.Tensor | None = None
    #: `(N,)` uint8: los pilares por los que cada nodo es positivo, un bit por pilar
    #: (`PILLAR_BIT`). `labels` es la unión y no dice cuál. Lo necesitan las celdas
    #: (`herramientas.celdas`). `None` = muestra construida sin él.
    pillar_pos: torch.Tensor | None = None
    #: La unidad de ventana del manifiesto (un dataset o un grupo conjunto). La pone
    #: `entrenamiento.train`: la usan el `pos_weight` por organización y las celdas.
    unidad: str | None = None

    @property
    def adjacency(self) -> torch.Tensor:
        """`(N, N)` float32 sin normalizar, reconstruida desde `edge_index`."""
        import torch

        adj = torch.zeros((self.num_nodes, self.num_nodes), dtype=torch.float32)
        if self.edge_index.numel():
            r, c = self.edge_index[0], self.edge_index[1]
            adj[r, c] = 1.0
            adj[c, r] = 1.0
        return adj

    @property
    def adjacency_by_rel(self) -> torch.Tensor | None:
        """`(R, N, N)` reconstruida desde `edge_index` + `edge_type`; `None` sin tipos."""
        import torch
        from services.common.graph import REL_CHANNELS

        if self.edge_type is None:
            return None
        adj = torch.zeros(
            (len(REL_CHANNELS), self.num_nodes, self.num_nodes), dtype=torch.float32
        )
        if self.edge_index.numel():
            r, c = self.edge_index[0], self.edge_index[1]
            adj[self.edge_type, r, c] = 1.0
            adj[self.edge_type, c, r] = 1.0
        return adj

    @property
    def num_positives(self) -> int:
        return int(self.labels.sum().item())

    @classmethod
    def from_window(
        cls, window: loader.WindowGraph, labels: torch.Tensor, window_start: datetime,
        pillar_pos: torch.Tensor | None = None,
    ) -> Sample:
        """Construye la muestra desde un `WindowGraph` (adyacencia densa → dispersa).

        Sin la pila por clase de relación, `edge_type` queda en `None` y el modelo ve
        una sola clase de arista.
        """
        ei = edge_index_from_dense(window.adjacency)
        et = (
            None
            if window.adjacency_by_rel is None
            else edge_type_from_dense(window.adjacency_by_rel, ei)
        )
        return cls(
            features=window.features,
            edge_index=ei,
            num_nodes=window.num_nodes,
            labels=labels,
            node_ids=window.node_ids,
            window_start=window_start,
            edge_type=et,
            pillar_pos=pillar_pos,
        )


def edge_index_from_dense(adjacency: torch.Tensor) -> torch.Tensor:
    """`(2, E)` con cada arista no dirigida una sola vez (triángulo superior, con diagonal).

    Supone A simétrica, como la escribe `build_window_graph`: una asimétrica perdería
    sin aviso las aristas del triángulo inferior.
    """
    import torch

    if adjacency.numel() == 0:
        return torch.zeros((2, 0), dtype=torch.long)
    upper = torch.triu(adjacency > 0)
    return upper.nonzero(as_tuple=False).t().contiguous()


def edge_type_from_dense(
    adjacency_by_rel: torch.Tensor, edge_index: torch.Tensor
) -> torch.Tensor:
    """Canal de relación de cada arista de `edge_index`, como `(E,)` int64.

    Un par puede estar en más de un canal: se guarda el de menor índice, que en
    `REL_CHANNELS` pone la actividad antes que el backbone. Para esos pares la
    reconstrucción no devuelve la pila original; que el par está validado le llega
    igual al modelo por `validated_frac` y por la novedad.
    """
    import torch

    if edge_index.numel() == 0:
        return torch.zeros((0,), dtype=torch.long)
    r, c = edge_index[0], edge_index[1]
    presente = adjacency_by_rel[:, r, c] > 0          # (R, E)
    canales = torch.arange(adjacency_by_rel.size(0)).unsqueeze(1).expand_as(presente)
    # sin canal (la arista vino de la unión, no debería pasar) → el último
    return torch.where(presente, canales, torch.full_like(canales, 10**6)).min(dim=0).values.clamp(
        max=adjacency_by_rel.size(0) - 1
    )


# Consultas a ClickHouse
def dataset_filter(datasets: list[str] | None) -> str:
    """Fragmento SQL que restringe la consulta a los datasets pedidos.

    Permite entrenar sobre unos datasets y validar sobre otro (generalización cruzada).
    """
    return loader.in_filter("dataset", datasets)


def pillar_filter(pillars: list[str] | None) -> str:
    """Fragmento SQL que restringe la consulta a los pilares pedidos, validados contra `graph.PILLARS`."""
    return loader.pillar_filter(pillars)


#: Las aristas de la ventana desde `siem.events`. Se definen en el loader porque el
#: servicio también las usa y no puede importar de `entrenamiento/`.
fetch_activity_ch = loader.fetch_activity_ch


def fetch_attack_nodes(
    client: CHClient, start: datetime, end: datetime, datasets: list[str] | None = None,
    pillars: list[str] | None = None, ingested_before: datetime | None = None,
) -> set[str]:
    """Sujetos que son extremo de algún evento de ataque (`label = 1`) en la ventana.

    Con `pillars`, sólo cuentan los ataques vistos por esos sensores.

    Los objetos (`url:`, `proceso:`…) no se etiquetan: no reciben alertas (ADR-11), y
    marcarlos como positivos enseña que el objeto pedido es el ataque
    (`entrenamiento/training.md` §5.quinquies.2).
    """
    return set(
        fetch_attack_pillar_bits(client, start, end, datasets, pillars, ingested_before)
    )


#: Bit de cada pilar en `Sample.pillar_pos`, igual que en `herramientas.celdas` y `mask_leak`.
PILLAR_BIT: dict[str, int] = {p: 1 << i for i, p in enumerate(PILLARS)}


def fetch_attack_pillar_bits(
    client: CHClient, start: datetime, end: datetime, datasets: list[str] | None = None,
    pillars: list[str] | None = None, ingested_before: datetime | None = None,
) -> dict[str, int]:
    """`{sujeto: bits}`: los pilares por los que cada sujeto es positivo en la ventana.

    Las claves son los mismos positivos de `fetch_attack_nodes`. Un evento etiquetado
    sin `pillar` deja al nodo positivo con bits 0.
    """
    start_s = start.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    end_s = end.astimezone(UTC).strftime("%Y-%m-%d %H:%M:%S")
    ds = (
        dataset_filter(datasets) + pillar_filter(pillars) + loader.ingest_filter(ingested_before)
    )
    bit = " + ".join(f"if(pillar = '{p}', {b}, 0)" for p, b in PILLAR_BIT.items())
    sql = f"""
    SELECT node, groupBitOr(bit) FROM (
        SELECT src_ip AS node, toUInt8({bit}) AS bit FROM siem.events
        WHERE event_time >= toDateTime('{start_s}') AND event_time < toDateTime('{end_s}')
          AND label = 1 AND src_ip != ''{ds}
        UNION ALL
        SELECT dst_ip AS node, toUInt8({bit}) AS bit FROM siem.events
        WHERE event_time >= toDateTime('{start_s}') AND event_time < toDateTime('{end_s}')
          AND label = 1 AND dst_ip != ''{ds}
    )
    GROUP BY node
    """
    return {
        row[0]: int(row[1]) for row in client.query(sql).result_rows if is_subject(row[0])
    }


def data_time_range(
    client: CHClient, datasets: list[str] | None = None,
    pillars: list[str] | None = None,
) -> tuple[datetime, datetime] | None:
    """Rango `[min, max)` de `event_time` en ClickHouse, o `None` si no hay eventos.

    Cuenta las filas porque ClickHouse devuelve `1970-01-01`, y no NULL, como `min` y
    `max` de un conjunto vacío.
    """
    filtros = dataset_filter(datasets) + pillar_filter(pillars)
    where = " WHERE 1" + filtros if filtros else ""
    row = client.query(
        f"SELECT min(event_time), max(event_time), count() FROM siem.events{where}"
    ).result_rows
    if not row or row[0][0] is None or not row[0][2]:
        return None
    lo, hi, _ = row[0]
    lo = lo if lo.tzinfo else lo.replace(tzinfo=UTC)
    hi = hi if hi.tzinfo else hi.replace(tzinfo=UTC)
    return lo, hi + timedelta(seconds=1)


def datasets_for_pillars(
    client: CHClient, pillars: list[str] | None = None
) -> list[str]:
    """Los `dataset` de `siem.events` que tienen eventos de esos pilares.

    Expande `--train-pillars` cuando no se nombran datasets: el dataset parte las
    ventanas (una ventana = una red) y el pilar sólo filtra dentro de ellas.

    Deja fuera el `dataset` vacío, que es la telemetría viva y la de la demo: un
    modelo entrenado con la demo la aprobaría por haberla memorizado. Se incluye
    nombrándolo con `--train-datasets`.
    """
    filtros = pillar_filter(pillars)
    sql = (
        "SELECT DISTINCT dataset FROM siem.events WHERE dataset != ''"
        f"{filtros} ORDER BY dataset"
    )
    return [row[0] for row in client.query(sql).result_rows]


# Generación de muestras
def build_samples(
    neo4j: Driver,
    clickhouse: CHClient,
    global_start: datetime,
    global_end: datetime,
    window_seconds: int | None = None,
    stride_seconds: int | None = None,
    bucket_seconds: int | None = None,
    datasets: list[str] | None = None,
    pillars: list[str] | None = None,
    ingested_before: datetime | None = None,
) -> Iterator[Sample]:
    """Itera ventanas `[t, t+window)` con paso `stride` y produce una `Sample` por cada
    una que tenga actividad.

    `datasets` y `pillars` filtran las aristas, las etiquetas y también las features:
    si las features fueran de los cuatro pilares, la validación *leave-one-pillar-out*
    mediría un modelo que sigue viendo el pilar excluido.

    El backbone tiene que venir de un período de baseline anterior
    (`entrenamiento/datos/seed_backbone.py`). Sembrado con las mismas filas que se
    entrenan, `novel_edges` vale 0 en todas las ventanas benignas y el modelo le
    ajusta ruido.
    """
    import time

    import torch

    window_seconds = window_seconds or settings.inference_window_seconds
    stride_seconds = stride_seconds or settings.time_bucket_seconds
    bucket_seconds = bucket_seconds or settings.time_bucket_seconds

    # El backbone se lee una vez y cada ventana pide sólo los pares entre sus nodos.
    # Es sólo el de siembra: una graduación por feedback se decidió mirando estos
    # mismos tramos y filtraría futuro.
    t0 = time.monotonic()
    backbone = loader.BackboneIndex(loader.fetch_training_backbone(neo4j))
    log.info(
        "backbone: %d pares validados (leído en %.1f s)", len(backbone), time.monotonic() - t0
    )

    total_windows = max(1, math.ceil((global_end - global_start).total_seconds() / stride_seconds))
    t = global_start
    n_win = 0
    n_novel = 0
    n_nodes = 0
    paso = 0
    while t < global_end:
        w_end = t + timedelta(seconds=window_seconds)
        activity = fetch_activity_ch(
            clickhouse, t, w_end, datasets, pillars, ingested_before
        )
        if activity:
            node_ids = sorted({e["src"] for e in activity} | {e["dst"] for e in activity})
            feats = loader.fetch_node_features(
                clickhouse, node_ids, t, w_end, bucket_seconds,
                pillars=pillars, datasets=datasets, ingested_before=ingested_before,
            )
            wg = loader.build_window_graph(
                backbone.pairs_within(node_ids), activity, feats, t, w_end, bucket_seconds,
            )
            attack = fetch_attack_pillar_bits(
                clickhouse, t, w_end, datasets, pillars, ingested_before
            )
            y = torch.tensor(
                [1.0 if nid in attack else 0.0 for nid in wg.node_ids], dtype=torch.float32
            )
            pos_bits = torch.tensor(
                [attack.get(nid, 0) for nid in wg.node_ids], dtype=torch.uint8
            )
            yield Sample.from_window(wg, y, t, pillar_pos=pos_bits)
            n_win += 1
            n_nodes += wg.num_nodes
            n_novel += 1 if any(e["novel"] for e in wg.edges) else 0
        t = t + timedelta(seconds=stride_seconds)
        paso += 1
        if paso % 50 == 0:
            transcurrido = time.monotonic() - t0
            restante = transcurrido / paso * max(0, total_windows - paso)
            log.info(
                "progreso: paso %d/%d · ventanas con actividad %d (novedosas %d) · "
                "nodos/ventana %.0f · %.0f s transcurridos, ~%.0f s restantes",
                paso,
                total_windows,
                n_win,
                n_novel,
                (n_nodes / n_win) if n_win else 0.0,
                transcurrido,
                restante,
            )
    # Con 0 ventanas novedosas, `novel_edges` no lleva señal: el backbone se sembró
    # con el mismo tráfico.
    pct = (100.0 * n_novel / n_win) if n_win else 0.0
    log.info("ventanas con actividad: %d (con novedad estructural: %d, %.1f%%)", n_win, n_novel, pct)
    if n_win and n_novel == 0:
        log.warning(
            "NINGUNA ventana tiene aristas novedosas: `novel_edges` va a ser constante 0 y el "
            "modelo le ajustará ruido. ¿Sembraste el backbone con un período de baseline "
            "anterior (--baseline-frac / --seed-rows)? Ver entrenamiento/training.md."
        )


def temporal_split(
    samples: list[Sample], val_frac: float = 0.2, window_seconds: int | None = None
) -> tuple[list[Sample], list[Sample]]:
    """Split temporal: primeras (1 − val_frac) a train, últimas a val, sin barajar.

    Con `window_seconds` aplica un embargo: descarta las ventanas de train que se
    solapan con la primera de validación. Con paso menor que la ventana, sin embargo,
    los mismos eventos quedarían de los dos lados del corte.
    """
    samples = sorted(samples, key=lambda s: s.window_start)
    cut = int(len(samples) * (1.0 - val_frac))
    train, val = samples[:cut], samples[cut:]
    if window_seconds and val:
        frontera = val[0].window_start
        largo = timedelta(seconds=window_seconds)
        conservadas = [s for s in train if s.window_start + largo <= frontera]
        if len(conservadas) < len(train):
            log.info(
                "embargo: %d ventana(s) de train descartadas por solaparse con la "
                "primera de validación (%s)",
                len(train) - len(conservadas), frontera.isoformat(),
            )
        train = conservadas
    return train, val
