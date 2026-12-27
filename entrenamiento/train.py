"""Entrenamiento offline del STGCN: clasifica nodos anómalos sobre ventanas etiquetadas.

Arma las muestras desde ClickHouse (`entrenamiento.dataset`), elige la mejor época en
val, guarda el checkpoint y lo registra y promueve en `model_registry` si pasa los
gates de `models.gates` (salvo `--no-promote`). El tramo `test` no se lee desde acá.

La entrada se normaliza por ventana con `models.stgcn.prepare_input`, igual que en la
inferencia. Runbook y resultados en `entrenamiento/training.md`.

Uso (en la red de compose, o en el host con las bases accesibles)::

    python -m entrenamiento.train --window 5m --stride 5m --no-promote
"""

from __future__ import annotations

import argparse
import asyncio
import re
from datetime import datetime

from services.common.config import settings
from services.common.graph import DEFAULT_REL, REL_CHANNELS, rel_channel_index
from services.common.logging import get_logger

from entrenamiento.nfdata import parse_utc

log = get_logger("entrenamiento.train")


# Métricas (manuales; sklearn sólo para PR-AUC)
def _prf1(probs, labels, threshold: float) -> dict[str, float]:
    tp = fp = fn = tn = 0
    for p, y in zip(probs, labels, strict=True):
        pred = 1 if p >= threshold else 0
        if pred == 1 and y == 1:
            tp += 1
        elif pred == 1 and y == 0:
            fp += 1
        elif pred == 0 and y == 1:
            fn += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {"precision": prec, "recall": rec, "f1": f1, "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def _roc_auc(probs, labels) -> float:
    """ROC-AUC por rangos (Mann-Whitney U), con rangos promedio para empates."""
    pos = sum(1 for y in labels if y == 1)
    neg = len(labels) - pos
    if pos == 0 or neg == 0:
        return float("nan")
    order = sorted(range(len(probs)), key=lambda i: probs[i])
    ranks = [0.0] * len(probs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and probs[order[j + 1]] == probs[order[i]]:
            j += 1
        avg_rank = (i + j) / 2.0 + 1.0  # rangos 1-based
        for k in range(i, j + 1):
            ranks[order[k]] = avg_rank
        i = j + 1
    sum_pos = sum(ranks[i] for i in range(len(labels)) if labels[i] == 1)
    return (sum_pos - pos * (pos + 1) / 2.0) / (pos * neg)


def _pr_auc(probs, labels) -> float:
    try:
        from sklearn.metrics import average_precision_score
    except ImportError:
        return float("nan")
    if sum(labels) == 0:
        return float("nan")
    return float(average_precision_score(labels, probs))


# Restricción de monotonicidad (ADR-2, ADR-4)
def monotonicity_penalty(logits, x_norm, suben: list[int], bajan: list[int], margin: float):
    """Penaliza gradientes de entrada con el signo contrario al del diseño.

    - ∂logit/∂c ≥ +margin para cada columna de `suben` (ADR-2: la novedad sube el riesgo);
    - ∂logit/∂c ≤ −margin para cada columna de `bajan` (ADR-4: lo validado lo baja).

    Los NF-* solos no lo enseñan: ahí los atacantes reutilizan pares ya benignos. El
    margen exige además una sensibilidad mínima. Se calcula sobre la entrada
    normalizada; la normalización es monótona por nodo y conserva el signo.
    """
    import torch

    g = torch.autograd.grad(logits.sum(), x_norm, create_graph=True)[0]
    pen = g.new_zeros(())
    for k in suben:
        pen = pen + torch.relu(margin - g[:, :, k]).mean()
    for k in bajan:
        pen = pen + torch.relu(g[:, :, k] + margin).mean()
    return pen


# Augmentación: movimiento lateral sintético (ADR-2)
#: Canal de la adyacencia por el que entra el barrido sintético, que es tráfico de red.
_CANAL_RED: int = rel_channel_index()[DEFAULT_REL]



def inject_lateral_movement(
    features, adjacency, labels, generator,
    feature_names: list[str] | None = None, p: float = 0.3,
):
    """Con probabilidad `p`, inyecta un movimiento lateral sintético en la ventana.

    Los NF-* casi no traen etiquetado un activo que barre hacia pares con los que
    nunca tuvo relación (ADR-2). La inyección elige un nodo benigno de una ventana
    real y le agrega un barrido saliente hacia víctimas al azar, con intensidad
    sorteada. Sólo el origen pasa a positivo: esa asimetría enseña a distinguirlo de
    sus receptores.
    """
    import torch
    from services.inference.loader import FEATURE_NAMES

    names = feature_names or FEATURE_NAMES
    n = features.shape[1]
    benignos = (labels == 0).nonzero().flatten()
    if float(torch.rand(1, generator=generator)) >= p or n < 5 or len(benignos) == 0:
        return features, adjacency, labels

    x = features.clone()
    adj = adjacency.clone()
    y = labels.clone()
    i = int(benignos[int(torch.randint(len(benignos), (1,), generator=generator))])
    m = int(torch.randint(3, min(10, n), (1,), generator=generator))
    otros = [j for j in range(n) if j != i]
    perm = torch.randperm(len(otros), generator=generator)[:m]
    victimas = [otros[int(k)] for k in perm]

    k_out, k_in = names.index("out_flows"), names.index("in_flows")
    k_ob = names.index("out_bytes_log")
    k_peers = names.index("distinct_peers")
    k_novel, k_val = names.index("novel_edges"), names.index("validated_frac")
    # El bloque del pilar de red y su máscara se mueven con las columnas cross-pilar:
    # flujos en alza con el sensor apagado es una combinación que no existe.
    k_p3 = {n: names.index(n) for n in ("p3_flow_events", "p3_distinct_ports", "p3_novel_peers") if n in names}
    k_mask_net = names.index("mask_network") if "mask_network" in names else None
    k_degree = names.index("degree") if "degree" in names else None
    k_total = names.index("total_events") if "total_events" in names else None

    # A veces sigiloso (0,2 conexiones por bucket y víctima) y a veces ruidoso: la
    # señal estable tiene que ser la novedad y no el volumen.
    rate = 0.2 + 2.8 * float(torch.rand(1, generator=generator))
    x[:, i, k_out] += m * rate
    x[:, i, k_peers] += float(m)
    if float(torch.rand(1, generator=generator)) < 0.5:  # exfil sólo a veces
        piso_bytes = 9.0 + 3.0 * float(torch.rand(1, generator=generator))
        x[:, i, k_ob] = torch.clamp(x[:, i, k_ob], min=piso_bytes)
    x[:, i, k_novel] += float(m)
    x[:, i, k_val] *= 0.3 * float(torch.rand(1, generator=generator))
    if "p3_flow_events" in k_p3:
        x[:, i, k_p3["p3_flow_events"]] += m * rate
    if "p3_distinct_ports" in k_p3:
        x[:, i, k_p3["p3_distinct_ports"]] += float(m)
    if "p3_novel_peers" in k_p3:
        x[:, i, k_p3["p3_novel_peers"]] += float(m)
    if k_mask_net is not None:
        x[:, i, k_mask_net] = 1.0
    if k_degree is not None:
        x[:, i, k_degree] += float(m)
    for v in victimas:
        x[:, v, k_in] += rate
        x[:, v, k_novel] += 1.0
        if "p3_flow_events" in k_p3:
            x[:, v, k_p3["p3_flow_events"]] += rate
        if "p3_novel_peers" in k_p3:
            x[:, v, k_p3["p3_novel_peers"]] += 1.0
        if k_mask_net is not None:
            x[:, v, k_mask_net] = 1.0
        if k_degree is not None:
            x[:, v, k_degree] += 1.0
        # Con adyacencia por relación, el barrido entra por el canal de red: sólo ahí
        # lo pondera un `w_r`.
        if adj.dim() == 2:
            adj[i, v] = adj[v, i] = 1.0
        else:
            adj[_CANAL_RED, i, v] = adj[_CANAL_RED, v, i] = 1.0
    if k_total is not None:
        x[:, :, k_total] = x[:, :, k_out] + x[:, :, k_in]
    y[i] = 1.0
    return x, adj, y


# Augmentación: novedad sintética en los otros tres pilares (ADR-11)
#: Columna de «distintos» de cada pilar (el abanico del sujeto). Sin `network`, que
#: tiene su propia inyección.
_PILLAR_DISTINCT: dict[str, str] = {
    "identity": "p1_auth_targets",
    "host": "p2_distinct_binaries",
    "appdb": "p4_distinct_objects",
}


def inject_pillar_novelty(
    features, adjacency, labels, generator,
    feature_names: list[str] | None = None, p: float = 0.5, pillar: str | None = None,
):
    """Con probabilidad `p`, inyecta un sujeto con novedad estructural en un pilar que no es el de red.

    Extiende `inject_lateral_movement` a identidad, host y app/DB, donde el corpus casi
    no tiene positivos. El origen pasa a positivo; sus `m` destinos reciben una arista
    novedosa cada uno y siguen benignos. Las aristas entran por el canal de su clase y
    la máscara del pilar se prende en los nodos tocados.

    Es un prior sintético, no evidencia: enseña la forma del ADR-2 en esos pilares.

    `pillar` fija el pilar; `None` sortea uno de los tres por ventana.
    """
    import torch
    from services.common.graph import rel_channel_index, rel_for_pillar
    from services.inference.loader import (
        FEATURE_NAMES,
        PILLAR_EVENTS,
        PILLAR_MASKS,
        PILLAR_NOVELTY,
        feature_index,
    )

    if pillar is not None and pillar not in _PILLAR_DISTINCT:
        raise ValueError(
            f"pilar {pillar!r} sin inyección propia: los válidos son "
            f"{tuple(_PILLAR_DISTINCT)}; la de red es `inject_lateral_movement`"
        )
    names = list(feature_names) if feature_names is not None else FEATURE_NAMES
    n = features.shape[1]
    benignos = (labels == 0).nonzero().flatten()
    if float(torch.rand(1, generator=generator)) >= p or n < 5 or len(benignos) == 0:
        return features, adjacency, labels

    pilares = tuple(_PILLAR_DISTINCT)
    if pillar is None:
        pillar = pilares[int(torch.randint(len(pilares), (1,), generator=generator))]

    x = features.clone()
    adj = adjacency.clone()
    y = labels.clone()
    i = int(benignos[int(torch.randint(len(benignos), (1,), generator=generator))])
    m = int(torch.randint(3, min(10, n), (1,), generator=generator))
    otros = [j for j in range(n) if j != i]
    perm = torch.randperm(len(otros), generator=generator)[:m]
    destinos = [otros[int(k)] for k in perm]

    col = feature_index(names)
    k_novedad = col[PILLAR_NOVELTY[pillar]]
    k_eventos = col[PILLAR_EVENTS[pillar]]
    k_distintos = col[_PILLAR_DISTINCT[pillar]]
    k_mask = col[PILLAR_MASKS[pillar]]
    k_out, k_in = col["out_flows"], col["in_flows"]
    k_peers, k_novel, k_val = col["distinct_peers"], col["novel_edges"], col["validated_frac"]
    k_degree = col.get("degree")
    k_total = col.get("total_events")
    canal = rel_channel_index()[rel_for_pillar(pillar)]

    # a veces sigiloso, a veces ruidoso, como en la inyección de red
    rate = 0.2 + 2.8 * float(torch.rand(1, generator=generator))
    x[:, i, k_eventos] += m * rate
    x[:, i, k_out] += m * rate
    x[:, i, k_distintos] += float(m)
    x[:, i, k_peers] += float(m)
    x[:, i, k_novedad] += float(m)
    x[:, i, k_novel] += float(m)
    x[:, i, k_val] *= 0.3 * float(torch.rand(1, generator=generator))
    x[:, i, k_mask] = 1.0
    if k_degree is not None:
        x[:, i, k_degree] += float(m)
    for v in destinos:
        x[:, v, k_in] += rate
        x[:, v, k_novedad] += 1.0
        x[:, v, k_novel] += 1.0
        x[:, v, k_mask] = 1.0
        if k_degree is not None:
            x[:, v, k_degree] += 1.0
        # por el canal de su clase de arista, o en la unión si el modelo no usa relaciones
        if adj.dim() == 2:
            adj[i, v] = adj[v, i] = 1.0
        else:
            adj[canal, i, v] = adj[canal, v, i] = 1.0
    if k_total is not None:
        x[:, :, k_total] = x[:, :, k_out] + x[:, :, k_in]
    y[i] = 1.0
    return x, adj, y


# Augmentación: `pillar dropout` (ADR-12)
def pillar_dropout(features, generator, p: float = 0.2, feature_names=None):
    """Con probabilidad `p` por pilar, anula el bloque entero de ese pilar y su máscara (ADR-12).

    Enseña el régimen de visibilidad parcial: «no tengo sensor» en lugar de «el sensor
    no vio nada». El bloque de features comunes no se toca, así que sus agregados
    siguen contando la actividad del pilar apagado.

    Devuelve `(features, pilares_apagados)`; no muta la entrada.
    """
    import torch
    from services.inference.loader import (
        FEATURE_NAMES,
        PILLAR_BLOCKS,
        PILLAR_MASKS,
        feature_index,
    )

    if p <= 0:
        return features, []
    names = list(feature_names) if feature_names is not None else FEATURE_NAMES
    col = feature_index(names)
    x = features.clone()
    apagados: list[str] = []
    for pilar, bloque in PILLAR_BLOCKS.items():
        if float(torch.rand(1, generator=generator)) >= p:
            continue
        columnas = [col[n] for n in (*bloque, PILLAR_MASKS[pilar]) if n in col]
        if not columnas:
            continue
        x[:, :, torch.tensor(columnas, dtype=torch.long)] = 0.0
        apagados.append(pilar)
    return x, apagados


# Augmentación: submuestreo de subgrafos
def subsample_nodes(features, adjacency, labels, generator, min_nodes: int = 10):
    """Subgrafo inducido por un subconjunto aleatorio de nodos de la ventana.

    Hace que el modelo transfiera a redes chicas: el |z| máximo depende de N. El tamaño
    se sortea log-uniforme en `[min_nodes, N]`. Las features quedan como se computaron
    sobre la ventana completa: un sensor con visibilidad parcial ve los contadores
    reales de sus activos.
    """
    import math

    import torch

    n = features.shape[1]
    if n <= min_nodes:
        return features, adjacency, labels
    lo, hi = math.log(min_nodes), math.log(n)
    u = float(torch.rand(1, generator=generator))
    k = int(round(math.exp(lo + (hi - lo) * u)))
    k = max(min_nodes, min(n, k))
    idx = torch.randperm(n, generator=generator)[:k]
    # unión `(N,N)` o pila por relación `(R,N,N)`: se recortan los dos últimos ejes
    adj = (
        adjacency[idx][:, idx]
        if adjacency.dim() == 2
        else adjacency[:, idx][:, :, idx]
    )
    return features[:, idx, :], adj, labels[idx]


# Pérdida: `pos_weight` por organización
#: Modos de `--pos-weight`.
POS_WEIGHTS: tuple[str, ...] = ("global", "unidad", "organizacion")


def organizacion(unidad: str | None) -> str:
    """La organización de una unidad de ventana: su nombre sin el sufijo `-t<n>`.

    Los tramos de train de LANL (`lanl`, `lanl-t2`…) son la misma red cortada en
    franjas; su prevalencia distinta es el calendario del red team y no una propiedad
    del corpus. Con un peso por unidad, un tramo con pocos positivos los
    sobrepesaría.
    """
    return re.sub(r"-t\d+$", "", unidad or "?")


def _clave_pw(sample, modo: str) -> str:
    if modo == "global":
        return "global"
    if modo == "unidad":
        return sample.unidad or "?"
    return organizacion(sample.unidad)


def pesos_positivos(train_s, modo: str = "global") -> dict[str, float]:
    """`{clave: pos_weight}`, negativos / positivos sobre las etiquetas reales de train.

    Siempre trae `"global"`, que es también el peso de una clave sin positivos reales:
    sus positivos inyectados pesan entonces como el promedio del corpus.
    """
    if modo not in POS_WEIGHTS:
        raise ValueError(f"--pos-weight {modo!r}: los válidos son {POS_WEIGHTS}")
    pos: dict[str, int] = {}
    tot: dict[str, int] = {}
    for s in train_s:
        k = _clave_pw(s, modo)
        pos[k] = pos.get(k, 0) + int(s.labels.sum())
        tot[k] = tot.get(k, 0) + len(s.labels)
    p_all, n_all = sum(pos.values()), sum(tot.values())
    pesos = {"global": max(n_all - p_all, 1) / max(p_all, 1)}
    for k in tot:
        pesos[k] = max(tot[k] - pos[k], 1) / pos[k] if pos[k] else pesos["global"]
    return pesos


class PromedioExponencial:
    """EMA de los pesos del modelo, con la corrección de sesgo de Adam.

    `acum_t = d·acum_{t−1} + (1−d)·θ_t` desde 0, y el promedio es `acum_t / (1 − d^t)`:
    sin la corrección, la inicialización contamina las primeras épocas. Un paso es una
    ventana. Compensa que train se recorre siempre en el mismo orden, lo que sesga los
    pesos crudos hacia la última unidad vista. Sólo se promedian los tensores de punto
    flotante.
    """

    def __init__(self, model, decay: float) -> None:
        import torch

        if not 0.0 < decay < 1.0:
            raise ValueError(f"decay de la EMA fuera de (0, 1): {decay}")
        self.decay = decay
        self.pasos = 0
        self.acum = {
            k: torch.zeros_like(v) for k, v in model.state_dict().items()
            if v.is_floating_point()
        }

    def actualizar(self, model) -> None:
        import torch

        self.pasos += 1
        with torch.no_grad():
            for k, v in model.state_dict().items():
                if k in self.acum:
                    self.acum[k].mul_(self.decay).add_(v.detach(), alpha=1.0 - self.decay)

    def state_dict(self, model) -> dict:
        corr = 1.0 - self.decay ** max(self.pasos, 1)
        return {
            k: (self.acum[k] / corr if k in self.acum else v.detach().clone())
            for k, v in model.state_dict().items()
        }


def perdida(logits, y, pos_weight):
    """BCE sobre logits, media sobre los nodos de la ventana, con los positivos pesados."""
    from torch import nn

    return nn.functional.binary_cross_entropy_with_logits(logits, y, pos_weight=pos_weight)


# Selección por celda
def _celdas_del_baseline(val_s):
    """Conteos, ROC-AUC del baseline de arranque en frío y celdas elegibles de val.

    El baseline no se entrena: se mide una vez, sobre las mismas ventanas que puntúa
    cada época.
    """
    from services.inference.loader import FEATURE_NAMES
    from services.inference.scoring import heuristic_scores

    from entrenamiento.herramientas.celdas import AcumuladorCeldas, elegibles_por_pilar

    acc = AcumuladorCeldas()
    for s in val_s:
        acc.agregar(s, heuristic_scores(s.features, FEATURE_NAMES).tolist())
    conteos = acc.conteos()
    return conteos, acc.auc(_roc_auc), elegibles_por_pilar(conteos)


def _verificar_celdas(manifest, val_ds, val_p, conteos) -> None:
    """Corta si las celdas de val no coinciden con las `celdas_de_val` del manifiesto.

    Las del manifiesto se midieron en ClickHouse y éstas salen de las muestras: si
    difieren, el criterio se mediría sobre otras celdas que las fijadas. Con filtro de
    pilares o un val parcial no hay contra qué comparar.
    """
    from entrenamiento import splits
    from entrenamiento.herramientas.celdas import celdas_del_manifiesto, diferencias

    if manifest is None or val_p or sorted(val_ds or []) != sorted(manifest.datasets_of("val")):
        return
    esperadas = celdas_del_manifiesto(manifest)
    if not esperadas:
        return
    if difs := diferencias(conteos, esperadas):
        raise splits.SplitError(
            "las celdas de val no son las que fijó el manifiesto "
            f"({manifest.version}@{manifest.short_hash}): " + "; ".join(difs)
        )
    log.info("celdas de val: coinciden con celdas_de_val del manifiesto (%d)", len(esperadas))


# Entrenamiento
def train(args: argparse.Namespace) -> None:
    import torch
    from models.stgcn import INPUT_NORM, STGCN, prepare_adjacency, prepare_input
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.inference.loader import FEATURE_NAMES, PILLAR_NOVELTY, feature_index

    from entrenamiento import dataset as ds

    device = args.device if args.device != "auto" else ("cuda" if torch.cuda.is_available() else "cpu")

    from entrenamiento import splits

    train_ds = _split_list(args.train_datasets)
    val_ds = _split_list(args.val_datasets)
    train_p = _split_list(args.train_pillars)
    val_p = _split_list(args.val_pillars)

    # Con manifiesto, la validación es el tramo `val` y `test` no se toca desde acá.
    # Sin él, cada dataset se parte en el tiempo, con embargo.
    manifest = _resolver_manifiesto(args)
    window_s = settings._duration_to_seconds(args.window)
    stride_s = settings._duration_to_seconds(args.stride)
    eval_window_s, eval_stride_s = window_s, stride_s
    if manifest is not None:
        if train_ds is None and train_p is None:
            train_ds = manifest.datasets_of("train")
        if val_ds is None:
            val_ds = manifest.datasets_of("val")
        splits.assert_no_test_leak(manifest, train_ds or [], val_ds)
        eval_window_s = settings._duration_to_seconds(manifest.window)
        eval_stride_s = settings._duration_to_seconds(manifest.stride)
        if eval_window_s != window_s:
            raise splits.SplitError(
                f"--window {args.window} no es la ventana de evaluación del manifiesto "
                f"({manifest.window}): el modelo se valida con la ventana que va a servir"
            )
        log.info(
            "partición %s (%s): train=%s val=%s · test reservado (%d datasets, no se lee)",
            manifest.version, manifest.short_hash, train_ds or f"pilares {train_p}",
            val_ds, len(manifest.datasets_of("test")),
        )
    cruzada = _es_cruzada(train_ds, val_ds, train_p, val_p)

    neo4j = get_neo4j_driver()
    clickhouse = get_clickhouse_client()
    try:
        def _muestras(datasets, pillars, tramo="train", w_s=window_s, s_s=stride_s):
            # Los pilares filtran dentro de la ventana; el que la parte es el dataset.
            # Sin datasets, se expanden a los suyos y se restringen al tramo.
            if pillars and not datasets:
                datasets = splits.restrict_to(
                    manifest, tramo, ds.datasets_for_pillars(clickhouse, pillars)
                )
                log.info("pilares %s → datasets %s (tramo %s)", pillars, datasets, tramo)
            # Una ventana = una red: cada unidad se arma por separado porque cada
            # dataset tiene su propio rebase temporal. Sólo comparten ventana los
            # grupos conjuntos del manifiesto (ADR-23). Devuelve una lista por unidad,
            # porque el split temporal se hace dentro de cada una.
            nombre = "todos"
            if datasets:
                unidades = (
                    manifest.window_units(datasets) if manifest is not None
                    else [(d, [d]) for d in datasets]
                )
                if len(unidades) > 1:
                    grupos = []
                    for unidad, miembros in unidades:
                        # Con filtro de pilares, una unidad puede no tener eventos de esos
                        # pilares y no aporta ventanas. Sin filtro, una unidad vacía es un
                        # tramo sin cargar y `_resolve_range` corta con el motivo.
                        if pillars and ds.data_time_range(clickhouse, miembros, pillars) is None:
                            log.warning(
                                "unidad %s sin eventos de los pilares %s en el tramo %s: "
                                "no aporta ventanas", unidad, pillars, tramo,
                            )
                            continue
                        sub = _muestras(miembros, pillars, tramo, w_s, s_s)
                        for grupo in sub:
                            for s in grupo:
                                s.unidad = unidad
                        grupos.extend(sub)
                    return grupos
                nombre = unidades[0][0] if len(unidades) == 1 else ",".join(datasets)
            start, end = _resolve_range(args, clickhouse, ds, datasets, pillars)
            log.info(
                "rango [%s, %s) datasets=%s pilares=%s",
                start.isoformat(), end.isoformat(),
                datasets or "todos", pillars or "todos",
            )
            muestras = list(
                ds.build_samples(
                    neo4j, clickhouse, start, end,
                    window_seconds=w_s, stride_seconds=s_s,
                    datasets=datasets, pillars=pillars,
                )
            )
            for s in muestras:
                s.unidad = nombre
            return [muestras]

        grupos = _muestras(train_ds, train_p)
        # Lo que no se nombra se hereda del brazo de entrenamiento: `--val-pillars appdb`
        # solo significa «los mismos datasets, el otro pilar».
        val_externa = (
            _muestras(val_ds or train_ds, val_p or train_p, "val", eval_window_s, eval_stride_s)
            if cruzada else None
        )
    finally:
        neo4j.close()
        clickhouse.close()

    samples = [s for grupo in grupos for s in grupo]
    if not samples:
        log.error("no se generaron muestras; ¿hay eventos en ClickHouse en el rango?")
        return

    if cruzada:
        train_s = samples
        val_s = [s for grupo in (val_externa or []) for s in grupo]
        log.info(
            "validación CRUZADA: train=%s/%s (%d ventanas) → val=%s/%s (%d ventanas)",
            train_ds or "todos", train_p or "todos", len(train_s),
            val_ds or train_ds or "todos", val_p or train_p or "todos", len(val_s),
        )
        if not val_s:
            log.error(
                "la validación (datasets=%s pilares=%s) no produjo ventanas",
                val_ds or train_ds, val_p or train_p,
            )
            return
    else:
        train_s, val_s = _split_por_grupo(
            grupos, val_frac=args.val_frac, window_seconds=window_s
        )
        log.info(
            "muestras: total=%d train=%d val=%d (split temporal dentro de cada uno "
            "de los %d datasets)", len(samples), len(train_s), len(val_s), len(grupos),
        )

    # Un paso es una ventana y la pérdida es la media sobre sus nodos: con un peso
    # global, un positivo de una ventana de decenas de nodos pesa unas 100 veces más
    # que uno de una de miles. Con `organizacion`, cada red tiene el suyo.
    modo_pw = getattr(args, "pos_weight", "global")
    pesos = pesos_positivos(train_s, modo_pw)
    pos = sum(int(s.labels.sum()) for s in train_s)
    total = sum(len(s.labels) for s in train_s)
    log.info(
        "nodos train=%d positivos=%d pos_weight=%.2f (modo %s)",
        total, pos, pesos["global"], modo_pw,
    )
    if modo_pw != "global":
        log.info(
            "           pos_weight por %s: %s", modo_pw,
            " · ".join(f"{k}={v:.1f}" for k, v in pesos.items() if k != "global"),
        )
    pw_tensor = {
        k: torch.tensor([v], dtype=torch.float32, device=device) for k, v in pesos.items()
    }

    # La semilla global va antes de construir el modelo: fija los pesos iniciales. `gen`,
    # más abajo, siembra sólo las augmentaciones.
    torch.manual_seed(args.seed)

    # `self_weight` es el camino propio del `GraphConv` (ADR-13): sin él, los vecinos
    # diluyen la evidencia del nodo. `input_norm`, `relations` y `conv` viajan en el
    # checkpoint para que la inferencia los respete.
    relations = None if args.no_relations else REL_CHANNELS
    model = STGCN(
        in_features=len(FEATURE_NAMES),
        hidden=args.hidden,
        self_weight=True,
        input_norm=INPUT_NORM,
        relations=relations,
        conv=args.conv,
        # suma al logit la cuenta del baseline de arranque en frío
        prior=None if getattr(args, "prior", "ninguno") == "ninguno" else args.prior,
    ).to(device)
    log.info(
        "arquitectura: conv=%s hidden=%d self_weight=True relaciones=%s features=%d prior=%s",
        args.conv, args.hidden,
        len(relations) if relations else "unión (1 canal)", len(FEATURE_NAMES),
        model.prior or "ninguno",
    )
    opt = torch.optim.Adam(model.parameters(), lr=args.lr, weight_decay=1e-5)

    # EMA de los pesos: se evalúa, se elige y se guarda el promedio; el optimizador
    # sigue con los crudos.
    ema_epocas = float(getattr(args, "ema_epocas", 0.0) or 0.0)
    ema = None
    evaluado = model
    if ema_epocas > 0:
        import copy

        ema = PromedioExponencial(model, 1.0 - 1.0 / (ema_epocas * max(len(train_s), 1)))
        evaluado = copy.deepcopy(model)
        log.info(
            "EMA de pesos ACTIVA: horizonte %.2f época(s) = %d pasos (decay %.6f), con "
            "corrección de sesgo; se evalúan y guardan los pesos promediados",
            ema_epocas, int(round(ema_epocas * len(train_s))), ema.decay,
        )

    # Selección por celda: el baseline se mide una vez sobre val.
    seleccion = getattr(args, "seleccion", "pr_auc")
    celdas_base = None
    if seleccion == "celdas":
        conteos, auc_base, elegibles = _celdas_del_baseline(val_s)
        _verificar_celdas(manifest, val_ds or train_ds, val_p, conteos)
        celdas_base = {"conteos": conteos, "auc_baseline": auc_base, "elegibles": elegibles}
        log.info(
            "selección por celda: elegibles %s · baseline %s",
            {p: len(cs) for p, cs in elegibles.items()},
            " · ".join(f"{c}={auc_base[c]:.3f}" for cs in elegibles.values() for c in cs),
        )
        if not elegibles:
            log.warning("ninguna celda de val es elegible: la selección no tiene con qué elegir")

    from models.gates import gate_small_graph_ranking

    # Primero la elegibilidad (rankear primero al atacante en la red chica sintética) y
    # después la métrica de val: en los NF-* el nodo atacado domina las etiquetas, y la
    # métrica sola descartaría las épocas que aprenden el patrón lateral.
    best_key = (-1, -1.0, -1.0)  # ver `_clave_de_seleccion`
    best_state = None
    best_metrics: dict[str, float] = {}
    best_epoch = 0
    historial: list[dict] = []
    patience, bad = args.patience, 0

    # generador propio de las augmentaciones, aparte de la semilla global
    gen = torch.Generator().manual_seed(args.seed)
    if not args.no_subsample:
        log.info(
            "submuestreo de subgrafos ACTIVO (min_nodes=%d): cada ventana se "
            "entrena sobre un subconjunto aleatorio de nodos → transferencia a "
            "redes chicas", args.subsample_min,
        )

    # Las columnas cuyo signo fija el diseño: las que exige `gate_feature_sign` más
    # las cuatro novedades por clase de arista.
    col = feature_index(FEATURE_NAMES)
    suben = [
        col["novel_edges"],
        *(col[c] for c in PILLAR_NOVELTY.values()),
        col["p1_failed_logins"],
    ]
    bajan = [col["validated_frac"]]

    if args.inject_pillar_novelty > 0:
        log.info(
            "inyección de novedad multipilar ACTIVA (p=%.2f por ventana): un sujeto "
            "con aristas nuevas de identidad, host o app/DB — el patrón ADR-2 está "
            "AUSENTE en esos pilares del corpus (ADR-11)", args.inject_pillar_novelty,
        )

    if args.pillar_dropout > 0:
        log.info(
            "pillar dropout ACTIVO (p=%.2f por pilar y por ventana): anula el "
            "bloque de features del pilar Y su máscara → régimen «sensor con "
            "visibilidad parcial» (ADR-12)", args.pillar_dropout,
        )

    for epoch in range(1, args.epochs + 1):
        model.train()
        epoch_loss = 0.0
        apagados_epoca: dict[str, int] = {}
        for s in train_s:
            feats, y = s.features, s.labels
            # La adyacencia por clase de relación si el modelo la consume; si no, la
            # unión. Se densifica por ventana (ADR-18).
            adj = s.adjacency if relations is None else (
                s.adjacency_by_rel if s.adjacency_by_rel is not None else s.adjacency
            )
            if not args.no_subsample:
                feats, adj, y = subsample_nodes(
                    feats, adj, y, gen, min_nodes=args.subsample_min
                )
            if args.inject_lateral > 0:
                feats, adj, y = inject_lateral_movement(
                    feats, adj, y, gen, p=args.inject_lateral
                )
            if args.pillar_dropout > 0:
                feats, apagados = pillar_dropout(feats, gen, p=args.pillar_dropout)
                for pilar in apagados:
                    apagados_epoca[pilar] = apagados_epoca.get(pilar, 0) + 1
            # Después del dropout: antes, podría apagar el pilar recién inyectado y dejar
            # un positivo sin su evidencia.
            if args.inject_pillar_novelty > 0:
                feats, adj, y = inject_pillar_novelty(
                    feats, adj, y, gen, p=args.inject_pillar_novelty
                )
            x = prepare_input(feats, model).to(device)
            a_hat = prepare_adjacency(model, adj.to(device))
            y = y.to(device)
            opt.zero_grad()
            if args.mono_weight > 0:
                x.requires_grad_(True)
            logits = model(x, a_hat)
            loss = perdida(logits, y, pw_tensor[_clave_pw(s, modo_pw)])
            if args.mono_weight > 0:
                loss = loss + args.mono_weight * monotonicity_penalty(
                    logits, x, suben, bajan, args.mono_margin
                )
            loss.backward()
            opt.step()
            if ema is not None:
                ema.actualizar(model)
            epoch_loss += loss.item()

        if ema is not None:
            evaluado.load_state_dict(ema.state_dict(model))
        acc_celdas = None
        if celdas_base is not None:
            from entrenamiento.herramientas.celdas import AcumuladorCeldas

            acc_celdas = AcumuladorCeldas()
        metrics = _evaluate(evaluado, val_s, device, celdas=acc_celdas)
        gate = gate_small_graph_ranking(evaluado)
        elegible = int(gate.passed)
        log.info(
            "epoch %02d loss=%.4f | val F1=%.3f P=%.3f R=%.3f ROC-AUC=%.3f PR-AUC=%.3f "
            "ROC-AUC(sujetos)=%.3f | red_chica=%s",
            epoch, epoch_loss / max(len(train_s), 1),
            metrics["f1"], metrics["precision"], metrics["recall"],
            metrics["roc_auc"], metrics["pr_auc"], metrics.get("roc_auc_sujetos", float("nan")),
            "OK" if elegible else "falla",
        )
        entrada = {
            "epoca": epoch, "loss": epoch_loss / max(len(train_s), 1),
            "red_chica": bool(elegible), "f1": metrics["f1"], "pr_auc": metrics["pr_auc"],
            "roc_auc": metrics["roc_auc"],
            "roc_auc_sujetos": metrics.get("roc_auc_sujetos", float("nan")),
        }
        if acc_celdas is not None:
            from entrenamiento.herramientas.celdas import puntaje

            auc_celda = acc_celdas.auc(_roc_auc)
            p = puntaje(auc_celda, celdas_base["auc_baseline"], celdas_base["elegibles"])
            metrics["puntaje_celdas"] = p["puntaje"]
            metrics["veto_celdas"] = 1.0 if p["veto"] else 0.0
            entrada.update(p, auc_por_celda=auc_celda)
            log.info(
                "           celdas: puntaje=%+.4f veto=%s | ventaja %s",
                p["puntaje"], ",".join(p["pilares_con_veto"]) or "no",
                " · ".join(f"{q}={v:+.4f}" for q, v in p["ventaja_por_pilar"].items()),
            )
        historial.append(entrada)
        if relations is not None:
            # Cuánto pesa cada clase de evidencia: dice si el modelo se apoya en un solo pilar.
            log.info(
                "           w_r (softplus): %s",
                " · ".join(
                    f"{canal}={peso:.3f}"
                    for canal, peso in zip(
                        relations, evaluado.relation_weights()["block1"], strict=True
                    )
                ),
            )
        if apagados_epoca:
            log.info("           pillar dropout: %s", apagados_epoca)
        key = _clave_de_seleccion(elegible, metrics, seleccion)
        if key > best_key:
            best_key, best_metrics, best_epoch = key, metrics, epoch
            best_state = {k: v.cpu().clone() for k, v in evaluado.state_dict().items()}
            bad = 0
        else:
            bad += 1
            if bad >= patience:
                log.info(
                    "early stopping en epoch %d (mejor: epoch %d, clave %s = %s)",
                    epoch, best_epoch, _NOMBRES_CLAVE[seleccion], best_key,
                )
                break

    if best_state is not None:
        model.load_state_dict(best_state)

    # «Sin época elegible»: la mejor no pasa la red chica o, con `--seleccion celdas`,
    # tiene veto. Queda marcada en el checkpoint y no se promueve sin `--force-promote`.
    sin_epoca_elegible = best_key[0] != 1 or (seleccion == "celdas" and best_key[1] != 1)
    if sin_epoca_elegible:
        log.warning("SIN ÉPOCA ELEGIBLE: la elegida (%d) es la de clave máxima %s", best_epoch, best_key)
    meta_extra = {
        "historial": historial,
        "seleccion": {
            "criterio": seleccion, "epoca": best_epoch,
            "sin_epoca_elegible": sin_epoca_elegible,
            "pos_weight": {"modo": modo_pw, "pesos": pesos},
            "ema": {"epocas": ema_epocas, "decay": ema.decay if ema else None},
            **(
                {"baseline_por_celda": celdas_base["auc_baseline"],
                 "celdas": celdas_base["conteos"],
                 "elegibles": celdas_base["elegibles"]}
                if celdas_base is not None else {}
            ),
        },
    }
    log.info(
        "época elegida: %d (%s)%s", best_epoch, _NOMBRES_CLAVE[seleccion],
        f" · puntaje {best_metrics.get('puntaje_celdas', float('nan')):+.4f}"
        if celdas_base is not None else "",
    )

    val_stats = (
        len(val_s),
        sum(int(s.labels.sum()) for s in val_s),
        sum(len(s.labels) - int(s.labels.sum()) for s in val_s),
    )
    _persist(
        model, args, best_metrics, val_stats, val_s, train_ds, val_ds, train_p, val_p,
        manifest=manifest, meta_extra=meta_extra, sin_epoca_elegible=sin_epoca_elegible,
    )


def _evaluate(model, val_s, device, celdas=None) -> dict[str, float]:
    """Métricas de validación sobre la ventana tal como llega, sin augmentaciones.

    `celdas` (un `AcumuladorCeldas`) recibe además los scores de cada ventana.
    """
    import torch
    from models.stgcn import prepare_adjacency, prepare_input

    if not val_s:
        return {"f1": 0.0, "precision": 0.0, "recall": 0.0, "roc_auc": float("nan"), "pr_auc": float("nan")}
    from services.common.graph import is_subject

    model.eval()
    probs: list[float] = []
    labels: list[int] = []
    sujeto: list[bool] = []
    with torch.no_grad():
        for s in val_s:
            x = prepare_input(s.features, model).to(device)
            adj = s.adjacency_by_rel if model.relations else s.adjacency
            a_hat = prepare_adjacency(
                model, (adj if adj is not None else s.adjacency).to(device)
            )
            p = torch.sigmoid(model(x, a_hat)).cpu().tolist()
            if celdas is not None:
                celdas.agregar(s, p)
            probs.extend(p)
            labels.extend(int(v) for v in s.labels.tolist())
            ids = getattr(s, "node_ids", None) or [None] * len(p)
            sujeto.extend(n is None or is_subject(n) for n in ids)
    m = _prf1(probs, labels, settings.alert_threshold)
    m["roc_auc"] = _roc_auc(probs, labels)
    m["pr_auc"] = _pr_auc(probs, labels)
    # Sólo sujetos, la población principal de `entrenamiento.evaluate`.
    m["roc_auc_sujetos"] = _roc_auc(
        [p for p, s in zip(probs, sujeto, strict=True) if s],
        [y for y, s in zip(labels, sujeto, strict=True) if s],
    )
    return m


def _split_list(value: str | None) -> list[str] | None:
    """`"unsw,cse-cic"` → `["unsw", "cse-cic"]` (None/vacío → None = sin filtro)."""
    if not value:
        return None
    items = [v.strip() for v in value.split(",") if v.strip()]
    return items or None


def _es_cruzada(
    train_ds: list[str] | None, val_ds: list[str] | None,
    train_p: list[str] | None, val_p: list[str] | None,
) -> bool:
    """¿La validación usa otros datasets u otros pilares, en vez de un split temporal?

    `--val-datasets` distinto mide *leave-one-dataset-out*; `--val-pillars` distinto,
    *leave-one-pillar-out*, donde `val_ds` puede venir en `None`.
    """
    return (bool(val_ds) and val_ds != train_ds) or (bool(val_p) and val_p != train_p)


def _resolver_manifiesto(args: argparse.Namespace):
    """El manifiesto de partición de la corrida, o `None`.

    `"auto"` (default de la CLI) toma el vigente si existe; una ruta, ese archivo, y
    levanta si no está. `None` o un `Namespace` sin el atributo, ninguno.
    """
    from entrenamiento import splits

    pedido = getattr(args, "split_manifest", None)
    if pedido is None:
        return None
    return splits.maybe_load_manifest(None if pedido == "auto" else pedido)


def _split_por_grupo(grupos, val_frac: float, window_seconds: int | None = None):
    """Split temporal dentro de cada grupo (dataset), y después concatena.

    Cada dataset tiene su propio rebase temporal: un corte sobre la concatenación
    dejaría en validación un dataset entero. `window_seconds` activa el embargo de
    `temporal_split`.
    """
    from entrenamiento.dataset import temporal_split

    train_s, val_s = [], []
    for grupo in grupos:
        t, v = temporal_split(grupo, val_frac=val_frac, window_seconds=window_seconds)
        train_s.extend(t)
        val_s.extend(v)
    return train_s, val_s


#: Métrica de val con la que se ordena entre épocas elegibles (`--seleccion`).
SELECCIONES: dict[str, str] = {
    "pr_auc": "pr_auc", "roc_sujetos": "roc_auc_sujetos", "celdas": "puntaje_celdas",
}

#: Cómo se lee la clave de cada selección (para el log).
_NOMBRES_CLAVE: dict[str, str] = {
    "pr_auc": "(red chica, PR-AUC, F1)",
    "roc_sujetos": "(red chica, ROC-AUC sujetos, F1)",
    "celdas": "(red chica, sin veto, puntaje)",
}


def _clave_de_seleccion(
    elegible: int, metrics: dict[str, float], seleccion: str = "pr_auc"
) -> tuple[int, float, float]:
    """La clave lexicográfica con la que se elige la época.

    - `pr_auc`: `(red chica, PR-AUC, F1)`. No ordena por F1 porque al umbral fijo y
      con positivos escasos vale casi 0 en todas las épocas.
    - `roc_sujetos`: `(red chica, ROC-AUC sobre sujetos, F1)`. Menos ruidosa que la
      PR-AUC cuando la prevalencia es ínfima.
    - `celdas`: `(red chica, sin veto, puntaje)`. Una época con algún pilar elegible
      por debajo del baseline sólo gana si ninguna lo evita.

    Una métrica indefinida cuenta como −1.
    """
    if seleccion not in SELECCIONES:
        raise ValueError(f"--seleccion {seleccion!r}: las válidas son {sorted(SELECCIONES)}")
    valor = float(metrics.get(SELECCIONES[seleccion], float("nan")))
    if valor != valor:  # NaN
        valor = -1.0
    if seleccion == "celdas":
        return elegible, 0 if metrics.get("veto_celdas") else 1, valor
    return elegible, valor, float(metrics.get("f1", 0.0) or 0.0)


def _resolve_range(
    args, clickhouse, ds, datasets=None, pillars=None
) -> tuple[datetime, datetime]:
    """Rango `[inicio, fin)` de la corrida; el extremo que no se pasa sale de los eventos."""
    start = parse_utc(args.start) if args.start else None
    end = parse_utc(args.end) if args.end else None
    if start and end:
        return start, end
    rng = ds.data_time_range(clickhouse, datasets, pillars)
    if rng is None:
        raise SystemExit(
            f"ClickHouse no tiene eventos para datasets={datasets or 'todos'} "
            f"pilares={pillars or 'todos'}; "
            "cargá datos primero (entrenamiento/datos/nf_bulk_load.py)."
        )
    return start or rng[0], end or rng[1]


def _train_args(args: argparse.Namespace) -> dict:
    """Los argumentos de la corrida, serializables: viajan en el checkpoint."""
    return {
        k: v for k, v in sorted(vars(args).items())
        if v is None or isinstance(v, str | int | float | bool)
    }


def _persist(
    model, args: argparse.Namespace, metrics: dict[str, float],
    val_stats: tuple[int, int, int], val_s, train_ds, val_ds,
    train_p=None, val_p=None, manifest=None, meta_extra: dict | None = None,
    sin_epoca_elegible: bool = False,
) -> None:
    """Guarda el checkpoint y lo promueve sólo si pasa los gates y tuvo época elegible.

    El checkpoint lleva los argumentos de la corrida, la traza del manifiesto y
    `meta_extra` (historial por época y ficha de la selección).
    """
    from pathlib import Path

    from models.gates import run_gates
    from models.registry import save_checkpoint

    version = args.version or datetime.now().strftime("%Y%m%d-%H%M%S")
    out = Path(args.out or f"models/checkpoints/stgcn-{version}.pt")
    traza_split = manifest.trace() if manifest is not None else None
    save_checkpoint(
        model, out,
        meta={
            "metrics": metrics, "version": version,
            "train_args": _train_args(args), "split": traza_split,
            **(meta_extra or {}),
        },
    )

    if args.no_promote:
        log.info("checkpoint guardado sin registrar (--no-promote): %s", out)
        return

    if sin_epoca_elegible and not args.force_promote:
        log.error(
            "checkpoint %s NO promovido: la corrida no tuvo época elegible "
            "(--force-promote para promoverlo igual). Queda en %s", version, out,
        )
        return

    promovido = _promoted_metrics()
    if args.force_promote:
        log.warning("--force-promote: se saltean los gates de sanidad")
        gates_ok, gate_results = True, []
    else:
        gates_ok, gate_results = run_gates(
            model, str(out), metrics, val_stats,
            promoted_metrics=promovido, samples=val_s,
            mode=args.gates, min_f1=args.promote_min_f1,
        )

    if not gates_ok:
        log.error(
            "checkpoint %s NO promovido: no pasó los gates de sanidad. Queda en %s",
            version, out,
        )
        return

    ref = "clickhouse:siem.events"
    # La referencia nombra datasets y pilares: sin los pilares no se distingue una
    # corrida *leave-one-pillar-out*.
    partes = [
        f"{clave}={','.join(valor)}"
        for clave, valor in (("train", train_ds), ("val", val_ds),
                             ("train_pillars", train_p), ("val_pillars", val_p))
        if valor
    ]
    if manifest is not None:
        partes.append(f"split={manifest.version}@{manifest.short_hash}")
    if partes:
        ref += "?" + "&".join(partes)
    metrics = {
        **metrics,
        "train_args": _train_args(args),
        "split": traza_split,
        "gates": [
            {"name": r.name, "passed": r.passed, "detail": r.detail} for r in gate_results
        ],
        "train_datasets": train_ds or [],
        "val_datasets": val_ds or [],
        "train_pillars": train_p or [],
        "val_pillars": val_p or [],
        "input_norm": model.input_norm,
        "conv": model.conv,
        "prior": model.prior,
        "feature_schema": (model.feature_schema or {}).get("version"),
        # `w_r` por clase de evidencia, el resultado interpretable del ADR-11.
        "relation_weights": {
            bloque: dict(zip(model.relations, pesos, strict=True))
            for bloque, pesos in model.relation_weights().items()
        } if model.relations else {},
    }
    try:
        # Ruta en POSIX: el contenedor de inferencia (Linux) no resuelve barras
        # invertidas.
        asyncio.run(_register(version, out.as_posix(), metrics, ref))
        log.info("modelo %s registrado y promovido en model_registry", version)
    except Exception as exc:  # noqa: BLE001 — el checkpoint queda igual en disco
        log.warning("no se pudo registrar en PostgreSQL (%s); checkpoint en %s", exc, out)


def _promoted_metrics() -> dict | None:
    """Métricas del modelo promovido, para el gate de regresión; `None` si no se pueden leer."""

    async def _fetch():
        from models.registry import get_promoted
        from services.common.clients import connect_postgres

        conn = await connect_postgres()
        try:
            row = await get_promoted(conn)
            return dict(row["metrics"]) if row and row.get("metrics") else None
        finally:
            await conn.close()

    try:
        return asyncio.run(_fetch())
    except Exception:  # noqa: BLE001 — sin PostgreSQL no hay comparación posible
        return None


async def _register(
    version: str, path: str, metrics: dict[str, float], training_data_ref: str
) -> None:
    from models.registry import register_checkpoint
    from services.common.clients import connect_postgres

    conn = await connect_postgres()
    try:
        await register_checkpoint(
            conn, version=version, path=path, metrics=metrics,
            training_data_ref=training_data_ref, promote=True,
        )
    finally:
        await conn.close()


def main() -> None:
    p = argparse.ArgumentParser(description="SIEM Cognitivo — entrenamiento del STGCN")
    p.add_argument("--start", default=None, help="ISO datetime inicio (default: min de events)")
    p.add_argument("--end", default=None, help="ISO datetime fin (default: max de events)")
    p.add_argument("--window", default=settings.inference_window, help="ventana (p.ej. 5m)")
    p.add_argument("--stride", default=settings.time_bucket, help="paso entre ventanas (p.ej. 1m)")
    p.add_argument("--epochs", type=int, default=30)
    p.add_argument("--hidden", type=int, default=64)
    p.add_argument("--lr", type=float, default=1e-3)
    p.add_argument("--val-frac", type=float, default=0.2)
    p.add_argument("--patience", type=int, default=6, help="early stopping (epochs sin mejora)")
    p.add_argument(
        "--seleccion", choices=sorted(SELECCIONES), default="pr_auc",
        help="métrica de val que ordena las épocas elegibles: pr_auc, "
             "roc_sujetos (ROC-AUC sobre sujetos, la que reporta entrenamiento.evaluate) "
             "o celdas (ventaja sobre el baseline por celda unidad × pilar, con veto por "
             "pilar: el criterio de split-v3)",
    )
    p.add_argument(
        "--pos-weight", choices=POS_WEIGHTS, default="global",
        help="global: un pos_weight para todo train · unidad: uno por "
             "unidad de ventana · organizacion: uno por organización (los tramos -t<n> "
             "de LANL comparten el suyo)",
    )
    p.add_argument(
        "--ema-epocas", type=float, default=0.0,
        help="horizonte, en épocas, de la EMA de los pesos (con corrección de sesgo); "
             "se evalúan, eligen y guardan los pesos promediados. 0 la apaga",
    )
    p.add_argument("--device", default="auto", help="auto|cpu|cuda")
    p.add_argument("--out", default=None, help="ruta del checkpoint .pt")
    p.add_argument("--version", default=None, help="versión (default: timestamp)")
    p.add_argument("--no-promote", action="store_true", help="no registrar/promover en PostgreSQL")
    p.add_argument(
        "--train-datasets", default=None,
        help="datasets de entrenamiento, separados por coma (p.ej. 'unsw,cse-cic')",
    )
    p.add_argument(
        "--val-datasets", default=None,
        help="datasets de validación; si difieren de --train-datasets, mide "
             "GENERALIZACIÓN CRUZADA en vez de split temporal",
    )
    p.add_argument(
        "--train-pillars", default=None,
        help="pilares de entrenamiento, separados por coma "
             "(identity,host,network,appdb). Sin --train-datasets, los "
             "datasets se resuelven desde ClickHouse y las ventanas se "
             "siguen partiendo por dataset",
    )
    p.add_argument(
        "--val-pillars", default=None,
        help="pilares de validación; si difieren de --train-pillars, mide "
             "LEAVE-ONE-PILLAR-OUT: ¿aprendió anomalía o aprendió un pilar?",
    )
    p.add_argument(
        "--gates", choices=("default", "strict", "off"), default="default",
        help="default: bloquean los nueve de diseño (signo ×4, red chica, visibilidad "
             "parcial, ranking por pilar ×3; ver run_gates) · strict: bloquean todos · "
             "off: sin gates",
    )
    p.add_argument(
        "--promote-min-f1", type=float, default=0.5,
        help="F1 mínimo para el gate de validación (informativo salvo --gates strict)",
    )
    p.add_argument(
        "--force-promote", action="store_true",
        help="promueve saltándose los gates y aunque no haya época elegible "
             "(bajo tu responsabilidad)",
    )
    p.add_argument(
        "--no-subsample", action="store_true",
        help="desactiva el submuestreo de subgrafos (augmentación para "
             "transferir a redes chicas; activo por defecto)",
    )
    p.add_argument(
        "--subsample-min", type=int, default=10,
        help="mínimo de nodos del subgrafo submuestreado (default 10)",
    )
    p.add_argument(
        "--seed", type=int, default=7,
        help="semilla de la inicialización del modelo Y de las augmentaciones "
             "(submuestreo, inyección lateral, pillar dropout). Dos corridas con "
             "la misma semilla y los mismos argumentos dan el mismo checkpoint",
    )
    p.add_argument(
        "--pillar-dropout", type=float, default=0.2,
        help="probabilidad, por pilar y por ventana, de anular su bloque de "
             "features Y su máscara (ADR-12: enseña el régimen «sensor con "
             "visibilidad parcial»; 0 la apaga)",
    )
    p.add_argument(
        "--conv", choices=("gcn", "gin"), default="gcn",
        help="agregación espacial (ADR-13): gcn = media normalizada + "
             "camino propio · gin = suma cruda + MLP + (1+eps), que alcanza el "
             "poder de 1-WL. La comparación, en entrenamiento/training.md §5.ter",
    )
    p.add_argument(
        "--prior", choices=("ninguno", "heuristico"), default="ninguno",
        help="heuristico: el logit es la cuenta del baseline de cold-start más la "
             "corrección que aprende el STGCN, con la cabeza en cero al arrancar "
             "(ADR-24). ninguno: el STGCN solo (así se entrenó el checkpoint servido)",
    )
    p.add_argument(
        "--no-relations", action="store_true",
        help="entrena con la adyacencia UNIÓN binaria en vez "
             "de `A = Σ_r w_r·Â_r` por clase de arista",
    )
    p.add_argument(
        "--mono-weight", type=float, default=1.0,
        help="peso de la restricción de monotonicidad ADR-2/ADR-4 (0 la apaga)",
    )
    p.add_argument(
        "--mono-margin", type=float, default=0.05,
        help="sensibilidad mínima exigida a ∂logit/∂c en cada columna con signo de "
             "diseño: novel_edges, las cuatro novedades por pilar y p1_failed_logins "
             "(↑), validated_frac (↓)",
    )
    p.add_argument(
        "--inject-lateral", type=float, default=0.5,
        help="probabilidad por ventana de inyectar un movimiento lateral "
             "sintético (patrón ADR-2 sub-representado en NF-*; 0 la apaga)",
    )
    p.add_argument(
        "--inject-pillar-novelty", type=float, default=0.5,
        help="probabilidad por ventana de inyectar un sujeto con novedad "
             "estructural en identidad, host o app/DB (pilar sorteado): el patrón "
             "ADR-2 está AUSENTE en esos pilares del corpus (0 y 10 positivos). "
             "Sólo el origen pasa a positivo. 0 la apaga",
    )
    p.add_argument(
        "--split-manifest", default="auto",
        help="manifiesto de partición train/val/test (default: el vigente, "
             "entrenamiento/splits/split-v3.json, si existe). Con manifiesto, la "
             "validación es el tramo `val` y el tramo "
             "`test` no se lee nunca: se evalúa una vez con `python -m entrenamiento.evaluate`",
    )
    p.add_argument(
        "--no-split-manifest", dest="split_manifest", action="store_const", const=None,
        help="ignora el manifiesto: split temporal dentro de cada dataset "
             "(sólo para reproducir corridas viejas)",
    )
    args = p.parse_args()
    train(args)


if __name__ == "__main__":
    main()
