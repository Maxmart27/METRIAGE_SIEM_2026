"""Mide en ClickHouse cada celda (unidad de ventana, pilar) de un tramo: la base del criterio de split-v3.

Un nodo-ventana **pertenece al pilar p** si tiene al menos un evento de p, y es
**positivo de p** si alguno de esos eventos tiene `label = 1`; puede estar en varios
pilares. Sólo cuentan los sujetos, en ventanas disjuntas.

`entrenamiento.train` y `entrenamiento.evaluate` arman las mismas celdas sobre las
`Sample`, con la máscara del pilar y `Sample.pillar_pos`. `train` compara sus conteos
con los del manifiesto y corta si difieren::

    python -m entrenamiento.herramientas.celdas --partition val > celdas-val.json
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from collections.abc import Callable, Sequence
from typing import Any

from services.common.graph import PILLARS, is_subject

#: Mínimo de positivos de una celda elegible.
MIN_POSITIVOS = 10

#: Bit de cada pilar (orden de `graph.PILLARS`), igual que en `entrenamiento.mask_leak`.
BIT: dict[str, int] = {p: 1 << i for i, p in enumerate(PILLARS)}


def clave(unidad: str, pilar: str) -> str:
    """El nombre de una celda, como lo escribe el manifiesto (`"ait-santos · appdb"`)."""
    return f"{unidad} · {pilar}"


def es_elegible(nodos_ventana: int, positivos: int) -> bool:
    """Al menos `MIN_POSITIVOS` positivos y las dos clases."""
    return positivos >= MIN_POSITIVOS and positivos < nodos_ventana


def _consulta(datasets: list[str], ventana_s: int) -> str:
    from services.inference.loader import in_filter

    filtro = in_filter("dataset", datasets)
    casos = " + ".join(f"if(pillar = '{p}', {b}, 0)" for p, b in BIT.items())
    lado = """
        SELECT intDiv(toUnixTimestamp(event_time) - (SELECT t FROM t0), {v}) AS w,
               {col} AS node, toUInt8({casos}) AS bit, label AS lab
        FROM siem.events WHERE src_ip != '' AND dst_ip != ''{filtro}"""
    return f"""
    WITH t0 AS (SELECT toUnixTimestamp(min(event_time)) AS t FROM siem.events WHERE 1{filtro})
    SELECT w, node, groupBitOr(bit) AS bits, groupBitOr(if(lab = 1, bit, 0)) AS posbits FROM (
        {lado.format(v=ventana_s, col='src_ip', casos=casos, filtro=filtro)}
        UNION ALL
        {lado.format(v=ventana_s, col='dst_ip', casos=casos, filtro=filtro)}
    )
    GROUP BY w, node
    """


def resumir(filas: list[tuple[int, str, int, int]], ventana_s: int) -> dict[str, Any]:
    """Las celdas de una unidad a partir de `(ventana, nodo, bits, bits_positivos)`."""
    sujetos = [(w, n, b, pb) for w, n, b, pb in filas if is_subject(n)]
    ventanas = {w for w, *_ in filas}
    dias = len(ventanas) * ventana_s / 86400
    celdas: dict[str, Any] = {}
    for p, bit in BIT.items():
        nodos = [(w, n, pb) for w, n, b, pb in sujetos if b & bit]
        if not nodos:
            continue
        pos = sum(1 for *_, pb in nodos if pb & bit)
        activos = len({n for _, n, _ in nodos})
        celdas[p] = {
            "nodos_ventana": len(nodos),
            "positivos": pos,
            "activos": activos,
            "elegible": es_elegible(len(nodos), pos),
        }
    return {"ventanas_con_actividad": len(ventanas), "dias": round(dias, 4), "celdas": celdas}


def medir(manifest, partition: str, ventana_s: int = 300) -> dict[str, Any]:
    from services.common.clients import get_clickhouse_client

    ch = get_clickhouse_client()
    out: dict[str, Any] = {}
    try:
        for unidad, miembros in manifest.window_units(manifest.datasets_of(partition)):
            filas = [
                (int(w), str(n), int(b), int(pb))
                for w, n, b, pb in ch.query(_consulta(miembros, ventana_s)).result_rows
            ]
            out[unidad] = {"datasets": miembros, **resumir(filas, ventana_s)}
    finally:
        ch.close()
    return out


def elegibles(medido: dict[str, Any]) -> dict[str, list[str]]:
    """`{pilar: [unidades con celda elegible]}`, en el orden del manifiesto."""
    por_pilar: dict[str, list[str]] = defaultdict(list)
    for unidad, u in medido.items():
        for p, c in u["celdas"].items():
            if c["elegible"]:
                por_pilar[p].append(unidad)
    return {p: por_pilar[p] for p in PILLARS if por_pilar.get(p)}


# Las celdas sobre las muestras (train y evaluate)
def pertenencia(sample, feature_names: Sequence[str] | None = None) -> dict[str, tuple[list[int], list[int]]]:
    """`{pilar: (índices de los sujetos de p, su etiqueta de p)}` de una muestra.

    Un sujeto pertenece a p si su máscara de p está prendida en algún bucket. Un pilar
    sin sujetos no aparece. Sin `pillar_pos` levanta: la etiqueta de la unión no dice
    de qué pilar es un positivo.
    """
    from services.inference.loader import FEATURE_NAMES, PILLAR_MASKS, feature_index

    if sample.pillar_pos is None:
        raise ValueError(
            "la muestra no trae `pillar_pos`: las celdas necesitan la etiqueta por "
            "pilar (la arma dataset.build_samples)"
        )
    col = feature_index(list(feature_names or FEATURE_NAMES))
    sujetos = [i for i, n in enumerate(sample.node_ids) if is_subject(n)]
    bits = [int(b) for b in sample.pillar_pos.tolist()]
    out: dict[str, tuple[list[int], list[int]]] = {}
    for p in PILLARS:
        k = col.get(PILLAR_MASKS[p])
        if k is None:
            continue
        visto = (sample.features[:, :, k] > 0).any(dim=0).tolist()
        idx = [i for i in sujetos if visto[i]]
        if idx:
            out[p] = (idx, [1 if bits[i] & BIT[p] else 0 for i in idx])
    return out


class AcumuladorCeldas:
    """Scores y etiquetas por celda, ventana a ventana (`agregar`)."""

    def __init__(self) -> None:
        self.scores: dict[str, list[float]] = defaultdict(list)
        self.labels: dict[str, list[int]] = defaultdict(list)
        self.donde: dict[str, tuple[str, str]] = {}

    def agregar(self, sample, scores: Sequence[float], feature_names=None) -> None:
        unidad = sample.unidad or "?"
        for p, (idx, y) in pertenencia(sample, feature_names).items():
            c = clave(unidad, p)
            self.donde[c] = (unidad, p)
            self.scores[c].extend(float(scores[i]) for i in idx)
            self.labels[c].extend(y)

    def conteos(self) -> dict[str, dict[str, Any]]:
        out = {}
        for c, (unidad, p) in self.donde.items():
            n, pos = len(self.labels[c]), sum(self.labels[c])
            out[c] = {
                "unidad": unidad, "pilar": p, "nodos_ventana": n, "positivos": pos,
                "elegible": es_elegible(n, pos),
            }
        return out

    def auc(self, roc_auc: Callable[[list[float], list[int]], float]) -> dict[str, float]:
        return {c: float(roc_auc(self.scores[c], self.labels[c])) for c in self.donde}


def elegibles_por_pilar(conteos: dict[str, dict[str, Any]]) -> dict[str, list[str]]:
    """`{pilar: [celdas elegibles]}` en el orden de `graph.PILLARS`; sin pilares vacíos."""
    out = {
        p: [c for c, v in conteos.items() if v["pilar"] == p and v["elegible"]] for p in PILLARS
    }
    return {p: cs for p, cs in out.items() if cs}


def puntaje(
    auc: dict[str, float], auc_base: dict[str, float], elegibles: dict[str, list[str]]
) -> dict[str, Any]:
    """Ventaja, puntaje y veto (`criterio_de_adopcion.seleccion_de_epoca` del manifiesto).

    La ventaja de un pilar es el promedio, sobre sus celdas elegibles, de
    ROC-AUC(modelo) − ROC-AUC(baseline); el puntaje, el promedio de las ventajas. Hay
    **veto** si algún pilar elegible tiene ventaja < 0. Sin pilares elegibles el
    puntaje es `nan` y no hay veto.
    """
    ventaja_celda = {c: auc[c] - auc_base[c] for cs in elegibles.values() for c in cs}
    ventaja_pilar = {
        p: sum(ventaja_celda[c] for c in cs) / len(cs) for p, cs in elegibles.items()
    }
    valor = (
        sum(ventaja_pilar.values()) / len(ventaja_pilar) if ventaja_pilar else float("nan")
    )
    con_veto = [p for p, v in ventaja_pilar.items() if v < 0]
    return {
        "puntaje": valor,
        "veto": bool(con_veto),
        "pilares_con_veto": con_veto,
        "ventaja_por_pilar": ventaja_pilar,
        "ventaja_por_celda": ventaja_celda,
    }


def celdas_del_manifiesto(manifest) -> dict[str, dict[str, Any]] | None:
    """`criterio_de_adopcion.celdas_de_val.celdas` del manifiesto, o `None` si no tiene."""
    datos = json.loads(manifest.path.read_text(encoding="utf-8"))
    return ((datos.get("criterio_de_adopcion") or {}).get("celdas_de_val") or {}).get("celdas")


def diferencias(
    conteos: dict[str, dict[str, Any]], esperadas: dict[str, dict[str, Any]]
) -> list[str]:
    """Las celdas en las que las muestras no dan lo que midió el manifiesto (vacío = coinciden)."""
    out = []
    for c in sorted(set(conteos) | set(esperadas)):
        a, b = conteos.get(c), esperadas.get(c)
        if a is None or b is None:
            out.append(f"{c}: {'falta en las muestras' if a is None else 'no está en el manifiesto'}")
            continue
        for campo in ("nodos_ventana", "positivos"):
            if a[campo] != b[campo]:
                out.append(f"{c}: {campo} {a[campo]} en las muestras, {b[campo]} en el manifiesto")
    return out


def main(argv: list[str] | None = None) -> int:
    from services.common.config import settings

    from entrenamiento import splits

    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--partition", choices=("train", "val", "test"), default="val")
    p.add_argument("--split-manifest", default=None)
    args = p.parse_args(argv)
    m = splits.load_manifest(args.split_manifest)
    medido = medir(m, args.partition, settings._duration_to_seconds(m.window))
    print(json.dumps(
        {"manifiesto": f"{m.version}@{m.short_hash}", "tramo": args.partition,
         "celdas": medido, "elegibles": elegibles(medido)},
        indent=1, ensure_ascii=False,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
