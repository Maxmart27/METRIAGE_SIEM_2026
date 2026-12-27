"""Mide si las máscaras de disponibilidad de pilares identifican el corpus de origen (ADR-23).

Las máscaras `mask_*` coinciden con el dataset de origen, y cada dataset tiene otra
tasa de ataques: el modelo puede aprender «sensor de identidad prendido ⇒ no hay
ataques». Se mide sin modelo, sobre los nodos-ventana sujetos de train y val:

- por configuración de máscaras: nodos-ventana, positivos y tasa base;
- la ROC-AUC de las máscaras solas, con la tasa base de la configuración como score:
  0,5 = no dicen nada de la etiqueta, 1 = la determinan.

Tres agrupaciones de ventana: por dataset (default), las tres fuentes de cada tramo
de LANL juntas (`--agrupar-lanl`), o las unidades del manifiesto, que son las que
arma `entrenamiento.train` (`--unidades-del-manifiesto`).

Uso:
    python -m entrenamiento.mask_leak --unidades-del-manifiesto
"""

from __future__ import annotations

import argparse
import math
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from services.common.graph import PILLARS, is_subject

#: Bit de cada pilar en la configuración de máscaras (orden de `graph.PILLARS`).
BIT: dict[str, int] = {p: 1 << i for i, p in enumerate(PILLARS)}


def nombre_config(bits: int) -> str:
    """`5` → `identity+network` (los pilares vistos, en orden fijo); `0` → `-`."""
    return "+".join(p for p in PILLARS if bits & BIT[p]) or "-"


@dataclass(frozen=True)
class Fila:
    """Un nodo-ventana sujeto: su grupo de corpus, su configuración y su etiqueta."""

    grupo: str
    config: int
    label: int


def tabla_por_config(filas: Iterable[Fila]) -> dict[str, dict[str, float]]:
    """`{config: {nodos, positivos, tasa}}`."""
    cuenta: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    for f in filas:
        cuenta[f.config][0] += 1
        cuenta[f.config][1] += f.label
    return {
        nombre_config(c): {"nodos": n, "positivos": p, "tasa": p / n if n else float("nan")}
        for c, (n, p) in sorted(cuenta.items())
    }


def auc_mascaras(ajuste: list[Fila], evaluacion: list[Fila] | None = None) -> float:
    """ROC-AUC del clasificador que sólo mira la configuración de máscaras.

    El score es la tasa base de la configuración en `ajuste`, y la global para una que
    no aparece ahí. Se evalúa sobre `evaluacion` o, sin ella, sobre `ajuste` mismo.
    `nan` si falta una de las clases.
    """
    from sklearn.metrics import roc_auc_score

    evaluacion = ajuste if evaluacion is None else evaluacion
    cuenta: dict[int, list[int]] = defaultdict(lambda: [0, 0])
    for f in ajuste:
        cuenta[f.config][0] += 1
        cuenta[f.config][1] += f.label
    total_n = sum(n for n, _ in cuenta.values())
    global_ = (sum(p for _, p in cuenta.values()) / total_n) if total_n else 0.0
    y = [f.label for f in evaluacion]
    if not y or min(y) == max(y):
        return float("nan")
    s = [
        (cuenta[f.config][1] / cuenta[f.config][0]) if cuenta[f.config][0] else global_
        for f in evaluacion
    ]
    return float(roc_auc_score(y, s))


# Lectura desde ClickHouse
def _consulta(datasets: list[str], ventana_s: int) -> str:
    from services.inference.loader import in_filter

    filtro = in_filter("dataset", datasets)
    casos = " + ".join(
        f"if(pillar = '{p}', {b}, 0)" for p, b in BIT.items()
    )
    return f"""
    WITH t0 AS (SELECT toUnixTimestamp(min(event_time)) AS t FROM siem.events WHERE 1{filtro})
    SELECT w, node, groupBitOr(bit) AS bits, max(lab) AS label FROM (
        SELECT intDiv(toUnixTimestamp(event_time) - (SELECT t FROM t0), {ventana_s}) AS w,
               src_ip AS node, toUInt8({casos}) AS bit, label AS lab
        FROM siem.events WHERE src_ip != '' AND dst_ip != ''{filtro}
        UNION ALL
        SELECT intDiv(toUnixTimestamp(event_time) - (SELECT t FROM t0), {ventana_s}) AS w,
               dst_ip AS node, toUInt8({casos}) AS bit, label AS lab
        FROM siem.events WHERE src_ip != '' AND dst_ip != ''{filtro}
    )
    GROUP BY w, node
    """


def leer_filas(client, grupos: dict[str, list[str]], ventana_s: int = 300) -> list[Fila]:
    """Una `Fila` por nodo-ventana **sujeto** de cada grupo de ventana."""
    filas: list[Fila] = []
    for grupo, datasets in grupos.items():
        for _w, node, bits, label in client.query(_consulta(datasets, ventana_s)).result_rows:
            if is_subject(node):
                filas.append(Fila(grupo, int(bits), int(label)))
    return filas


def grupos_de_ventana(datasets: list[str], agrupar_lanl: bool) -> dict[str, list[str]]:
    """Un grupo por dataset o, con `agrupar_lanl`, las tres fuentes de cada tramo juntas.

    `lanl-auth-val`, `lanl-proc-val` y `lanl-flows-val` comparten el sufijo del tramo y
    el ancla temporal: forman el grupo `lanl-val`.
    """
    grupos: dict[str, list[str]] = {}
    for d in datasets:
        partes = d.split("-")
        if agrupar_lanl and partes[0] == "lanl" and len(partes) >= 2:
            clave = "-".join(["lanl", *partes[2:]])
        else:
            clave = d
        grupos.setdefault(clave, []).append(d)
    return grupos


def grupos_del_manifiesto(manifest, datasets: list[str]) -> dict[str, list[str]]:
    """Las unidades de ventana del manifiesto, incluidos los grupos de AIT, que
    `--agrupar-lanl` no reconoce.
    """
    return dict(manifest.window_units(datasets))


def familia(grupo: str) -> str:
    """El corpus de origen de un grupo: `lanl`, `ait`, `csic` o `nf`."""
    if grupo.startswith("lanl"):
        return "lanl"
    if grupo.startswith("ait"):
        return "ait"
    if grupo.startswith("csic"):
        return "csic"
    return "nf"


def auc_familia(ajuste: list[Fila], evaluacion: list[Fila] | None = None) -> float:
    """ROC-AUC del clasificador que sólo sabe de qué corpus viene el nodo.

    Es la referencia de `auc_mascaras`: si las máscaras transfieren a val lo mismo que
    la familia sola, lo que transfiere es la identidad del corpus y no el ataque.
    """
    from sklearn.metrics import roc_auc_score

    evaluacion = ajuste if evaluacion is None else evaluacion
    cuenta: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for f in ajuste:
        cuenta[familia(f.grupo)][0] += 1
        cuenta[familia(f.grupo)][1] += f.label
    y = [f.label for f in evaluacion]
    if not y or min(y) == max(y):
        return float("nan")
    s = [
        (cuenta[familia(f.grupo)][1] / cuenta[familia(f.grupo)][0])
        if cuenta[familia(f.grupo)][0] else 0.0
        for f in evaluacion
    ]
    return float(roc_auc_score(y, s))


def informe(filas_ajuste: list[Fila], filas_eval: list[Fila] | None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "por_config": tabla_por_config(filas_ajuste),
        "auc_mascaras_en_el_tramo": auc_mascaras(filas_ajuste),
        "auc_familia_sola_en_el_tramo": auc_familia(filas_ajuste),
        "nodos_ventana": len(filas_ajuste),
        "positivos": sum(f.label for f in filas_ajuste),
        "por_familia": {},
    }
    for fam in sorted({familia(f.grupo) for f in filas_ajuste}):
        sub = [f for f in filas_ajuste if familia(f.grupo) == fam]
        out["por_familia"][fam] = {
            "nodos_ventana": len(sub), "positivos": sum(f.label for f in sub),
            "configs": sorted({nombre_config(f.config) for f in sub}),
            "auc_mascaras_en_el_tramo": auc_mascaras(sub),
        }
        if filas_eval is not None:
            sub_eval = [f for f in filas_eval if familia(f.grupo) == fam]
            out["por_familia"][fam]["auc_mascaras_ajustado_en_train_medido_en_val"] = (
                auc_mascaras(sub, sub_eval) if sub_eval else float("nan")
            )
    if filas_eval is not None:
        out["auc_mascaras_ajustado_en_train_medido_en_val"] = auc_mascaras(
            filas_ajuste, filas_eval
        )
        out["auc_familia_sola_ajustado_en_train_medido_en_val"] = auc_familia(
            filas_ajuste, filas_eval
        )
    return out


def _texto(titulo: str, r: dict[str, Any]) -> str:
    def _f(v):
        return "n/d" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.3f}"

    lineas = [f"== {titulo}", f"   nodos-ventana sujetos={r['nodos_ventana']} positivos={r['positivos']}"]
    lineas.append(f"   {'configuración':<32} {'nodos':>9} {'pos':>6} {'tasa':>10}")
    for c, v in r["por_config"].items():
        lineas.append(f"   {c:<32} {v['nodos']:>9} {v['positivos']:>6} {v['tasa']:>10.6f}")
    for fam, v in r["por_familia"].items():
        lineas.append(
            f"   familia {fam:<5}: {v['nodos_ventana']} nodos-ventana, {v['positivos']} positivos, "
            f"configs {', '.join(v['configs'])}"
        )
        transfer = v.get("auc_mascaras_ajustado_en_train_medido_en_val")
        lineas.append(
            f"   {'':<15} máscaras dentro de la familia: {_f(v.get('auc_mascaras_en_el_tramo'))}"
            + ("" if transfer is None else f" → val {_f(transfer)}")
        )
    lineas.append(f"   ROC-AUC de las máscaras solas, en el tramo: {_f(r['auc_mascaras_en_el_tramo'])}")
    if "auc_mascaras_ajustado_en_train_medido_en_val" in r:
        lineas.append(
            "   ROC-AUC de las máscaras solas, ajustado en train y medido en val: "
            f"{_f(r['auc_mascaras_ajustado_en_train_medido_en_val'])}"
        )
    lineas.append(
        "   ROC-AUC de la familia sola (sin máscaras), en el tramo: "
        f"{_f(r.get('auc_familia_sola_en_el_tramo'))}"
        + (
            f" → val {_f(r['auc_familia_sola_ajustado_en_train_medido_en_val'])}"
            if "auc_familia_sola_ajustado_en_train_medido_en_val" in r else ""
        )
    )
    return "\n".join(lineas)


def main() -> None:
    import json

    from services.common.clients import get_clickhouse_client

    from entrenamiento import splits

    p = argparse.ArgumentParser(description="¿Las máscaras identifican el corpus?")
    p.add_argument("--split-manifest", default=None)
    agrupacion = p.add_mutually_exclusive_group()
    agrupacion.add_argument("--agrupar-lanl", action="store_true",
                            help="las tres fuentes de cada tramo de LANL en la misma ventana")
    agrupacion.add_argument("--unidades-del-manifiesto", action="store_true",
                            help="las unidades de ventana del manifiesto, como entrenamiento.train "
                                 "(desde split-v3: también los grupos de AIT)")
    p.add_argument("--solo-viejo", action="store_true",
                   help="sólo el corpus de entrenamiento anterior a split-v1 (sin los -t2). "
                        "Requiere --split-manifest entrenamiento/splits/split-v1.json")
    p.add_argument("--json", default=None, help="guardar el informe en este archivo")
    args = p.parse_args()

    m = splits.load_manifest(args.split_manifest)
    train = m.datasets_of("train")
    if args.solo_viejo:
        # los tramos agregados después no se reconocen por el nombre: sólo vale sobre split-v1
        if m.version != "split-v1":
            p.error("--solo-viejo requiere --split-manifest entrenamiento/splits/split-v1.json "
                    f"(se cargó {m.version})")
        train = [d for d in train if not d.endswith("-t2")]
    val = m.datasets_of("val")

    def _grupos(datasets: list[str]) -> dict[str, list[str]]:
        if args.unidades_del_manifiesto:
            return grupos_del_manifiesto(m, datasets)
        return grupos_de_ventana(datasets, args.agrupar_lanl)

    ch = get_clickhouse_client()
    try:
        f_train = leer_filas(ch, _grupos(train))
        f_val = leer_filas(ch, _grupos(val))
    finally:
        ch.close()
    agrupado = (
        "unidades del manifiesto" if args.unidades_del_manifiesto
        else "LANL conjunto" if args.agrupar_lanl else "por dataset"
    )
    titulo = (
        f"{agrupado} · train "
        f"{f'anterior a split-v1 ({m.version})' if args.solo_viejo else m.version}"
    )
    r = informe(f_train, f_val)
    print(_texto(titulo, r))
    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as fh:
            json.dump({"titulo": titulo, **r}, fh, ensure_ascii=False, indent=2)


if __name__ == "__main__":
    main()
