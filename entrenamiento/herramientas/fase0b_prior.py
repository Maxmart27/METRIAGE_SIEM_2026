"""Diagnóstico sobre val: ¿la cuenta del baseline, sobre la entrada normalizada, ordena como la cruda?

ROC-AUC sobre sujetos, por unidad de val y en global, de cuatro variantes: `crudo`
(`scoring.heuristic_scores`) y, sobre la entrada normalizada que ve el modelo,
`norm_3t` (los tres términos), `norm_2t` (sin actividad) y `norm_novel` (sólo la
novedad). Es la base de `train --prior heuristico`.

Sin `--split-manifest` mide el val del manifiesto vigente. El informe
`entrenamiento/reportes/t37-fase0b-prior-val.json` es del de `split-v2`::

    python -m entrenamiento.herramientas.fase0b_prior <informe.json> \\
        --split-manifest entrenamiento/splits/split-v2.json
"""

from __future__ import annotations

import argparse
import json

VARIANTES = ("crudo", "norm_3t", "norm_2t", "norm_novel")
DESCRIPCION = (
    "Sólo val: ¿el prior del baseline, calculado sobre la entrada "
    "NORMALIZADA, ordena como el crudo?"
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("salida", help="informe JSON")
    p.add_argument("--split-manifest", default=None, help="default: el manifiesto vigente")
    args = p.parse_args(argv)

    import torch
    from models.stgcn import Z_CLAMP, normalize_features
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.common.config import settings
    from services.common.graph import is_subject
    from services.inference.loader import FEATURE_NAMES, feature_index
    from services.inference.scoring import heuristic_scores

    from entrenamiento import dataset as ds
    from entrenamiento import splits
    from entrenamiento.train import _roc_auc

    col = feature_index()
    m = splits.load_manifest(args.split_manifest)
    clickhouse, neo4j = get_clickhouse_client(), get_neo4j_driver()
    ventana = settings._duration_to_seconds(m.window)
    acc = {"GLOBAL": {v: ([], []) for v in VARIANTES}}
    try:
        for u, miembros in m.window_units(m.datasets_of("val")):
            inicio, fin = ds.data_time_range(clickhouse, miembros)
            acc[u] = {v: ([], []) for v in VARIANTES}
            for s in ds.build_samples(
                neo4j, clickhouse, inicio, fin, window_seconds=ventana, stride_seconds=ventana,
                datasets=miembros,
            ):
                x = s.features
                xn = normalize_features(x, FEATURE_NAMES, clamp=Z_CLAMP)
                nov = xn[:, :, col["novel_edges"]].mean(0)
                val = xn[:, :, col["validated_frac"]].mean(0)
                act = (xn[:, :, col["out_flows"]].mean(0) + xn[:, :, col["in_flows"]].mean(0)) / 2
                punt = {
                    "crudo": heuristic_scores(x, FEATURE_NAMES),
                    "norm_3t": 1.5 * nov + 0.5 * torch.relu(act) - 1.0 * val,
                    "norm_2t": 1.5 * nov - 1.0 * val,
                    "norm_novel": nov,
                }
                idx = [i for i, n in enumerate(s.node_ids) if is_subject(n)]
                y = [int(float(s.labels[i]) > 0.5) for i in idx]
                for v in VARIANTES:
                    pv = punt[v].detach().reshape(-1)
                    for k in (u, "GLOBAL"):
                        acc[k][v][0].extend(float(pv[i]) for i in idx)
                        acc[k][v][1].extend(y)
            print(u, {v: round(_roc_auc(*acc[u][v]), 4) for v in VARIANTES}, flush=True)
    finally:
        neo4j.close()
        clickhouse.close()
    res = {k: {v: _roc_auc(*acc[k][v]) for v in VARIANTES} for k in acc}
    print("GLOBAL", {v: round(res["GLOBAL"][v], 4) for v in VARIANTES})
    with open(args.salida, "w", encoding="utf-8") as f:
        json.dump({"descripcion": DESCRIPCION, "split": m.version, "roc_auc_sujetos": res}, f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
