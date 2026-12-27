"""Diagnóstico sobre val: qué positivos de `lanl-val` pierde un checkpoint contra el baseline.

«Perdido» es un positivo cuyo percentil entre los sujetos cae más de 0,10 respecto del
baseline de arranque en frío; «ganado», al revés. Informa las features que más separan
a los perdidos de los ganados (en desvíos de los negativos) y sus medias crudas::

    python -m entrenamiento.herramientas.fase0_perdidos <informe.json> \\
        --checkpoint models/checkpoints/stgcn-t37s-s11.pt
"""

from __future__ import annotations

import argparse
import json

import numpy as np

from entrenamiento.herramientas._comun import muestras_de_val, percentiles


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("salida", help="informe JSON")
    p.add_argument("--checkpoint", required=True, help="checkpoint a diagnosticar")
    args = p.parse_args(argv)

    from services.common.graph import is_subject
    from services.inference.loader import FEATURE_NAMES

    from entrenamiento.evaluate import cargar_evaluador

    _, f_mod, _ = cargar_evaluador(args.checkpoint)
    _, f_base, _ = cargar_evaluador("baseline")
    filas = []  # (score del modelo, score del baseline, etiqueta, media de features)
    for s in muestras_de_val():
        pm = f_mod(s).detach().cpu().numpy().ravel()
        pb = f_base(s).detach().cpu().numpy().ravel()
        x = s.features.mean(dim=0).cpu().numpy()  # (N, F): media sobre buckets, cruda
        for i, n in enumerate(s.node_ids):
            if is_subject(n):
                filas.append((float(pm[i]), float(pb[i]), int(float(s.labels[i]) > 0.5), x[i]))

    pm = percentiles([f[0] for f in filas])
    pb = percentiles([f[1] for f in filas])
    lab = np.array([f[2] for f in filas])
    x = np.stack([f[3] for f in filas])
    pos = np.where(lab == 1)[0]
    neg = np.where(lab == 0)[0]
    d = pb[pos] - pm[pos]
    perdidos, ganados, parejos = pos[d > 0.10], pos[d < -0.10], pos[np.abs(d) <= 0.10]
    sd = x[neg].std(axis=0) + 1e-9

    def perfil(idx: np.ndarray) -> np.ndarray:
        return x[idx].mean(axis=0)

    if len(perdidos) and len(ganados):
        dif = (perfil(perdidos) - perfil(ganados)) / sd
    else:
        dif = np.zeros(len(FEATURE_NAMES))
    top = sorted(range(len(FEATURE_NAMES)), key=lambda k: -abs(dif[k]))[:12]
    informe = {
        "checkpoint": args.checkpoint, "unidad": "lanl-val", "sujetos": len(filas),
        "positivos": int(len(pos)),
        "percentil_medio_positivos": {"modelo": float(pm[pos].mean()), "baseline": float(pb[pos].mean())},
        "perdidos_vs_baseline": int(len(perdidos)), "ganados_vs_baseline": int(len(ganados)),
        "parejos": int(len(parejos)),
        "percentil_medio_perdidos": {
            "modelo": float(pm[perdidos].mean()) if len(perdidos) else None,
            "baseline": float(pb[perdidos].mean()) if len(perdidos) else None,
        },
        "features_que_separan_perdidos_de_ganados(z_sobre_negativos)": {
            FEATURE_NAMES[k]: round(float(dif[k]), 3) for k in top
        },
        "media_cruda": {
            g: {FEATURE_NAMES[k]: round(float(perfil(idx)[k]), 4) for k in top}
            for g, idx in (("perdidos", perdidos), ("ganados", ganados), ("negativos", neg[:200000]))
        },
    }
    print(json.dumps(informe, ensure_ascii=False, indent=1))
    with open(args.salida, "w", encoding="utf-8") as f:
        json.dump(informe, f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
