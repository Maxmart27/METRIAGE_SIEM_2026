"""Diagnóstico sobre val: cuántos positivos perdidos por un checkpoint recupera otro.

Usa el corte de `fase0_perdidos` sobre `lanl-val` y compara los perdidos de los dos.
Produjo `entrenamiento/reportes/t37-fase0-t37r-s9-lanl-val.json` y
`t37-fase0-t37s-s11-lanl-val.json`; el checkpoint `t32c-s9` no está en el repositorio::

    python -m entrenamiento.herramientas.fase0_repetida <informe.json> \\
        --nuevo models/checkpoints/stgcn-t37s-s11.pt \\
        --viejo models/checkpoints/stgcn-t32c-s9.pt
"""

from __future__ import annotations

import argparse
import json

import numpy as np

from entrenamiento.herramientas._comun import muestras_de_val, percentiles

#: Features cuya media cruda se informa para los positivos que pierde el nuevo.
FEATURES_DE_LOS_PERDIDOS = (
    "novel_edges", "in_flows", "degree", "validated_frac", "p1_novel_auth", "p1_auth_targets",
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("salida", help="informe JSON")
    p.add_argument("--nuevo", required=True, help="checkpoint a comparar")
    p.add_argument("--viejo", required=True, help="checkpoint de referencia")
    args = p.parse_args(argv)

    from services.common.graph import is_subject
    from services.inference.loader import FEATURE_NAMES

    from entrenamiento.evaluate import cargar_evaluador

    fs = {
        k: cargar_evaluador(ck)[1]
        for k, ck in (("viejo", args.viejo), ("nuevo", args.nuevo), ("base", "baseline"))
    }
    scores: dict[str, list[float]] = {k: [] for k in fs}
    etiquetas, feats = [], []
    for s in muestras_de_val():
        punt = {k: f(s).detach().cpu().numpy().ravel() for k, f in fs.items()}
        x = s.features.mean(dim=0).cpu().numpy()
        for i, n in enumerate(s.node_ids):
            if not is_subject(n):
                continue
            for k in fs:
                scores[k].append(float(punt[k][i]))
            etiquetas.append(int(float(s.labels[i]) > 0.5))
            feats.append(x[i])

    pct = {k: percentiles(v) for k, v in scores.items()}
    lab = np.array(etiquetas)
    x = np.stack(feats)
    pos = np.where(lab == 1)[0]

    def cortes(k: str) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        d = pct["base"][pos] - pct[k][pos]
        return pos[d > 0.10], pos[d < -0.10], pos[np.abs(d) <= 0.10]

    perd_v, gan_v, par_v = cortes("viejo")
    perd_n, gan_n, par_n = cortes("nuevo")
    siguen = np.intersect1d(perd_v, perd_n)
    col = {n: i for i, n in enumerate(FEATURE_NAMES)}

    def media(idx: np.ndarray, f: str) -> float | None:
        return round(float(x[idx, col[f]].mean()), 3) if len(idx) else None

    informe = {
        "unidad": "lanl-val", "sujetos": len(lab), "positivos": int(len(pos)),
        "checkpoints": {"viejo": args.viejo, "nuevo": args.nuevo},
        "percentil_medio_positivos": {k: round(float(pct[k][pos].mean()), 4) for k in pct},
        "viejo": {"perdidos": int(len(perd_v)), "ganados": int(len(gan_v)), "parejos": int(len(par_v))},
        "nuevo": {"perdidos": int(len(perd_n)), "ganados": int(len(gan_n)), "parejos": int(len(par_n))},
        "perdidos_del_viejo": {
            "n": int(len(perd_v)), "siguen_perdidos_con_el_nuevo": int(len(siguen)),
            "recuperados": int(len(perd_v) - len(siguen)),
            "percentil_medio": (
                {k: round(float(pct[k][perd_v].mean()), 4) for k in pct} if len(perd_v) else None
            ),
        },
        "perdidos_nuevos_que_el_viejo_no_perdia": int(len(np.setdiff1d(perd_n, perd_v))),
        "media_cruda_perdidos_del_nuevo": {f: media(perd_n, f) for f in FEATURES_DE_LOS_PERDIDOS},
    }
    print(json.dumps(informe, ensure_ascii=False, indent=1))
    with open(args.salida, "w", encoding="utf-8") as f:
        json.dump(informe, f, ensure_ascii=False, indent=2)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
