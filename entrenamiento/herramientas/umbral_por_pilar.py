"""Calibra el umbral de cada pilar a una meta de falsas alertas por día cada 1000 activos (ADR-17).

Lee los nodos-ventana que deja `entrenamiento.evaluate --crudo` y, para cada evaluador:

- calcula θ_p, el menor umbral con el que las falsas alertas del pilar no pasan de la
  meta, en una celda por pilar (`CALIBRACION`), y lo aplica a todas las celdas del
  pilar: recall y falsas alertas de cada una;
- en las celdas con menos de `MIN_POSITIVOS` positivos, que no tienen ROC propia,
  informa cada positivo: score, si pasa θ_p y percentil entre los negativos.

Las celdas de calibración son de val: con el crudo de otro tramo, `--thetas` aplica los
umbrales ya calibrados, sin recalibrar. Sin θ para algún pilar del crudo, corta. El
resultado se informa y no entra al criterio de adopción. Uso::

    python -m entrenamiento.evaluate --partition val --checkpoint baseline … \\
        --crudo entrenamiento/reportes/val-split-v3-s5-celdas.npz
    python -m entrenamiento.herramientas.umbral_por_pilar \\
        --crudo entrenamiento/reportes/val-split-v3-s5-celdas.npz --out umbral.json
    python -m entrenamiento.herramientas.umbral_por_pilar \\
        --crudo <crudo de test>.npz --thetas umbral.json --out umbral-test.json
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

from entrenamiento.herramientas.celdas import MIN_POSITIVOS

#: Meta: falsas alertas por día cada 1000 activos, por pilar.
META = 25.0

#: La unidad de val en la que se calibra cada pilar.
CALIBRACION: dict[str, str] = {
    "identity": "lanl-val",
    "network": "ait-santos",
    "host": "ait-santos",
    "appdb": "ait-santos",
}


def presupuesto(exposicion: float, meta: float = META) -> int:
    """Cuántas falsas alertas entran en la meta: `meta × activo-días / 1000`, hacia abajo."""
    return int(math.floor(meta * exposicion / 1000 + 1e-9))


def umbral(negativos, exposicion: float, meta: float = META) -> float:
    """El menor θ con `#{negativos >= θ} <= presupuesto`.

    Con k falsas alertas permitidas, θ queda apenas por encima del (k+1)-ésimo
    negativo más alto. Si entran todos los negativos, θ = 0.
    """
    import numpy as np

    neg = np.sort(np.asarray(negativos, dtype=np.float64))[::-1]
    k = presupuesto(exposicion, meta)
    if k >= neg.size:
        return 0.0
    return float(np.nextafter(neg[k], np.inf))


def a_umbral(scores, y, theta: float, exposicion: float) -> dict[str, Any]:
    """Recall, falsas alertas y su tasa por día cada 1000 activos, a θ."""
    import numpy as np

    s = np.asarray(scores, dtype=np.float64)
    y = np.asarray(y, dtype=np.int64)
    alerta = s >= theta
    pos = int(y.sum())
    tp = int((alerta & (y == 1)).sum())
    fp = int((alerta & (y == 0)).sum())
    return {
        "positivos": pos, "tp": tp, "fp": fp,
        "recall": tp / pos if pos else float("nan"),
        "falsas_dia_1000": fp / exposicion * 1000 if exposicion > 0 else float("nan"),
    }


def percentil(score: float, negativos) -> float:
    """Percentil del score entre los negativos (los empates cuentan la mitad)."""
    import numpy as np

    neg = np.asarray(negativos, dtype=np.float64)
    if not neg.size:
        return float("nan")
    return float(((neg < score).sum() + 0.5 * (neg == score).sum()) / neg.size * 100)


def leer_thetas(path: Path) -> dict[str, Any]:
    """Una calibración ya hecha: el JSON que deja esta misma herramienta sobre val."""
    d = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(d.get("evaluadores"), dict) or "calibracion" not in d:
        raise SystemExit(f"{path} no es un informe de umbral_por_pilar")
    return d


def exigir_thetas(res: dict[str, Any], pilares: set[str]) -> None:
    """Corta si algún evaluador no tiene θ de alguno de esos pilares."""
    faltan = {
        n: sorted(pilares - set(e["theta"])) for n, e in res["evaluadores"].items()
        if pilares - set(e["theta"])
    }
    if faltan:
        raise SystemExit(
            f"sin umbral calibrado para {faltan}: las celdas de calibración son de val "
            f"({CALIBRACION}). Con el crudo de otro tramo, pasá --thetas con el JSON de "
            "umbral_por_pilar sobre val, medido con los mismos evaluadores."
        )


def calcular(
    crudo: dict[str, Any], meta: float = META, previo: dict[str, Any] | None = None
) -> dict[str, Any]:
    """θ_p de cada evaluador y lo que da en cada celda del pilar.

    Con `previo` (`leer_thetas`), θ y la meta salen de ahí y no se calibra nada.
    """
    import numpy as np

    nombres = list(next(iter(crudo.values()))["scores"]) if crudo else []
    calib = {
        p: c for c, d in crudo.items() for p, u in CALIBRACION.items()
        if d["pilar"] == p and d["unidad"] == u
    }
    if previo is not None:
        meta, calib = previo["meta"], previo["calibracion"]
    out: dict[str, Any] = {
        "meta": meta, "calibracion": calib, "evaluadores": {},
    }
    for n in nombres:
        thetas: dict[str, Any] = {}
        if previo is not None:
            thetas = previo["evaluadores"].get(n, {}).get("theta", {})
        for p, c in calib.items() if previo is None else ():
            d = crudo[c]
            neg = d["scores"][n][d["y"] == 0]
            theta = umbral(neg, d["exposicion"], meta)
            thetas[p] = {
                "theta": theta,
                # más negativos en 1,0 que el presupuesto: ningún umbral en [0, 1] cumple
                "alcanzable": theta <= 1.0,
                "negativos_en_1": int((neg >= 1.0).sum()),
                "presupuesto": presupuesto(d["exposicion"], meta),
                "celda": c,
            }
        celdas: dict[str, Any] = {}
        for c, d in crudo.items():
            t = thetas.get(d["pilar"])
            if t is None:
                continue
            s, y = d["scores"][n], d["y"]
            fila = a_umbral(s, y, t["theta"], d["exposicion"]) | {"theta": t["theta"]}
            if 0 < int(y.sum()) < MIN_POSITIVOS:
                neg = s[y == 0]
                # float(): contra un float32, NumPy baja θ a float32 y un θ
                # inalcanzable (apenas > 1) vuelve a ser 1,0
                fila["deteccion"] = [
                    {
                        "nodo": str(d["ids"][i]), "inicio": int(d["inicio"][i]),
                        "score": float(s[i]), "sobre_theta": float(s[i]) >= t["theta"],
                        "percentil": percentil(float(s[i]), neg),
                    }
                    for i in np.flatnonzero(y == 1)
                ]
            celdas[c] = fila
        out["evaluadores"][n] = {"theta": thetas, "celdas": celdas}
    return out


def tabla(res: dict[str, Any]) -> str:
    def _f(v: float, nd: int = 3) -> str:
        return "n/d" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.{nd}f}"

    filas = [f"meta = {res['meta']:g} falsas alertas/día/1000 · calibración: {res['calibracion']}"]
    for n, e in res["evaluadores"].items():
        filas.append("")
        filas.append(n + "  " + " · ".join(
            (f"θ_{p}={t['theta']:.6f}" if t["alcanzable"] else f"θ_{p}=inalcanzable")
            + f" (k={t['presupuesto']}, neg en 1,0={t['negativos_en_1']})"
            for p, t in e["theta"].items()
        ))
        for c, f in e["celdas"].items():
            filas.append(
                f"  {c:<28} pos={f['positivos']:>4} tp={f['tp']:>4} fp={f['fp']:>5} "
                f"recall={_f(f['recall'])} falsas/d·1k={_f(f['falsas_dia_1000'], 1)}"
            )
            for x in f.get("deteccion", []):
                filas.append(
                    f"      {x['nodo']:<40} score={x['score']:.4f} "
                    f"{'SOBRE' if x['sobre_theta'] else 'bajo '} θ  percentil={x['percentil']:.1f}"
                )
    return "\n".join(filas)


def main(argv: list[str] | None = None) -> int:
    from entrenamiento.evaluate import leer_crudo

    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--crudo", required=True, help="el .npz de entrenamiento.evaluate --crudo")
    origen = p.add_mutually_exclusive_group()
    origen.add_argument("--meta", type=float, default=META,
                        help="falsas alertas por día cada 1000 activos")
    origen.add_argument("--thetas", default=None,
                        help="JSON de esta herramienta sobre val: aplica esos umbrales sin recalibrar")
    p.add_argument("--out", default=None, help="JSON (si no, sólo la tabla)")
    args = p.parse_args(argv)
    crudo = leer_crudo(Path(args.crudo))
    res = calcular(crudo, args.meta, leer_thetas(Path(args.thetas)) if args.thetas else None)
    exigir_thetas(res, {d["pilar"] for d in crudo.values()})
    if args.out:
        Path(args.out).write_text(
            json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
        )
    print(tabla(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
