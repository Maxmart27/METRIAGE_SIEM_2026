"""Desglosa por familia de ataque y fuente los positivos de app/DB de un testbed de AIT-LDS v2.

Cruza las líneas etiquetadas de http y dns del testbed (familia y clase de evidencia,
`ait.clases_p4`) con los nodos-ventana positivos de la celda `ait-<testbed> · appdb`
que deja `entrenamiento.evaluate --crudo`. De cada uno informa su evidencia y, por
evaluador, score, si pasa el umbral de `umbral_por_pilar` y percentil entre los
negativos; después agrupa por fuente y familia.

Hace falta el mismo `--rebase-end` con que se cargó el testbed: alinea los relojes. El
umbral se calibra sobre `ait-santos`: si el crudo no trae esa unidad, `--thetas` toma el ya
calibrado en val. Un testbed de test exige `--abrir-test`. Uso::

    python -m entrenamiento.herramientas.p4_familias --testbed santos \\
        --rebase-end 2026-10-13T00:00:00+00:00 \\
        --crudo entrenamiento/reportes/val-split-v3-s5-celdas.npz --out p4.json
"""

from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from services.common.graph import is_subject

from entrenamiento.herramientas import umbral_por_pilar as up

VENTANA_S = 300


def inicio_de_ventana(ts: datetime, fase: int, ventana_s: int = VENTANA_S) -> int:
    """El inicio (epoch) de la ventana del crudo que contiene `ts`."""
    t = int(ts.timestamp())
    return t - ((t - fase) % ventana_s)


def componer(
    lineas: list[tuple[Any, str]], fase: int, ventana_s: int = VENTANA_S
) -> dict[tuple[str, int], Counter]:
    """`(sujeto, inicio de ventana) → Counter((fuente, familia, clase))`."""
    out: dict[tuple[str, int], Counter] = defaultdict(Counter)
    for h, clase in lineas:
        w = inicio_de_ventana(h.ts, fase, ventana_s)
        for nodo in (h.src, h.dst):
            if is_subject(nodo):
                out[(nodo, w)][(h.fuente, h.attack, clase)] += 1
    return dict(out)


def informe(
    celda: dict[str, Any], composicion: dict[tuple[str, int], Counter], thetas: dict[str, float]
) -> dict[str, Any]:
    """Los nodos-ventana positivos de la celda con su evidencia, y el resumen por familia."""
    import numpy as np

    y = celda["y"]
    neg = {n: s[y == 0] for n, s in celda["scores"].items()}
    nodos: list[dict[str, Any]] = []
    for i in np.flatnonzero(y == 1):
        clave = (str(celda["ids"][i]), int(celda["inicio"][i]))
        evidencia = composicion.get(clave, Counter())
        nodos.append({
            "nodo": clave[0], "inicio": clave[1],
            "evidencia": [
                {"fuente": f, "familia": fam, "clase": c, "lineas": k}
                for (f, fam, c), k in sorted(evidencia.items())
            ],
            "evaluadores": {
                n: {
                    # float(): ver el comentario de `umbral_por_pilar.calcular`
                    "score": float(s[i]), "sobre_theta": float(s[i]) >= thetas[n],
                    "percentil": up.percentil(float(s[i]), neg[n]),
                }
                for n, s in celda["scores"].items()
            },
        })
    # por (fuente, familia): líneas por clase, nodos-ventana y detectados por evaluador
    resumen: dict[str, dict[str, Any]] = {}
    for nv in nodos:
        for f, fam in {(e["fuente"], e["familia"]) for e in nv["evidencia"]}:
            r = resumen.setdefault(f"{f} · {fam}", {
                "fuente": f, "familia": fam, "lineas": Counter(), "nodos_ventana": 0,
                "detectados": Counter(), "percentiles": defaultdict(list),
            })
            r["nodos_ventana"] += 1
            for e in nv["evidencia"]:
                if (e["fuente"], e["familia"]) == (f, fam):
                    r["lineas"][e["clase"]] += e["lineas"]
            for n, d in nv["evaluadores"].items():
                r["detectados"][n] += int(d["sobre_theta"])
                r["percentiles"][n].append(d["percentil"])
    for r in resumen.values():
        r["lineas"] = dict(r["lineas"])
        r["detectados"] = dict(r["detectados"])
        r["percentil_mediano"] = {n: float(np.median(v)) for n, v in r.pop("percentiles").items()}
    sin_evidencia = sum(1 for nv in nodos if not nv["evidencia"])
    return {"nodos_ventana": nodos, "por_familia": resumen, "sin_evidencia_p4": sin_evidencia}


def tabla(res: dict[str, Any]) -> str:
    filas = [f"θ_appdb: {', '.join(f'{n}={t:.6f}' if t <= 1.0 else f'{n}=inalcanzable' for n, t in res['theta'].items())}"]
    filas.append(f"nodos-ventana positivos sin línea de P4 que los explique: {res['sin_evidencia_p4']}")
    nombres = list(res["theta"])
    for k, r in sorted(res["por_familia"].items()):
        filas.append(
            f"{k:<40} nv={r['nodos_ventana']:>3} líneas={r['lineas']}  "
            + " · ".join(
                f"{n}: {r['detectados'].get(n, 0)}/{r['nodos_ventana']} p50={r['percentil_mediano'][n]:.1f}"
                for n in nombres
            )
        )
    return "\n".join(filas)


def main(argv: list[str] | None = None) -> int:
    from entrenamiento.datos.loaders import ait
    from entrenamiento.evaluate import leer_crudo

    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("--testbed", required=True)
    p.add_argument("--rebase-end", required=True, help="el de la carga del testbed")
    p.add_argument("--crudo", required=True, help="el .npz de entrenamiento.evaluate --crudo")
    p.add_argument("--thetas", default=None,
                   help="JSON de umbral_por_pilar sobre val, si el crudo no trae ait-santos")
    p.add_argument("--abrir-test", action="store_true")
    p.add_argument("--out", default=None)
    args = p.parse_args(argv)

    crudo = leer_crudo(Path(args.crudo))
    clave = f"ait-{args.testbed} · appdb"
    if clave not in crudo:
        raise SystemExit(f"el crudo no trae la celda {clave!r}")
    celda = crudo[clave]
    umbrales = up.calcular(
        crudo, previo=up.leer_thetas(Path(args.thetas)) if args.thetas else None
    )
    up.exigir_thetas(umbrales, {"appdb"})
    thetas = {n: e["theta"]["appdb"]["theta"] for n, e in umbrales["evaluadores"].items()}

    testbed = ait.Testbed(args.testbed, permitir_reservado=args.abrir_test)
    fin = datetime.fromisoformat(args.rebase_end)
    fin = fin.replace(tzinfo=UTC) if fin.tzinfo is None else fin.astimezone(UTC)
    desplazamiento = fin - testbed.periodo.fin
    huellas, _ = ait.huellas_de(testbed, ["http", "dns"], desplazamiento)
    inicio, _ = testbed.periodo.tramo("periodo")
    lineas = ait.clases_p4(huellas, inicio + desplazamiento, testbed.periodo.corte + desplazamiento)
    fase = int(celda["inicio"][0]) % VENTANA_S
    res = informe(celda, componer(lineas, fase), thetas) | {"theta": thetas, "celda": clave}
    if args.out:
        Path(args.out).write_text(
            json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
        )
    print(tabla(res))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
