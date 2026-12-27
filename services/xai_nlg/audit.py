"""Auditoría que cruza la atribución media de las alertas con el gate de signo (ADR-15).

    python -m services.xai_nlg.audit --last 50

Compara la media de Integrated Gradients sobre las últimas N alertas del checkpoint servido
con la dirección que `models/gates.py` mide en ese mismo checkpoint. Un `DESACUERDO` indica
que el modelo hace en las alertas reales algo distinto de lo que muestra el gate.

La atribución es `(x − b)·∫∇f`, así que el signo esperado depende de la baseline `b`: con
baseline 0 (novedades) es el del gate; con baseline 1 (`validated_frac`) se invierte, y la
falta de validación debe sumar riesgo. Una feature que la baseline no modifica atribuye
siempre 0 y se informa como «no medible».

Sale con código 1 si hay un desacuerdo y con 2 si no hay nada que auditar.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
from dataclasses import dataclass
from typing import Any

from services.common.logging import get_logger
from services.xai_nlg.explain import IG_BASELINE_TARGET, IG_METHOD

log = get_logger("xai.audit")

#: Features cuyo signo fija el diseño, con el incremento que se les aplica para medir la
#: dirección del gate.
_PERTURBACION: dict[str, float] = {
    "novel_edges": 4.0,
    "validated_frac": 0.5,
    "p1_failed_logins": 4.0,
    "p1_novel_auth": 4.0,
    "p2_novel_binaries": 4.0,
    "p3_novel_peers": 4.0,
    "p4_novel_objects": 4.0,
}
#: Atribución media por debajo de la cual se considera cero.
_EPS_ATRIBUCION = 1e-9

ACUERDO = "acuerdo"
DESACUERDO = "DESACUERDO"
NO_MEDIBLE = "no medible con esta baseline"
SIN_EVIDENCIA = "sin evidencia en las alertas"
GATE_INSENSIBLE = "el gate no ve sensibilidad"


def lado_de_la_baseline(feature: str) -> int | None:
    """`+1` si la baseline es el mínimo de la feature, `−1` si es el máximo y `None` si no
    la modifica."""
    if feature not in IG_BASELINE_TARGET:
        return None
    return -1 if IG_BASELINE_TARGET[feature] >= 1.0 else 1


@dataclass
class Fila:
    feature: str
    alertas: int
    media: float
    direccion_gate: float | None
    esperado: int | None
    veredicto: str


def cruzar(
    atribuciones: list[dict[str, float]],
    direcciones: dict[str, float],
    min_sensibilidad: float,
) -> list[Fila]:
    """Una fila por feature con signo de diseño: atribución media contra dirección del gate."""
    filas: list[Fila] = []
    for feature in _PERTURBACION:
        valores = [float(a[feature]) for a in atribuciones if feature in a]
        media = math.fsum(valores) / len(valores) if valores else 0.0
        lado = lado_de_la_baseline(feature)
        direccion = direcciones.get(feature)
        esperado = None
        if lado is None:
            veredicto = NO_MEDIBLE
        elif not valores or abs(media) <= _EPS_ATRIBUCION:
            veredicto = SIN_EVIDENCIA
        elif direccion is None or math.isnan(direccion) or abs(direccion) < min_sensibilidad:
            veredicto = GATE_INSENSIBLE
        else:
            esperado = lado * (1 if direccion > 0 else -1)
            veredicto = ACUERDO if (media > 0) == (esperado > 0) else DESACUERDO
        filas.append(Fila(feature, len(valores), media, direccion, esperado, veredicto))
    return filas


def medir_direcciones(model) -> dict[str, float]:
    """Δ logit por feature sobre la ventana sintética del gate (`gates.synthetic_window`)."""
    from models.gates import feature_direction, synthetic_window

    x, adj = synthetic_window()
    return {f: feature_direction(model, x, adj, f, d) for f, d in _PERTURBACION.items()}


def resumen_fidelidad(params: list[dict[str, Any]]) -> dict[str, dict[str, float | None]]:
    """Media de las fidelidades persistidas, por bloque."""
    out: dict[str, dict[str, float | None]] = {}
    for bloque in ("aristas", "features"):
        for clave in ("fidelity_plus", "fidelity_minus", "fidelity_plus_logit",
                      "fidelity_minus_logit", "sparsity"):
            vals = [
                float(p["fidelity"][bloque][clave]) for p in params
                if isinstance(p.get("fidelity"), dict)
                and isinstance(p["fidelity"].get(bloque), dict)
                and p["fidelity"][bloque].get(clave) is not None
            ]
            out.setdefault(bloque, {})[clave] = (math.fsum(vals) / len(vals)) if vals else None
        out[bloque]["alertas"] = float(sum(
            1 for p in params
            if isinstance(p.get("fidelity"), dict) and p["fidelity"].get(bloque)
        ))
    return out


async def _leer_explicaciones(version: str, last: int) -> list[tuple[dict, dict]]:
    from services.common.clients import connect_postgres

    conn = await connect_postgres()
    try:
        rows = await conn.fetch(
            """
            SELECT feature_attribution, params
            FROM explanations
            WHERE method = $1 AND model_version = $2
            ORDER BY generated_at DESC
            LIMIT $3
            """,
            IG_METHOD, version, last,
        )
    finally:
        await conn.close()

    def _obj(v):
        return v if isinstance(v, dict) else json.loads(v or "{}")

    return [(_obj(r["feature_attribution"]), _obj(r["params"])) for r in rows]


def informe(version: str, filas: list[Fila], fidelidad: dict, n: int, gates: list) -> str:
    def _f(v: float | None, nd: int = 4) -> str:
        return "n/d" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:+.{nd}f}"

    lineas = [
        f"auditoría XAI ↔ gates · checkpoint {version} · {n} alertas explicadas con IG",
        "",
        f"{'feature':<20} {'alertas':>7} {'atrib. media':>13} {'Δ logit gate':>13} "
        f"{'esperado':>9}  veredicto",
    ]
    for fila in filas:
        esperado = {1: "+", -1: "−"}.get(fila.esperado, "·")
        lineas.append(
            f"{fila.feature:<20} {fila.alertas:>7} {_f(fila.media):>13} "
            f"{_f(fila.direccion_gate):>13} {esperado:>9}  {fila.veredicto}"
        )
    lineas += ["", "gate_feature_sign sobre el mismo checkpoint:"]
    lineas += [f"  {g.render()}" for g in gates]
    lineas += ["", "fidelidad media:"]
    for bloque, vals in fidelidad.items():
        lineas.append(
            f"  {bloque:<9} alertas={int(vals.get('alertas') or 0):>3} "
            f"fid+={_f(vals['fidelity_plus'])} fid−={_f(vals['fidelity_minus'])} "
            f"fid+ logit={_f(vals['fidelity_plus_logit'], 3)} "
            f"fid− logit={_f(vals['fidelity_minus_logit'], 3)} "
            f"sparsity={_f(vals['sparsity'], 3)}"
        )
    return "\n".join(lineas)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Auditoría: atribución IG media vs gates")
    p.add_argument("--last", type=int, default=50, help="últimas N alertas explicadas")
    p.add_argument(
        "--checkpoint", default=None,
        help="ruta a un .pt (default: el que sirve la inferencia, `scoring.load_model`)",
    )
    args = p.parse_args(argv)

    from models.gates import _MIN_SENSIBILIDAD, gate_feature_sign

    if args.checkpoint:
        from models.registry import load_checkpoint

        model = load_checkpoint(args.checkpoint)
    else:
        from services.inference.scoring import load_model

        model = load_model()
    if model is None:
        print("no hay modelo servido (cold-start): no hay atribución que auditar")
        return 2
    version = getattr(model, "version", None) or "?"
    filas_db = asyncio.run(_leer_explicaciones(version, args.last))
    if not filas_db:
        print(f"no hay explicaciones con {IG_METHOD} del checkpoint {version}")
        return 2

    filas = cruzar([a for a, _ in filas_db], medir_direcciones(model), _MIN_SENSIBILIDAD)
    texto = informe(
        version, filas, resumen_fidelidad([p for _, p in filas_db]), len(filas_db),
        gate_feature_sign(model),
    )
    print(texto)
    desacuerdos = [f.feature for f in filas if f.veredicto == DESACUERDO]
    if desacuerdos:
        print(f"\nDESACUERDO en {', '.join(desacuerdos)}: el modelo hace en las alertas "
              "reales algo distinto de lo que el gate mide en la ventana sintética")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
