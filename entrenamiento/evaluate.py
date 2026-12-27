"""Evaluación de un tramo del manifiesto de partición — `python -m entrenamiento.evaluate`.

Es el único módulo que puntúa modelos sobre el tramo `test`, ya congelados, y anota cada
lectura en `entrenamiento/splits/test-usage.jsonl` (ADR-22).

Mide ROC-AUC, PR-AUC y P/R/F1 a `ALERT_THRESHOLD` por unidad de ventana, por pilar, en
total y por celda (unidad × pilar, `herramientas.celdas`). La población principal son
los **sujetos**, que son los nodos que pueden recibir una alerta; **todos** es
comparable con lo que imprime el entrenamiento.

Cada `--checkpoint` es un `.pt` o `baseline`, el detector de arranque en frío. Todos
puntúan las mismas ventanas, sin inyección sintética ni *dropout*::

    python -m entrenamiento.evaluate --partition val \\
        --checkpoint models/checkpoints/stgcn-t37s-s11.pt --checkpoint baseline
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from services.common.config import settings
from services.common.logging import get_logger

log = get_logger("entrenamiento.evaluate")

#: El evaluador que no es un checkpoint: el detector de arranque en frío.
BASELINE = "baseline"

#: Registro de cada lectura del tramo de test (una línea JSON por evaluación).
TEST_USAGE_LOG = Path(__file__).resolve().parent / "splits" / "test-usage.jsonl"

POBLACIONES: tuple[str, ...] = ("sujetos", "todos")


# Acumulación por ventana y métricas
@dataclass
class Acumulado:
    """Scores y etiquetas por ventana, que es la unidad del bootstrap."""

    scores: list[Any] = field(default_factory=list)
    labels: list[Any] = field(default_factory=list)
    #: Activos distintos de la unidad (ADR-17).
    activos: set[str] = field(default_factory=set)
    #: Activo-días de exposición (`activos × días`), sumados al juntar unidades; 0 = no medido.
    exposicion: float = 0.0

    def agregar(
        self, scores: Iterable[float], labels: Iterable[int], ids: Iterable[str] | None = None
    ) -> None:
        import numpy as np

        s = np.asarray(list(scores), dtype=np.float64)
        y = np.asarray(list(labels), dtype=np.int8)
        if s.shape != y.shape:
            raise ValueError(f"scores ({len(s)}) y etiquetas ({len(y)}) de distinto largo")
        self.scores.append(s)
        self.labels.append(y)
        if ids is not None:
            self.activos.update(ids)

    def cerrar_unidad(self, ventana_s: int) -> None:
        """Fija la exposición de una unidad: sus activos distintos por los días que
        cubren sus ventanas con actividad.
        """
        self.exposicion = len(self.activos) * self.ventanas * ventana_s / 86400

    def extender(self, otro: Acumulado) -> None:
        self.scores.extend(otro.scores)
        self.labels.extend(otro.labels)
        self.activos |= otro.activos
        self.exposicion += otro.exposicion

    @property
    def ventanas(self) -> int:
        return len(self.scores)

    def plano(self, indices: Iterable[int] | None = None) -> tuple[Any, Any]:
        import numpy as np

        idx = range(self.ventanas) if indices is None else list(indices)
        if not len(idx):
            return np.zeros(0), np.zeros(0, dtype=np.int8)
        return (
            np.concatenate([self.scores[i] for i in idx]),
            np.concatenate([self.labels[i] for i in idx]),
        )


def _auc_pr(scores, labels) -> tuple[float, float]:
    """ROC-AUC y PR-AUC (average precision); `nan` si falta una de las clases."""
    import numpy as np

    y = np.asarray(labels)
    if y.size == 0 or y.min() == y.max():
        return float("nan"), float("nan")
    from sklearn.metrics import average_precision_score, roc_auc_score

    return float(roc_auc_score(y, scores)), float(average_precision_score(y, scores))


def metricas(scores, labels, threshold: float) -> dict[str, Any]:
    """Métricas de un conjunto plano de nodos-ventana."""
    import numpy as np

    s = np.asarray(scores, dtype=np.float64)
    y = np.asarray(labels, dtype=np.int64)
    n = int(y.size)
    pos = int(y.sum())
    alerta = s >= threshold
    tp = int((alerta & (y == 1)).sum())
    fp = int((alerta & (y == 0)).sum())
    fn = pos - tp
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / pos if pos else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    roc, pr = _auc_pr(scores, labels)
    return {
        "nodos": n, "positivos": pos, "prevalencia": (pos / n) if n else float("nan"),
        "roc_auc": roc, "pr_auc": pr,
        "precision": precision, "recall": recall, "f1": f1,
        "tp": tp, "fp": fp, "fn": fn, "alertas": tp + fp,
    }


def bootstrap_ic(
    acc: Acumulado, repeticiones: int, semilla: int, nivel: float = 0.95
) -> dict[str, list[float] | None]:
    """IC por *bootstrap* de ROC-AUC y PR-AUC, remuestreando ventanas.

    Remuestrear nodos subestimaría el error. Un remuestreo sin las dos clases se
    descarta; si se descartan todos, el IC es `None`.
    """
    import numpy as np

    if repeticiones <= 0 or acc.ventanas == 0:
        return {"roc_auc": None, "pr_auc": None}
    rng = np.random.default_rng(semilla)
    rocs: list[float] = []
    prs: list[float] = []
    for _ in range(repeticiones):
        idx = rng.integers(0, acc.ventanas, size=acc.ventanas).tolist()
        roc, pr = _auc_pr(*acc.plano(idx))
        if not math.isnan(roc):
            rocs.append(roc)
            prs.append(pr)
    if not rocs:
        return {"roc_auc": None, "pr_auc": None}
    cola = (1.0 - nivel) / 2.0

    def _ic(valores: list[float]) -> list[float]:
        v = sorted(valores)
        lo = v[max(0, int(math.floor(cola * len(v))))]
        hi = v[min(len(v) - 1, int(math.ceil((1.0 - cola) * len(v))) - 1)]
        return [lo, hi]

    return {"roc_auc": _ic(rocs), "pr_auc": _ic(prs), "remuestreos_validos": len(rocs)}


# Evaluadores
def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for bloque in iter(lambda: f.read(1 << 20), b""):
            h.update(bloque)
    return h.hexdigest()


def cargar_evaluador(spec: str) -> tuple[str, Callable[[Any], Any], dict[str, Any]]:
    """`(nombre, puntuar(sample) → scores (N,), ficha)` para un `--checkpoint`.

    Un checkpoint cuyo esquema es un subconjunto del vigente se puntúa eligiendo sus
    columnas por nombre, para poder comparar modelos anteriores en el mismo tramo; la
    ficha lo declara. El servicio no proyecta: rechaza esos checkpoints (ADR-12).
    Cualquier otro esquema distinto levanta en `prepare_input`.
    """
    import torch
    from services.inference.loader import FEATURE_NAMES
    from services.inference.scoring import heuristic_scores

    if spec == BASELINE:
        def _baseline(sample):
            return heuristic_scores(sample.features, FEATURE_NAMES)

        return BASELINE, _baseline, {"tipo": "cold-start", "funcion": "scoring.heuristic_scores"}

    from models.registry import load_checkpoint
    from models.stgcn import prepare_adjacency, prepare_input

    path = Path(spec)
    if not path.is_file():
        raise SystemExit(f"no existe el checkpoint: {path}")
    model = load_checkpoint(path)
    model.eval()
    meta = (torch.load(path, map_location="cpu").get("meta") or {})
    propias = list(model.feature_names or FEATURE_NAMES)
    proyecta = propias != list(FEATURE_NAMES) and set(propias) <= set(FEATURE_NAMES)
    columnas = torch.tensor([FEATURE_NAMES.index(n) for n in propias]) if proyecta else None

    def _modelo(sample):
        with torch.no_grad():
            if proyecta:
                x = prepare_input(sample.features[..., columnas], model, propias)
            else:
                x = prepare_input(sample.features, model, FEATURE_NAMES)
            adj = sample.adjacency_by_rel if model.relations else sample.adjacency
            a_hat = prepare_adjacency(model, adj if adj is not None else sample.adjacency)
            return torch.sigmoid(model(x, a_hat))

    ficha = {
        "tipo": "checkpoint", "path": path.as_posix(), "sha256": _sha256(path),
        "version": meta.get("version"), "split": meta.get("split"),
        "proyeccion": (
            f"{len(propias)} de {len(FEATURE_NAMES)} columnas, por nombre" if proyecta else None
        ),
    }
    return path.stem, _modelo, ficha


# Evaluación
def _resumen(acc: Acumulado, threshold: float, repeticiones: int, semilla: int) -> dict:
    m = metricas(*acc.plano(), threshold)
    m["ventanas"] = acc.ventanas
    m["ic95"] = bootstrap_ic(acc, repeticiones, semilla)
    # ADR-17: nodos-ventana sobre el umbral, por día y cada 1000 activos, sin la
    # deduplicación del servicio. Al juntar unidades se divide por la exposición
    # sumada, porque son organizaciones y relojes distintos.
    if acc.exposicion > 0:
        m["activos"] = len(acc.activos)
        m["activo_dias"] = acc.exposicion
        m["alertas_dia_1000_activos"] = m["alertas"] / acc.exposicion * 1000
    return m


#: `todos` va sin IC: en LANL son millones de nodos-ventana.
_POBLACION_CON_IC = "sujetos"


def evaluar(
    manifest,
    partition: str,
    evaluadores: list[tuple[str, Callable[[Any], Any], dict[str, Any]]],
    *,
    datasets: list[str] | None = None,
    repeticiones: int = 200,
    semilla: int = 0,
    threshold: float | None = None,
    muestras_por_unidad: Callable[[list[str]], Iterable[Any]],
    crudo: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Puntúa cada ventana del tramo con cada evaluador y arma el informe.

    `muestras_por_unidad(miembros)` produce las `Sample` de una unidad de ventana; se
    inyecta para probar la cuenta sin bases. Las ventanas se consumen de a una: las
    features de un tramo entero no entran juntas en memoria.

    En `crudo` (un dict vacío) deja los nodos-ventana de cada celda: nodo, inicio de
    su ventana, etiqueta del pilar y score de cada evaluador (ver `guardar_crudo`).
    """
    from services.common.graph import is_subject

    from entrenamiento.herramientas.celdas import clave, pertenencia

    threshold = settings.alert_threshold if threshold is None else threshold
    miembros = manifest.datasets_of(partition)
    if datasets:
        if fuera := [d for d in datasets if d not in miembros]:
            raise SystemExit(
                f"{', '.join(fuera)} no pertenece(n) al tramo {partition} de {manifest.version}"
            )
        miembros = [d for d in miembros if d in datasets]

    nombres = [nombre for nombre, _, _ in evaluadores]
    unidades = manifest.window_units(miembros)
    ventana_s = settings._duration_to_seconds(manifest.window)
    # acc[unidad][evaluador][población]
    acc: dict[str, dict[str, dict[str, Acumulado]]] = {}
    # celdas[celda][evaluador]: sujetos del pilar, con la etiqueta de ese pilar
    celdas: dict[str, dict[str, Acumulado]] = {}
    donde: dict[str, tuple[str, str]] = {}
    # nodo e inicio de ventana de cada celda, en el orden en que entran sus scores
    ids_celda: dict[str, list[str]] = {}
    inicio_celda: dict[str, list[int]] = {}
    sin_pilar = 0
    for u, ds_u in unidades:
        acc[u] = {n: {p: Acumulado() for p in POBLACIONES} for n in nombres}
        ventanas = 0
        for sample in muestras_por_unidad(ds_u):
            ventanas += 1
            y = [int(v) for v in sample.labels.tolist()]
            ids = list(sample.node_ids)
            sujetos = [i for i, nid in enumerate(ids) if is_subject(nid)]
            if getattr(sample, "pillar_pos", None) is None:
                sin_pilar += 1
                por_pilar_m = {}
            else:
                por_pilar_m = pertenencia(sample)
            for p, (idx, _) in por_pilar_m.items():
                c = clave(u, p)
                donde[c] = (u, p)
                celdas.setdefault(c, {n: Acumulado() for n in nombres})
                if crudo is not None:
                    t = int(sample.window_start.timestamp())
                    ids_celda.setdefault(c, []).extend(ids[i] for i in idx)
                    inicio_celda.setdefault(c, []).extend([t] * len(idx))
            for nombre, puntuar, _ in evaluadores:
                s = [float(v) for v in puntuar(sample).tolist()]
                acc[u][nombre]["todos"].agregar(s, y, ids)
                acc[u][nombre]["sujetos"].agregar(
                    [s[i] for i in sujetos], [y[i] for i in sujetos], [ids[i] for i in sujetos]
                )
                for p, (idx, y_p) in por_pilar_m.items():
                    celdas[clave(u, p)][nombre].agregar(
                        [s[i] for i in idx], y_p, [ids[i] for i in idx]
                    )
        for por_poblacion in acc[u].values():
            for a in por_poblacion.values():
                a.cerrar_unidad(ventana_s)
        # La exposición de una celda son sus activos por los días con actividad de la
        # UNIDAD, no sólo los de las ventanas donde el pilar apareció.
        for c, (uc, _) in donde.items():
            if uc == u:
                for a in celdas[c].values():
                    a.exposicion = len(a.activos) * ventanas * ventana_s / 86400
        log.info("%s %s: %d ventanas puntuadas por %s", u, ds_u, ventanas, ", ".join(nombres))

    def _bloque(grupo: dict[str, dict[str, Acumulado]]) -> dict:
        return {
            n: {
                p: _resumen(
                    grupo[n][p], threshold,
                    repeticiones if p == _POBLACION_CON_IC else 0, semilla,
                )
                for p in POBLACIONES
            }
            for n in nombres
        }

    def _union(ds_: list[str]) -> dict[str, dict[str, Acumulado]]:
        out = {n: {p: Acumulado() for p in POBLACIONES} for n in nombres}
        for d in ds_:
            for n in nombres:
                for p in POBLACIONES:
                    out[n][p].extender(acc[d][n][p])
        return out

    # El pilar de una unidad conjunta lo declara el manifiesto y es el de sus
    # etiquetas: el grupo de LANL se reporta como identidad.
    miembros_de = dict(unidades)
    pilar_de = {u: manifest.pillar_of_unit(u, ds_u) for u, ds_u in unidades}
    por_pilar: dict[str, list[str]] = {}
    for u, _ in unidades:
        por_pilar.setdefault(pilar_de[u], []).append(u)

    # Si falta `pillar_pos` en alguna ventana no hay celdas: un informe con celdas a
    # medias se leería como completo.
    bloque_celdas = None
    if not sin_pilar:
        from entrenamiento.herramientas.celdas import es_elegible

        bloque_celdas = {}
        for c, (u, p) in donde.items():
            res = {
                n: _resumen(celdas[c][n], threshold, repeticiones, semilla) for n in nombres
            }
            una = next(iter(res.values()))
            bloque_celdas[c] = {
                "unidad": u, "pilar": p,
                "elegible": es_elegible(una["nodos"], una["positivos"]),
                "resultados": res,
            }
    else:
        log.warning("%d ventana(s) sin pillar_pos: el informe sale sin celdas", sin_pilar)

    if crudo is not None and bloque_celdas is not None:
        import numpy as np

        for c, (u, p) in donde.items():
            planos = {n: celdas[c][n].plano() for n in nombres}
            una = celdas[c][nombres[0]]
            crudo[c] = {
                "unidad": u, "pilar": p,
                "exposicion": una.exposicion, "activos": len(una.activos),
                "ids": np.asarray(ids_celda[c], dtype=str),
                "inicio": np.asarray(inicio_celda[c], dtype=np.int64),
                "y": planos[nombres[0]][1],
                "scores": {n: s.astype(np.float32) for n, (s, _) in planos.items()},
            }

    return {
        "manifiesto": manifest.trace(),
        "tramo": partition,
        "generado": datetime.now(UTC).isoformat(timespec="seconds"),
        "umbral": threshold,
        "ventana": manifest.window,
        "bootstrap": {"repeticiones": repeticiones, "semilla": semilla, "unidad": "ventana"},
        "evaluadores": {n: ficha for n, _, ficha in evaluadores},
        "unidades": {
            u: {"datasets": miembros_de[u], "pilar": pilar_de[u], "resultados": _bloque(acc[u])}
            for u, _ in unidades
        },
        "por_pilar": {
            pilar: {"unidades": us, "resultados": _bloque(_union(us))}
            for pilar, us in sorted(por_pilar.items())
        },
        "global": {"datasets": miembros, "resultados": _bloque(_union(list(acc)))},
        "celdas": bloque_celdas,
        "criterio": criterio(bloque_celdas, nombres),
    }


def criterio(bloque_celdas: dict[str, Any] | None, nombres: list[str]) -> dict[str, Any] | None:
    """Ventaja, puntaje y veto de cada evaluador contra el baseline.

    Es la misma cuenta con la que `entrenamiento.train --seleccion celdas` elige la
    época. `None` sin celdas o sin `baseline` entre los evaluadores.
    """
    from entrenamiento.herramientas.celdas import elegibles_por_pilar, puntaje

    if not bloque_celdas or BASELINE not in nombres:
        return None
    conteos = {
        c: {
            "unidad": b["unidad"], "pilar": b["pilar"], "elegible": b["elegible"],
            "nodos_ventana": b["resultados"][BASELINE]["nodos"],
            "positivos": b["resultados"][BASELINE]["positivos"],
        }
        for c, b in bloque_celdas.items()
    }
    elegibles = elegibles_por_pilar(conteos)
    auc = {
        n: {c: b["resultados"][n]["roc_auc"] for c, b in bloque_celdas.items()} for n in nombres
    }
    return {
        "elegibles": elegibles,
        "baseline_por_celda": {c: auc[BASELINE][c] for cs in elegibles.values() for c in cs},
        "evaluadores": {
            n: puntaje(auc[n], auc[BASELINE], elegibles) for n in nombres if n != BASELINE
        },
    }


def guardar_crudo(crudo: dict[str, Any], destino: Path) -> None:
    """Guarda los nodos-ventana de cada celda en un `.npz` comprimido (ver `evaluar`).

    Las claves son índices (`c<i>_ids`, `c<i>_s<j>`…) y `indice`, un JSON, dice a qué
    celda y evaluador corresponde cada una.
    """
    import numpy as np

    celdas = list(crudo)
    nombres = list(next(iter(crudo.values()))["scores"]) if crudo else []
    indice = {
        "evaluadores": nombres,
        "celdas": [
            {k: crudo[c][k] for k in ("unidad", "pilar", "exposicion", "activos")} | {"clave": c}
            for c in celdas
        ],
    }
    arreglos: dict[str, Any] = {"indice": np.asarray(json.dumps(indice, ensure_ascii=False))}
    for i, c in enumerate(celdas):
        for k in ("ids", "inicio", "y"):
            arreglos[f"c{i}_{k}"] = crudo[c][k]
        for j, n in enumerate(nombres):
            arreglos[f"c{i}_s{j}"] = crudo[c]["scores"][n]
    destino.parent.mkdir(parents=True, exist_ok=True)
    np.savez_compressed(destino, **arreglos)


def leer_crudo(origen: Path) -> dict[str, Any]:
    """La inversa de `guardar_crudo`: `{celda: {unidad, pilar, …, scores: {evaluador: …}}}`."""
    import numpy as np

    with np.load(origen) as z:
        indice = json.loads(str(z["indice"]))
        out: dict[str, Any] = {}
        for i, meta in enumerate(indice["celdas"]):
            c = meta["clave"]
            out[c] = {k: meta[k] for k in ("unidad", "pilar", "exposicion", "activos")}
            for k in ("ids", "inicio", "y"):
                out[c][k] = z[f"c{i}_{k}"]
            out[c]["scores"] = {n: z[f"c{i}_s{j}"] for j, n in enumerate(indice["evaluadores"])}
    return out


def anotar_uso_de_test(informe: dict[str, Any], destino: Path = TEST_USAGE_LOG) -> None:
    """Una línea por lectura del tramo de test: cuándo, qué manifiesto, qué modelos."""
    destino.parent.mkdir(parents=True, exist_ok=True)
    linea = {
        "cuando": informe["generado"],
        "manifiesto": f"{informe['manifiesto']['version']}@{informe['manifiesto']['sha256'][:12]}",
        "datasets": informe["global"]["datasets"],
        "evaluadores": {
            n: (f.get("sha256") or f.get("tipo")) for n, f in informe["evaluadores"].items()
        },
    }
    with destino.open("a", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(linea, ensure_ascii=False) + "\n")


def usos_de_test(origen: Path = TEST_USAGE_LOG) -> list[dict[str, Any]]:
    """Las lecturas anotadas de test (vacío si nunca se leyó)."""
    if not origen.is_file():
        return []
    with origen.open(encoding="utf-8") as f:
        return [json.loads(linea) for linea in f if linea.strip()]


def tabla(informe: dict[str, Any], poblacion: str = "sujetos") -> str:
    """Resumen legible: una fila por (alcance, evaluador)."""

    def _f(v: float | None, nd: int = 3) -> str:
        return "n/d" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.{nd}f}"

    def _ic(ic: list[float] | None) -> str:
        return "—" if not ic else f"[{ic[0]:.3f}, {ic[1]:.3f}]"

    filas = [
        f"tramo={informe['tramo']} · manifiesto={informe['manifiesto']['version']}"
        f"@{informe['manifiesto']['sha256'][:12]} · población={poblacion} · "
        f"umbral={informe['umbral']}",
        f"{'alcance':<22} {'evaluador':<18} {'vent':>5} {'nodos':>9} {'pos':>6} {'prev':>8} "
        f"{'ROC-AUC':>8} {'IC95':>17} {'PR-AUC':>7} {'IC95':>17} {'P':>6} {'R':>6} {'F1':>6} "
        f"{'al/d·1k':>9}",
    ]
    alcances = [(u, b["resultados"]) for u, b in informe["unidades"].items()]
    alcances += [(f"pilar:{p}", b["resultados"]) for p, b in informe["por_pilar"].items()]
    alcances += [("GLOBAL", informe["global"]["resultados"])]
    for alcance, resultados in alcances:
        for nombre, por_pob in resultados.items():
            m = por_pob[poblacion]
            filas.append(
                f"{alcance:<22} {nombre:<18} {m['ventanas']:>5} {m['nodos']:>9} "
                f"{m['positivos']:>6} {_f(m['prevalencia'], 5):>8} {_f(m['roc_auc']):>8} "
                f"{_ic(m['ic95']['roc_auc']):>17} {_f(m['pr_auc']):>7} "
                f"{_ic(m['ic95']['pr_auc']):>17} {_f(m['precision']):>6} "
                f"{_f(m['recall']):>6} {_f(m['f1']):>6} "
                f"{_f(m.get('alertas_dia_1000_activos'), 1):>9}"
            )
    return "\n".join(filas)


def tabla_celdas(informe: dict[str, Any]) -> str:
    """Las celdas (sujetos) y, si hay baseline, el puntaje y el veto de cada evaluador."""

    def _f(v: float | None, nd: int = 3) -> str:
        return "n/d" if v is None or (isinstance(v, float) and math.isnan(v)) else f"{v:.{nd}f}"

    if not informe.get("celdas"):
        return "celdas: n/d (alguna ventana sin pillar_pos)"
    filas = [
        f"{'celda':<28} {'eleg':>4} {'evaluador':<18} {'vent':>5} {'nodos':>9} {'pos':>6} "
        f"{'ROC-AUC':>8} {'IC95':>17} {'PR-AUC':>7} {'al/d·1k':>9}",
    ]
    for c, b in informe["celdas"].items():
        for nombre, m in b["resultados"].items():
            ic = m["ic95"]["roc_auc"]
            filas.append(
                f"{c:<28} {'sí' if b['elegible'] else 'no':>4} {nombre:<18} {m['ventanas']:>5} "
                f"{m['nodos']:>9} {m['positivos']:>6} {_f(m['roc_auc']):>8} "
                f"{'—' if not ic else f'[{ic[0]:.3f}, {ic[1]:.3f}]':>17} {_f(m['pr_auc']):>7} "
                f"{_f(m.get('alertas_dia_1000_activos'), 1):>9}"
            )
    crit = informe.get("criterio")
    if crit:
        filas.append("")
        filas.append(f"criterio por celda · elegibles: {crit['elegibles']}")
        for nombre, p in crit["evaluadores"].items():
            ventajas = " · ".join(f"{q}={v:+.4f}" for q, v in p["ventaja_por_pilar"].items())
            filas.append(
                f"{nombre:<18} puntaje={p['puntaje']:+.4f} "
                f"veto={','.join(p['pilares_con_veto']) or 'no'} | {ventajas}"
            )
    return "\n".join(filas)


def main() -> None:
    from entrenamiento import splits

    p = argparse.ArgumentParser(description="SIEM Cognitivo — evaluación de un tramo del split")
    p.add_argument("--split-manifest", default=None, help="default: entrenamiento/splits/split-v3.json")
    p.add_argument("--partition", choices=("val", "test"), required=True)
    p.add_argument(
        "--checkpoint", action="append", required=True,
        help="ruta a un .pt, o `baseline` (cold-start). Repetible: todos puntúan las mismas ventanas",
    )
    p.add_argument("--datasets", default=None, help="subconjunto del tramo, separado por comas")
    p.add_argument("--bootstrap", type=int, default=200, help="remuestreos por IC (0 = sin IC)")
    p.add_argument("--seed", type=int, default=0, help="semilla del bootstrap")
    p.add_argument("--out", default=None, help="informe JSON (default: entrenamiento/reportes/…)")
    p.add_argument(
        "--crudo", default=None,
        help="además, los nodos-ventana de cada celda con sus scores (.npz; ver guardar_crudo)",
    )
    args = p.parse_args()

    manifest = splits.load_manifest(args.split_manifest)
    datasets = splits_list(args.datasets)
    if args.partition == "test":
        try:
            splits.assert_test_not_reused(manifest, usos_de_test())
        except splits.SplitError as exc:
            raise SystemExit(str(exc)) from exc
    evaluadores = [cargar_evaluador(spec) for spec in args.checkpoint]

    from services.common.clients import get_clickhouse_client, get_neo4j_driver

    from entrenamiento import dataset as ds

    w_s = settings._duration_to_seconds(manifest.window)
    neo4j = get_neo4j_driver()
    clickhouse = get_clickhouse_client()

    def _muestras(miembros: list[str]):
        rango = ds.data_time_range(clickhouse, miembros)
        if rango is None:
            raise SystemExit(
                f"ClickHouse no tiene eventos de {', '.join(miembros)}: ¿se cargó el tramo?"
            )
        return ds.build_samples(
            neo4j, clickhouse, rango[0], rango[1],
            window_seconds=w_s, stride_seconds=w_s, datasets=miembros,
        )

    crudo: dict[str, Any] | None = {} if args.crudo else None
    try:
        informe = evaluar(
            manifest, args.partition, evaluadores,
            datasets=datasets, repeticiones=args.bootstrap,
            semilla=args.seed, muestras_por_unidad=_muestras, crudo=crudo,
        )
    finally:
        neo4j.close()
        clickhouse.close()

    out = Path(args.out) if args.out else (
        Path(__file__).resolve().parent / "reportes"
        / f"{args.partition}-{manifest.version}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(informe, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
    )
    if crudo:
        guardar_crudo(crudo, Path(args.crudo))
        log.info("nodos-ventana por celda: %s", args.crudo)
    if args.partition == "test":
        anotar_uso_de_test(informe)
        log.warning("tramo de TEST leído: queda anotado en %s", TEST_USAGE_LOG)
    print(tabla(informe, "sujetos"))
    print()
    print(tabla(informe, "todos"))
    print()
    print(tabla_celdas(informe))
    print(f"\ninforme: {out}")


def splits_list(value: str | None) -> list[str] | None:
    if not value:
        return None
    return [v.strip() for v in value.split(",") if v.strip()] or None


if __name__ == "__main__":
    main()
