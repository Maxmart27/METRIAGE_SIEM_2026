"""Ablación de máscaras: mide si las de disponibilidad tapan a un atacante de la demo (ADR-23).

El criterio dispara si algún atacante queda bajo el umbral tal cual y lo cruza con las
máscaras de identidad, host y app/DB en 0 en todos los nodos. La variante
`mascaras_0_vecinos` las conserva en el atacante y aísla lo que aportan los vecinos.

Reconstruye las ventanas desde `siem.events` (`dataset = ''`) con el backbone de siembra
y toma el máximo de cada atacante. La demo inyecta cada pilar por separado: la escena de
un atacante es la primera inyección en la que estrena una relación fuera del backbone, y
se mide sin lo que entró después. Las inyecciones se separan por `ingest_time`, porque la
escena y su replay se superponen en `event_time`.

Sale con 0 si no dispara, con 1 si dispara y con 2 si no se puede medir. La demo tiene que
correrse con `--sin-reset-final`: el reset borra los eventos y el backbone::

    python -m demo.demo_defensa --escena ciclo --sin-reset-final
    python -m entrenamiento.mask_ablation --checkpoint <x>.pt
"""

from __future__ import annotations

import argparse
import json
from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from services.common.config import settings
from services.common.logging import get_logger

log = get_logger("entrenamiento.mask_ablation")

#: Las máscaras que se apagan: las de los pilares que los datasets NF-* no tienen.
MASCARAS_ABLADAS: tuple[str, ...] = ("mask_identity", "mask_host", "mask_appdb")

VARIANTES: tuple[str, ...] = ("tal_cual", "mascaras_0_todos", "mascaras_0_vecinos")

#: Paso del runner de inferencia entre pasadas.
PASO_DEL_RUNNER_S = 60

#: Dos instantes de ingesta separados por más que esto son dos inyecciones.
HUECO_ENTRE_INYECCIONES_S = 15


# Partes puras
def inyecciones(
    instantes: Sequence[datetime], hueco_s: int = HUECO_ENTRE_INYECCIONES_S
) -> list[tuple[datetime, datetime]]:
    """Agrupa instantes de ingesta en inyecciones `[(primero, último), …]`, en orden."""
    orden = sorted(instantes)
    grupos: list[tuple[datetime, datetime]] = []
    for t in orden:
        if grupos and (t - grupos[-1][1]).total_seconds() <= hueco_s:
            grupos[-1] = (grupos[-1][0], t)
        else:
            grupos.append((t, t))
    return grupos


def escena_de_cada_atacante(
    eventos: Sequence[tuple[datetime, str, str]], nodos: Sequence[str],
    backbone: Collection[tuple[str, str]],
) -> tuple[dict[str, tuple[tuple[datetime, datetime], datetime | None]], int]:
    """`({nodo: ((primero, último), corte de ingesta)}, cantidad de inyecciones)`.

    `eventos` son `(instante de ingesta, origen, destino)`. El tráfico normal también trae
    a algunos atacantes, sobre pares del backbone: por eso su escena es la primera
    inyección con un par nuevo suyo. El corte es el comienzo de la inyección siguiente.
    Un atacante sin pares nuevos no aparece.
    """
    from services.inference.loader import undirected_pair

    grupos = inyecciones([t for t, _, _ in eventos])
    escenas = {}
    for nodo in nodos:
        nuevos = [
            t for t, src, dst in eventos
            if src == nodo and undirected_pair(src, dst) not in backbone
        ]
        if not nuevos:
            continue
        i = next(i for i, g in enumerate(grupos) if g[0] <= min(nuevos) <= g[1])
        escenas[nodo] = (grupos[i], grupos[i + 1][0] if i + 1 < len(grupos) else None)
    return escenas, len(grupos)


def ventanas_de_la_escena(
    escena: tuple[datetime, datetime], ventana_s: int, paso_s: int = PASO_DEL_RUNNER_S
) -> tuple[datetime, datetime]:
    """`(inicio, fin)` para `build_samples`: las ventanas que terminan desde el minuto
    siguiente a la inyección y mientras la escena sigue adentro.
    """
    ultimo = escena[1]
    primer_fin = ultimo.replace(second=0, microsecond=0) + timedelta(minutes=1)
    inicio = primer_fin - timedelta(seconds=ventana_s)
    return inicio, inicio + timedelta(seconds=ventana_s - paso_s + 1)


def variante(features, columnas: Sequence[int], objetivo: int | None, nombre: str):
    """La entrada `(T, N, F)` de una variante. `objetivo` sólo importa para `vecinos`."""
    if nombre == "tal_cual":
        return features
    x = features.clone()
    for c in columnas:
        x[:, :, c] = 0.0
    if nombre == "mascaras_0_vecinos":
        if objetivo is None:
            raise ValueError("la variante «vecinos» necesita el índice del atacante")
        for c in columnas:
            x[:, objetivo, c] = features[:, objetivo, c]
    elif nombre != "mascaras_0_todos":
        raise ValueError(f"variante desconocida: {nombre!r}")
    return x


@dataclass
class Mejor:
    """El máximo de un atacante en una variante, y dónde se dio."""

    score: float = -1.0
    ventana: str | None = None
    rank: int | None = None
    sujetos: int | None = None

    def ver(self, score: float, ventana: str, rank: int, sujetos: int) -> None:
        if score > self.score:
            self.score, self.ventana, self.rank, self.sujetos = score, ventana, rank, sujetos


@dataclass
class Atacante:
    nodo: str
    ventanas: int = 0
    por_variante: dict[str, Mejor] = field(
        default_factory=lambda: {v: Mejor() for v in VARIANTES}
    )


def criterio(atacantes: Sequence[Atacante], umbral: float) -> tuple[bool | None, list[str]]:
    """`(dispara, motivos)` según el criterio del módulo; `None` si no es medible."""
    if not atacantes or any(a.ventanas == 0 for a in atacantes):
        faltan = [a.nodo for a in atacantes if a.ventanas == 0]
        return None, [f"sin ventanas de la escena para {', '.join(faltan) or 'ningún atacante'}"]
    motivos = []
    for a in atacantes:
        tal_cual = a.por_variante["tal_cual"].score
        sin = a.por_variante["mascaras_0_todos"].score
        if tal_cual < umbral <= sin:
            motivos.append(
                f"{a.nodo}: {tal_cual:.3f} tal cual (bajo el umbral) → {sin:.3f} con las "
                "máscaras en 0: las máscaras lo tienen abajo"
            )
    return bool(motivos), motivos


# Medición
def _ingestas_de_la_escena(
    clickhouse, nodos: Sequence[str]
) -> list[tuple[datetime, str, str]]:
    """`(instante de ingesta al segundo, origen, destino)` de los eventos de los atacantes.

    Excluye `network`: un atacante de otro pilar también aparece en el tráfico de red
    de otras escenas.
    """
    lista = ", ".join("'" + n.replace("'", "''") + "'" for n in nodos)
    sql = f"""
    SELECT DISTINCT toString(toStartOfSecond(ingest_time)) AS s, src_ip, dst_ip
    FROM siem.events
    WHERE dataset = '' AND pillar != 'network' AND src_ip IN ({lista})
    ORDER BY s
    """
    # `toString`: clickhouse-connect devuelve los DateTime sin zona y en hora local;
    # la cadena es UTC sin ambigüedad.
    return [
        (datetime.fromisoformat(r[0]).replace(tzinfo=UTC), r[1], r[2])
        for r in clickhouse.query(sql).result_rows
    ]


def _scores(model, x, a_hat):
    """Probabilidades de toda la ventana, con el contrato de entrada del checkpoint."""
    import torch
    from models.stgcn import prepare_input
    from services.inference.loader import FEATURE_NAMES

    with torch.no_grad():
        return torch.sigmoid(model(prepare_input(x, model, FEATURE_NAMES), a_hat))


def medir(model, samples, nodos: Sequence[str]) -> list[Atacante]:
    """Puntúa cada ventana en las tres variantes y guarda el máximo por atacante."""
    import torch
    from models.stgcn import prepare_adjacency
    from services.common.graph import is_subject
    from services.inference.loader import FEATURE_NAMES

    columnas = [FEATURE_NAMES.index(c) for c in MASCARAS_ABLADAS]
    atacantes = {n: Atacante(n) for n in nodos}
    model.eval()
    for sample in samples:
        presentes = [n for n in nodos if n in sample.node_ids]
        if not presentes:
            continue
        adj = sample.adjacency_by_rel if model.relations else sample.adjacency
        with torch.no_grad():
            a_hat = prepare_adjacency(model, adj if adj is not None else sample.adjacency)
        sujetos = [i for i, nid in enumerate(sample.node_ids) if is_subject(nid)]
        etiqueta = sample.window_start.isoformat(timespec="seconds")
        comunes = {
            v: _scores(model, variante(sample.features, columnas, None, v), a_hat)
            for v in ("tal_cual", "mascaras_0_todos")
        }
        for n in presentes:
            i = sample.node_ids.index(n)
            atacantes[n].ventanas += 1
            por_v = dict(comunes)
            por_v["mascaras_0_vecinos"] = _scores(
                model, variante(sample.features, columnas, i, "mascaras_0_vecinos"), a_hat
            )
            for v, s in por_v.items():
                score = float(s[i])
                rank = 1 + sum(1 for j in sujetos if float(s[j]) > score)
                atacantes[n].por_variante[v].ver(score, etiqueta, rank, len(sujetos))
    return list(atacantes.values())


def informe(atacantes: Sequence[Atacante], umbral: float, extra: dict[str, Any]) -> dict:
    dispara, motivos = criterio(atacantes, umbral)
    return {
        **extra,
        "umbral": umbral,
        "mascaras_abladas": list(MASCARAS_ABLADAS),
        "atacantes": {
            a.nodo: {
                "ventanas": a.ventanas,
                **{v: vars(m) for v, m in a.por_variante.items()},
            }
            for a in atacantes
        },
        "criterio_adr23": {
            "dispara_a": dispara,
            "motivos": motivos,
            "regla": (
                "dispara si algún atacante queda bajo el umbral tal cual y lo cruza con las "
                "máscaras de P1/P2/P4 en 0 en todos los nodos"
            ),
        },
    }


def _texto(r: dict) -> str:
    filas = [
        f"ablación de máscaras · {r.get('checkpoint')} · umbral {r['umbral']}",
        *(f"escena de {n}: [{e['escena'][0]}, {e['escena'][1]}]"
          for n, e in r.get("escenas", {}).items()),
        f"{'atacante':<26} {'vent':>4}  " + "  ".join(f"{v:>22}" for v in VARIANTES),
    ]
    for nodo, a in r["atacantes"].items():
        celdas = []
        for v in VARIANTES:
            m = a[v]
            celdas.append(
                f"{'n/d':>22}" if m["rank"] is None
                else f"{m['score']:>8.3f} #{m['rank']:>3}/{m['sujetos']:<4}{'':>4}"
            )
        filas.append(f"{nodo:<26} {a['ventanas']:>4}  " + "  ".join(celdas))
    c = r["criterio_adr23"]
    veredicto = {None: "NO MEDIBLE", True: "DISPARA", False: "no dispara"}[c["dispara_a"]]
    filas.append(f"criterio ADR-23: {veredicto}")
    filas += [f"  · {m}" for m in c["motivos"]]
    return "\n".join(filas)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Ablación de máscaras sobre la escena de pilares (ADR-23)")
    p.add_argument("--checkpoint", default=None,
                   help="ruta a un .pt (default: el que sirve la inferencia)")
    p.add_argument("--nodos", default=None,
                   help="atacantes, separados por comas (default: los de la escena de pilares)")
    p.add_argument("--json", default=None, help="guardar el informe en este archivo")
    args = p.parse_args(argv)

    if args.nodos:
        nodos = [n.strip() for n in args.nodos.split(",") if n.strip()]
    else:
        from demo.remota.demo_remota import CLIENTE_P4, HOST_P2, SOPORTE

        nodos = [SOPORTE, HOST_P2, CLIENTE_P4]

    if args.checkpoint:
        from models.registry import load_checkpoint

        model, nombre = load_checkpoint(args.checkpoint), args.checkpoint
    else:
        from services.inference.scoring import load_model

        model, nombre = load_model(), "servido"
    if model is None:
        print("no hay modelo servido (cold-start): no hay máscaras que ablar")
        return 2

    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.inference.loader import fetch_training_backbone

    from entrenamiento import dataset as ds

    w_s = settings.inference_window_seconds
    neo4j, clickhouse = get_neo4j_driver(), get_clickhouse_client()
    try:
        escenas, n_inyecciones = escena_de_cada_atacante(
            _ingestas_de_la_escena(clickhouse, nodos), nodos, fetch_training_backbone(neo4j)
        )
        if not escenas:
            print("ClickHouse no tiene la escena de pilares: correr "
                  "`python -m demo.demo_defensa --escena ciclo --sin-reset-final` primero")
            return 2
        medidos: dict[str, Atacante] = {}
        for escena, corte in dict.fromkeys(escenas.values()):
            suyos = [n for n, e in escenas.items() if e == (escena, corte)]
            inicio, fin = ventanas_de_la_escena(escena, w_s)
            samples = ds.build_samples(
                neo4j, clickhouse, inicio, fin,
                window_seconds=w_s, stride_seconds=PASO_DEL_RUNNER_S, datasets=[""],
                ingested_before=corte,
            )
            medidos |= {a.nodo: a for a in medir(model, samples, suyos)}
        # el que no tiene escena queda con 0 ventanas: «no medible»
        atacantes = [medidos.get(n) or Atacante(n) for n in nodos]
    finally:
        neo4j.close()
        clickhouse.close()

    r = informe(
        atacantes, settings.alert_threshold,
        {
            "checkpoint": nombre,
            "version": getattr(model, "version", None),
            "escenas": {
                n: {
                    "escena": [escena[0].isoformat(), escena[1].isoformat()],
                    "corte_de_ingesta": corte.isoformat() if corte else None,
                }
                for n, (escena, corte) in escenas.items()
            },
            "inyecciones": n_inyecciones,
            "generado": datetime.now(UTC).isoformat(timespec="seconds"),
        },
    )
    print(_texto(r))
    if args.json:
        with open(args.json, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(r, fh, ensure_ascii=False, indent=2)
    dispara = r["criterio_adr23"]["dispara_a"]
    return 2 if dispara is None else (1 if dispara else 0)


if __name__ == "__main__":
    raise SystemExit(main())
