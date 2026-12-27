"""Mide sobre val cuánto baja las alertas el backbone de un período de observación (ADR-29).

Simula el mecanismo con el testbed `santos` de AIT-LDS v2: el primer día de la carga
es el período y el segundo se puntúa. El backbone observado sale de los filtros del
servicio (`services.maintenance.observacion.armar_propuesta`), con un mínimo de 1 día
porque el período dura uno solo; sin directorio ni amenazas confirmadas, que santos no
tiene.

Cada ventana disjunta de 5 min se puntúa con el backbone vacío y con el observado, y
con dos motores: el STGCN y el detector de arranque en frío. No escribe en las bases y
se niega si algún dataset no es de val.

    python -m entrenamiento.herramientas.medir_observacion \\
        --checkpoint models/checkpoints/stgcn-t37s-s11.pt \\
        --out entrenamiento/reportes/medir-observacion-santos.json
"""

from __future__ import annotations

import argparse
import json
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from services.common.graph import is_subject, parse_node_key
from services.common.schemas import node_key
from services.maintenance import observacion as obs

#: Namespace de santos en las claves (`host:ait-santos:intranet_server`).
NAMESPACE = "ait-santos"
PREFIJO_DATASETS = "ait-santos-"
VENTANA = timedelta(minutes=5)
UMBRAL = 0.80


def a_la_organizacion(nodo: str, namespace: str = NAMESPACE) -> str:
    """`host:ait-santos:x` → `host::x`: la clave como la vería el servicio en vivo.

    Sólo para evaluar los filtros; el backbone se arma con las claves originales, que
    son las de las ventanas.
    """
    partes = parse_node_key(nodo)
    if partes is None or partes[1] != namespace:
        return nodo
    return node_key(partes[0], "", partes[2])


def sql_observado() -> str:
    """El SQL de la propuesta del servicio, sobre los datasets de santos."""
    vivo = "dataset = ''"
    assert vivo in obs._OBSERVADO_SQL, "cambió el SQL de la propuesta: revisar la medición"
    return obs._OBSERVADO_SQL.replace(vivo, "dataset IN {ds:Array(String)}")


def datasets_de_val(prefijo: str = PREFIJO_DATASETS) -> list[str]:
    """Los datasets de santos, sólo si son de val y ninguno de test."""
    from entrenamiento import splits

    m = splits.load_manifest()
    val, test = set(m.datasets_of("val")), set(m.datasets_of("test"))
    elegidos = sorted(d for d in val if d.startswith(prefijo))
    if not elegidos:
        raise SystemExit(f"no hay datasets {prefijo}* en val del manifiesto {m.version}")
    if fuera := [d for d in elegidos if d not in val or d in test]:
        raise SystemExit(f"se niega: {fuera} no son de val (nunca test)")
    return elegidos


def backbone_observado(
    filas: Iterable[tuple], criterios: obs.Criterios
) -> tuple[set[tuple[str, str]], obs.Propuesta]:
    """Aplica los filtros del servicio y devuelve los pares que entrarían, en claves originales."""
    originales: dict[tuple[str, str], tuple[str, str]] = {}
    observados = []
    for a, b, pilares, occ, nf, dias_ok, ab in filas:
        ma, mb = a_la_organizacion(a), a_la_organizacion(b)
        originales[obs.par(ma, mb)] = obs.par(a, b)
        observados.append(obs.ParObservado(ma, mb, tuple(pilares or ()), int(occ), int(nf),
                                           int(dias_ok), int(ab)))
    prop = obs.armar_propuesta(observados, [], criterios)
    return {originales[k] for k in prop.pares}, prop


@dataclass
class Acumulado:
    """Lo que se cuenta por (backbone, motor)."""

    sujetos_ventana: int = 0
    sobre_umbral: int = 0
    sujetos_alertados: set[str] = field(default_factory=set)
    positivos_ventana: int = 0
    positivos_detectados: int = 0
    positivos_alertados: set[str] = field(default_factory=set)
    percentiles_positivos: list[float] = field(default_factory=list)
    aristas: int = 0
    aristas_novedosas: int = 0

    def a_dict(self, positivos_unicos: int) -> dict[str, Any]:
        return {
            "sujetos_ventana": self.sujetos_ventana,
            "sobre_umbral": self.sobre_umbral,
            "pct_sobre_umbral": round(100 * self.sobre_umbral / max(1, self.sujetos_ventana), 2),
            "sujetos_distintos_alertados": len(self.sujetos_alertados),
            "positivos_ventana_detectados": f"{self.positivos_detectados} / {self.positivos_ventana}",
            "positivos_distintos_alertados": f"{len(self.positivos_alertados)} / {positivos_unicos}",
            "percentil_medio_positivos": (
                round(sum(self.percentiles_positivos) / len(self.percentiles_positivos), 3)
                if self.percentiles_positivos else None
            ),
            "pct_aristas_novedosas": round(100 * self.aristas_novedosas / max(1, self.aristas), 1),
        }


def _contar(acc: Acumulado, wg, scores, atacados: set[str]) -> None:
    from entrenamiento.herramientas._comun import percentiles

    valores = [float(s) for s in scores]
    pct = percentiles(valores) if len(valores) > 1 else [1.0] * len(valores)
    for i, nodo in enumerate(wg.node_ids):
        if not is_subject(nodo):
            continue
        acc.sujetos_ventana += 1
        sobre = valores[i] >= UMBRAL
        acc.sobre_umbral += sobre
        if sobre:
            acc.sujetos_alertados.add(nodo)
        if nodo in atacados:
            acc.positivos_ventana += 1
            acc.positivos_detectados += sobre
            acc.percentiles_positivos.append(float(pct[i]))
            if sobre:
                acc.positivos_alertados.add(nodo)
    acc.aristas += len(wg.edges)
    acc.aristas_novedosas += sum(1 for e in wg.edges if e["novel"])


def medir(checkpoint: str | None) -> dict[str, Any]:
    from services.common.clients import get_clickhouse_client
    from services.common.config import settings
    from services.inference import loader
    from services.inference.scoring import score_window

    from entrenamiento import dataset as ds

    datasets = datasets_de_val()
    ch = get_clickhouse_client()
    t0 = time.monotonic()
    try:
        inicio, fin = ds.data_time_range(ch, datasets)
        dia0 = inicio.astimezone(UTC).replace(hour=0, minute=0, second=0, microsecond=0)
        periodo = (dia0, dia0 + timedelta(days=1))
        puntuado = (periodo[1], periodo[1] + timedelta(days=1))

        # el backbone que propondría el mecanismo con el primer día
        filas = ch.query(
            sql_observado(),
            parameters={"ds": datasets, "desde": obs.instante_ch(periodo[0]),
                        "hasta": obs.instante_ch(periodo[1]), "zona": "UTC", "min_occ": 1},
        ).result_rows
        observado, prop = backbone_observado(filas, obs.Criterios(min_dias=1))

        # pares del período que tocan un evento etiquetado: lo que el período validaría
        # del atacante (consecuencia declarada en el ADR-29)
        ataque = {
            obs.par(a, b) for a, b in ch.query(
                "SELECT DISTINCT src_ip, dst_ip FROM siem.events "
                "WHERE dataset IN {ds:Array(String)} AND label = 1 "
                "AND event_time >= {desde:DateTime64(3, 'UTC')} "
                "AND event_time < {hasta:DateTime64(3, 'UTC')}",
                parameters={"ds": datasets, "desde": obs.instante_ch(periodo[0]),
                            "hasta": obs.instante_ch(periodo[1])},
            ).result_rows
        }

        motores: dict[str, Any] = {"baseline": None}
        if checkpoint:
            from models.registry import load_checkpoint

            motores = {"stgcn": load_checkpoint(checkpoint), "baseline": None}
        backbones = {"vacio": loader.BackboneIndex(()), "observado": loader.BackboneIndex(observado)}
        acc = {(b, m): Acumulado() for b in backbones for m in motores}
        positivos: set[str] = set()
        ventanas = 0

        t = puntuado[0]
        while t < puntuado[1]:
            fin_v = t + VENTANA
            actividad = loader.fetch_activity_ch(ch, t, fin_v, datasets=datasets)
            if actividad:
                nodos = sorted({e["src"] for e in actividad} | {e["dst"] for e in actividad})
                feats = loader.fetch_node_features(
                    ch, nodos, t, fin_v, settings.time_bucket_seconds, datasets=datasets
                )
                atacados = ds.fetch_attack_nodes(ch, t, fin_v, datasets)
                positivos |= atacados
                for nombre_b, bb in backbones.items():
                    wg = loader.build_window_graph(
                        bb.pairs_within(nodos), actividad, feats, t, fin_v,
                        settings.time_bucket_seconds,
                    )
                    for nombre_m, modelo in motores.items():
                        _contar(acc[(nombre_b, nombre_m)], wg, score_window(wg, modelo), atacados)
                ventanas += 1
            t = fin_v
    finally:
        ch.close()

    return {
        "herramienta": "entrenamiento.herramientas.medir_observacion",
        "fecha": datetime.now(UTC).isoformat(timespec="seconds"),
        "datasets": datasets,
        "particion": "val",
        "checkpoint": checkpoint,
        "periodo": [periodo[0].isoformat(), periodo[1].isoformat()],
        "puntuado": [puntuado[0].isoformat(), puntuado[1].isoformat()],
        "parametros": {"min_dias": 1, "min_ocurrencias": 1, "zona": "UTC",
                       "ventana_min": int(VENTANA.total_seconds() // 60), "umbral": UMBRAL},
        "propuesta": {
            "pares_que_entran": len(observado),
            "resumen": prop.resumen,
            "pares_de_ataque_en_el_periodo": len(ataque),
            "pares_de_ataque_validados": len(ataque & observado),
        },
        "ventanas_con_actividad": ventanas,
        "positivos_distintos": len(positivos),
        "resultados": {
            f"{b}/{m}": a.a_dict(len(positivos)) for (b, m), a in sorted(acc.items())
        },
        "segundos": round(time.monotonic() - t0, 1),
    }


def main() -> None:
    p = argparse.ArgumentParser(description="El período de observación medido sobre val")
    p.add_argument("--checkpoint", default="models/checkpoints/stgcn-t37s-s11.pt",
                   help="checkpoint servido; vacío = sólo el baseline")
    p.add_argument("--out", default="entrenamiento/reportes/medir-observacion-santos.json")
    args = p.parse_args()
    informe = medir(args.checkpoint or None)
    Path(args.out).write_text(json.dumps(informe, indent=2, ensure_ascii=False) + "\n",
                              encoding="utf-8")
    print(json.dumps(informe["propuesta"], indent=2, ensure_ascii=False))
    print(f"\nventanas con actividad: {informe['ventanas_con_actividad']} · "
          f"positivos distintos: {informe['positivos_distintos']}")
    print(f"{'backbone/motor':<22}{'≥0,80':>10}{'%':>8}{'positivos':>14}{'pctl pos':>10}{'novedosas':>11}")
    for clave, r in informe["resultados"].items():
        print(f"{clave:<22}{r['sobre_umbral']:>10}{r['pct_sobre_umbral']:>8}"
              f"{r['positivos_ventana_detectados']:>14}{str(r['percentil_medio_positivos']):>10}"
              f"{r['pct_aristas_novedosas']:>10}%")
    print(f"\ninforme: {args.out}")


if __name__ == "__main__":
    main()
