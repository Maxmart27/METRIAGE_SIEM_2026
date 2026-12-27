"""Banco de prueba de una máquina: pasos de entrenamiento del STGCN sobre ventanas sintéticas.

Da dos números comparables entre máquinas, con la receta `RECETA`:

- **segundos por paso**, partidos en preparación en la CPU y modelo, que es lo único que
  acelera una placa de video;
- **el hash de los pesos** después de k pasos: si coincide entre dos máquinas, una
  reproduce bit a bit lo que entrena la otra. Los hashes de las ventanas y de los pesos
  iniciales, y la pérdida por paso, ubican dónde empieza una diferencia.

No lee las bases. `paso` reproduce el bucle de épocas de `entrenamiento.train`, que no es
una función: **si cambia ese bucle, cambia `paso`**. Uso::

    python -m entrenamiento.herramientas.bench_maquina medir --out bench.json --guardar bench.pt
    python -m entrenamiento.herramientas.bench_maquina medir --forzar-avx2   # o --device cuda
    python -m entrenamiento.herramientas.bench_maquina pesos a.pt b.pt
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

#: La receta de `stgcn-aitc-s11` (`meta.train_args`). Un test la compara contra ese
#: checkpoint.
RECETA: dict[str, Any] = {
    "hidden": 64,
    "lr": 1e-3,
    "conv": "gcn",
    "prior": "ninguno",
    "inject_lateral": 0.5,
    "inject_pillar_novelty": 0.5,
    "pillar_dropout": 0.2,
    "mono_weight": 1.0,
    "mono_margin": 0.05,
    "subsample_min": 10,
    "pos_weight": "organizacion",
    "ema_epocas": 1.0,
}

#: *Buckets* de una ventana de 5 min con `time_bucket` de 1 min.
BUCKETS = 5

#: Las clases de arista que trae una ventana de LANL. `PIDIO` y `CONSULTO` quedan
#: vacías, y `GraphConv` las saltea.
CANALES_POBLADOS: tuple[str, ...] = ("CONECTO", "AUTENTICO_EN", "EJECUTO", "BACKBONE")

#: Extremos de arista por nodo y por canal poblado: `n·GRADO_MEDIO/2` aristas por canal.
#: El operador es denso, así que el valor no cambia el costo.
GRADO_MEDIO = 1

#: Positivos por ventana: unos pocos sobre miles, como en LANL.
POSITIVOS = 5

#: Semilla de las ventanas, aparte de `--semilla`: cambiar la del modelo no cambia los
#: datos.
SEMILLA_DATOS = 20261021

#: La unidad de las ventanas sintéticas (clave de su `pos_weight` por organización).
UNIDAD = "bench"

#: Fuerza el camino AVX2 en una máquina con AVX-512. Las tres bibliotecas leen la
#: variable al iniciarse: por eso `--forzar-avx2` relanza el proceso.
AVX2: dict[str, str] = {
    "ATEN_CPU_CAPABILITY": "avx2",
    "MKL_CBWR": "AVX2",
    "ONEDNN_MAX_CPU_ISA": "AVX2",
}

MODULO = "entrenamiento.herramientas.bench_maquina"


# Datos
def ventana_sintetica(n: int, gen, buckets: int = BUCKETS):
    """Una `dataset.Sample` determinista de `n` nodos con el esquema vigente.

    Cada columna sigue su política de escalado (`loader.scaling_policy`): conteos con
    cola larga y muchos ceros, logaritmos y valores en [0, 1].
    """
    from datetime import UTC, datetime

    import torch
    from services.common.graph import rel_channel_index
    from services.inference.loader import FEATURE_NAMES, PILLAR_MASKS, scaling_policy

    from entrenamiento.dataset import Sample

    x = torch.zeros((buckets, n, len(FEATURE_NAMES)), dtype=torch.float32)
    for k, nombre in enumerate(FEATURE_NAMES):
        u = torch.rand((buckets, n), generator=gen)
        politica = scaling_policy(nombre)
        if politica == "count":
            x[:, :, k] = torch.floor(u.pow(4) * 50)
        elif politica == "log":
            x[:, :, k] = u * 12
        else:
            x[:, :, k] = u
    # una máscara es del nodo y no del bucket: es constante en la ventana
    for nombre in PILLAR_MASKS.values():
        visto = (torch.rand(n, generator=gen) < 0.7).to(torch.float32)
        x[:, :, FEATURE_NAMES.index(nombre)] = visto.expand(buckets, n)

    canal = rel_channel_index()
    origen, destino, tipo = [], [], []
    for rel in CANALES_POBLADOS:
        e = n * GRADO_MEDIO // 2
        a = torch.randint(n, (e,), generator=gen)
        b = torch.randint(n - 1, (e,), generator=gen)
        b = b + (b >= a).long()  # sin lazos
        origen.append(a)
        destino.append(b)
        tipo.append(torch.full((e,), canal[rel], dtype=torch.long))
    y = torch.zeros(n, dtype=torch.float32)
    y[torch.randperm(n, generator=gen)[:POSITIVOS]] = 1.0
    return Sample(
        features=x,
        edge_index=torch.stack([torch.cat(origen), torch.cat(destino)]),
        num_nodes=n,
        labels=y,
        node_ids=[f"host:{UNIDAD}:{i}" for i in range(n)],
        window_start=datetime(2026, 10, 21, tzinfo=UTC),
        edge_type=torch.cat(tipo),
        unidad=UNIDAD,
    )


def ventanas_sinteticas(nodos: int, cantidad: int) -> list:
    """`cantidad` ventanas de `nodos` nodos, siempre las mismas (`SEMILLA_DATOS`)."""
    import torch

    gen = torch.Generator().manual_seed(SEMILLA_DATOS)
    return [ventana_sintetica(nodos, gen) for _ in range(cantidad)]


# Hashes
def _actualizar(h, nombre: str, t) -> None:
    t = t.detach().cpu().contiguous()
    h.update(nombre.encode())
    h.update(str(t.dtype).encode())
    h.update(str(tuple(t.shape)).encode())
    h.update(t.numpy().tobytes())


def hash_pesos(state_dict) -> str:
    """SHA-256 de los tensores del `state_dict`, en orden de clave. Ve un solo bit."""
    h = hashlib.sha256()
    for k in sorted(state_dict):
        _actualizar(h, k, state_dict[k])
    return h.hexdigest()


def hash_ventanas(muestras) -> str:
    """SHA-256 de lo que entra al paso: features, aristas, canales y etiquetas."""
    h = hashlib.sha256()
    for i, s in enumerate(muestras):
        _actualizar(h, f"{i}.features", s.features)
        _actualizar(h, f"{i}.edge_index", s.edge_index)
        _actualizar(h, f"{i}.edge_type", s.edge_type)
        _actualizar(h, f"{i}.labels", s.labels)
    return h.hexdigest()


# El paso
def modelo_de_la_receta(semilla: int, device: str):
    """El STGCN de la receta, con la semilla global puesta antes de construirlo."""
    import torch
    from models.stgcn import INPUT_NORM, STGCN
    from services.common.graph import REL_CHANNELS
    from services.inference.loader import FEATURE_NAMES

    torch.manual_seed(semilla)
    return STGCN(
        in_features=len(FEATURE_NAMES),
        hidden=RECETA["hidden"],
        self_weight=True,
        input_norm=INPUT_NORM,
        relations=REL_CHANNELS,
        conv=RECETA["conv"],
        prior=None,
    ).to(device)


def columnas_con_signo() -> tuple[list[int], list[int]]:
    """Las columnas de la penalidad de monotonicidad, como las arma `train.py`."""
    from services.inference.loader import FEATURE_NAMES, PILLAR_NOVELTY, feature_index

    col = feature_index(FEATURE_NAMES)
    suben = [col["novel_edges"], *(col[c] for c in PILLAR_NOVELTY.values()), col["p1_failed_logins"]]
    return suben, [col["validated_frac"]]


def _sincronizar(device: str) -> None:
    if device.startswith("cuda"):
        import torch

        torch.cuda.synchronize()


def paso(
    model, opt, ema, s, gen, pos_weight, suben, bajan, device: str, submuestreo: bool
) -> dict[str, float]:
    """Un paso de entrenamiento sobre la muestra `s`.

    Es el cuerpo de `for s in train_s` de `train.py` con los flags de `RECETA`, en el
    mismo orden.
    """
    from models.stgcn import prepare_adjacency, prepare_input
    from torch import nn

    from entrenamiento.train import (
        inject_lateral_movement,
        inject_pillar_novelty,
        monotonicity_penalty,
        pillar_dropout,
        subsample_nodes,
    )

    t0 = time.perf_counter()
    feats, y = s.features, s.labels
    adj = s.adjacency_by_rel
    if submuestreo:
        feats, adj, y = subsample_nodes(feats, adj, y, gen, min_nodes=RECETA["subsample_min"])
    feats, adj, y = inject_lateral_movement(feats, adj, y, gen, p=RECETA["inject_lateral"])
    feats, _ = pillar_dropout(feats, gen, p=RECETA["pillar_dropout"])
    feats, adj, y = inject_pillar_novelty(feats, adj, y, gen, p=RECETA["inject_pillar_novelty"])
    x = prepare_input(feats, model)
    t1 = time.perf_counter()

    x = x.to(device)
    a_hat = prepare_adjacency(model, adj.to(device))
    y = y.to(device)
    opt.zero_grad()
    x.requires_grad_(True)
    logits = model(x, a_hat)
    loss = nn.functional.binary_cross_entropy_with_logits(logits, y, pos_weight=pos_weight)
    loss = loss + RECETA["mono_weight"] * monotonicity_penalty(
        logits, x, suben, bajan, RECETA["mono_margin"]
    )
    loss.backward()
    opt.step()
    ema.actualizar(model)
    perdida = loss.item()
    _sincronizar(device)
    t2 = time.perf_counter()
    return {"nodos": int(feats.shape[1]), "perdida": perdida, "seg_cpu": t1 - t0, "seg_modelo": t2 - t1}


def medir(
    nodos: int = 4000,
    ventanas: int = 4,
    pasos: int = 20,
    calentamiento: int = 2,
    semilla: int = 11,
    device: str = "cpu",
    hilos: int | None = None,
    submuestreo: bool = False,
    guardar: str | None = None,
) -> dict[str, Any]:
    """Corre `pasos` pasos (la ventana `i % ventanas` en el paso `i`) y arma el informe.

    Los pasos de calentamiento cuentan para el hash y no para el tiempo medio.
    `guardar` deja los pesos finales en un `.pt`, para compararlos con `pesos`.
    """
    import torch

    from entrenamiento.train import PromedioExponencial, _clave_pw, pesos_positivos

    if ventanas < 2:
        raise ValueError("--ventanas tiene que ser >= 2: la EMA de una pasada sobre 1 ventana tiene decay 0")
    if not 0 <= calentamiento < pasos:
        raise ValueError(f"--calentamiento {calentamiento} tiene que estar en [0, {pasos})")
    if device.startswith("cuda") and not torch.cuda.is_available():
        raise RuntimeError(
            f"--device {device}: este torch ({torch.__version__}) no ve una placa de video. "
            "Con una AMD hace falta el torch de ROCm (la placa aparece como `cuda`)."
        )
    if hilos is not None:
        torch.set_num_threads(hilos)

    muestras = ventanas_sinteticas(nodos, ventanas)
    model = modelo_de_la_receta(semilla, device)
    hash_ini = hash_pesos(model.state_dict())
    opt = torch.optim.Adam(model.parameters(), lr=RECETA["lr"], weight_decay=1e-5)
    ema = PromedioExponencial(model, 1.0 - 1.0 / (RECETA["ema_epocas"] * len(muestras)))
    gen = torch.Generator().manual_seed(semilla)
    pesos = pesos_positivos(muestras, RECETA["pos_weight"])
    pw = {
        k: torch.tensor([v], dtype=torch.float32, device=device) for k, v in pesos.items()
    }
    suben, bajan = columnas_con_signo()

    model.train()
    detalle = []
    for i in range(pasos):
        s = muestras[i % len(muestras)]
        detalle.append(
            paso(model, opt, ema, s, gen, pw[_clave_pw(s, RECETA["pos_weight"])],
                 suben, bajan, device, submuestreo)
        )

    medidos = detalle[calentamiento:]
    total = [d["seg_cpu"] + d["seg_modelo"] for d in medidos]
    config = {
        "nodos": nodos, "ventanas": ventanas, "pasos": pasos,
        "calentamiento": calentamiento, "semilla": semilla, "device": device,
        "submuestreo": submuestreo, "buckets": BUCKETS,
        "canales_poblados": list(CANALES_POBLADOS), "receta": RECETA,
    }
    if guardar:
        from models.registry import save_checkpoint

        save_checkpoint(model.cpu(), guardar, meta={"bench_maquina": config})
    return {
        "maquina": maquina(device),
        "config": config,
        "hash": {
            "ventanas": hash_ventanas(muestras),
            "pesos_iniciales": hash_ini,
            "pesos_finales": hash_pesos(model.state_dict()),
            "pesos_ema": hash_pesos(ema.state_dict(model)),
        },
        "tiempo": {
            "seg_por_paso_media": statistics.fmean(total),
            "seg_por_paso_mediana": statistics.median(total),
            "seg_por_paso_min": min(total),
            "seg_cpu_media": statistics.fmean(d["seg_cpu"] for d in medidos),
            "seg_modelo_media": statistics.fmean(d["seg_modelo"] for d in medidos),
            "seg_total": sum(d["seg_cpu"] + d["seg_modelo"] for d in detalle),
        },
        "pasos": detalle,
    }


# La máquina
def nombre_cpu() -> str:
    """El nombre comercial del procesador (registro de Windows o `/proc/cpuinfo`)."""
    if sys.platform == "win32":
        try:
            import winreg

            clave = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, clave) as k:
                return str(winreg.QueryValueEx(k, "ProcessorNameString")[0]).strip()
        except OSError:
            pass
    try:
        for linea in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if linea.startswith("model name"):
                return linea.split(":", 1)[1].strip()
    except OSError:
        pass
    return platform.processor() or "desconocido"


def maquina(device: str = "cpu") -> dict[str, Any]:
    """Lo que hace falta para saber qué camino de cómputo se midió."""
    import torch

    info: dict[str, Any] = {
        "cpu": nombre_cpu(),
        "sistema": platform.platform(),
        "python": platform.python_version(),
        "torch": torch.__version__,
        "capacidad_cpu": torch.backends.cpu.get_cpu_capability(),
        "hilos": torch.get_num_threads(),
        "hilos_interop": torch.get_num_interop_threads(),
        "entorno": {k: os.environ.get(k) for k in (*AVX2, "OMP_NUM_THREADS", "MKL_NUM_THREADS")},
    }
    if device.startswith("cuda") and torch.cuda.is_available():
        info["placa"] = torch.cuda.get_device_name(0)
        info["rocm"] = getattr(torch.version, "hip", None)
        info["cuda"] = torch.version.cuda
    return info


# Comparar checkpoints
def comparar_pesos(rutas: list[str]) -> dict[str, Any]:
    """El hash de los pesos de cada `.pt` y, con dos, el máx. |Δ| por tensor."""
    import torch

    estados = [torch.load(r, map_location="cpu")["state_dict"] for r in rutas]
    res: dict[str, Any] = {"hash": {r: hash_pesos(e) for r, e in zip(rutas, estados, strict=True)}}
    if len(estados) == 2:
        a, b = estados
        if sorted(a) != sorted(b):
            raise ValueError(f"los dos checkpoints no tienen los mismos tensores: {sorted(set(a) ^ set(b))}")
        por_tensor = {
            k: float((a[k].double() - b[k].double()).abs().max()) if a[k].numel() else 0.0
            for k in sorted(a)
        }
        res["max_abs_delta"] = max(por_tensor.values())
        res["max_abs_delta_por_tensor"] = por_tensor
        res["identicos"] = res["max_abs_delta"] == 0.0
    return res


# CLI
def reejecutar_con_avx2(argv: list[str]) -> int | None:
    """Vuelve a lanzar el banco con `AVX2` en el entorno; `None` si ya lo tiene.

    Las bibliotecas leen esas variables al iniciarse: ponerlas con `torch` ya cargado
    no garantiza nada.
    """
    if all(os.environ.get(k) == v for k, v in AVX2.items()):
        return None
    return subprocess.call([sys.executable, "-m", MODULO, *argv], env={**os.environ, **AVX2})


def tabla(res: dict[str, Any]) -> str:
    m, c, h, t = res["maquina"], res["config"], res["hash"], res["tiempo"]
    forzado = " · ".join(f"{k}={v}" for k, v in m["entorno"].items() if v) or "sin variables"
    return "\n".join([
        f"máquina: {m['cpu']} · torch {m['torch']} · {m['capacidad_cpu']} · "
        f"{m['hilos']} hilos · {c['device']}{' · ' + m['placa'] if 'placa' in m else ''}",
        f"entorno: {forzado}",
        f"ventanas: {c['ventanas']} × {c['nodos']} nodos ({c['buckets']} buckets, "
        f"canales {','.join(c['canales_poblados'])}) · {c['pasos']} pasos "
        f"({c['calentamiento']} de calentamiento) · semilla {c['semilla']} · "
        f"submuestreo {'sí' if c['submuestreo'] else 'no'}",
        f"seg/paso: media {t['seg_por_paso_media']:.3f} · mediana {t['seg_por_paso_mediana']:.3f} · "
        f"mín {t['seg_por_paso_min']:.3f} (CPU {t['seg_cpu_media']:.3f} + modelo "
        f"{t['seg_modelo_media']:.3f}) · total {t['seg_total']:.1f} s",
        f"hash ventanas:        {h['ventanas']}",
        f"hash pesos iniciales: {h['pesos_iniciales']}",
        f"hash pesos finales:   {h['pesos_finales']}",
        f"hash pesos EMA:       {h['pesos_ema']}",
    ])


def _escribir(res: dict[str, Any], out: str | None) -> None:
    if out:
        Path(out).write_text(
            json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8", newline="\n"
        )


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    sub = p.add_subparsers(dest="orden", required=True)

    m = sub.add_parser("medir", help="pasos de entrenamiento sobre ventanas sintéticas")
    m.add_argument("--nodos", type=int, default=4000)
    m.add_argument("--ventanas", type=int, default=4)
    m.add_argument("--pasos", type=int, default=20)
    m.add_argument("--calentamiento", type=int, default=2)
    m.add_argument("--semilla", type=int, default=11)
    m.add_argument("--device", default="cpu", help="cpu | cuda (con ROCm, la AMD es `cuda`)")
    m.add_argument("--hilos", type=int, default=None, help="torch.set_num_threads (default: el del entorno)")
    m.add_argument("--submuestreo", action="store_true", help="tamaño sorteado como en train.py")
    m.add_argument("--forzar-avx2", action="store_true", help=f"relanza con {AVX2}")
    m.add_argument("--out", default=None, help="JSON con el informe y el detalle por paso")
    m.add_argument("--guardar", default=None, help="un .pt con los pesos finales (para `pesos`)")

    w = sub.add_parser("pesos", help="hash de los pesos de uno o dos .pt y su máxima diferencia absoluta")
    w.add_argument("checkpoints", nargs="+")
    w.add_argument("--out", default=None)

    args = p.parse_args(argv)
    if args.orden == "pesos":
        if len(args.checkpoints) > 2:
            p.error("pesos compara uno o dos checkpoints")
        res = comparar_pesos(args.checkpoints)
        _escribir(res, args.out)
        for ruta, h in res["hash"].items():
            print(f"{h}  {ruta}")
        if "max_abs_delta" in res:
            print(f"máx. |diferencia| = {res['max_abs_delta']:.3e} ({'idénticos' if res['identicos'] else 'distintos'})")
        return 0

    if args.forzar_avx2:
        codigo = reejecutar_con_avx2(argv)
        if codigo is not None:
            return codigo
    try:
        res = medir(
            nodos=args.nodos, ventanas=args.ventanas, pasos=args.pasos,
            calentamiento=args.calentamiento, semilla=args.semilla, device=args.device,
            hilos=args.hilos, submuestreo=args.submuestreo, guardar=args.guardar,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    _escribir(res, args.out)
    print(tabla(res))
    return 0


if __name__ == "__main__":
    sys.exit(main())
