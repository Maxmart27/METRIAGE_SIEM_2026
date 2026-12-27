"""Genera `split-v2.json` desde `split-v1.json` y los conteos medidos de test-2.

Conserva train y val, pasa el test de `split-v1` a `retirados` y declara test-2, con su
grupo de ventana conjunta `lanl-test2`::

    python -m entrenamiento.herramientas.medir_tramos \\
        cse-cic-test2,ton-iot-test2,lanl-auth-test2,lanl-proc-test2,lanl-flows-test2 > medido.json
    python -m entrenamiento.herramientas.manifest_v2 medido.json

No sobrescribe un manifiesto existente salvo con `--sobrescribir`: su sha256 está
grabado en los checkpoints, en `model_registry` y en `test-usage.jsonl`. Por lo mismo,
los textos de abajo no se actualizan, ni siquiera las rutas viejas.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path

SPLITS = Path(__file__).resolve().parents[1] / "splits"
NUEVOS = ["cse-cic-test2", "ton-iot-test2", "lanl-auth-test2", "lanl-proc-test2", "lanl-flows-test2"]
ANCLA = "2026-10-03T11:00:00+00:00"


def construir(v1_crudo: bytes, medido: dict) -> dict:
    v1 = json.loads(v1_crudo)
    sha1 = hashlib.sha256(v1_crudo).hexdigest()[:12]
    v2 = copy.deepcopy(v1)
    viejos = list(v1["particiones"]["test"])
    v2["version"] = "split-v2"
    v2["fecha"] = "2026-10-03"
    v2["adr"] = "ADR-22 (split-v2: T-37)"
    v2["descripcion"] = (
        v1["descripcion"] + " split-v2 (T-37): train y val son los de split-v1, sin cambios; el test de "
        "split-v1 se leyó dos veces (t23b-s9 y t32c-s9) y su resultado motivó T-37, así que queda RETIRADO y se "
        "reemplaza por test-2, posterior a todo lo cargado, de las mismas familias y nunca leído."
    )
    v2["hash_anterior"] = f"split-v1@{sha1}"
    v2["criterio_de_corte"]["test-2"] = (
        "Fijado mirando sólo etiquetas y conteos de los crudos, antes de cargar y de evaluar ningún modelo: "
        "LANL, el bloque posterior al test de split-v1 con más eventos de red team (segundos [2.260.000, 2.560.000), "
        "54 filas de redteam.txt, 47 eventos distintos: el archivo repite filas); NF-*, la primera hora con ataques "
        "de la MISMA familia que el test de split-v1 posterior a él "
        "(CSE-CIC Infilteration 2018-03-01 12:00, ToN-IoT Backdoor 2019-04-29 01:00). CSIC no tiene filas sin usar: "
        "queda fuera (en val y en el test de split-v1 da 1,000 para todo evaluador)."
    )
    v2["particiones"]["test"] = NUEVOS
    v2["retirados"] = {}
    for d in viejos:
        ficha = {k: v for k, v in v1["datasets"][d].items() if k != "tramo"}
        ficha["motivo"] = (
            "test de split-v1: leído el 3-oct-2026 por t23b-s9 y por t32c-s9 "
            "(models/splits/test-usage.jsonl); su resultado motivó T-37"
        )
        v2["retirados"][d] = ficha
        del v2["datasets"][d]
    fichas = {
        "cse-cic-test2": (
            "network", "NF-CICIDS2018-v3.csv",
            "[2018-03-01T12:00:00, 2018-03-01T13:00:00) UTC (Infilteration)",
            "--namespace cse-cic --offset 16100000 --limit 300000 --since 2018-03-01T12:00:00 "
            f"--until 2018-03-01T13:00:00 --rebase-time --rebase-end {ANCLA}",
        ),
        "ton-iot-test2": (
            "network", "NF-ToN-IoT-v3.csv",
            "[2019-04-29T01:00:00, 2019-04-29T02:00:00) UTC (Backdoor)",
            "--namespace ton-iot --offset 25470000 --limit 30000 --since 2019-04-29T01:00:00 "
            f"--until 2019-04-29T02:00:00 --rebase-time --rebase-end {ANCLA}",
        ),
    }
    for s, pilar in (("auth", "identity"), ("proc", "host"), ("flows", "network")):
        nota_auth = " — 54 filas de redteam.txt, 47 eventos distintos (el archivo repite filas)"
        fichas[f"lanl-{s}-test2"] = (
            pilar, f"{s}.txt.gz",
            "segundos [2260000, 2560000)" + (nota_auth if s == "auth" else ""),
            f"--since-seconds 2260000 --until-seconds 2560000 --benign-sample 20 --rebase-end {ANCLA}",
        )
    for d, (pilar, fuente, corte, carga) in fichas.items():
        m = medido[d]
        ficha = {
            "tramo": "test", "pilar": pilar, "fuente": fuente, "corte_nativo": corte, "carga": carga,
            "medido": {
                "eventos": m["eventos"], "eventos_ataque": m["eventos_ataque"],
                "ventanas_5m": m["ventanas_5m_con_actividad"],
                "nodos_ventana_positivos": m["nodos_ventana_positivos"],
                "rango_cargado_utc": m["rango_cargado"],
            },
        }
        if d in ("lanl-proc-test2", "lanl-flows-test2"):
            ficha["nota"] = v1["datasets"]["lanl-proc-test"]["nota"]
        v2["datasets"][d] = ficha
    grupos = v2["ventanas_conjuntas"]["grupos"]
    del grupos["lanl-test"]
    grupos["lanl-test2"] = {
        "datasets": ["lanl-auth-test2", "lanl-proc-test2", "lanl-flows-test2"], "pilar": "identity",
        "nota": (
            "Medido tras la carga, antes de evaluar: auth y proc tienen el mismo [min, max]; flows.txt es ralo en este "
            "tramo (7.187 eventos en 300.000 s, contra 419.196 en los 100.000 s del test de split-v1, con el mismo "
            "--benign-sample 20) y su primera línea posterior al corte está en t = 3.126.927: el crudo trae un hueco. "
            "La ventana del grupo cubre la unión de los rangos (data_time_range sobre los tres), así que el pilar de red "
            "de LANL llega casi sin disponibilidad a test-2; lo enfrentan igual el modelo y el baseline."
        ),
    }
    v2["ventanas_conjuntas"]["hash_anterior"] = f"split-v1@{sha1}"
    v2["medido_el"] = (
        "2026-10-03 (ClickHouse, ventanas disjuntas de 5 min desde min(event_time), positivos = sujetos); "
        "test-2 medido tras su carga"
    )
    return v2


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("medido", help="JSON de `entrenamiento.herramientas.medir_tramos`")
    p.add_argument("--salida", default=str(SPLITS / "split-v2.json"))
    p.add_argument("--sobrescribir", action="store_true",
                   help="reescribir un manifiesto existente (cambia su sha256: ver el docstring)")
    args = p.parse_args(argv)

    salida = Path(args.salida)
    if salida.exists() and not args.sobrescribir:
        raise SystemExit(f"{salida} ya existe: su sha256 está grabado en checkpoints y en "
                         "test-usage.jsonl. Usá --salida a otro archivo o --sobrescribir.")
    medido = json.loads(Path(args.medido).read_text(encoding="utf-8"))
    v2 = construir((SPLITS / "split-v1.json").read_bytes(), medido)
    texto = json.dumps(v2, ensure_ascii=False, indent=2) + "\n"
    salida.write_bytes(texto.encode("utf-8"))
    print(f"{salida}: sha256 {hashlib.sha256(texto.encode('utf-8')).hexdigest()[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
