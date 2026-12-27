"""Genera `split-v3.json` desde `split-v2.json`, los conteos medidos y las celdas de val.

Respecto de split-v2:

- CSIC sale del corpus, por sintético, y entra AIT-LDS v2: un testbed por tramo, cada
  uno un grupo de ventana conjunta con sus seis fuentes;
- train suma cuatro sub-tramos de LANL (`-t3` … `-t6`);
- test-2 pasa a `retirados` y el test nuevo es test-3;
- el criterio de adopción y la regla de las máscaras quedan escritos en el manifiesto,
  fijados antes de entrenar.

Uso::

    python -m entrenamiento.herramientas.medir_tramos <los datasets nuevos> > medido.json
    python -m entrenamiento.herramientas.celdas --partition val \\
        --split-manifest <borrador> > celdas-val.json
    python -m entrenamiento.herramientas.manifest_v3 medido.json celdas-val.json

No sobrescribe un manifiesto existente salvo con `--sobrescribir`, y los textos de
abajo no se editan: su `sha256` viaja en los checkpoints. Lo que se mide de test-3 va en
un archivo aparte.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
from typing import Any

SPLITS = Path(__file__).resolve().parents[1] / "splits"

#: Las fuentes de AIT-LDS v2 y su pilar.
AIT_FUENTES: dict[str, str] = {
    "auth": "identity", "vpn": "identity", "audit": "host",
    "flows": "network", "http": "appdb", "dns": "appdb",
}
LANL_FUENTES: dict[str, str] = {"auth": "identity", "proc": "host", "flows": "network"}

#: Sub-tramos de LANL: nombre → (desde, hasta) en segundos nativos, --rebase-end,
#: eventos de red team distintos y hosts de origen (medidos sobre `redteam.txt.gz`).
LANL_TRAIN: dict[str, tuple[int, int, str, int, str]] = {
    "t3": (205_000, 240_000, "2026-10-13T12:00:00+00:00", 15, "C18025, C17693"),
    "t4": (455_000, 495_000, "2026-10-14T00:00:00+00:00", 21, "C17693, C19932"),
    "t5": (575_000, 640_000, "2026-10-14T20:00:00+00:00", 4, "C19932, C17693"),
    "t6": (825_000, 835_000, "2026-10-14T23:30:00+00:00", 5, "C22409, un origen que train no vio"),
}
LANL_TEST3: dict[str, tuple[int, int, str, int, str]] = {
    "test3a": (1_320_000, 1_370_000, "2026-10-15T14:00:00+00:00", 26, "C17693, C19932"),
    "test3b": (1_756_000, 1_760_000, "2026-10-15T16:00:00+00:00", 1, "C19932"),
    "test3c": (1_845_000, 1_855_000, "2026-10-15T20:00:00+00:00", 4, "C17693"),
    "test3d": (1_930_000, 1_934_000, "2026-10-15T23:00:00+00:00", 1, "C19932"),
}

#: Testbeds de AIT: tramo, período de `dataset.yaml`, baseline, tramo cargado y ancla.
AIT_TESTBEDS: dict[str, dict[str, str]] = {
    "russellmitchell": {
        "tramo": "train", "periodo": "[2022-01-21, 2022-01-25)", "baseline": "[2022-01-21, 2022-01-23)",
        "carga": "[2022-01-23, 2022-01-25)", "ancla": "2026-10-08T00:00:00+00:00",
        "primer_paso": "vpn_connect 2022-01-24 03:01:00",
    },
    "santos": {
        "tramo": "val", "periodo": "[2022-01-14, 2022-01-18)", "baseline": "[2022-01-14, 2022-01-16)",
        "carga": "[2022-01-16, 2022-01-18)", "ancla": "2026-10-13T00:00:00+00:00",
        "primer_paso": "dnsteal_stop 2022-01-17 09:48 (antes que vpn_connect, 11:15; el mismo día)",
    },
    "fox": {"tramo": "test", "ancla": "2026-10-20T00:00:00+00:00"},
}

NOTA_SIN_ETIQUETAS = (
    "Sin etiquetas propias (redteam.txt etiqueta sólo auth): entra a val/test SÓLO como negativos, para "
    "medir falsas alarmas sobre telemetría de host/red. El criterio de >= 10 positivos se aplica a los "
    "datasets con etiquetas."
)


def _ait(testbed: str) -> list[str]:
    return [f"ait-{testbed}-{f}" for f in AIT_FUENTES]


def _lanl(sub: str) -> list[str]:
    return [f"lanl-{s}-{sub}" for s in LANL_FUENTES]


def _medido(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "eventos": m["eventos"], "eventos_ataque": m["eventos_ataque"],
        "ventanas_5m": m["ventanas_5m_con_actividad"],
        "nodos_ventana_positivos": m["nodos_ventana_positivos"],
        "rango_cargado_utc": m["rango_cargado"],
    }


def _celdas_elegibles(celdas: dict[str, Any]) -> dict[str, Any]:
    """Las celdas de val, como quedan escritas en el criterio."""
    filas: dict[str, Any] = {}
    for unidad, u in celdas["celdas"].items():
        for pilar, c in u["celdas"].items():
            filas[f"{unidad} · {pilar}"] = {
                "positivos": c["positivos"], "nodos_ventana": c["nodos_ventana"],
                "activos": c["activos"], "elegible": c["elegible"],
            }
    return {
        "medido": f"entrenamiento.herramientas.celdas --partition val ({celdas['manifiesto']}, borrador)",
        "celdas": filas,
        "pilares_elegibles": celdas["elegibles"],
    }


def criterio_de_adopcion(celdas: dict[str, Any]) -> dict[str, Any]:
    return {
        "fijado": (
            "20-oct-2026 (S3), antes de entrenar ningún modelo con split-v3. Decisiones 3, 4 y 8 del 20-oct "
            "(propuesta S1, §5.1) y la del 20-oct en S3: el candidato tiene que superar también a t37s-s11. "
            "No se edita: los resultados van aparte."
        ),
        "brazos": (
            "Los de S4, tres semillas cada uno y --no-promote: el CONTROL (la receta de t37s-s11 sobre el corpus "
            "de split-v3, con la selección de época de abajo y la pérdida de la decisión 6) y el brazo 0/0 (lo "
            "mismo sin inyección sintética: --inject-lateral 0 --inject-pillar-novelty 0, decisión 7). Si S4 "
            "centra las máscaras (regla_mascaras), el centrado entra en los dos brazos."
        ),
        "evaluadores": (
            "Los checkpoints de S4, el baseline de cold-start (entrenamiento.evaluate --checkpoint baseline) y "
            "t37s-s11 (el servido), sobre las mismas ventanas del val de split-v3. test-3 no entra al criterio."
        ),
        "poblacion": "Sujetos, ventanas disjuntas de 5 min (paso = ventana), unidades de ventana del manifiesto.",
        "pilar_de_un_nodo_ventana": (
            "Un nodo-ventana pertenece al pilar p si tiene al menos un evento de p en la ventana (su máscara de "
            "p está prendida), y es positivo de p si al menos uno de esos eventos tiene label = 1. Un nodo puede "
            "estar en varios pilares. Separa los pilares dentro de una ventana conjunta de AIT; en una unidad de "
            "un solo pilar coincide con el pilar de la unidad. En el grupo de LANL, sólo identity tiene "
            "positivos (proc y flows no traen etiquetas)."
        ),
        "celda": (
            "La métrica se calcula por celda (unidad de ventana, pilar): ROC-AUC sobre los nodos-ventana sujetos "
            "de ese pilar en esa unidad. Nunca se juntan unidades distintas en una misma ROC: la global mezcla "
            "redes que nunca coexisten (T-37, training.md §8.5). Una celda es elegible con >= 10 positivos y las "
            "dos clases; un pilar es elegible si tiene al menos una celda elegible."
        ),
        "celdas_de_val": _celdas_elegibles(celdas),
        "seleccion_de_epoca": (
            "Decisión 4. Ventaja de un pilar = promedio, sobre sus celdas elegibles, de ROC-AUC(modelo) − "
            "ROC-AUC(baseline). Puntaje = promedio de las ventajas de los pilares elegibles. Veto: una época en "
            "la que algún pilar elegible tiene ventaja < 0 no es elegible. La elegibilidad que ya existe (el "
            "gate de red chica de _clave_de_seleccion) sigue primero. Se elige la época elegible de mayor "
            "puntaje; si ninguna lo es, la de mayor puntaje, y la corrida queda marcada «sin época elegible» "
            "(no puede adoptarse). El historial por época (puntaje, ventaja por pilar y por celda, veto) se "
            "guarda en el checkpoint."
        ),
        "criterio": {
            "a": "Gates bloqueantes: python -m models.gates --checkpoint … en 9/9.",
            "b": (
                "Le gana al baseline sin depender de la semilla: las tres semillas del brazo con puntaje > 0 y "
                "sin veto en su época elegida (python -m entrenamiento.evaluate --partition val)."
            ),
            "c": (
                "No pierde estructura: LOPO sin red (--train-pillars identity,host,appdb --val-pillars network) "
                "y sin identidad (--train-pillars network,host,appdb --val-pillars identity), con los argumentos "
                "de la corrida. Métrica: el promedio, sobre las celdas elegibles del pilar dejado afuera, de la "
                "ROC-AUC de val en la época elegida. No cae más de 0,02 respecto de la referencia: la mediana de "
                "las tres semillas del brazo de control en la misma configuración LOPO (el LOPO de referencia con "
                "más de una semilla que T-37 dejó pendiente)."
            ),
            "d": "La demo: STGCN_CHECKPOINT=… python -m demo.demo_defensa --escena ciclo en 86/86, exit 0.",
            "e": "Las máscaras: python -m entrenamiento.mask_ablation después de su demo; el criterio del ADR-23 no dispara.",
            "f": (
                "Supera a t37s-s11: puntaje del candidato > puntaje de t37s-s11 en el mismo val (la misma "
                "cuenta, sin veto por pilar). Si no, sigue t37s-s11."
            ),
        },
        "orden_y_eleccion": [
            "1. Un brazo es elegible si sus tres semillas cumplen (b).",
            "2. De cada brazo elegible, el candidato es la semilla MEDIANA por puntaje (decisión 8: no la mejor). "
            "Los pesos de las semillas no se promedian.",
            "3. Los candidatos se recorren por puntaje, de mayor a menor; se adopta el primero que cumple (a), (c), "
            "(d), (e) y (f). Un candidato que falla cede el lugar al del brazo siguiente, no a otra semilla de su "
            "brazo (sería elegir la mejor).",
            "4. Si los dos brazos son elegibles, decide el puntaje, sin preferencia. Si gana el control, sacar la "
            "inyección no se adopta, y se escribe así; si gana el 0/0, el modelo adoptado no usa datos sintéticos.",
            "5. Si ninguno cumple, no se promueve: sigue servido t37s-s11 y test-3 NO se lee (queda sin mirar para "
            "la ronda siguiente).",
            "6. El veredicto sale de val. test-3 se lee una sola vez después del veredicto (S6), con el adoptado, "
            "el baseline y t37s-s11; su resultado se informa y no cambia el veredicto (ADR-22, decisión 3).",
        ],
        "umbral_de_operacion": (
            "Decisión 3. Meta: 25 FALSAS alertas por día cada 1000 activos por pilar (<= 100 en total). Se cuentan "
            "los nodos-ventana negativos sobre el umbral, no todas las alertas: en AIT la exfiltración pone "
            "positivos en casi todas las ventanas, y contando los verdaderos la meta obligaría a esconder el ataque "
            "(es el «tramo benigno conocido» del ADR-17). Exposición del pilar p = activos sujetos con eventos de p "
            "× días con actividad de la unidad. Calibración en S5, después del veredicto, para el adoptado y para "
            "el baseline: θ_p = el menor umbral con el que las falsas alertas/día/1000 de p no pasan de 25; "
            "identidad sobre lanl-val, y red, host y appdb sobre ait-santos. En val la meta se cumple por "
            "construcción: se informa el recall de cada celda a θ_p, contra el baseline calibrado igual. La "
            "verificación es test-3 (S6), a θ_p y sin recalibrar. No es criterio de adopción. Los activos son "
            "los sujetos, como los cuenta entrenamiento.evaluate (incluye IPs externas). Presupuesto de falsas "
            "alertas que da la meta en val (25 × activos × días / 1000, con los activos de celdas_de_val): "
            "identidad en lanl-val ~390 (33.593 activos, 0,47 días); red en santos ~111 (2.236 activos, casi "
            "todos IPs externas, 2 días); host y appdb en santos, NINGUNA (2 y 19 activos: una sola falsa alerta "
            "ya pasa de 25)."
        ),
        "celdas_que_no_llegan": (
            "Las celdas con < 10 positivos no tienen ROC propia. Se informa la detección por testbed: cuántos de "
            "sus nodos-ventana positivos quedan sobre θ_p y el percentil del score de cada uno entre los negativos "
            "de su celda, para el adoptado, el baseline y t37s-s11. No entra al criterio."
        ),
        "p4_por_familia_y_fuente": (
            "En santos (val) y en fox (test-3), P4 se informa separado en http y dns. dns: por familia (las "
            "etiquetas de AIT sin las de fase), detección del nodo-ventana (θ_appdb y percentil) y clase de "
            "evidencia (estructural / volumétrica / sólo payload, la de ait --mode mapping). http: las familias "
            "comparten ventana y sujeto (host:vpn), así que se informa la composición de la evidencia del "
            "nodo-ventana positivo más su detección. No entra al criterio."
        ),
        "ademas": (
            "Sin ser criterio: alertas/día/1000 totales al umbral 0,80 (ADR-17, como hasta ahora) y el puntaje de "
            "cada celda para las tres semillas de cada brazo (la varianza que miden las semillas, decisión 8)."
        ),
    }


REGLA_MASCARAS = {
    "decision": "5 (20-oct-2026): decidir después del mask_leak de S3; si las máscaras todavía identifican el corpus, centrarlas (ADR-23 (a)); si no, nada.",
    "medicion": (
        "python -m entrenamiento.mask_leak --unidades-del-manifiesto, sobre los nodos-ventana sujetos del train "
        "de split-v3 armado con las unidades de ventana del manifiesto (las mismas que usa entrenamiento.train), "
        "sin modelo."
    ),
    "regla": (
        "Las máscaras identifican el corpus si se cumplen las dos: (1) la ROC-AUC de las máscaras solas en train "
        "es >= 0,70, y (2) ajustada en train y medida en val cae >= 0,10. Es la definición operativa del ADR-23 "
        "(«lo que las máscaras saben de la etiqueta no transfiere»): en split-v1 daba 0,830 → 0,611. Si se "
        "cumplen las dos, S4 centra las máscaras en los dos brazos; si no, nada."
    ),
    "fijada": "20-oct-2026, antes de correr la medición.",
}


def construir(v2_crudo: bytes, medido: dict[str, Any], celdas: dict[str, Any]) -> dict[str, Any]:
    v2 = json.loads(v2_crudo)
    sha2 = hashlib.sha256(v2_crudo).hexdigest()[:12]
    csic = ["csic", "csic-t2", "csic-val"]
    test2 = list(v2["particiones"]["test"])

    train = [d for d in v2["particiones"]["train"] if d not in csic]
    for sub in LANL_TRAIN:
        train += _lanl(sub)
    train += _ait("russellmitchell")
    val = [d for d in v2["particiones"]["val"] if d not in csic] + _ait("santos")
    test = _ait("fox") + [d for sub in LANL_TEST3 for d in _lanl(sub)]

    v3: dict[str, Any] = {
        "version": "split-v3",
        "fecha": "2026-10-20",
        "adr": "ADR-22 (protocolo) + ADR-28 (corpus: AIT-LDS v2 reemplaza a CSIC 2010)",
        "descripcion": (
            "Partición cronológica train / val / test por dataset, en tiempo nativo (baseline < train < val < "
            "test, con hueco >= 1 ventana), aislada por etiqueta de procedencia (siem.events.dataset). Train: "
            "gradiente. Val: toda decisión. Test: una sola vez, con el modelo congelado, por "
            "entrenamiento.evaluate (cada lectura queda en entrenamiento/splits/test-usage.jsonl). split-v3 "
            "(ronda AIT-LDS v2, ADR-28): CSIC sale del corpus (sintético) y entra AIT-LDS v2 en los cuatro "
            "pilares, un testbed por tramo (russellmitchell train, santos val, fox test-3); train suma los 45 "
            "eventos de red team de LANL anteriores a val que nunca se cargaron; test-2 se leyó el 4-oct-2026 y "
            "queda retirado. test-3 (ait-fox y lanl-test3) no está cargado al escribir este manifiesto: fox no "
            "se abre hasta su única lectura. El criterio de adopción y la regla de las máscaras están escritos "
            "acá, antes de entrenar."
        ),
        "ventana_eval": v2["ventana_eval"],
        "paso_eval": v2["paso_eval"],
        "criterio_de_corte": {
            "regla": (
                "La del ADR-22, sin cambios: cada tramo de val y de test con al menos 10 nodos-ventana positivos "
                "(sólo sujetos, ventanas de 5 min disjuntas) y las dos clases, contados por unidad de ventana "
                "(grupo de ventanas conjuntas). Fijado mirando sólo etiquetas, antes de entrenar o evaluar ningún "
                "modelo con este protocolo. Por pilar se cuenta además por celda "
                "(criterio_de_adopcion.pilar_de_un_nodo_ventana): una celda con menos de 10 positivos no tiene "
                "ROC propia, sólo detección por testbed."
            ),
            "train": (
                "El de split-v2 sin CSIC, más (1) los 45 eventos de red team de LANL anteriores a val que nunca se "
                "cargaron (segundos [150.000, 1.060.000) fuera de lo ya cargado), en cuatro sub-tramos con hueco "
                ">= 1 ventana entre sí y con [150.000, 170.000) y [720.000, 780.000), y (2) ait-russellmitchell, "
                "las seis fuentes."
            ),
            "val": "El de split-v2 sin csic-val, más ait-santos (las seis fuentes). NF-* y LANL, sin cambios.",
            "ait": (
                "Por testbed, mirando sólo dataset.yaml y attacks.log: baseline = [inicio de dataset.yaml, 00:00 "
                "del día anterior al primer paso de attacks.log), sólo líneas sin etiqueta, sembrado como backbone "
                "([:VALIDADO], sin eventos en ClickHouse); tramo = el resto del período. Si el baseline queda de "
                "menos de un día, el testbed se declara «no cumple» (no se deja caer). Sólo fuentes con regla de "
                "etiquetado en ese testbed, más los netflows; una fuente sin regla en un testbed no se carga ahí y "
                "se declara. Fijado antes de abrir santos y fox; en fox se aplica recién en S6."
            ),
            "test-3": (
                "ait-fox (las fuentes con regla en fox) + lanl-test3a…d: los 32 eventos de red team sin cargar "
                "entre el test de split-v1 (< 1.260.000) y test-2 (>= 2.260.000), en cuatro sub-tramos con el "
                "mismo --benign-sample 20 que test-2. lanl-test3 es un tramo FLACO: 32 eventos de dos hosts de "
                "origen; se informa aparte, con su IC, y no alcanza solo para decidir sobre P1. NF-* queda sin "
                "test en split-v3."
            ),
            "anclas": (
                "Un --rebase-end por sub-tramo de LANL y por testbed de AIT, sin pisar lo cargado: split-v2 <= "
                "2026-10-03T11:00; ait-russellmitchell [10-04, 10-08) (carga [10-06, 10-08)); ait-santos "
                "[10-09, 10-13) (carga [10-11, 10-13)); lanl-t3…t6 [10-13 02:16, 10-14 23:30); lanl-test3a…d "
                "[10-15 00:06, 10-15 23:00); ait-fox con --rebase-end 2026-10-20T00:00 (su período termina ahí). "
                "Fijadas el 20-oct-2026, antes de abrir fox."
            ),
            "no_cumple": v2["criterio_de_corte"]["no_cumple"],
            "sin_etiquetas": v2["criterio_de_corte"]["sin_etiquetas"],
        },
        "criterio_de_adopcion": criterio_de_adopcion(celdas),
        "regla_mascaras": REGLA_MASCARAS,
        "particiones": {"train": train, "val": val, "test": test},
    }

    # ventanas conjuntas
    grupos_v2 = v2["ventanas_conjuntas"]["grupos"]
    grupos: dict[str, Any] = {
        "lanl": grupos_v2["lanl"], "lanl-t2": grupos_v2["lanl-t2"],
    }
    for sub in LANL_TRAIN:
        grupos[f"lanl-{sub}"] = {"datasets": _lanl(sub), "pilar": "identity"}
    grupos["lanl-val"] = grupos_v2["lanl-val"]
    nota_ait = (
        "Una organización vista por seis sensores, con las mismas identidades y el mismo --rebase-end. Cada "
        "fuente empieza con su primer evento (auth a las 00:09, flows a las 00:00): la ventana del grupo cubre "
        "la unión de los rangos. El pilar de cada nodo-ventana sale de sus eventos "
        "(criterio_de_adopcion.pilar_de_un_nodo_ventana)."
    )
    for tb in AIT_TESTBEDS:
        grupos[f"ait-{tb}"] = {"datasets": _ait(tb), "pilar": "multipilar", "nota": nota_ait}
    for sub, (_, _, _, n, _) in LANL_TEST3.items():
        grupos[f"lanl-{sub}"] = {
            "datasets": _lanl(sub), "pilar": "identity",
            "nota": f"Tramo flaco: {n} evento(s) de red team. Sin cargar hasta S6.",
        }
    v3["ventanas_conjuntas"] = {
        "adr": v2["ventanas_conjuntas"]["adr"],
        "regla": v2["ventanas_conjuntas"]["regla"],
        "verificado": (
            "2026-10-03: las tres fuentes de cada tramo de LANL de split-v2 tienen el mismo [min, max] de "
            "event_time. 2026-10-20: lo mismo para lanl-t3…t6 (cargadas con un --rebase-end por sub-tramo), y "
            "las seis fuentes de cada testbed de AIT comparten --rebase-end (S2)."
        ),
        "grupos": grupos,
        "hash_anterior": f"split-v2@{sha2}",
    }

    # fichas
    datasets: dict[str, Any] = {
        d: copy.deepcopy(f) for d, f in v2["datasets"].items() if d not in csic and d not in test2
    }
    for sub, (desde, hasta, ancla, n, origenes) in LANL_TRAIN.items():
        for s, pilar in LANL_FUENTES.items():
            d = f"lanl-{s}-{sub}"
            corte = f"segundos [{desde}, {hasta})"
            if s == "auth":
                corte += f" — {n} eventos de red team distintos (origen: {origenes})"
            ficha = {
                "tramo": "train", "pilar": pilar, "fuente": f"{s}.txt.gz", "corte_nativo": corte,
                "carga": (
                    f"--since-seconds {desde} --until-seconds {hasta} --benign-sample 20 --rebase-end {ancla} "
                    "(entrenamiento/herramientas/cargas_split_v3.sh)"
                ),
                "medido": _medido(medido[d]),
            }
            if s != "auth":
                ficha["nota"] = NOTA_SIN_ETIQUETAS
            datasets[d] = ficha
    for tb, info in AIT_TESTBEDS.items():
        for fuente, pilar in AIT_FUENTES.items():
            d = f"ait-{tb}-{fuente}"
            zip_ = f"{tb}_netflows.zip" if fuente == "flows" else f"{tb}.zip"
            if info["tramo"] == "test":
                datasets[d] = {
                    "tramo": "test", "pilar": pilar, "fuente": f"ait-lds-v2/{zip_}",
                    "corte_nativo": (
                        "La regla de criterio_de_corte.ait, aplicada recién en S6: fox no se abrió al escribir "
                        "este manifiesto."
                    ),
                    "carga": (
                        "ait --testbed fox --abrir-test --mode seed --reset-namespace; ait --testbed fox "
                        f"--abrir-test --mode load --rebase-end {info['ancla']} (las fuentes con regla en fox)"
                    ),
                    "medido": "Se mide en S6, tras la carga y antes de evaluar, y va en un archivo aparte.",
                }
                continue
            datasets[d] = {
                "tramo": info["tramo"], "pilar": pilar, "fuente": f"ait-lds-v2/{zip_}",
                "corte_nativo": (
                    f"{info['carga']} UTC: el tramo del período de dataset.yaml {info['periodo']}; baseline "
                    f"{info['baseline']} sembrado como backbone (primer paso de attacks.log: {info['primer_paso']})"
                ),
                "carga": (
                    f"ait --testbed {tb} --mode seed --reset-namespace; ait --testbed {tb} --mode load "
                    f"--rebase-end {info['ancla']} (las seis fuentes juntas, desde el host; S2, 20-oct-2026)"
                ),
                "medido": _medido(medido[d]),
            }
    for sub, (desde, hasta, ancla, n, origenes) in LANL_TEST3.items():
        for s, pilar in LANL_FUENTES.items():
            d = f"lanl-{s}-{sub}"
            corte = f"segundos [{desde}, {hasta})"
            if s == "auth":
                corte += f" — {n} evento(s) de red team distintos (origen: {origenes})"
            ficha = {
                "tramo": "test", "pilar": pilar, "fuente": f"{s}.txt.gz", "corte_nativo": corte,
                "carga": (
                    f"--since-seconds {desde} --until-seconds {hasta} --benign-sample 20 --rebase-end {ancla} "
                    "(en S6)"
                ),
                "medido": "Se mide en S6, tras la carga y antes de evaluar, y va en un archivo aparte.",
            }
            if s != "auth":
                ficha["nota"] = NOTA_SIN_ETIQUETAS
            datasets[d] = ficha
    v3["datasets"] = datasets
    v3["medido_el"] = (
        "2026-10-20 (ClickHouse, entrenamiento.herramientas.medir_tramos: ventanas disjuntas de 5 min desde "
        "min(event_time) de cada dataset, positivos = sujetos); los datasets de split-v2 conservan su medición "
        "del 3-oct. test-3 se mide en S6 y va aparte: este archivo no se edita después de S3, porque su sha256 "
        "viaja en los checkpoints de S4."
    )
    v3["hash_anterior"] = f"split-v2@{sha2}"

    # retirados
    retirados = copy.deepcopy(v2["retirados"])
    for d in test2:
        ficha = {k: v for k, v in v2["datasets"][d].items() if k != "tramo"}
        ficha["motivo"] = (
            "test-2 de split-v2: leído el 4-oct-2026 por t37s-s11, t32c-s9 y el baseline "
            "(entrenamiento/splits/test-usage.jsonl); otra ronda necesita un test nuevo"
        )
        retirados[d] = ficha
    for d in csic:
        ficha = {k: v for k, v in v2["datasets"][d].items() if k != "tramo"}
        ficha["motivo"] = (
            "ADR-28: CSIC 2010 es sintético (el loader le inventa los clientes y el tiempo, D1 y D7 de csic.py) y "
            "sale del corpus. Sigue cargado en ClickHouse con su etiqueta de procedencia."
        )
        retirados[d] = ficha
    v3["retirados"] = retirados
    return v3


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    p.add_argument("medido", help="JSON de `entrenamiento.herramientas.medir_tramos`")
    p.add_argument("celdas", help="JSON de `entrenamiento.herramientas.celdas --partition val`")
    p.add_argument("--salida", default=str(SPLITS / "split-v3.json"))
    p.add_argument("--sobrescribir", action="store_true",
                   help="reescribir un manifiesto existente (cambia su sha256: ver el docstring)")
    args = p.parse_args(argv)

    salida = Path(args.salida)
    if salida.exists() and not args.sobrescribir:
        raise SystemExit(f"{salida} ya existe: su sha256 viaja en los checkpoints. "
                         "Usá --salida a otro archivo o --sobrescribir.")
    medido = json.loads(Path(args.medido).read_text(encoding="utf-8"))
    celdas = json.loads(Path(args.celdas).read_text(encoding="utf-8"))
    v3 = construir((SPLITS / "split-v2.json").read_bytes(), medido, celdas)
    texto = json.dumps(v3, ensure_ascii=False, indent=2) + "\n"
    salida.write_bytes(texto.encode("utf-8"))
    print(f"{salida}: sha256 {hashlib.sha256(texto.encode('utf-8')).hexdigest()[:12]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
