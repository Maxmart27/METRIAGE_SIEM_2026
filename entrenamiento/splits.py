"""Manifiesto de partición train / val / test: carga, validación y guardas (ADR-22, ADR-23).

Train da el gradiente, val decide todo y test se lee una sola vez, con el modelo
congelado. Los tramos son cronológicos y cada uno se carga con su propia etiqueta
`siem.events.dataset`. Un test leído pasa a `retirados` y no vuelve a ningún tramo.

Una ventana = un dataset, salvo los grupos de `ventanas_conjuntas`: fuentes de una
misma organización, con las mismas identidades y ancla temporal.

El manifiesto no se edita: su `sha256` viaja en cada checkpoint y en `model_registry`.
El vigente es `split-v3`; el modelo entregado (`stgcn-t37s-s11`) se entrenó con
`split-v2`.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

#: El manifiesto vigente: `entrenamiento.train` y `entrenamiento.evaluate` lo toman por
#: defecto. Sin él, train parte cada dataset en el tiempo, con embargo.
DEFAULT_MANIFEST = Path(__file__).resolve().parent / "splits" / "split-v3.json"

#: Los tres tramos, en orden cronológico.
PARTITIONS: tuple[str, ...] = ("train", "val", "test")


class SplitError(ValueError):
    """El manifiesto es inválido o una corrida intenta cruzar tramos."""


@dataclass(frozen=True)
class SplitManifest:
    """El manifiesto cargado y validado."""

    version: str
    path: Path
    sha256: str
    #: Ventana y paso de evaluación (val y test). Son disjuntas (`paso == ventana`): con
    #: solapamiento, el conteo de muestras independientes se infla (`training.md` §5.bis).
    window: str
    stride: str
    partitions: dict[str, tuple[str, ...]]
    datasets: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Grupos de ventana conjunta (ADR-23): nombre → datasets. Un dataset que no figura
    #: acá es su propia unidad.
    window_groups: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: El pilar con el que se reporta cada grupo (el de sus etiquetas).
    group_pillars: dict[str, str] = field(default_factory=dict)
    #: Datasets retirados: siguen cargados, pero no pertenecen a ningún tramo y ninguna
    #: corrida los toca.
    retired: dict[str, dict[str, Any]] = field(default_factory=dict)

    def window_units(self, datasets: Iterable[str]) -> list[tuple[str, list[str]]]:
        """Agrupa `datasets` en unidades de ventana: `[(nombre, miembros), …]`.

        Cada unidad va donde aparece su primer miembro. Un grupo pedido a medias queda
        con los miembros pedidos; con uno solo, la unidad lleva el nombre del dataset.
        """
        pedidos = list(datasets)
        presentes = set(pedidos)
        grupo_de = {d: g for g, miembros in self.window_groups.items() for d in miembros}
        unidades: list[tuple[str, list[str]]] = []
        vistos: set[str] = set()
        for d in pedidos:
            g = grupo_de.get(d)
            if g is None:
                if d not in vistos:
                    unidades.append((d, [d]))
                    vistos.add(d)
                continue
            if g in vistos:
                continue
            vistos.add(g)
            miembros = [m for m in self.window_groups[g] if m in presentes]
            unidades.append((g if len(miembros) > 1 else miembros[0], miembros))
        return unidades

    def pillar_of_unit(self, nombre: str, miembros: list[str]) -> str:
        """El pilar con el que se reporta una unidad de ventana."""
        if len(miembros) == 1:
            return str((self.datasets.get(miembros[0]) or {}).get("pilar", "?"))
        if nombre in self.group_pillars:
            return self.group_pillars[nombre]
        pilares = sorted({str((self.datasets.get(d) or {}).get("pilar", "?")) for d in miembros})
        return "+".join(pilares)

    def datasets_of(self, partition: str) -> list[str]:
        """Los datasets de un tramo (`train`, `val` o `test`)."""
        if partition not in PARTITIONS:
            raise SplitError(
                f"tramo desconocido: {partition!r}. Los válidos son: {', '.join(PARTITIONS)}"
            )
        return list(self.partitions[partition])

    def partition_of(self, dataset: str) -> str | None:
        """El tramo de un dataset, o `None` si el manifiesto no lo nombra."""
        for nombre, miembros in self.partitions.items():
            if dataset in miembros:
                return nombre
        return None

    @property
    def short_hash(self) -> str:
        return self.sha256[:12]

    def trace(self) -> dict[str, Any]:
        """Lo que viaja en el checkpoint y en `model_registry`."""
        return {
            "version": self.version,
            "sha256": self.sha256,
            "path": self.path.as_posix(),
            "partitions": {k: list(v) for k, v in self.partitions.items()},
            "ventanas_conjuntas": {k: list(v) for k, v in self.window_groups.items()},
            "retirados": sorted(self.retired),
        }


def load_manifest(path: str | Path | None = None) -> SplitManifest:
    """Lee y valida el manifiesto.

    Exige los tres tramos, val y test no vacíos, ningún dataset en dos tramos y
    ventanas de evaluación disjuntas: errores que no fallarían en ningún otro lado.
    """
    path = Path(path) if path is not None else DEFAULT_MANIFEST
    if not path.is_file():
        raise SplitError(f"no existe el manifiesto de partición: {path}")
    crudo = path.read_bytes()
    sha = hashlib.sha256(crudo).hexdigest()
    try:
        data = json.loads(crudo.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SplitError(f"{path}: JSON inválido ({exc})") from exc

    particiones = data.get("particiones")
    if not isinstance(particiones, dict):
        raise SplitError(f"{path}: falta el objeto «particiones»")
    faltan = [p for p in PARTITIONS if p not in particiones]
    if faltan:
        raise SplitError(f"{path}: faltan los tramos {', '.join(faltan)}")
    sobran = [p for p in particiones if p not in PARTITIONS]
    if sobran:
        raise SplitError(f"{path}: tramos desconocidos {', '.join(sobran)}")

    partitions: dict[str, tuple[str, ...]] = {}
    vistos: dict[str, str] = {}
    for nombre in PARTITIONS:
        miembros = particiones[nombre]
        if not isinstance(miembros, list) or not all(isinstance(d, str) and d for d in miembros):
            raise SplitError(f"{path}: «{nombre}» tiene que ser una lista de nombres de dataset")
        for d in miembros:
            if d in vistos:
                raise SplitError(
                    f"{path}: el dataset {d!r} figura en «{vistos[d]}» y en «{nombre}». "
                    "Un dataset pertenece a un solo tramo."
                )
            vistos[d] = nombre
        partitions[nombre] = tuple(miembros)
    for nombre in ("val", "test"):
        if not partitions[nombre]:
            raise SplitError(f"{path}: el tramo «{nombre}» está vacío")

    window = str(data.get("ventana_eval", "5m"))
    stride = str(data.get("paso_eval", window))
    if stride != window:
        raise SplitError(
            f"{path}: la evaluación usa ventanas DISJUNTAS (paso_eval = ventana_eval); "
            f"recibido ventana={window} paso={stride}"
        )

    datasets = data.get("datasets", {})
    if not isinstance(datasets, dict):
        raise SplitError(f"{path}: «datasets» tiene que ser un objeto")
    for d, ficha in datasets.items():
        declarado = (ficha or {}).get("tramo")
        if declarado is not None and declarado != vistos.get(d):
            raise SplitError(
                f"{path}: la ficha de {d!r} dice tramo={declarado!r} y las particiones "
                f"dicen {vistos.get(d)!r}"
            )

    retired = _retirados(path, data, vistos)
    window_groups, group_pillars = _ventanas_conjuntas(path, data, vistos)

    return SplitManifest(
        version=str(data.get("version", path.stem)),
        path=path,
        sha256=sha,
        window=window,
        stride=stride,
        partitions=partitions,
        datasets=datasets,
        window_groups=window_groups,
        group_pillars=group_pillars,
        retired=retired,
    )


def _retirados(
    path: Path, data: dict[str, Any], tramo_de: dict[str, str]
) -> dict[str, dict[str, Any]]:
    """Valida `retirados`: datasets fuera de todo tramo, cada uno con su motivo."""
    bloque = data.get("retirados")
    if bloque is None:
        return {}
    if not isinstance(bloque, dict):
        raise SplitError(f"{path}: «retirados» tiene que ser un objeto (dataset → ficha)")
    retirados: dict[str, dict[str, Any]] = {}
    for nombre, ficha in bloque.items():
        if nombre in tramo_de:
            raise SplitError(
                f"{path}: {nombre!r} está retirado y figura en «{tramo_de[nombre]}»: un "
                "dataset retirado no vuelve a ningún tramo"
            )
        if not isinstance(ficha, dict) or not ficha.get("motivo"):
            raise SplitError(f"{path}: el retirado {nombre!r} necesita una ficha con «motivo»")
        retirados[nombre] = ficha
    return retirados


def _ventanas_conjuntas(
    path: Path, data: dict[str, Any], tramo_de: dict[str, str]
) -> tuple[dict[str, tuple[str, ...]], dict[str, str]]:
    """Valida `ventanas_conjuntas.grupos` (ADR-23).

    Un grupo junta datasets del mismo tramo, cada dataset está en un grupo como mucho
    y el nombre del grupo no pisa el de un dataset: los informes los usan de clave.
    """
    bloque = data.get("ventanas_conjuntas")
    if bloque is None:
        return {}, {}
    grupos = bloque.get("grupos") if isinstance(bloque, dict) else None
    if not isinstance(grupos, dict):
        raise SplitError(f"{path}: «ventanas_conjuntas» tiene que traer el objeto «grupos»")
    window_groups: dict[str, tuple[str, ...]] = {}
    group_pillars: dict[str, str] = {}
    grupo_de: dict[str, str] = {}
    for nombre, ficha in grupos.items():
        miembros = ficha.get("datasets") if isinstance(ficha, dict) else None
        if not isinstance(miembros, list) or len(miembros) < 2:
            raise SplitError(
                f"{path}: el grupo de ventana {nombre!r} necesita «datasets» con dos o más nombres"
            )
        if nombre in tramo_de:
            raise SplitError(
                f"{path}: el grupo de ventana {nombre!r} se llama igual que un dataset"
            )
        if faltan := [d for d in miembros if d not in tramo_de]:
            raise SplitError(
                f"{path}: el grupo {nombre!r} nombra datasets que no están en ningún tramo: "
                f"{', '.join(faltan)}"
            )
        tramos = {tramo_de[d] for d in miembros}
        if len(tramos) > 1:
            raise SplitError(
                f"{path}: el grupo {nombre!r} mezcla tramos ({', '.join(sorted(tramos))}). "
                "Una ventana conjunta junta sensores del mismo tramo, nunca tramos."
            )
        for d in miembros:
            if d in grupo_de:
                raise SplitError(
                    f"{path}: {d!r} figura en los grupos de ventana {grupo_de[d]!r} y {nombre!r}"
                )
            grupo_de[d] = nombre
        window_groups[nombre] = tuple(miembros)
        if pilar := ficha.get("pilar"):
            group_pillars[nombre] = str(pilar)
    return window_groups, group_pillars


def maybe_load_manifest(path: str | Path | None) -> SplitManifest | None:
    """El manifiesto pedido, o el vigente si existe, o `None`.

    Una ruta explícita que no existe levanta: seguir sin manifiesto sería un error
    silencioso.
    """
    if path is not None:
        return load_manifest(path)
    return load_manifest(DEFAULT_MANIFEST) if DEFAULT_MANIFEST.is_file() else None


def assert_no_test_leak(
    manifest: SplitManifest,
    train: Iterable[str] | None,
    val: Iterable[str] | None = None,
) -> None:
    """Levanta si una corrida de entrenamiento cruza tramos.

    Un dataset de test o retirado no puede aparecer ni en train ni en val, y uno de
    val no puede aparecer en train. `train=None` («todos los datasets») se rechaza
    porque incluye val y test.
    """
    if train is None:
        raise SplitError(
            "con un manifiesto de partición vigente hay que nombrar los datasets de "
            "entrenamiento (o dejar que se tomen del manifiesto): «todos» incluye val y test"
        )
    test = set(manifest.partitions["test"])
    valset = set(manifest.partitions["val"])
    retirados = set(manifest.retired)
    tr = set(train)
    va = set(val or ())
    problemas = []
    if fuga := sorted(tr & test):
        problemas.append(f"datasets de TEST en el entrenamiento: {', '.join(fuga)}")
    if fuga := sorted(va & test):
        problemas.append(f"datasets de TEST en la validación: {', '.join(fuga)}")
    if fuga := sorted(tr & valset):
        problemas.append(f"datasets de VALIDACIÓN en el entrenamiento: {', '.join(fuga)}")
    if fuga := sorted((tr | va) & retirados):
        problemas.append(f"datasets RETIRADOS (un test ya leído): {', '.join(fuga)}")
    if problemas:
        raise SplitError(
            f"la corrida cruza tramos del manifiesto {manifest.version} "
            f"({manifest.short_hash}): " + "; ".join(problemas)
        )


def assert_test_not_reused(manifest: SplitManifest, lecturas: Iterable[dict[str, Any]]) -> None:
    """Levanta si un dataset de test ya se leyó como test bajo otra versión.

    `lecturas` son las líneas de `entrenamiento/splits/test-usage.jsonl`. Dentro de la
    misma versión no bloquea: se admite una lectura por checkpoint adoptado.
    """
    test = set(manifest.partitions["test"])
    for lectura in lecturas:
        version = str(lectura.get("manifiesto", "")).split("@", 1)[0]
        if version == manifest.version:
            continue
        if repetidos := sorted(test & set(lectura.get("datasets") or ())):
            raise SplitError(
                f"el test de {manifest.version} incluye datasets que ya se leyeron como test "
                f"bajo {version} ({lectura.get('cuando', '?')}): {', '.join(repetidos)}. "
                "Un test leído se retira (bloque «retirados»), no se vuelve a declarar."
            )


def restrict_to(
    manifest: SplitManifest | None, partition: str, datasets: Iterable[str]
) -> list[str]:
    """Los `datasets` que pertenecen a `partition`, en el orden recibido.

    Acota la expansión de `--train-pillars`, que lee todo lo que hay en ClickHouse y
    arrastraría datasets de test. Sin manifiesto, no filtra.
    """
    datasets = list(datasets)
    if manifest is None:
        return datasets
    permitidos = set(manifest.datasets_of(partition))
    return [d for d in datasets if d in permitidos]
