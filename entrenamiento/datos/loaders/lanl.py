"""Loader de LANL (Kent, 2015): identidad, host y red con las mismas identidades.

`Comprehensive, Multi-Source Cyber-Security Events`, Los Alamos National Laboratory.
DOI 10.17021/1179829 · <https://csr.lanl.gov/data/cyber1/>

`U748@DOM1` es la misma entidad en todos los archivos, así que las tres clases de arista del
ADR-11 cuelgan de los mismos nodos.

| `--source` | pilar | arista | origen → destino |
|---|---|---|---|
| `auth`  | `identity` | `AUTENTICO_EN` | `usuario:lanl:U748@DOM1` → `host:lanl:C17693` |
| `proc`  | `host`     | `EJECUTO`      | `host:lanl:C1001` → `proceso:lanl:P4` |
| `flows` | `network`  | `CONECTO`      | `host:lanl:C1065` → `host:lanl:C3799` |

## Decisiones

**La clave del ADR-10 va también en `src_ip`/`dst_ip`.** El camino de entrenamiento agrupa y
filtra por esas dos columnas. Con ellas vacías, `build_samples` no produce ventanas y nada
falla.

**El pilar sale de `--source`.** `Event.pillar` vale `network` por defecto: un loader que se
olvide de fijarlo entra como red en silencio.

**El tiempo de LANL es relativo**: segundos desde el inicio del ejercicio (1 … 5.011.199 ≈ 58
días). Leído como epoch cae en 1970. Se aplica un desplazamiento constante, que conserva el
orden y los intervalos.

**Las etiquetas están sólo en `auth`.** `redteam.txt.gz` marca 749 eventos por (tiempo,
usuario, host origen, host destino). `proc` y `flows` no tienen ground truth y se cargan con
`label = 0`: propagarles la etiqueta desde los hosts comprometidos sería una atribución sin
evidencia.

**El desbalance se declara (ADR-17).** 749 positivos sobre ~1,05 × 10⁹ eventos de `auth` ≈
0,0000713 % (sobre los 1.648.275.307 del release entero, ≈ 0,0000454 %). `--benign-sample N`
conserva 1 de cada N eventos benignos y **todos** los positivos; el resumen imprime el ratio.

**Nunca se descomprime a disco** (son 89 GB): `--path X.gz` se lee en streaming y `--path -`
lee stdin. Los archivos vienen ordenados por tiempo, así que `--until-seconds` corta la
lectura.

## Modos

- `seed`: siembra el período de baseline. Es obligatorio: basta una aparición de un par en el
  baseline para que deje de ser novedad. No usa `seed_backbone.py`, que es sólo para NF-* y
  ancla todo en `:Host`.
- `load`: eventos por el pipeline de los workers.
- `report`: ventanas con novedad estructural. Un 0 % indica fuga temporal del backbone.
- `reset`: borra del grafo los nodos del namespace, sin sembrar.

Ejemplos (runbook completo en `entrenamiento/training.md` §3):

    # baseline: la franja anterior al primer evento de red team (t = 150885)
    python -m entrenamiento.datos.loaders.lanl --source auth --mode seed \\
        --path entrenamiento/datos/raw/auth.txt.gz --until-seconds 150000

    # carga: franja disjunta, con muestreo benigno declarado
    python -m entrenamiento.datos.loaders.lanl --source auth --mode load \\
        --path entrenamiento/datos/raw/auth.txt.gz --since-seconds 150000 \\
        --until-seconds 400000 --benign-sample 100

    # por stdin, sin tocar el disco
    zcat auth.txt.gz | python -m entrenamiento.datos.loaders.lanl --source auth \\
        --mode load --path -

    # verificación
    python -m entrenamiento.datos.loaders.lanl --mode report
"""

from __future__ import annotations

# La redirección va ANTES de importar `services.*`: `services.common.config` congela los
# hosts del .env, que desde el host no resuelven. Sólo bajo `__main__`, para no afectar a
# quien importa el módulo.
if __name__ == "__main__":  # pragma: no cover
    import sys as _sys
    from pathlib import Path as _Path

    _sys.path.insert(0, str(_Path(__file__).resolve().parents[3]))

    from herramientas_dev.db_hosts import redirigir_bases_a_localhost

    redirigir_bases_a_localhost()

    # La consola de Windows arranca en cp1252 y falla con caracteres como «→».
    import contextlib as _contextlib

    with _contextlib.suppress(AttributeError, OSError, ValueError):
        _sys.stdout.reconfigure(encoding="utf-8")

import argparse  # noqa: E402  (ver el bloque de arriba)
import gzip  # noqa: E402
import sys  # noqa: E402
import zlib  # noqa: E402
from collections.abc import Iterable, Iterator  # noqa: E402
from dataclasses import dataclass  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402

from services.common.graph import anchor_label, assert_label, label_set_suffix  # noqa: E402
from services.common.schemas import ENTITY_TYPES, Entity, Event  # noqa: E402

from entrenamiento.nfdata import parse_utc  # noqa: E402

# --- El dataset, en números ---
#: Último segundo del ejercicio (58 días). El `time` de LANL arranca en 1.
LANL_MAX_SECONDS = 5_011_199

#: Eventos del release entero (cinco archivos).
LANL_TOTAL_EVENTS = 1_648_275_307

#: Eventos de `auth.txt`, **aproximado** (el conteo exacto no está publicado): es el
#: denominador de la tasa base de 0,0000713 %.
LANL_AUTH_EVENTS_APROX = 1_050_000_000

#: Filas de `redteam.txt.gz`.
LANL_REDTEAM_EVENTS = 749

#: Namespace del ADR-10. Lo comparten los tres archivos: así `usuario:lanl:U748@DOM1` es el
#: mismo nodo en los tres pilares.
DEFAULT_NAMESPACE = "lanl"


# --- Los tres archivos ---
@dataclass(frozen=True)
class Source:
    """Un archivo del release: su pilar, su formato y los tipos de sus extremos."""

    #: Nombre del `--source` y del archivo (`auth.txt.gz`, …).
    name: str
    #: Pilar del ADR-11. Determina la clase de arista vía `relationship_type`.
    pillar: str
    #: Campos por línea. Una línea con otra cantidad está rota y se cuenta.
    fields: int
    #: Tipos de `Entity` de los extremos, en orden `(origen, destino)`.
    endpoints: tuple[str, str]
    #: Si el archivo aporta positivos (sólo `auth`, vía `redteam.txt`).
    labeled: bool


SOURCES: dict[str, Source] = {
    # time, src_user@dom, dst_user@dom, src_comp, dst_comp, auth_type,
    # logon_type, auth_orientation, success/fail
    "auth": Source("auth", "identity", 9, ("usuario", "host"), labeled=True),
    # time, user@dom, computer, process, start/end
    "proc": Source("proc", "host", 5, ("host", "proceso"), labeled=False),
    # time, duration, src_comp, src_port, dst_comp, dst_port, proto, packets, bytes
    "flows": Source("flows", "network", 9, ("host", "host"), labeled=False),
}

# Guardas de import: un error en la tabla rompe el arranque, no una carga a la mitad.
for _s in SOURCES.values():
    if _s.pillar not in ("identity", "host", "network", "appdb"):  # pragma: no cover
        raise ValueError(f"pilar desconocido para --source {_s.name}: {_s.pillar!r}")
    for _t in _s.endpoints:
        if _t not in ENTITY_TYPES:  # pragma: no cover
            raise ValueError(f"tipo de entidad desconocido en --source {_s.name}: {_t!r}")

#: Números de protocolo IANA. Copia de `schemas._PROTO_NAMES`, que es privado.
_PROTO_NAMES = {"6": "TCP", "17": "UDP", "1": "ICMP", "0": "HOPOPT"}

#: `?` es el «sin dato» de LANL. Va como palabra para que la plantilla de Drain3 no dependa
#: de un signo.
_SIN_DATO = "unknown"


def _norm(valor: str) -> str:
    """Campo categórico listo para el `raw_message` (`?` → `unknown`)."""
    valor = valor.strip()
    return _SIN_DATO if valor in ("", "?") else valor


def _entero(valor: str) -> int:
    """`int`, o 0 si no es numérico: los puertos de LANL pueden ser pseudónimos (`N1136`).

    El pseudónimo se pierde a propósito: el puerto no es feature del modelo, y en el
    `raw_message` generaría una plantilla de Drain3 por puerto.
    """
    try:
        return int(valor)
    except (TypeError, ValueError):
        return 0


# --- Tiempo: segundos de ejercicio → línea temporal real ---
def rebase_origin(until_seconds: int | None, end: datetime | None = None) -> datetime:
    """Instante que le corresponde al segundo 0 del ejercicio.

    `event_time(t) = origen + t segundos`, con desplazamiento constante. `end` (default:
    ahora) es dónde cae el final de la franja cargada.
    """
    end = end or datetime.now(UTC)
    return end - timedelta(seconds=until_seconds or LANL_MAX_SECONDS)


def event_time(origin: datetime, segundos: int) -> datetime:
    return origin + timedelta(seconds=segundos)


# --- Traductores: línea cruda → Event ---
# `src_ip`/`dst_ip` llevan la clave del ADR-10 (ver el docstring del módulo).
def _con_claves(src: Entity, dst: Entity, **kwargs) -> Event:
    """Arma el `Event` con la clave del ADR-10 también en las columnas legacy."""
    return Event(src_entity=src, dst_entity=dst, src_ip=src.key, dst_ip=dst.key, **kwargs)


def auth_to_event(
    campos: list[str],
    *,
    origin: datetime,
    namespace: str = DEFAULT_NAMESPACE,
    dataset: str = "",
    redteam: frozenset[tuple[int, str, str, str]] = frozenset(),
) -> Event:
    """`auth.txt` → pilar 1: `usuario --AUTENTICO_EN--> host`.

    El destino es la **computadora destino**, el extremo que etiqueta `redteam.txt`. La
    computadora **origen** no es un nodo: viaja en `Event.host`.
    """
    t = int(campos[0])
    src_user, _dst_user, src_comp, dst_comp = campos[1], campos[2], campos[3], campos[4]
    auth_type, logon_type, orientation, exito = campos[5], campos[6], campos[7], campos[8]

    # La misma función que usa el muestreo: si divergieran, se perderían positivos sin error.
    es_redteam = redteam_hit("auth", campos, redteam)

    return _con_claves(
        Entity(type="usuario", id=src_user.strip(), namespace=namespace),
        Entity(type="host", id=dst_comp.strip(), namespace=namespace),
        event_time=event_time(origin, t),
        host=src_comp.strip(),
        user=src_user.strip(),
        proto="",
        event_type="auth",
        raw_message=(
            f"lanl auth type={_norm(auth_type)} logon={_norm(logon_type)} "
            f"orientation={_norm(orientation)} outcome={_norm(exito)}"
        ),
        label=1 if es_redteam else 0,
        attack="redteam" if es_redteam else "",
        dataset=dataset,
        pillar="identity",
        action=_norm(orientation).lower(),
        outcome=_resultado(exito),
    )


def proc_to_event(
    campos: list[str],
    *,
    origin: datetime,
    namespace: str = DEFAULT_NAMESPACE,
    dataset: str = "",
    redteam: frozenset[tuple[int, str, str, str]] = frozenset(),
) -> Event:
    """`proc.txt` → pilar 2: `host --EJECUTO--> proceso`.

    `proceso` es el **binario** (`P4`), nunca la instancia (ADR-11). El usuario viaja en
    `Event.user`. Sin ground truth: `redteam` se acepta por simetría de firma y no se usa.
    """
    t = int(campos[0])
    user, computer, proceso, arranque = campos[1], campos[2], campos[3], campos[4]

    return _con_claves(
        Entity(type="host", id=computer.strip(), namespace=namespace),
        Entity(type="proceso", id=proceso.strip(), namespace=namespace),
        event_time=event_time(origin, t),
        host=computer.strip(),
        user=user.strip(),
        proto="",
        event_type="process",
        raw_message=f"lanl process action={_norm(arranque).lower()}",
        dataset=dataset,
        pillar="host",
        action=f"process_{_norm(arranque).lower()}",
        outcome="unknown",
    )


def flows_to_event(
    campos: list[str],
    *,
    origin: datetime,
    namespace: str = DEFAULT_NAMESPACE,
    dataset: str = "",
    redteam: frozenset[tuple[int, str, str, str]] = frozenset(),
) -> Event:
    """`flows.txt` → pilar 3: `host --CONECTO--> host`.

    Los extremos son `host` y no `ip`: en LANL son pseudónimos (`C1065`). El flujo es
    dirigido: los bytes van a `out_bytes` e `in_bytes` queda en 0. Sin ground truth:
    `redteam` no se usa.
    """
    t = int(campos[0])
    src_comp, src_port, dst_comp, dst_port = campos[2], campos[3], campos[4], campos[5]
    proto_raw, paquetes, bytes_ = campos[6], campos[7], campos[8]
    proto = _PROTO_NAMES.get(proto_raw.strip(), _norm(proto_raw))
    sport, dport = _entero(src_port), _entero(dst_port)
    n_bytes = _entero(bytes_)

    return _con_claves(
        Entity(type="host", id=src_comp.strip(), namespace=namespace),
        Entity(type="host", id=dst_comp.strip(), namespace=namespace),
        event_time=event_time(origin, t),
        host=src_comp.strip(),
        src_port=sport,
        dst_port=dport,
        proto=proto,
        event_type="netflow",
        raw_message=(
            f"lanl flow proto={proto} sport={sport} dport={dport} "
            f"packets={_entero(paquetes)} bytes={n_bytes}"
        ),
        out_bytes=n_bytes,
        dataset=dataset,
        pillar="network",
        action="flow",
        outcome="unknown",
    )


def _resultado(exito: str) -> str:
    """`success/fail` de LANL → el `outcome` del `Event`."""
    v = exito.strip().lower()
    if v.startswith("success"):
        return "success"
    if v.startswith("fail"):
        return "failure"
    return "unknown"


#: Traductor por archivo. Las tres firmas son idénticas.
BUILDERS = {"auth": auth_to_event, "proc": proc_to_event, "flows": flows_to_event}

if set(BUILDERS) != set(SOURCES):  # pragma: no cover - guarda de import
    raise KeyError(f"BUILDERS y SOURCES no coinciden: {set(BUILDERS) ^ set(SOURCES)}")


# --- Ground truth ---
def load_redteam(path: str | None) -> frozenset[tuple[int, str, str, str]]:
    """`redteam.txt.gz` → `{(tiempo, usuario, host origen, host destino)}`.

    Son 749 filas: entran en memoria. Sin ruta devuelve un conjunto vacío.
    """
    if not path:
        return frozenset()
    entradas: set[tuple[int, str, str, str]] = set()
    for linea in iter_lines(path):
        campos = linea.strip().split(",")
        if len(campos) != 4:
            continue
        try:
            entradas.add((int(campos[0]), campos[1], campos[2], campos[3]))
        except ValueError:
            continue
    return frozenset(entradas)


# --- Lectura en streaming ---
@dataclass
class Stats:
    """Contadores de una carga."""

    leidas: int = 0
    malformadas: int = 0
    antes_del_corte: int = 0
    muestreadas_fuera: int = 0
    emitidos: int = 0
    positivos: int = 0
    desordenadas: int = 0
    max_t: int = 0
    corte_temprano: bool = False


def iter_lines(path: str) -> Iterator[str]:
    """Líneas del archivo, **sin descomprimir a disco**.

    `-` lee stdin y `.gz` se abre con `gzip` en modo texto, en streaming.
    """
    if path == "-":
        yield from sys.stdin
        return
    abrir = gzip.open if path.endswith(".gz") else open
    with abrir(path, "rt", encoding="utf-8", errors="replace") as fh:  # type: ignore[operator]
        yield from fh


def iter_records(
    lines: Iterable[str],
    source: str,
    *,
    since: int | None = None,
    until: int | None = None,
    stats: Stats,
) -> Iterator[tuple[int, list[str]]]:
    """Filas válidas de la franja `[since, until)`, en segundos de ejercicio.

    **Corta la lectura** al pasar `until`, porque los archivos vienen ordenados por tiempo.
    `stats.desordenadas` cuenta los retrocesos y el resumen los imprime.
    """
    n_campos = SOURCES[source].fields
    for cruda in lines:
        cruda = cruda.strip()
        if not cruda:
            continue
        stats.leidas += 1
        campos = cruda.split(",")
        if len(campos) != n_campos:
            stats.malformadas += 1
            continue
        try:
            t = int(campos[0])
        except ValueError:
            stats.malformadas += 1
            continue
        if t < stats.max_t:
            stats.desordenadas += 1
        stats.max_t = max(stats.max_t, t)
        if until is not None and t >= until:
            stats.corte_temprano = True
            return
        if since is not None and t < since:
            stats.antes_del_corte += 1
            continue
        yield t, campos


def keep_benign(linea: str, sample: int, seed: int = 0) -> bool:
    """`True` si este evento benigno sobrevive al muestreo.

    Por hash (CRC32) y no por posición: un `i % N` puede alinearse con la periodicidad del
    tráfico y sesgar la muestra.
    """
    if sample <= 1:
        return True
    return zlib.crc32(f"{seed}|{linea}".encode()) % sample == 0


# --- Extremos y etiqueta, sin construir el Event ---
# El seed y el muestreo miran millones de líneas que después descartan, y construir un `Event`
# para cada una es caro. `test_los_extremos_del_atajo_coinciden_con_los_del_event` fija que
# este atajo no se desincronice de los traductores.
_ENDPOINT_COLS: dict[str, tuple[int, int]] = {"auth": (1, 4), "proc": (2, 3), "flows": (2, 4)}

#: Columnas (usuario, host origen, host destino) que, con el tiempo, forman la clave de
#: `redteam.txt`.
_REDTEAM_COLS: tuple[int, int, int] = (1, 3, 4)


def endpoint_ids(source: str, campos: list[str]) -> tuple[str, str]:
    """`(id de origen, id de destino)` **desnudos**, sin tipo ni namespace."""
    i, j = _ENDPOINT_COLS[source]
    return campos[i].strip(), campos[j].strip()


def endpoint_keys(source: str, campos: list[str], namespace: str) -> tuple[str, str]:
    """Los dos extremos como claves del ADR-10, listas para Neo4j."""
    src_tipo, dst_tipo = SOURCES[source].endpoints
    src_id, dst_id = endpoint_ids(source, campos)
    return (
        Entity(type=src_tipo, id=src_id, namespace=namespace).key,
        Entity(type=dst_tipo, id=dst_id, namespace=namespace).key,
    )


def redteam_hit(
    source: str, campos: list[str], redteam: frozenset[tuple[int, str, str, str]]
) -> bool:
    """`True` si esta línea es uno de los 749 eventos del ejercicio de red team.

    La clave es la tupla **entera**: un mismo usuario tiene además autenticaciones legítimas.
    """
    if not redteam or not SOURCES[source].labeled:
        return False
    u, s, d = _REDTEAM_COLS
    try:
        return (int(campos[0]), campos[u].strip(), campos[s].strip(), campos[d].strip()) in redteam
    except ValueError:
        return False


def iter_events(
    lines: Iterable[str],
    source: str,
    *,
    origin: datetime,
    namespace: str = DEFAULT_NAMESPACE,
    dataset: str = "",
    redteam: frozenset[tuple[int, str, str, str]] = frozenset(),
    since: int | None = None,
    until: int | None = None,
    sample: int = 1,
    seed: int = 0,
    limit: int | None = None,
    stats: Stats,
) -> Iterator[Event]:
    """Los `Event` de la franja, ya muestreados y etiquetados.

    **Los positivos nunca se muestrean**: hay 749 en todo el dataset.
    """
    build = BUILDERS[source]
    for _t, campos in iter_records(lines, source, since=since, until=until, stats=stats):
        es_rt = redteam_hit(source, campos, redteam)
        if not es_rt and not keep_benign(",".join(campos), sample, seed):
            stats.muestreadas_fuera += 1
            continue
        evento = build(campos, origin=origin, namespace=namespace, dataset=dataset, redteam=redteam)
        stats.emitidos += 1
        stats.positivos += evento.label
        yield evento
        if limit is not None and stats.emitidos >= limit:
            return


# --- Neo4j: backbone del período de baseline ---
# Las etiquetas van en un `SET` después del `MERGE`: dentro del patrón no matchearían los
# nodos existentes y duplicarían el grafo. No se escribe `last_seen`: un nodo de backbone no
# se poda, y ponerle «ahora» falsearía el dato con el que se decide la poda.
_SEED_TEMPLATE = """
UNWIND $pairs AS p
MERGE (s:{src_anchor} {{id: p.src}}){set_src}
MERGE (d:{dst_anchor} {{id: p.dst}}){set_dst}
MERGE (s)-[r:VALIDADO]->(d)
  ON CREATE SET r.since = datetime(), r.source = $source
"""


def seed_cypher(src_tipo: str, dst_tipo: str) -> str:
    """`MERGE [:VALIDADO]` para un par de tipos de extremo.

    Cypher no parametriza etiquetas: se interpolan, y `assert_label` sólo admite el
    vocabulario de `services/common/graph.py`.
    """

    def _set(var: str, tipo: str) -> str:
        sufijo = label_set_suffix(tipo)
        return ("\nSET " + var + sufijo) if sufijo else ""

    return _SEED_TEMPLATE.format(
        src_anchor=assert_label(anchor_label(src_tipo)),
        dst_anchor=assert_label(anchor_label(dst_tipo)),
        set_src=_set("s", src_tipo),
        set_dst=_set("d", dst_tipo),
    )


def namespace_prefixes(namespace: str) -> list[str]:
    """Prefijos de `id` que pertenecen a un namespace, uno por tipo de entidad.

    Llevan el tipo adelante (`usuario:lanl:`), así que no pueden alcanzar un id de la
    telemetría viva, que usa namespace vacío.
    """
    if not namespace:
        raise ValueError("borrar un namespace vacío borraría el grafo entero")
    return [f"{tipo}:{namespace}:" for tipo in ENTITY_TYPES]


_RESET_CYPHER = """
MATCH (n) WHERE any(p IN $prefixes WHERE n.id STARTS WITH p)
WITH n LIMIT $batch
DETACH DELETE n
RETURN count(n) AS borrados
"""


def reset_namespace(driver, namespace: str, batch: int = 5000) -> int:
    """Borra del grafo los nodos de un namespace, en lotes. Devuelve cuántos.

    En lotes porque un `DETACH DELETE` único sobre cientos de miles de nodos agota la
    memoria de Neo4j. El bucle es en Python porque sirve en toda la serie 5: `CALL {} IN
    TRANSACTIONS` está deprecada y su reemplazo pide 5.23+.
    """
    prefijos = namespace_prefixes(namespace)
    total = 0
    with driver.session() as session:
        while True:
            borrados = session.run(_RESET_CYPHER, prefixes=prefijos, batch=int(batch)).single()
            n = int(borrados["borrados"]) if borrados else 0
            if n == 0:
                return total
            total += n


# --- Modos ---
def run_seed(
    source: str,
    path: str,
    *,
    namespace: str,
    until: int | None,
    redteam: frozenset[tuple[int, str, str, str]],
    max_pairs: int,
    batch: int,
    dry_run: bool,
    reset: bool,
) -> Stats:
    """Siembra el backbone con los pares del **período de baseline**.

    Sólo pares **no** marcados por el red team: uno del ejercicio en el backbone quedaría
    legítimo para siempre.
    """
    stats = Stats()
    pares: set[tuple[str, str]] = set()
    tope = False
    for _t, campos in iter_records(iter_lines(path), source, until=until, stats=stats):
        if redteam_hit(source, campos, redteam):
            continue
        src_id, dst_id = endpoint_ids(source, campos)
        if src_id and dst_id:
            pares.add(endpoint_keys(source, campos, namespace))
        if len(pares) >= max_pairs:
            tope = True
            break
    stats.emitidos = len(pares)

    print(
        f"[{source}] baseline hasta t={until}: {stats.leidas} líneas leídas, "
        f"{len(pares)} pares distintos"
        + (f", {stats.malformadas} malformadas" if stats.malformadas else "")
    )
    if tope:
        print(
            f"AVISO: se alcanzó --max-pairs ({max_pairs}) y el baseline quedó "
            "truncado. Los pares que faltan van a verse como novedad estructural "
            "cuando no lo son. Subí el tope o acortá --until-seconds."
        )
    if dry_run:
        print("(--dry-run: no se escribió nada en Neo4j)")
        return stats

    from services.common.clients import get_neo4j_driver

    src_tipo, dst_tipo = SOURCES[source].endpoints
    driver = get_neo4j_driver()
    try:
        if reset:
            borrados = reset_namespace(driver, namespace)
            print(f"namespace '{namespace}': {borrados} nodos borrados de Neo4j")
        cypher = seed_cypher(src_tipo, dst_tipo)
        lote = [{"src": s, "dst": d} for s, d in pares]
        origen = f"seed:lanl-{source}:{namespace}"
        with driver.session() as session:
            for i in range(0, len(lote), batch):
                session.run(cypher, pairs=lote[i : i + batch], source=origen)
                print(f"  sembrados {min(i + batch, len(lote))}/{len(lote)}")
    finally:
        driver.close()
    print(f"backbone sembrado: {len(pares)} aristas [:VALIDADO] ({src_tipo} -> {dst_tipo})")
    return stats


def run_load(
    source: str,
    path: str,
    *,
    origin: datetime,
    namespace: str,
    dataset: str,
    redteam: frozenset[tuple[int, str, str, str]],
    since: int | None,
    until: int | None,
    sample: int,
    seed: int,
    limit: int | None,
    batch: int,
    dry_run: bool,
    graph_activity: bool = False,
) -> Stats:
    """Carga la franja por el mismo pipeline que los workers.

    Con `graph_activity=False` (default, ADR-19) los eventos van sólo a ClickHouse, de donde
    lee el entrenamiento: el worker marca `last_seen = ahora` y la franja entraría en la
    ventana viva de la inferencia. El backbone entra por `--mode seed`.
    """
    stats = Stats()
    eventos = iter_events(
        iter_lines(path),
        source,
        origin=origin,
        namespace=namespace,
        dataset=dataset,
        redteam=redteam,
        since=since,
        until=until,
        sample=sample,
        seed=seed,
        limit=limit,
        stats=stats,
    )

    if dry_run:
        primeros: list[Event] = []
        for evento in eventos:
            if len(primeros) < 3:
                primeros.append(evento)
        for evento in primeros:
            print(
                f"  {evento.event_time.isoformat()} pilar={evento.pillar} "
                f"{evento.src_ip} -> {evento.dst_ip} action={evento.action} "
                f"outcome={evento.outcome} label={evento.label}"
            )
        resumen(source, stats, sample, dataset, origin)
        print("(--dry-run: no se escribió nada en ClickHouse ni en Neo4j)")
        return stats

    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.workers.pipeline import Sinks, process_batch

    sinks = Sinks(
        clickhouse=get_clickhouse_client(),
        neo4j=get_neo4j_driver(),
        graph_activity=graph_activity,
    )
    lote: list[Event] = []
    enviados = 0
    for evento in eventos:
        lote.append(evento)
        if len(lote) >= batch:
            process_batch(lote, sinks)
            enviados += len(lote)
            print(f"  cargados {enviados} eventos (positivos: {stats.positivos})")
            lote = []
    if lote:
        process_batch(lote, sinks)
        enviados += len(lote)

    resumen(source, stats, sample, dataset, origin)
    print(
        "actividad en Neo4j: "
        + ("sí (--graph-activity)" if graph_activity else "no (ADR-19: sólo ClickHouse)")
    )
    return stats


def resumen(source: str, stats: Stats, sample: int, dataset: str, origin: datetime) -> None:
    """Cierre de una carga, con el ratio de muestreo y la tasa base (ADR-17)."""
    tasa = (100.0 * stats.positivos / stats.emitidos) if stats.emitidos else 0.0
    print(
        f"\n[{source}] carga terminada · dataset={dataset!r}\n"
        f"  líneas leídas          {stats.leidas}\n"
        f"  anteriores al corte    {stats.antes_del_corte}\n"
        f"  descartadas (muestreo) {stats.muestreadas_fuera}   [1 de cada {sample}]\n"
        f"  malformadas            {stats.malformadas}\n"
        f"  eventos emitidos       {stats.emitidos}\n"
        f"  positivos (red team)   {stats.positivos}   -> tasa base {tasa:.6f} %\n"
        f"  t máximo alcanzado     {stats.max_t}"
        + ("  (lectura cortada por --until-seconds)" if stats.corte_temprano else "")
        + (
            f"\n  AVISO: {stats.desordenadas} líneas fuera de orden temporal"
            if stats.desordenadas
            else ""
        )
        + f"\n  ventana real           {origin.isoformat()} + t segundos"
    )
    if not SOURCES[source].labeled:
        print(
            f"  NOTA: '{source}' no tiene ground truth propio en LANL (redteam.txt "
            "etiqueta sólo auth). Todos sus eventos van con label=0; los positivos "
            "del dataset están en el pilar de identidad."
        )


def run_report(
    datasets: list[str] | None,
    window_seconds: int,
    stride_seconds: int,
    start: datetime | None = None,
    end: datetime | None = None,
) -> int:
    """Qué fracción de las ventanas tiene novedad estructural (algún `novel_edges > 0`).

    Reusa `dataset.build_samples`, el mismo camino que construye las muestras de
    entrenamiento. Devuelve 0 si el porcentaje es > 0 y 1 si no: un 0 % significa que el
    backbone se sembró con las filas que se cargaron (`entrenamiento/training.md`).
    """
    from services.common.clients import get_clickhouse_client, get_neo4j_driver
    from services.inference.loader import feature_index

    from entrenamiento import dataset as ds

    idx = feature_index()["novel_edges"]
    clickhouse = get_clickhouse_client()
    neo4j = get_neo4j_driver()
    try:
        if start is None or end is None:
            rango = ds.data_time_range(clickhouse, datasets)
            if rango is None:
                print("no hay eventos en ClickHouse para esos datasets")
                return 1
            start, end = start or rango[0], end or rango[1]
        print(f"rango: {start.isoformat()} … {end.isoformat()}  datasets={datasets or 'todos'}")

        ventanas = novedosas = positivos = nodos = 0
        for muestra in ds.build_samples(
            neo4j, clickhouse, start, end, window_seconds, stride_seconds, datasets=datasets
        ):
            ventanas += 1
            nodos += len(muestra.node_ids)
            positivos += muestra.num_positives
            if float(muestra.features[:, :, idx].max()) > 0:
                novedosas += 1
    finally:
        neo4j.close()

    pct = (100.0 * novedosas / ventanas) if ventanas else 0.0
    print(
        f"\nventanas con actividad     {ventanas}\n"
        f"con novedad estructural    {novedosas}   ({pct:.1f} %)\n"
        f"nodos por ventana (media)  {(nodos / ventanas) if ventanas else 0:.1f}\n"
        f"nodos-ventana positivos    {positivos}"
    )
    if pct <= 0.0:
        print(
            "\nFALLA: ninguna ventana tiene aristas novedosas. `novel_edges` es "
            "constante 0 y el modelo le va a ajustar ruido. ¿Sembraste el backbone "
            "con una franja ANTERIOR a la que cargaste? (--until-seconds del seed "
            "<= --since-seconds de la carga). Ver entrenamiento/training.md."
        )
        return 1
    print("\nOK: hay novedad estructural que aprender.")
    return 0


# --- CLI ---
def _duracion(texto: str) -> int:
    """`5m` / `300s` / `300` → segundos."""
    texto = texto.strip().lower()
    if texto.endswith("m"):
        return int(float(texto[:-1]) * 60)
    if texto.endswith("s"):
        return int(float(texto[:-1]))
    return int(float(texto))


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Loader de LANL (Kent 2015) → ClickHouse/Neo4j. Tres pilares, "
        "las mismas identidades. Nunca descomprime a disco."
    )
    parser.add_argument(
        "--mode",
        choices=("seed", "load", "report", "reset"),
        default="load",
        help="seed = backbone del período de baseline · load = eventos · "
        "report = ventanas con novedad estructural · "
        "reset = borra del grafo los nodos del namespace, sin sembrar nada",
    )
    parser.add_argument("--source", choices=tuple(SOURCES), help="qué archivo del release")
    parser.add_argument(
        "--path", help="ruta al .txt.gz, o - para leer stdin (zcat auth.txt.gz | …)"
    )
    parser.add_argument(
        "--redteam",
        default="entrenamiento/datos/raw/redteam.txt.gz",
        help="ground truth (sólo aplica a --source auth)",
    )
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE, help="namespace del ADR-10")
    parser.add_argument(
        "--dataset",
        default=None,
        help="etiqueta de procedencia en siem.events (default: lanl-<source>)",
    )
    parser.add_argument(
        "--since-seconds",
        type=int,
        default=None,
        help="descarta los eventos anteriores a este segundo de ejercicio",
    )
    parser.add_argument(
        "--until-seconds",
        type=int,
        default=None,
        help="corta la lectura en este segundo de ejercicio (los archivos vienen ordenados)",
    )
    parser.add_argument(
        "--benign-sample",
        type=int,
        default=1,
        help="conserva 1 de cada N eventos NO marcados por el red team (default 1 = todos)",
    )
    parser.add_argument("--seed", type=int, default=0, help="semilla del muestreo (reproducible)")
    parser.add_argument("--limit", type=int, default=None, help="máximo de eventos a emitir")
    parser.add_argument("--batch", type=int, default=4000, help="tamaño de lote")
    parser.add_argument(
        "--max-pairs",
        type=int,
        default=2_000_000,
        help="tope de pares distintos del baseline (guarda de memoria)",
    )
    parser.add_argument(
        "--reset-namespace",
        dest="reset",
        action="store_true",
        help="borra los nodos del namespace antes de sembrar (el MERGE es acumulativo)",
    )
    parser.add_argument(
        "--rebase-end",
        default=None,
        help="ISO datetime donde cae el final de la franja (default: ahora). El "
        "desplazamiento es constante: conserva orden e intervalos",
    )
    parser.add_argument("--window", default="5m", help="ventana del report (default 5m)")
    parser.add_argument("--stride", default="1m", help="paso del report (default 1m)")
    parser.add_argument("--datasets", default=None, help="report: coma-separados (default: todos)")
    parser.add_argument(
        "--dry-run", action="store_true", help="parsea y cuenta, sin escribir en ninguna base"
    )
    parser.add_argument(
        "--graph-activity",
        dest="graph_activity",
        action="store_true",
        help="load: escribir también las aristas de actividad en Neo4j. Apagado por "
        "defecto (ADR-19): el worker las marca con last_seen=ahora y la franja entera "
        "entraría en la ventana viva de la inferencia; el entrenamiento lee la "
        "actividad de ClickHouse y no las necesita",
    )
    args = parser.parse_args()

    if args.mode == "report":
        return run_report(
            args.datasets.split(",") if args.datasets else None,
            _duracion(args.window),
            _duracion(args.stride),
        )

    if args.mode == "reset":
        # El backbone de un dataset convive en el grafo con la telemetría viva: hay que
        # poder sacarlo sin volver a leer el archivo.
        from services.common.clients import get_neo4j_driver

        driver = get_neo4j_driver()
        try:
            borrados = reset_namespace(driver, args.namespace, args.batch)
        finally:
            driver.close()
        print(f"namespace '{args.namespace}': {borrados} nodos borrados de Neo4j")
        print(
            "Los eventos siguen en ClickHouse (con su columna `dataset`): el grafo "
            "es lo que comparte espacio con la telemetría viva, la tabla no."
        )
        return 0

    if not args.source or not args.path:
        parser.error("--source y --path son obligatorios en los modos seed y load")
    if args.benign_sample < 1:
        parser.error("--benign-sample tiene que ser >= 1")
    if args.since_seconds and args.until_seconds and args.since_seconds >= args.until_seconds:
        parser.error("--since-seconds tiene que ser menor que --until-seconds")

    redteam = load_redteam(args.redteam if SOURCES[args.source].labeled else None)
    if SOURCES[args.source].labeled:
        repetidas = LANL_REDTEAM_EVENTS - len(redteam)
        print(
            f"ground truth: {len(redteam)} tuplas distintas de red team desde "
            f"{args.redteam}"
            + (
                f" (el archivo trae {LANL_REDTEAM_EVENTS} filas: {repetidas} repetidas, "
                "el mismo evento aparece dos veces)"
                if repetidas > 0
                else ""
            )
        )
        if not redteam:
            print(
                "AVISO: el ground truth vino vacío. La carga va a entrar SIN "
                "positivos y el entrenamiento no tendría qué aprender."
            )

    if args.mode == "seed":
        run_seed(
            args.source,
            args.path,
            namespace=args.namespace,
            until=args.until_seconds,
            redteam=redteam,
            max_pairs=args.max_pairs,
            batch=args.batch,
            dry_run=args.dry_run,
            reset=args.reset,
        )
        return 0

    if not args.rebase_end:
        print(
            "AVISO: sin --rebase-end el origen temporal se calcula con el reloj de "
            "ESTA corrida. Cargando más de un --source, pasales a los tres el MISMO "
            "--rebase-end: si no, cada pilar aterriza corrido unos minutos y las "
            "identidades compartidas de LANL dejan de coincidir en la ventana, que "
            "es justo lo que hace valioso a este dataset."
        )
    fin = parse_utc(args.rebase_end) if args.rebase_end else None
    origin = rebase_origin(args.until_seconds, fin)
    run_load(
        args.source,
        args.path,
        origin=origin,
        namespace=args.namespace,
        dataset=args.dataset if args.dataset is not None else f"lanl-{args.source}",
        redteam=redteam,
        since=args.since_seconds,
        until=args.until_seconds,
        sample=args.benign_sample,
        seed=args.seed,
        limit=args.limit,
        batch=args.batch,
        dry_run=args.dry_run,
        graph_activity=args.graph_activity,
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
