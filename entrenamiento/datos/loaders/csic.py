"""Loader de CSIC 2010 HTTP (Torrano Giménez, Pérez Villegas & Álvarez Marañón, 2010), pilar 4.

61.065 peticiones etiquetadas contra una tienda web (`tienda1`): 36.000 normales y 25.065
anómalas (SQLi, XSS, inyección de comandos, path traversal). Arista `ip --PIDIO--> url`
(ADR-11). Lee `entrenamiento/datos/raw/csic_database.csv`, la variante tabulada del release,
no los tres `.txt` originales.

    python -m entrenamiento.datos.loaders.csic --mode seed  --path … --seed-rows 20000
    python -m entrenamiento.datos.loaders.csic --mode load  --path … --offset 20000 --graph-activity
    python -m entrenamiento.datos.loaders.csic --mode report --datasets csic

## Decisiones

**D1 · El cliente se sintetiza.** CSIC no trae IP de cliente: `host` es el servidor y la
cookie es un `JSESSIONID` distinto por fila. Sin un origen no hay arista ni alerta, y la
cookie como nodo daría 61.065 nodos de grado 1. El loader crea `--clients N` direcciones
`10.90.0.*`; sólo las `--attacker-clients K` últimas emiten peticiones anómalas. Las normales
se reparten entre todas: un atacante sin historia benigna sería novedad por ser él, no por lo
que pidió. **Costo:** la identidad correlaciona con la etiqueta. El id no es feature del
modelo, pero **el F1 de CSIC no es comparable con el de LANL**.

**D2 · El nodo `url` es el path, sin query.** Son 1.643 endpoints contra 13.498 URLs con
query (ADR-11: un nodo exige un conjunto acotado). El query y el cuerpo quedan en ClickHouse.

**D3 · `raw_message` es el payload HTTP real**, decodificado en **latin-1** (`%F1` = ñ): con
UTF-8 queda mojibake en la plantilla de Drain3 y en la búsqueda del analista.

**D4 · Los bytes son los de la petición.** CSIC no trae el tamaño de la respuesta, así que
`in_bytes = 0` en todas las filas: ese 0 es «sin dato», no «no hubo tráfico».

**D5 · La etiqueta se copia, no se interpreta.** `classification` → `Event.label`, y `attack`
es `"anomalous"` para todas. CSIC no tipifica el ataque: derivar «SQLi» con una heurística
propia sería medirse contra la propia regla. `outcome` queda en `"unknown"`: no hay código de
respuesta y «anómala» no es «falló».

**D6 · Baseline disjunto, por filas.** No hay marca temporal: `--seed-rows N` toma las primeras
N filas y `--offset N` empieza donde aquél terminó. El seed descarta las anómalas.

**D7 · El tiempo sintético sale de un hash.** El CSV está ordenado por clase; repartir por
posición apilaría los ataques al final de la línea temporal y dejaría la validación sin
positivos.

## Límite de la medición

De las 25.065 anómalas, 19.557 (78 %) van a los 28 endpoints legítimos con la inyección en el
query o el cuerpo: **no hay novedad estructural**, sólo el payload las distingue. Las otras
5.508 (22 %) van a 1.613 endpoints que sólo aparecen en ataques, y ahí sí aplica el ADR-2.
`--dry-run` con `--offset` imprime ese reparto para la franja a cargar.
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
import csv  # noqa: E402
import gzip  # noqa: E402
import sys  # noqa: E402
import zlib  # noqa: E402
from collections.abc import Iterable, Iterator  # noqa: E402
from dataclasses import dataclass, field  # noqa: E402
from datetime import UTC, datetime, timedelta  # noqa: E402
from urllib.parse import unquote_plus, urlsplit  # noqa: E402

from services.common.graph import backbone_cypher  # noqa: E402
from services.common.schemas import ENTITY_TYPES, Entity, Event  # noqa: E402

from entrenamiento.nfdata import parse_utc  # noqa: E402

# --- El dataset, en números ---
#: Filas de datos de `csic_database.csv` (sin la cabecera). Medido.
CSIC_ROWS = 61_065

#: Peticiones normales (`classification = 0`).
CSIC_NORMAL = 36_000

#: Peticiones anómalas (`classification = 1`): 41,0 %. Es la tasa base de un testbed, no la
#: de una red real (LANL: 0,0000713 %; ADR-17).
CSIC_ANOMALOUS = 25_065

#: Endpoints (paths) distintos en el archivo: el universo de nodos `url`.
CSIC_ENDPOINTS = 1_643

#: Namespace del ADR-10: separa estos nodos de la telemetría viva y de otros datasets.
DEFAULT_NAMESPACE = "csic"

#: Etiqueta de procedencia en `siem.events.dataset`.
DEFAULT_DATASET = "csic"

#: Pilar del ADR-11. Es constante: CSIC no se puede cargar como otro pilar.
PILLAR = "appdb"

#: Tipos de `Entity` de los extremos, en orden `(origen, destino)`.
ENDPOINT_TYPES: tuple[str, str] = ("ip", "url")

# Guarda de import: un error en estas tablas rompe el arranque, no una carga a la mitad.
for _t in ENDPOINT_TYPES:
    if _t not in ENTITY_TYPES:  # pragma: no cover
        raise ValueError(f"tipo de entidad desconocido en el loader de CSIC: {_t!r}")
if PILLAR not in ("identity", "host", "network", "appdb"):  # pragma: no cover
    raise ValueError(f"pilar desconocido: {PILLAR!r}")


# --- Columnas ---
#: La primera columna del CSV **no tiene nombre** y lleva `Normal`/`Anomalous`.
COL_CLASE = ""

#: Las columnas que lee este loader; las demás se ignoran.
COLUMNAS_USADAS: tuple[str, ...] = (
    COL_CLASE,
    "Method",
    "host",
    "cookie",
    "lenght",  # sic: el typo está en la cabecera del CSV
    "content",
    "classification",
    "URL",
)

#: Campo ausente en `raw_message` (un GET no tiene cuerpo). Es una palabra para que la
#: plantilla de Drain3 no dependa de un signo.
_SIN_DATO = "none"

#: Con UTF-8, `A%F1adir` no daría `Añadir` (D3).
_URL_ENCODING = "latin-1"


def _texto(fila: dict[str, str], col: str) -> str:
    """Campo de la fila como texto limpio; `""` si falta o es `None`."""
    return (fila.get(col) or "").strip()


def decodificar(valor: str) -> str:
    """Query string o cuerpo `application/x-www-form-urlencoded`, legible (D3).

    Un byte mal formado se reemplaza: no puede cortar la carga.
    """
    if not valor:
        return ""
    return unquote_plus(valor, encoding=_URL_ENCODING, errors="replace")


def partir_url(valor: str) -> tuple[str, str, int]:
    """Columna `URL` → `(path, query sin decodificar, puerto)`.

    La columna trae el protocolo pegado (`… HTTP/1.1`). El `netloc` se descarta y el puerto
    no entra en la identidad del nodo (D2).
    """
    crudo = valor.strip().split(" ", 1)[0]
    partes = urlsplit(crudo)
    path = partes.path or "/"
    try:
        puerto = partes.port or 80
    except ValueError:  # netloc con puerto no numérico
        puerto = 80
    return path, partes.query, puerto


def longitud_declarada(valor: str) -> int:
    """`lenght` (`"Content-Length: 68"`) → 68; 0 si la columna viene vacía."""
    texto = valor.rsplit(":", 1)[-1].strip()
    try:
        return max(0, int(texto))
    except ValueError:
        return 0


# --- El traductor de etiquetas ---
# CSIC etiqueta la **petición**. `dataset.fetch_attack_nodes` la lleva a nodo-ventana: un
# cliente es positivo en una ventana si emitió al menos una petición anómala en ella.
_CLASE_A_LABEL = {"normal": 0, "anomalous": 1}


def label_de_fila(fila: dict[str, str]) -> int:
    """`0`/`1` desde la fila, exigiendo que las **dos** columnas coincidan.

    Un archivo recortado o reordenado a mano entrenaría con la etiqueta de otra fila sin
    dar error. Levanta `ValueError` si no coinciden o si alguna falta.
    """
    texto = _texto(fila, COL_CLASE).lower()
    numero = _texto(fila, "classification")
    if texto not in _CLASE_A_LABEL:
        raise ValueError(f"clase desconocida en la columna sin nombre: {texto!r}")
    if numero not in ("0", "1"):
        raise ValueError(f"`classification` no es 0 ni 1: {numero!r}")
    if _CLASE_A_LABEL[texto] != int(numero):
        raise ValueError(f"etiqueta incoherente: {texto!r} contra classification={numero!r}")
    return int(numero)


# --- D1: la población de clientes sintetizada ---
#: Rango propio de los clientes sintéticos: no se confunde con la telemetría viva.
CLIENT_SUBNET = "10.90.0."

#: Último octeto del primer cliente.
CLIENT_BASE = 10

DEFAULT_CLIENTS = 16
DEFAULT_ATTACKERS = 2


@dataclass(frozen=True)
class ClientPool:
    """La población de clientes que inventa este loader (D1).

    `benignos` sólo emite tráfico normal; `atacantes` emite las peticiones anómalas **y**
    también tráfico normal.
    """

    benignos: tuple[str, ...]
    atacantes: tuple[str, ...]

    @property
    def todos(self) -> tuple[str, ...]:
        """Los que pueden emitir tráfico **normal**: la población entera."""
        return self.benignos + self.atacantes

    def describir(self) -> str:
        return (
            f"clientes sintetizados: {len(self.todos)} "
            f"({len(self.atacantes)} atacante(s): {', '.join(self.atacantes)}). "
            "CSIC no trae IP de cliente: la identidad del sujeto la construye este "
            "loader, no el dataset (ver D1 en el docstring del módulo)."
        )


def build_client_pool(
    clients: int = DEFAULT_CLIENTS, attackers: int = DEFAULT_ATTACKERS
) -> ClientPool:
    """`ClientPool` con `clients` direcciones, las últimas `attackers` atacantes."""
    if clients < 2:
        raise ValueError("hacen falta al menos 2 clientes para que el grafo tenga estructura")
    if not 0 < attackers < clients:
        raise ValueError(f"--attacker-clients tiene que estar entre 1 y {clients - 1}")
    ips = tuple(f"{CLIENT_SUBNET}{CLIENT_BASE + i}" for i in range(clients))
    return ClientPool(benignos=ips[: clients - attackers], atacantes=ips[clients - attackers :])


def assign_client(pool: ClientPool, clave: str, es_anomala: bool, seed: int = 0) -> str:
    """Qué cliente emitió esta petición (id desnudo, sin tipo ni namespace).

    Las anómalas salen **sólo** de los atacantes; las normales, de cualquiera. Reparte por
    CRC32 del `JSESSIONID` y no por posición, porque el archivo está ordenado por clase.
    """
    grupo = pool.atacantes if es_anomala else pool.todos
    return grupo[zlib.crc32(f"{seed}|{clave}".encode()) % len(grupo)]


def synthetic_time(clave: str, minutes: float, end: datetime, seed: int = 0) -> datetime:
    """Instante sintético de una petición, en `[end - minutes, end)` (D7).

    Por hash y no por posición: el orden por clase del archivo no llega a la línea temporal,
    y la misma fila con la misma `--seed` cae siempre en el mismo instante.
    """
    frac = zlib.crc32(f"{seed}|t|{clave}".encode()) / 2**32
    # `1 - frac`: `end` es el extremo ABIERTO de la ventana de inferencia, y con `frac` una
    # petición podría caer exactamente ahí.
    return end - timedelta(seconds=minutes * 60.0 * (1.0 - frac))


# --- Traductor: fila cruda → Event ---
# `src_ip`/`dst_ip` llevan la clave del ADR-10: `loader.fetch_node_features` agrupa por esas
# columnas. Sin la clave, el nodo entra al modelo con las features en cero y nada falla.
def _con_claves(src: Entity, dst: Entity, **kwargs) -> Event:
    """Arma el `Event` con la clave del ADR-10 también en las columnas legacy."""
    return Event(src_entity=src, dst_entity=dst, src_ip=src.key, dst_ip=dst.key, **kwargs)


def csic_row_to_event(
    fila: dict[str, str],
    *,
    when: datetime,
    pool: ClientPool,
    namespace: str = DEFAULT_NAMESPACE,
    dataset: str = DEFAULT_DATASET,
    seed: int = 0,
) -> Event:
    """Una petición del CSV → `Event` del pilar 4."""
    label = label_de_fila(fila)
    cookie = _texto(fila, "cookie")
    metodo = _texto(fila, "Method").upper() or "GET"
    path, query, puerto = partir_url(_texto(fila, "URL"))
    cuerpo = _texto(fila, "content")

    cliente = assign_client(pool, cookie, bool(label), seed)
    query_txt = decodificar(query)
    cuerpo_txt = decodificar(cuerpo)

    # D4: request-target + cuerpo, como viajaron
    objetivo = path + (f"?{query}" if query else "")
    out_bytes = len(objetivo.encode("utf-8", "replace")) + (
        longitud_declarada(_texto(fila, "lenght")) or len(cuerpo.encode("utf-8", "replace"))
    )

    return _con_claves(
        Entity(type="ip", id=cliente, namespace=namespace),
        Entity(type="url", id=path, namespace=namespace),
        event_time=when,
        host=_texto(fila, "host"),
        # Hay credenciales en el payload (`login=…&pwd=…`), pero las escribió el cliente:
        # no son un usuario autenticado.
        user="",
        src_port=0,
        dst_port=puerto,
        proto="HTTP",
        event_type="http",
        # D3: siempre las cuatro claves, para que la plantilla de Drain3 tenga aridad fija
        raw_message=(
            f"http method={metodo} path={path} "
            f"query={query_txt or _SIN_DATO} body={cuerpo_txt or _SIN_DATO}"
        ),
        in_bytes=0,
        out_bytes=out_bytes,
        label=label,
        # D5: CSIC no tipifica el ataque
        attack="anomalous" if label else "",
        dataset=dataset,
        pillar=PILLAR,
        action="http_request",
        # sin código de respuesta: «anómala» no es «falló»
        outcome="unknown",
    )


# --- Extremos, sin construir el Event ---
# El seed descarta casi todas las filas que lee, y construir un `Event` de pydantic para cada
# una es caro. `test_los_extremos_del_atajo_coinciden_con_los_del_event` fija que este atajo no se
# desincronice del traductor.
def endpoint_ids(fila: dict[str, str], pool: ClientPool, *, seed: int = 0) -> tuple[str, str]:
    """`(id de cliente, id de endpoint)` **desnudos**, sin tipo ni namespace."""
    label = label_de_fila(fila)
    cliente = assign_client(pool, _texto(fila, "cookie"), bool(label), seed)
    path, _query, _puerto = partir_url(_texto(fila, "URL"))
    return cliente, path


def endpoint_keys(
    fila: dict[str, str], pool: ClientPool, namespace: str, *, seed: int = 0
) -> tuple[str, str]:
    """Los dos extremos como claves del ADR-10, listas para Neo4j."""
    src_tipo, dst_tipo = ENDPOINT_TYPES
    src_id, dst_id = endpoint_ids(fila, pool, seed=seed)
    return (
        Entity(type=src_tipo, id=src_id, namespace=namespace).key,
        Entity(type=dst_tipo, id=dst_id, namespace=namespace).key,
    )


# --- Lectura en streaming ---
@dataclass
class Stats:
    """Contadores de una carga."""

    leidas: int = 0
    antes_del_offset: int = 0
    malformadas: int = 0
    muestreadas_fuera: int = 0
    emitidos: int = 0
    positivos: int = 0
    motivos: dict[str, int] = field(default_factory=dict)

    def malformada(self, motivo: str) -> None:
        self.malformadas += 1
        self.motivos[motivo] = self.motivos.get(motivo, 0) + 1


def iter_rows(path: str) -> Iterator[dict[str, str]]:
    """Filas del CSV como diccionarios, en streaming.

    `-` lee stdin y un `.gz` se abre con `gzip`. Usa `csv.DictReader` porque hay comas
    dentro de comillas (la cabecera `Accept`).
    """
    if path == "-":
        yield from csv.DictReader(sys.stdin)
        return
    abrir = gzip.open if path.endswith(".gz") else open
    with abrir(path, "rt", encoding="utf-8", errors="replace", newline="") as fh:  # type: ignore[operator]
        yield from csv.DictReader(fh)


def iter_records(
    rows: Iterable[dict[str, str]],
    *,
    offset: int = 0,
    max_rows: int | None = None,
    stats: Stats,
) -> Iterator[tuple[int, dict[str, str]]]:
    """Filas válidas de `[offset, offset + max_rows)`, con su índice.

    El corte es por **posición** (D6). `max_rows` cuenta filas leídas después del `offset`,
    no eventos emitidos.
    """
    for i, fila in enumerate(rows):
        # Sobre el índice crudo, antes de validar: así `--seed-rows N` y `--offset N` se
        # emparejan exactamente aunque haya filas rotas.
        if i < offset:
            stats.antes_del_offset += 1
            continue
        if max_rows is not None and i >= offset + max_rows:
            return
        stats.leidas += 1
        if None in fila:  # la fila trae más campos que la cabecera
            stats.malformada("campos de más")
            continue
        faltantes = [c for c in COLUMNAS_USADAS if c not in fila]
        if faltantes:
            stats.malformada(f"sin columna {faltantes[0]!r}")
            continue
        try:
            label_de_fila(fila)
        except ValueError as exc:
            stats.malformada(str(exc).split(":")[0])
            continue
        if not _texto(fila, "URL"):
            stats.malformada("URL vacía")
            continue
        yield i, fila


def keep_benign(clave: str, sample: int, seed: int = 0) -> bool:
    """`True` si esta petición **normal** sobrevive al muestreo.

    Por hash, como `assign_client`. Las anómalas nunca se muestrean: son ground truth.
    """
    if sample <= 1:
        return True
    return zlib.crc32(f"{seed}|s|{clave}".encode()) % sample == 0


def iter_events(
    rows: Iterable[dict[str, str]],
    *,
    pool: ClientPool,
    end: datetime,
    minutes: float,
    namespace: str = DEFAULT_NAMESPACE,
    dataset: str = DEFAULT_DATASET,
    offset: int = 0,
    max_rows: int | None = None,
    sample: int = 1,
    seed: int = 0,
    limit: int | None = None,
    stats: Stats,
) -> Iterator[Event]:
    """Los `Event` de la franja, ya muestreados, etiquetados y con su instante."""
    for _i, fila in iter_records(rows, offset=offset, max_rows=max_rows, stats=stats):
        cookie = _texto(fila, "cookie")
        if not label_de_fila(fila) and not keep_benign(cookie, sample, seed):
            stats.muestreadas_fuera += 1
            continue
        evento = csic_row_to_event(
            fila,
            when=synthetic_time(cookie, minutes, end, seed),
            pool=pool,
            namespace=namespace,
            dataset=dataset,
            seed=seed,
        )
        stats.emitidos += 1
        stats.positivos += evento.label
        yield evento
        if limit is not None and stats.emitidos >= limit:
            return


# --- Neo4j — backbone del período de baseline (D6) ---
# El Cypher sale de `graph.backbone_cypher`, que valida las etiquetas contra una lista blanca.
# No se escribe `last_seen`: un nodo de backbone no se poda, y ponerle «ahora» falsearía el
# dato con el que se decide la poda.
_ON_CREATE_SEED = "r.since = datetime(), r.source = $source"


def seed_cypher() -> str:
    """`MERGE [:VALIDADO]` para el par `(ip, url)` de este dataset."""
    src_tipo, dst_tipo = ENDPOINT_TYPES
    return backbone_cypher("VALIDADO", src_tipo, dst_tipo, on_create=_ON_CREATE_SEED)


def namespace_prefixes(namespace: str) -> list[str]:
    """Prefijos de `id` que pertenecen a un namespace, uno por tipo de entidad.

    Llevan el tipo adelante (`url:csic:`), así que no pueden alcanzar un id de la telemetría
    viva, que usa namespace vacío.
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

    En lotes porque un `DETACH DELETE` único sobre miles de nodos agota la memoria de Neo4j.
    El bucle es en Python porque sirve en toda la serie 5: `CALL {} IN TRANSACTIONS` está
    deprecada y su reemplazo pide 5.23+.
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
    path: str,
    *,
    pool: ClientPool,
    namespace: str,
    seed_rows: int,
    seed: int,
    batch: int,
    dry_run: bool,
    reset: bool,
) -> tuple[Stats, set[tuple[str, str]]]:
    """Siembra el backbone con los pares del **período de baseline**.

    Sólo filas **normales**: una petición del ataque en el backbone quedaría legítima para
    siempre (D6). Devuelve también los pares.
    """
    stats = Stats()
    pares: set[tuple[str, str]] = set()
    for _i, fila in iter_records(iter_rows(path), max_rows=seed_rows, stats=stats):
        if label_de_fila(fila):
            continue
        pares.add(endpoint_keys(fila, pool, namespace, seed=seed))
    stats.emitidos = len(pares)

    endpoints = {d for _s, d in pares}
    print(
        f"baseline = primeras {seed_rows} filas: {stats.leidas} leídas, "
        f"{len(pares)} pares distintos sobre {len(endpoints)} endpoints"
        + (f", {stats.malformadas} malformadas" if stats.malformadas else "")
    )
    print("  " + pool.describir())
    if dry_run:
        print("(--dry-run: no se escribió nada en Neo4j)")
        return stats, pares

    from services.common.clients import get_neo4j_driver

    driver = get_neo4j_driver()
    try:
        if reset:
            borrados = reset_namespace(driver, namespace)
            print(f"namespace '{namespace}': {borrados} nodos borrados de Neo4j")
        cypher = seed_cypher()
        lote = [{"src": s, "dst": d} for s, d in sorted(pares)]
        origen = f"seed:csic:{namespace}"
        with driver.session() as session:
            for i in range(0, len(lote), batch):
                session.run(cypher, edges=lote[i : i + batch], source=origen)
                print(f"  sembrados {min(i + batch, len(lote))}/{len(lote)}")
    finally:
        driver.close()
    src_tipo, dst_tipo = ENDPOINT_TYPES
    print(f"backbone sembrado: {len(pares)} aristas [:VALIDADO] ({src_tipo} -> {dst_tipo})")
    return stats, pares


def familias_de_anomalia(
    path: str,
    *,
    pool: ClientPool,
    namespace: str,
    offset: int,
    seed: int,
    max_rows: int | None = None,
) -> tuple[int, int]:
    """`(anómalas sobre endpoint conocido, anómalas sobre endpoint nuevo)`.

    El baseline son las filas anteriores al `offset`: lo que sembró `--mode seed
    --seed-rows N` con N = offset.
    """
    conocidos: set[str] = set()
    basura = Stats()
    for _i, fila in iter_records(iter_rows(path), max_rows=offset, stats=basura):
        if not label_de_fila(fila):
            conocidos.add(endpoint_keys(fila, pool, namespace, seed=seed)[1])

    viejos = nuevos = 0
    for _i, fila in iter_records(iter_rows(path), offset=offset, max_rows=max_rows, stats=Stats()):
        if not label_de_fila(fila):
            continue
        if endpoint_keys(fila, pool, namespace, seed=seed)[1] in conocidos:
            viejos += 1
        else:
            nuevos += 1
    return viejos, nuevos


def run_load(
    path: str,
    *,
    pool: ClientPool,
    namespace: str,
    dataset: str,
    end: datetime,
    minutes: float,
    offset: int,
    max_rows: int | None,
    sample: int,
    seed: int,
    limit: int | None,
    batch: int,
    dry_run: bool,
    graph_activity: bool = False,
) -> Stats:
    """Carga la franja por el mismo pipeline que los workers.

    Con `graph_activity=False` (default, ADR-19) los eventos van sólo a ClickHouse, de donde
    lee el entrenamiento. Para ver los incidentes en el frontend hace falta
    `--graph-activity`: la inferencia arma la ventana desde el grafo.
    """
    stats = Stats()
    eventos = iter_events(
        iter_rows(path),
        pool=pool,
        end=end,
        minutes=minutes,
        namespace=namespace,
        dataset=dataset,
        offset=offset,
        max_rows=max_rows,
        sample=sample,
        seed=seed,
        limit=limit,
        stats=stats,
    )

    if dry_run:
        primeros: list[Event] = []
        plantillas: set[str] = set()
        contar = _contador_de_plantillas()
        for evento in eventos:
            if len(primeros) < 3:
                primeros.append(evento)
            if contar is not None:
                plantillas.add(contar(evento.raw_message))
        for evento in primeros:
            print(
                f"  {evento.event_time.isoformat()} pilar={evento.pillar} "
                f"{evento.src_ip} -> {evento.dst_ip} action={evento.action} "
                f"out_bytes={evento.out_bytes} label={evento.label}"
            )
            print(f"      raw_message={evento.raw_message[:160]!r}")
        resumen(stats, pool, sample, dataset, end, minutes, plantillas=len(plantillas) or None)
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
            print(f"  cargados {enviados} eventos (anómalos: {stats.positivos})")
            lote = []
    if lote:
        process_batch(lote, sinks)
        enviados += len(lote)

    resumen(stats, pool, sample, dataset, end, minutes)
    print(
        "actividad en Neo4j: "
        + ("sí (--graph-activity)" if graph_activity else "no (ADR-19: sólo ClickHouse)")
    )
    return stats


def _contador_de_plantillas():
    """`raw_message -> hash de plantilla`, o `None` si Drain3 no está instalado.

    Mide cuántas plantillas produce el payload HTTP contra el tope `drain_max_clusters`
    (4096). Drain3 es dependencia del worker, no del host: sin ella el `--dry-run` sigue.
    """
    try:
        from services.workers.templating import extract_template
    except Exception:  # pragma: no cover - depende del entorno del host
        return None
    return lambda raw: extract_template(raw)[1]


def resumen(
    stats: Stats,
    pool: ClientPool,
    sample: int,
    dataset: str,
    end: datetime,
    minutes: float,
    plantillas: int | None = None,
) -> None:
    """Cierre de una carga: conteos, tasa base, muestreo y clientes sintetizados (D1, ADR-17)."""
    tasa = (100.0 * stats.positivos / stats.emitidos) if stats.emitidos else 0.0
    inicio = end - timedelta(minutes=minutes)
    print(
        f"\n[csic] carga terminada · dataset={dataset!r}\n"
        f"  filas antes del offset {stats.antes_del_offset}\n"
        f"  filas leídas           {stats.leidas}\n"
        f"  descartadas (muestreo) {stats.muestreadas_fuera}   [1 de cada {sample}]\n"
        f"  malformadas            {stats.malformadas}"
        + (f"   {stats.motivos}" if stats.motivos else "")
        + f"\n  eventos emitidos       {stats.emitidos}\n"
        f"  anómalos               {stats.positivos}   -> tasa base {tasa:.4f} %\n"
        f"  ventana temporal       [{inicio.isoformat()} … {end.isoformat()})"
    )
    if plantillas is not None:
        print(
            f"  plantillas de Drain3   {plantillas}   (D3: el payload HTTP real, "
            "contra el tope drain_max_clusters=4096)"
        )
    print("  " + pool.describir())
    print(
        "  NOTA: la tasa base de arriba es la de ESTA franja; la del archivo entero "
        f"es {100.0 * CSIC_ANOMALOUS / CSIC_ROWS:.1f} %. Las dos son de un testbed, no "
        "de una red real (LANL: 0,0000713 %): el F1 de este pilar no es comparable "
        "con el de los otros."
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
    baseline y la carga se solaparon (fuga temporal).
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
            "con filas ANTERIORES a las que cargaste, y con los MISMOS --clients / "
            "--attacker-clients / --seed? (--seed-rows N del seed == --offset N de "
            "la carga). Ver entrenamiento/training.md."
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
        description="Loader de CSIC 2010 HTTP (Torrano Giménez et al., 2010) → "
        "ClickHouse/Neo4j. Pilar 4: ip --PIDIO--> url."
    )
    parser.add_argument(
        "--mode",
        choices=("seed", "load", "report", "reset"),
        default="load",
        help="seed = backbone del período de baseline · load = eventos · "
        "report = ventanas con novedad estructural · "
        "reset = borra del grafo los nodos del namespace, sin sembrar nada",
    )
    parser.add_argument("--path", help="ruta al csic_database.csv, o - para leer stdin")
    parser.add_argument("--namespace", default=DEFAULT_NAMESPACE, help="namespace del ADR-10")
    parser.add_argument(
        "--dataset",
        default=DEFAULT_DATASET,
        help="etiqueta de procedencia en siem.events (default: csic)",
    )
    parser.add_argument(
        "--seed-rows",
        type=int,
        default=None,
        help="seed: el baseline son las primeras N filas (emparejar con --offset N "
        "de la carga). CSIC no tiene columna temporal: el corte es por fila",
    )
    parser.add_argument(
        "--offset",
        type=int,
        default=0,
        help="load: saltea las primeras N filas (emparejar con --seed-rows N del seed)",
    )
    parser.add_argument(
        "--rows", type=int, default=None, help="load: cuántas filas leer después del --offset"
    )
    parser.add_argument("--limit", type=int, default=None, help="máximo de eventos a emitir")
    parser.add_argument(
        "--benign-sample",
        type=int,
        default=1,
        help="conserva 1 de cada N peticiones NORMALES (default 1 = todas). Las "
        "anómalas nunca se muestrean",
    )
    parser.add_argument("--seed", type=int, default=0, help="semilla del reparto (reproducible)")
    parser.add_argument("--batch", type=int, default=2000, help="tamaño de lote")
    parser.add_argument(
        "--clients",
        type=int,
        default=DEFAULT_CLIENTS,
        help=f"clientes sintéticos (default {DEFAULT_CLIENTS}). CSIC no trae IP de "
        "cliente: ver D1 en el docstring del módulo",
    )
    parser.add_argument(
        "--attacker-clients",
        type=int,
        default=DEFAULT_ATTACKERS,
        help=f"cuántos de ellos emiten las peticiones anómalas (default {DEFAULT_ATTACKERS})",
    )
    parser.add_argument(
        "--minutes",
        type=float,
        default=4.0,
        help="largo de la línea temporal sintética (default 4.0, menor que la "
        "ventana de inferencia para que la franja entre entera)",
    )
    parser.add_argument(
        "--rebase-end",
        default=None,
        help="ISO datetime donde cae el final de la franja (default: ahora). "
        "Para entrenar conviene atrasarlo y no contaminar la ventana viva",
    )
    parser.add_argument(
        "--reset-namespace",
        dest="reset",
        action="store_true",
        help="borra los nodos del namespace antes de sembrar (el MERGE es acumulativo)",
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
        "defecto (ADR-19), pero **necesario** para ver el incidente en el frontend: "
        "la inferencia arma la ventana desde el grafo",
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

    if not args.path:
        parser.error("--path es obligatorio en los modos seed y load")
    if args.benign_sample < 1:
        parser.error("--benign-sample tiene que ser >= 1")
    if args.minutes <= 0:
        parser.error("--minutes tiene que ser > 0")

    try:
        pool = build_client_pool(args.clients, args.attacker_clients)
    except ValueError as exc:
        parser.error(str(exc))

    if args.mode == "seed":
        if not args.seed_rows:
            parser.error(
                "--seed-rows es obligatorio en el modo seed: sin corte, el backbone "
                "se siembra con las mismas filas que se cargan y `novel_edges` queda "
                "en 0 para siempre (fuga temporal)"
            )
        run_seed(
            args.path,
            pool=pool,
            namespace=args.namespace,
            seed_rows=args.seed_rows,
            seed=args.seed,
            batch=args.batch,
            dry_run=args.dry_run,
            reset=args.reset,
        )
        return 0

    if not args.offset:
        print(
            "AVISO: --offset 0 carga desde la primera fila, o sea las mismas que "
            "sembraron el backbone. `novel_edges` va a dar 0 y el modelo le va a "
            "ajustar ruido. Emparejá --offset N con el --seed-rows N del seed."
        )
    fin = parse_utc(args.rebase_end) if args.rebase_end else None
    fin = fin or datetime.now(UTC)

    if args.dry_run and args.offset:
        viejos, nuevos = familias_de_anomalia(
            args.path,
            pool=pool,
            namespace=args.namespace,
            offset=args.offset,
            seed=args.seed,
            max_rows=args.rows,
        )
        total = viejos + nuevos
        pct = (100.0 * nuevos / total) if total else 0.0
        print(
            f"\nfamilias de anomalía en la franja (baseline = filas [0, {args.offset})):\n"
            f"  sobre endpoint YA conocido  {viejos}   -> sin novedad estructural: "
            "la señal está sólo en el payload\n"
            f"  sobre endpoint NUEVO        {nuevos}   ({pct:.1f} %) -> «este cliente "
            "nunca había pedido este endpoint» (ADR-2)\n"
        )

    run_load(
        args.path,
        pool=pool,
        namespace=args.namespace,
        dataset=args.dataset,
        end=fin,
        minutes=args.minutes,
        offset=args.offset,
        max_rows=args.rows,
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
