"""Vocabulario del grafo tipado: cómo se traduce un `Event` a nodos y aristas (ADR-10, ADR-11).

Define qué etiquetas lleva un nodo, qué arista corresponde a cada pilar y con qué `id`
entra cada extremo. Lo comparten quien escribe la actividad (`workers/sinks.py`), quien la
lee (`inference/loader.py`), quien la poda (`maintenance/retention.py`) y la SOC API. Es
puro: sin torch, sin driver de Neo4j y sin red.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from services.common.schemas import ENTITY_TYPES, Entity, Event

# Etiquetas de nodo

#: Super-etiqueta que lleva todo nodo del grafo (ADR-10).
SUPER_LABEL = "Activo"

#: Ancla de los nodos `ip` y `host`: sus `MERGE` buscan por `:Host` y las demás etiquetas se
#: agregan después con `SET`. Todo el repo tiene que usar la misma ancla: un `MERGE` por otra
#: etiqueta no encuentra el nodo existente e intenta crear un duplicado.
LEGACY_LABEL = "Host"

#: Tipos de entidad que anclan en `:Host`.
_LEGACY_ANCHORED: frozenset[str] = frozenset({"ip", "host"})

#: `Entity.type` → etiqueta. Cubre todos los `ENTITY_TYPES` (se verifica al importar).
#: `:Proceso` es el binario (nombre + hash), nunca la instancia: ésa queda en ClickHouse, o
#: el grafo explotaría (ADR-11).
LABEL_BY_ENTITY_TYPE: dict[str, str] = {
    "ip": "Ip",
    "host": "Host",
    "usuario": "Usuario",
    "url": "Url",
    "objeto_db": "ObjetoDB",
    "archivo": "Archivo",
    "cuenta": "Cuenta",
    "proceso": "Proceso",
}

#: Lista blanca de etiquetas: Cypher no las parametriza y hay que interpolarlas.
ALL_LABELS: frozenset[str] = frozenset(
    {SUPER_LABEL, LEGACY_LABEL, *LABEL_BY_ENTITY_TYPE.values()}
)

#: Una alerta se emite sólo sobre un sujeto: algo que actúa y que un analista puede aislar.
#: Un objeto (binario, URL, tabla) hace novedosa la arista de quien lo tocó y es evidencia,
#: pero no genera alertas propias (ADR-11).
SUBJECT_TYPES: frozenset[str] = frozenset({"ip", "host", "usuario", "cuenta"})
OBJECT_TYPES: frozenset[str] = frozenset({"proceso", "archivo", "url", "objeto_db"})


def anchor_label(tipo: str) -> str:
    """Etiqueta con la que se hace el `MERGE`: `:Host` para `ip` y `host`, `:Activo` el resto."""
    return LEGACY_LABEL if tipo in _LEGACY_ANCHORED else SUPER_LABEL


def extra_labels(tipo: str) -> list[str]:
    """Etiquetas que se agregan con `SET` tras el `MERGE`, sin la de ancla.

    Van ordenadas para que el texto del Cypher sea determinista.
    """
    ancla = anchor_label(tipo)
    try:
        propia = LABEL_BY_ENTITY_TYPE[tipo]
    except KeyError:
        raise KeyError(
            f"el tipo de entidad {tipo!r} no tiene etiqueta declarada en "
            f"LABEL_BY_ENTITY_TYPE (services/common/graph.py). Declarada: "
            f"{sorted(LABEL_BY_ENTITY_TYPE)}"
        ) from None
    return sorted({SUPER_LABEL, propia} - {ancla})


def label_set_suffix(tipo: str) -> str:
    """Sufijo `":Activo:Ip"` para un `SET` tras el `MERGE` de ancla; vacío si no agrega nada.

    El `SET` va como cláusula aparte, nunca dentro de `ON CREATE`/`ON MATCH`: un nodo que ya
    existía también tiene que recibir las etiquetas.
    """
    etiquetas = [assert_label(x) for x in extra_labels(tipo)]
    return (":" + ":".join(etiquetas)) if etiquetas else ""


def assert_label(label: str) -> str:
    """Devuelve `label` si está en la lista blanca; si no, lanza `ValueError`.

    Toda etiqueta que se interpola en un Cypher pasa por acá: podría venir de un `Event`, o
    sea, de la red.
    """
    if label not in ALL_LABELS:
        raise ValueError(
            f"etiqueta de nodo desconocida: {label!r}. Sólo se interpolan las "
            f"declaradas en services/common/graph.py: {sorted(ALL_LABELS)}"
        )
    return label


# Aristas de actividad: una clase por pilar (ADR-11)
_REL_BY_PILLAR: dict[str, str] = {
    "identity": "AUTENTICO_EN",
    "host": "EJECUTO",
    "network": "CONECTO",
    "appdb": "PIDIO",
}

#: El pilar 4 se parte según el destino: pedir una URL (`PIDIO`) o consultar un objeto de
#: base (`CONSULTO`).
_REL_APPDB_DB = "CONSULTO"

#: Tipo por defecto.
DEFAULT_REL = "CONECTO"

#: Aristas de actividad: con `count`, `bytes` y `last_seen`, y bajo TTL. No incluye el
#: backbone ni `CONFIRMADO_MALICIOSO`.
ACTIVITY_RELS: tuple[str, ...] = (
    "CONECTO",
    "AUTENTICO_EN",
    "EJECUTO",
    "PIDIO",
    "CONSULTO",
)

#: Patrón para un `MATCH` (`CONECTO|AUTENTICO_EN|...`), compartido por la lectura de la
#: ventana y la poda por TTL para que no se desincronicen.
ACTIVITY_REL_PATTERN: str = "|".join(ACTIVITY_RELS)

#: Backbone (ADR-1): lo sembrado y lo graduado por un veredicto de falso positivo. Sin TTL ni
#: contadores; es lo que anula la novedad estructural (ADR-2).
BACKBONE_RELS: tuple[str, ...] = ("VALIDADO", "MANTIENE_AUTORIZADO")
BACKBONE_REL_PATTERN: str = "|".join(BACKBONE_RELS)

#: Arista de siembra y prefijo de su `r.source` (`seed:nf-benign:unsw`). Es el único backbone
#: que lee el entrenamiento (`loader.fetch_training_backbone`): usar una graduación por
#: feedback sería una fuga temporal (`entrenamiento/training.md`).
SEED_REL: str = "VALIDADO"
SEED_SOURCE_PREFIX: str = "seed:"

#: Veredicto de amenaza confirmada. No es backbone (no atenúa la novedad) ni actividad (no
#: tiene TTL propio).
CONFIRMED_REL: str = "CONFIRMADO_MALICIOSO"

#: Pilar de cada arista de actividad (inverso de `_REL_BY_PILLAR`, más `CONSULTO`).
_PILLAR_BY_REL: dict[str, str] = {
    **{rel: pilar for pilar, rel in _REL_BY_PILLAR.items()},
    _REL_APPDB_DB: "appdb",
}

#: Los cuatro pilares, en el orden de los bloques de features y de las máscaras del ADR-12.
PILLARS: tuple[str, ...] = ("identity", "host", "network", "appdb")


# Canales de relación de la adyacencia (ADR-4, ADR-11)

#: Canal que agrupa a las dos aristas del backbone. No es un tipo de relación de Neo4j.
BACKBONE_CHANNEL: str = "BACKBONE"

#: Canales de `Σ_r w_r·Â_r`, en el orden de `rel_weight` en el `GraphConv`. Reordenarlos
#: invalida los checkpoints entrenados.
REL_CHANNELS: tuple[str, ...] = (*ACTIVITY_RELS, BACKBONE_CHANNEL)


def rel_channel_index(channels: tuple[str, ...] | list[str] | None = None) -> dict[str, int]:
    """Mapa `canal → posición` en la pila `(R, N, N)`, para no indexar por literal."""
    return {c: i for i, c in enumerate(channels if channels is not None else REL_CHANNELS)}


def relationship_type(event: Event) -> str:
    """Tipo de arista de actividad de un evento: por pilar, con el destino que desempata el 4."""
    if event.pillar == "appdb" and event.dst_entity.type == "objeto_db":
        return _REL_APPDB_DB
    return _REL_BY_PILLAR.get(event.pillar, DEFAULT_REL)


def rel_for_pillar(pillar: str, dst_id: str = "") -> str:
    """Igual que `relationship_type`, pero desde el pilar y el id del destino.

    Lo usa el entrenamiento, que arma la actividad desde `siem.events` sin un `Event`. Las
    dos tienen que dar lo mismo, o la adyacencia de entrenamiento y la de servicio difieren.
    """
    if pillar == "appdb" and entity_type_of(dst_id) == "objeto_db":
        return _REL_APPDB_DB
    return _REL_BY_PILLAR.get(pillar, DEFAULT_REL)


def pillar_of_rel(rel: str) -> str:
    """Pilar al que pertenece una arista de actividad (`CONSULTO` → `appdb`)."""
    return _PILLAR_BY_REL.get(rel, "network")


def dominant_rel(novel_edges: list[dict]) -> str:
    """Clase de arista más frecuente entre las novedosas; desempata el orden del ADR-11.

    La comparten el título de la alerta y el reporte ejecutivo.
    """
    conteo: dict[str, int] = {}
    for e in novel_edges:
        rel = e.get("rel") or DEFAULT_REL
        conteo[rel] = conteo.get(rel, 0) + 1
    if not conteo:
        return DEFAULT_REL
    orden = {rel: i for i, rel in enumerate(ACTIVITY_RELS)}
    return min(conteo, key=lambda r: (-conteo[r], orden.get(r, len(orden))))


@dataclass(frozen=True)
class LecturaDeRel:
    """Cómo se le describe al analista la novedad de una clase de arista (ADR-11).

    La comparten el título y la descripción de la alerta y la justificación del NLG.
    `como_origen` y `como_destino` llevan `{n}` (cantidad) y, en red, `{detalle}`
    (protocolo y puertos), según el extremo en que esté el sujeto.
    """

    titulo: str
    sustantivo: str
    hipotesis: str
    como_origen: str
    como_destino: str
    lectura: str


LECTURA_POR_REL: dict[str, LecturaDeRel] = {
    "CONECTO": LecturaDeRel(
        "Movimiento lateral",
        "conexión(es)",
        "posible movimiento lateral",
        "abrió {n} conexión(es) de red nunca antes validada(s){detalle} hacia",
        "recibió {n} conexión(es) de red nunca antes validada(s){detalle} desde",
        "Es compatible con movimiento lateral: enlaza pares que no forman parte de la "
        "topología autorizada.",
    ),
    "AUTENTICO_EN": LecturaDeRel(
        "Autenticación inusual",
        "autenticación(es)",
        "posible uso indebido de credenciales",
        "se autenticó en {n} host(s) donde nunca lo había hecho",
        "recibió {n} autenticación(es) de cuentas que nunca habían entrado en él",
        "Es compatible con el uso indebido de una credencial: una cuenta que aparece "
        "donde nunca había estado.",
    ),
    "EJECUTO": LecturaDeRel(
        "Ejecución inusual",
        "ejecución(es) de binario",
        "posible ejecución de una herramienta no autorizada",
        "ejecutó {n} binario(s) que nunca había ejecutado",
        "fue ejecutado por {n} host(s) que nunca lo habían ejecutado",
        "Es compatible con la ejecución de herramientas no autorizadas en el equipo.",
    ),
    "PIDIO": LecturaDeRel(
        "Petición inusual",
        "petición(es) HTTP",
        "posible acceso indebido a datos",
        "pidió {n} endpoint(s) que nunca había pedido",
        "recibió peticiones de {n} cliente(s) que nunca lo habían pedido",
        "Es compatible con acceso indebido a una aplicación: endpoints fuera de su uso "
        "habitual.",
    ),
    "CONSULTO": LecturaDeRel(
        "Consulta inusual",
        "consulta(s) a base de datos",
        "posible recolección de datos de una base",
        "consultó {n} objeto(s) de base de datos que nunca había consultado",
        "fue consultado por {n} origen(es) que nunca lo habían consultado",
        "Es compatible con recolección de datos desde una base: tablas fuera de su uso "
        "habitual.",
    ),
}


def lectura_de(rel: str | None) -> LecturaDeRel:
    """La lectura de `rel`; la de red para un tipo desconocido."""
    return LECTURA_POR_REL.get(rel or DEFAULT_REL, LECTURA_POR_REL[DEFAULT_REL])


def assert_relationship(rel: str) -> str:
    """Devuelve `rel` si es una arista de actividad; si no, lanza `ValueError`.

    Como en `assert_label`: el tipo de relación se interpola en el Cypher.
    """
    if rel not in ACTIVITY_RELS:
        raise ValueError(
            f"tipo de arista de actividad desconocido: {rel!r}. Declarados en "
            f"services/common/graph.py: {list(ACTIVITY_RELS)}"
        )
    return rel


# Identidad del extremo
def graph_node_id(entity: Entity, legacy: str = "") -> str:
    """`id` con el que el extremo entra al grafo.

    Gana `src_ip`/`dst_ip` si está: es la misma cadena que usan `siem.events`,
    `alerts.target_nodes`, `asset_metadata` y el frontend (`10.20.1.14`, `unsw:10.0.0.1`).
    Una entidad sin esa columna entra con su clave del ADR-10.
    """
    return legacy or (entity.key if entity.id else "")


def event_endpoints(event: Event) -> tuple[str, str]:
    """`(src, dst)` tal como entran al grafo. Cadena vacía si el extremo falta."""
    return (
        graph_node_id(event.src_entity, event.src_ip),
        graph_node_id(event.dst_entity, event.dst_ip),
    )


# Del id del nodo a su tipo y su ancla.
# Quien escribe un nodo desde un id (feedback, conservar, siembra) deriva el tipo de la
# clave del ADR-10: anclar siempre en `:Host` duplicaría un `:Activo:Usuario` existente y
# chocaría con la restricción de unicidad.

#: Aristas que se pueden escribir desde fuera del worker (lista blanca).
WRITABLE_RELS: frozenset[str] = frozenset({*BACKBONE_RELS, CONFIRMED_REL})


def parse_node_key(node_id: str) -> tuple[str, str, str] | None:
    """`(tipo, namespace, id)` si `node_id` es una clave del ADR-10; si no, `None`.

    Una IP, una IPv6 (`fe80::1`) o un id de NF (`unsw:10.0.0.1`) no son claves.
    """
    partes = node_id.split(":", 2)
    if len(partes) != 3 or partes[0] not in ENTITY_TYPES or not partes[2]:
        return None
    tipo, namespace, ident = partes
    return tipo, namespace, ident


def entity_type_of(node_id: str) -> str:
    """Tipo de entidad de un nodo a partir de su `id`; `"ip"` si no es una clave del ADR-10."""
    parsed = parse_node_key(node_id)
    return parsed[0] if parsed else "ip"


def is_subject(node_id: str) -> bool:
    """¿El nodo puede ser el activo de una alerta? (ver `SUBJECT_TYPES`)."""
    return entity_type_of(node_id) in SUBJECT_TYPES


def nombre_visible(node_id: str) -> str:
    """El `id` de la clave, para textos dirigidos al analista.

    `host:demo:WS-CONTA-014` → `WS-CONTA-014`; un id que no es clave queda igual.
    `privacy.Masker.texto` reconoce esta misma forma: si cambia acá, el nombre saldría en
    claro para un rol restringido.
    """
    parsed = parse_node_key(node_id)
    return parsed[2] if parsed else node_id


def _merge_node(var: str, campo: str, tipo: str) -> str:
    """`MERGE` por la etiqueta de ancla y, aparte, el `SET` de las demás etiquetas."""
    ancla = assert_label(anchor_label(tipo))
    sufijo = label_set_suffix(tipo)
    merge = f"MERGE ({var}:{ancla} {{id: e.{campo}}})"
    return merge + (f"\nSET {var}{sufijo}" if sufijo else "")


def backbone_cypher(rel: str, src_tipo: str, dst_tipo: str, *, on_create: str) -> str:
    """Cypher que hace `MERGE` de los dos extremos y de la arista `rel`, por cada `$edges`.

    `on_create` es el cuerpo del `ON CREATE SET` de la arista. Es idempotente y devuelve
    `escritas`, las aristas creadas o ya existentes.
    """
    if rel not in WRITABLE_RELS:
        raise ValueError(
            f"arista no escribible desde acá: {rel!r}. Válidas: {sorted(WRITABLE_RELS)}"
        )
    return (
        "UNWIND $edges AS e\n"
        f"{_merge_node('s', 'src', src_tipo)}\n"
        f"{_merge_node('d', 'dst', dst_tipo)}\n"
        f"MERGE (s)-[r:{rel}]->(d)\n"
        f"  ON CREATE SET {on_create}\n"
        "RETURN count(r) AS escritas"
    )


#: Aristas que escribe un veredicto y que revertirlo puede borrar. `VALIDADO` no está: lo
#: sembrado por un período de observación se deshace sólo con `unseed_t38_cypher`.
REVERTIBLE_RELS: frozenset[str] = frozenset({"MANTIENE_AUTORIZADO", CONFIRMED_REL})


#: Prefijo de `r.source` del backbone aprobado por un admin (ADR-29): `seed:t38:<lote>`. Es
#: la única siembra que se puede revertir. Lleva `SEED_SOURCE_PREFIX`, así que el
#: entrenamiento la leería como un período de baseline.
SEED_T38_PREFIX: str = f"{SEED_SOURCE_PREFIX}t38:"


def seed_t38_source(lote: int) -> str:
    """`r.source` de las aristas del lote `lote`."""
    return f"{SEED_T38_PREFIX}{int(lote)}"


def seed_t38_cypher(src_tipo: str, dst_tipo: str) -> str:
    """Cypher que siembra `[:VALIDADO]` de un lote aprobado, con su origen por arista.

    Un par que ya era backbone conserva su `source`, así que revertir este lote no lo toca.
    """
    return backbone_cypher(
        SEED_REL,
        src_tipo,
        dst_tipo,
        on_create=(
            "r.source = $source, r.lote = $lote, r.origen = e.origen, "
            "r.created_at = datetime()"
        ),
    )


def unseed_t38_cypher(src_tipo: str, dst_tipo: str) -> str:
    """Cypher que borra las aristas `[:VALIDADO]` de un lote: el inverso de `seed_t38_cypher`.

    Exige el lote y el `source` exactos: lo sembrado por un dataset, por la demo o por
    feedback no matchea nunca. No mira la dirección, porque el backbone es no dirigido.
    """
    s = f"(s:{assert_label(anchor_label(src_tipo))} {{id: e.src}})"
    d = f"(d:{assert_label(anchor_label(dst_tipo))} {{id: e.dst}})"
    return (
        "UNWIND $edges AS e\n"
        f"MATCH {s}-[r:{SEED_REL}]-{d}\n"
        "WHERE r.lote = $lote AND r.source = $source\n"
        "DELETE r\n"
        "RETURN count(r) AS borradas"
    )


def _match_node(var: str, campo: str, tipo: str) -> str:
    """`(var:Ancla {id: e.campo})` para un `MATCH`, con la misma ancla que el `MERGE`."""
    return f"({var}:{assert_label(anchor_label(tipo))} {{id: e.{campo}}})"


def unlink_cypher(rel: str, src_tipo: str, dst_tipo: str) -> str:
    """Cypher que revierte un veredicto: borra la arista dirigida `rel`, nunca un nodo.

    Devuelve `borradas`; un par que no existe no cuenta.
    """
    if rel not in REVERTIBLE_RELS:
        raise ValueError(
            f"arista no revertible: {rel!r}. Sólo se borran las que escribe un "
            f"veredicto: {sorted(REVERTIBLE_RELS)}"
        )
    s, d = _match_node("s", "src", src_tipo), _match_node("d", "dst", dst_tipo)
    return (
        "UNWIND $edges AS e\n"
        f"MATCH {s}-[r:{rel}]->{d}\n"
        "DELETE r\n"
        "RETURN count(r) AS borradas"
    )


def retain_cypher(tipo: str) -> str:
    """Cypher que marca nodos como conservados (`n.retained = true`), creándolos si faltan.

    Conservar es una propiedad del nodo, nunca una arista (ADR-8).
    """
    ancla = assert_label(anchor_label(tipo))
    sufijo = label_set_suffix(tipo)
    etiquetas = f"n{sufijo}, " if sufijo else ""
    return (
        "UNWIND $ids AS id\n"
        f"MERGE (n:{ancla} {{id: id}})\n"
        "  ON CREATE SET n.first_seen = datetime()\n"
        f"SET {etiquetas}n.retained = true\n"
        "RETURN count(n) AS conservados"
    )


def group_pairs_by_type(pairs: Iterable[dict]) -> dict[tuple[str, str], list[dict]]:
    """Agrupa `{"src", "dst", …}` por tipos de extremo: hace falta un Cypher por grupo."""
    grupos: dict[tuple[str, str], list[dict]] = {}
    for p in pairs:
        clave = (entity_type_of(p["src"]), entity_type_of(p["dst"]))
        grupos.setdefault(clave, []).append(p)
    return grupos


def group_ids_by_type(ids: Iterable[str]) -> dict[str, list[str]]:
    """Agrupa ids de nodo por `entity_type_of`."""
    grupos: dict[str, list[str]] = {}
    for i in ids:
        grupos.setdefault(entity_type_of(i), []).append(i)
    return grupos


# Un tipo de entidad nuevo sin etiqueta rompe el arranque, no un lote a la mitad.
_sin_etiqueta = [t for t in ENTITY_TYPES if t not in LABEL_BY_ENTITY_TYPE]
if _sin_etiqueta:  # pragma: no cover - es una guarda de import
    raise KeyError(
        f"tipos de entidad sin etiqueta de grafo: {_sin_etiqueta}. "
        f"Declaralos en LABEL_BY_ENTITY_TYPE (services/common/graph.py)."
    )
