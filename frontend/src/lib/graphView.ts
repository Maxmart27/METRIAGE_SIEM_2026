/**
 * Transformaciones de presentación sobre el subgrafo que sirve la API: agregan
 * aristas paralelas, pliegan objetos y miden saltos para que sea legible. Son
 * funciones puras y no tocan la detección ni la explicación, que leen el grafo
 * completo por su cuenta. Sin React, para poder probarlas con Node.
 */

import type {
  ClaseActivo,
  EdgeEstado,
  GraphEdgeData,
  GraphElements,
  GraphNodeData,
} from "@/api/types";
import type { IconKey } from "@/lib/graphIcons";

/** Los ocho tipos del ADR-10 (espejo de `services/common/graph.py`). */
export type EntityType =
  | "ip"
  | "host"
  | "usuario"
  | "cuenta"
  | "proceso"
  | "archivo"
  | "url"
  | "objeto_db";

/**
 * Un sujeto actúa y puede recibir una alerta; un objeto es la evidencia de lo que
 * alguien hizo (doctrina de `services/common/graph.py`). Los objetos son los que se
 * pliegan en meta-nodos.
 */
export const SUBJECT_TYPES: ReadonlySet<EntityType> = new Set<EntityType>([
  "ip",
  "host",
  "usuario",
  "cuenta",
]);

/** Etiqueta de Neo4j → tipo del ADR-10 (`LABEL_BY_ENTITY_TYPE` al revés). */
const TYPE_BY_LABEL: Record<string, EntityType> = {
  Ip: "ip",
  Host: "host",
  Usuario: "usuario",
  Cuenta: "cuenta",
  Proceso: "proceso",
  Archivo: "archivo",
  Url: "url",
  ObjetoDB: "objeto_db",
};

const KNOWN_TYPES = new Set<string>(Object.values(TYPE_BY_LABEL));

/**
 * Tipo de entidad de un nodo (espejo de `services/common/graph.py::entity_type_of`).
 *
 * Prioriza `labels[]` y cae al prefijo de la clave (`tipo:namespace:id`): la API
 * agrega sin etiquetas los nodos de la evidencia que ya no están en el grafo
 * (`_merge_evidence`). Lo que no se reconoce es `ip`, que viaja sin prefijo.
 */
export function entityTypeOf(id: string, labels?: string[]): EntityType {
  for (const l of labels ?? []) {
    const t = TYPE_BY_LABEL[l];
    // `:Host` convive como ancla con la etiqueta específica (ADR-10): si viene otra,
    // gana la otra.
    if (t && t !== "host") return t;
  }
  if ((labels ?? []).includes("Host")) return "host";

  const head = id.split(":", 1)[0];
  if (KNOWN_TYPES.has(head)) return head as EntityType;
  return "ip";
}

export function isSubject(t: EntityType): boolean {
  return SUBJECT_TYPES.has(t);
}

// Pictograma de cada nodo

/**
 * Clases de un host o una IP, en el orden en que las ofrece la ficha y con el texto
 * que comparten la ficha y la leyenda.
 */
export const CLASES_ACTIVO: ReadonlyArray<{ clase: ClaseActivo; etiqueta: string }> = [
  { clase: "workstation", etiqueta: "workstation" },
  { clase: "servidor", etiqueta: "servidor" },
  { clase: "basedatos", etiqueta: "servidor de BD" },
  { clase: "red", etiqueta: "equipo de red" },
  { clase: "otro", etiqueta: "otro" },
];

export function etiquetaDeClase(clase: ClaseActivo): string {
  return CLASES_ACTIVO.find((c) => c.clase === clase)?.etiqueta ?? clase;
}

/** Sólo un host o una IP tiene clase; el resto se dibuja por su tipo. */
export function tieneClase(t: EntityType): t is "ip" | "host" {
  return t === "ip" || t === "host";
}

const ICONO_POR_CLASE: Record<ClaseActivo, IconKey> = {
  workstation: "workstation",
  servidor: "servidor",
  basedatos: "basedatos",
  red: "red",
  otro: "equipo",
};

/**
 * Tipos sin clase. El `Record` sobre el resto de `EntityType` hace que un tipo nuevo
 * sin pictograma sea un error de compilación.
 */
const ICONO_POR_TIPO: Record<Exclude<EntityType, "ip" | "host">, IconKey> = {
  usuario: "usuario",
  // Los dos son sujetos y se dibujan iguales; cuál es lo dice la ficha.
  cuenta: "usuario",
  proceso: "proceso",
  archivo: "archivo",
  url: "url",
  objeto_db: "basedatos",
};

/**
 * Pictograma de un nodo. Un host o una IP usa la clase recibida (la elegida o la
 * sugerida, según `applyView`); sin una clase válida, la caja genérica. La clase la
 * resuelve la API (`services/soc_api/clase_activo.py`), no el frontend.
 *
 * Una tabla (`objeto_db`) y un servidor de BD comparten el cilindro: los distingue
 * la forma del aro.
 */
export function iconKeyOf(tipo: EntityType, clase?: unknown): IconKey {
  if (!tieneClase(tipo)) return ICONO_POR_TIPO[tipo];
  // `hasOwnProperty` y no `in`: «toString» también está «en» un objeto literal.
  return typeof clase === "string" && Object.prototype.hasOwnProperty.call(ICONO_POR_CLASE, clase)
    ? ICONO_POR_CLASE[clase as ClaseActivo]
    : "equipo";
}

/**
 * Nombre corto para dibujar: `usuario:demo:u.corp012` → `u.corp012`. El tipo ya lo
 * dice el pictograma, y el namespace no ayuda a leer un incidente.
 */
export function shortLabel(id: string): string {
  const head = id.split(":", 1)[0];
  if (!KNOWN_TYPES.has(head)) return id; // IP: se muestra entera

  // El id puede traer `:` (puertos, rutas): se parte sólo en los dos primeros.
  const parts = id.split(":");
  const rest = parts.slice(2).join(":") || parts[1] || id;
  if (rest.length <= 26) return rest;
  // Ruta larga: se muestran los dos últimos segmentos.
  const segs = rest.split("/").filter(Boolean);
  if (segs.length > 2) return `…/${segs.slice(-2).join("/")}`;
  return `${rest.slice(0, 25)}…`;
}

/**
 * Prioridad de dibujo: un par con varias relaciones usa el estado más alto. Es el
 * orden inverso de `_ESTADOS` en `routers/graph.py`. Sin estado (actividad que no
 * toca al sujeto) vale 0.
 */
export const ESTADO_RANK: Record<EdgeEstado, number> = {
  backbone: 1,
  autorizada: 2,
  nueva: 3,
  motivo: 4,
  graduada: 5,
  confirmada: 6,
};

const rank = (e: EdgeEstado | undefined): number => (e ? ESTADO_RANK[e] ?? 0 : 0);

const ETIQUETA_ESTADO: Record<EdgeEstado, string> = {
  confirmada: "confirmada maliciosa",
  graduada: "graduada por analista",
  motivo: "motivo de esta alerta",
  nueva: "nueva, fuera de esta alerta",
  autorizada: "actividad autorizada reciente",
  backbone: "backbone validado",
};

/**
 * Texto de cada estado, compartido por la leyenda y la ficha de la conexión. Sin
 * alerta (`/graph/node`), el motivo es la novedad del activo.
 */
export function etiquetaEstado(estado: EdgeEstado, conAlerta: boolean): string {
  if (estado === "motivo" && !conAlerta) return "conexión nueva";
  return ETIQUETA_ESTADO[estado];
}

/** Par no dirigido normalizado: A-B y B-A son la misma conexión. */
function pairKey(a: string, b: string): string {
  return a <= b ? `${a}${b}` : `${b}${a}`;
}

// Agregación de aristas

/**
 * Una línea por conexión, no por relación. Entre dos nodos puede haber a la vez
 * varias relaciones de backbone o de veredicto, una de actividad por protocolo y la
 * evidencia que agrega la API. La ficha (`GET /graph/edge`) también trata el par
 * como una sola conexión, sin tipo ni dirección.
 *
 * Conserva la suma de `count` y `bytes`, los conjuntos `types` y `protos`, y en
 * `multiplicity` cuántas relaciones hay debajo.
 */
export function aggregateEdges(
  edges: Array<{ data: GraphEdgeData }>,
): Array<{ data: GraphEdgeData }> {
  const byPair = new Map<string, { data: GraphEdgeData }>();

  for (const e of edges) {
    const d = e.data;
    const key = pairKey(d.source, d.target);
    const prev = byPair.get(key);

    if (!prev) {
      const [source, target] =
        d.source <= d.target ? [d.source, d.target] : [d.target, d.source];
      byPair.set(key, {
        data: {
          ...d,
          // Id determinista: hace reproducible el layout entre cargas.
          id: `pair:${source}${target}`,
          source,
          target,
          types: [d.type ?? ""].filter(Boolean),
          protos: [String(d.proto ?? "")].filter(Boolean),
          multiplicity: 1,
          // La dirección sólo se dibuja si todas las relaciones coinciden.
          directed: true,
          forward: d.source === source,
          count: Number(d.count ?? 0),
          bytes: Number(d.bytes ?? 0),
        },
      });
      continue;
    }

    const p = prev.data;
    p.count = Number(p.count ?? 0) + Number(d.count ?? 0);
    p.bytes = Number(p.bytes ?? 0) + Number(d.bytes ?? 0);
    p.multiplicity = Number(p.multiplicity ?? 1) + 1;

    const types = p.types as string[];
    if (d.type && !types.includes(d.type)) types.push(d.type);
    const protos = p.protos as string[];
    const proto = String(d.proto ?? "");
    if (proto && !protos.includes(proto)) protos.push(proto);

    // Dos relaciones en sentidos opuestos: la conexión se dibuja sin flecha.
    if ((d.source === p.source) !== Boolean(p.forward)) p.directed = false;

    // Gana el estado de mayor prioridad (`ESTADO_RANK`).
    if (rank(d.estado) > rank(p.estado)) p.estado = d.estado;
    p.validated = Boolean(p.validated) || Boolean(d.validated);
    p.graduated = Boolean(p.graduated) || Boolean(d.graduated);
    p.confirmed = Boolean(p.confirmed) || Boolean(d.confirmed);
    p.evidence = Boolean(p.evidence) || Boolean(d.evidence);
  }

  for (const { data } of byPair.values()) {
    (data.types as string[]).sort();
    (data.protos as string[]).sort();
    // `type` queda como representativo para los selectores de la hoja de estilos.
    data.type = (data.types as string[])[0] ?? data.type;
  }

  return [...byPair.values()];
}

// Distancia de salto

/**
 * Distancia en saltos desde las semillas (BFS no dirigido): alimenta los anillos
 * del layout. Los nodos inalcanzables (componentes sueltos, evidencia de un nodo ya
 * podado) quedan en `maxHop + 1`, en el anillo exterior.
 */
export function hopDistances(
  nodes: Array<{ data: GraphNodeData }>,
  edges: Array<{ data: GraphEdgeData }>,
  seeds: string[],
): Map<string, number> {
  const adj = new Map<string, string[]>();
  for (const { data } of edges) {
    if (!adj.has(data.source)) adj.set(data.source, []);
    if (!adj.has(data.target)) adj.set(data.target, []);
    adj.get(data.source)!.push(data.target);
    adj.get(data.target)!.push(data.source);
  }

  const hop = new Map<string, number>();
  const present = new Set(nodes.map((n) => n.data.id));
  let frontier = seeds.filter((s) => present.has(s));
  for (const s of frontier) hop.set(s, 0);

  let d = 0;
  while (frontier.length) {
    d += 1;
    const next: string[] = [];
    for (const id of frontier) {
      for (const nb of adj.get(id) ?? []) {
        if (hop.has(nb) || !present.has(nb)) continue;
        hop.set(nb, d);
        next.push(nb);
      }
    }
    frontier = next;
  }

  const outer = d + 1;
  for (const { data } of nodes) if (!hop.has(data.id)) hop.set(data.id, outer);
  return hop;
}

// Plegado de objetos en meta-nodos

/** Desde cuántos miembros se pliega: con 2 no se gana nada. */
export const MIN_GROUP = 3;

/** Plural legible para la etiqueta del meta-nodo. */
const PLURAL: Record<EntityType, string> = {
  ip: "IPs",
  host: "equipos",
  usuario: "usuarios",
  cuenta: "cuentas",
  proceso: "binarios",
  archivo: "archivos",
  url: "endpoints",
  objeto_db: "objetos de BD",
};

export const META_PREFIX = "meta:";

export function isMetaNode(id: string): boolean {
  return id.startsWith(META_PREFIX);
}

/**
 * Pliega los objetos que son hoja del subgrafo en un meta-nodo por `(sujeto, tipo de
 * arista, tipo de objeto)`: ocho `url:…` de un mismo puesto pasan a ser el chip «8
 * endpoints ▸». Un objeto de grado 1 no aporta topología.
 *
 * Nunca pliega un objetivo de la alerta (`risk: "incident"`), un nodo conservado
 * (`retained`) ni el seleccionado: el plegado no puede esconder lo que el analista
 * tiene que ver. `expanded` abre grupos sin volver a consultar la API.
 */
export function collapseObjects(
  nodes: Array<{ data: GraphNodeData }>,
  edges: Array<{ data: GraphEdgeData }>,
  opts: { expanded: ReadonlySet<string>; keep: ReadonlySet<string> },
): { nodes: Array<{ data: GraphNodeData }>; edges: Array<{ data: GraphEdgeData }> } {
  const degree = new Map<string, number>();
  const neighbour = new Map<string, string>();
  for (const { data } of edges) {
    degree.set(data.source, (degree.get(data.source) ?? 0) + 1);
    degree.set(data.target, (degree.get(data.target) ?? 0) + 1);
    neighbour.set(data.source, data.target);
    neighbour.set(data.target, data.source);
  }

  const byId = new Map(nodes.map((n) => [n.data.id, n]));

  // Agrupación determinista: la clave es texto canónico, no un hash.
  const groups = new Map<string, string[]>();
  for (const { data } of nodes) {
    const tipo = entityTypeOf(data.id, data.labels);
    if (isSubject(tipo)) continue;
    if (data.risk === "incident" || data.retained || opts.keep.has(data.id)) continue;
    if ((degree.get(data.id) ?? 0) !== 1) continue;

    const nb = neighbour.get(data.id);
    if (!nb) continue;
    const rel =
      edges.find(
        (e) =>
          (e.data.source === data.id && e.data.target === nb) ||
          (e.data.target === data.id && e.data.source === nb),
      )?.data.type ?? "";

    const key = `${META_PREFIX}${nb}${rel}${tipo}`;
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(data.id);
  }

  const folded = new Map<string, string>(); // miembro → meta-nodo
  const metaNodes: Array<{ data: GraphNodeData }> = [];
  /** Aristas auxiliares, no de datos: mantienen el chip de un grupo abierto junto a
   *  su sujeto en el layout. */
  const handles: Array<{ data: GraphEdgeData }> = [];

  for (const [key, members] of [...groups.entries()].sort()) {
    if (members.length < MIN_GROUP) continue;
    members.sort();
    const [sujeto, rel, tipo] = key.slice(META_PREFIX.length).split("");
    const abierto = opts.expanded.has(key);
    const risk = members.some((m) => byId.get(m)?.data.risk === "high")
      ? "high"
      : members.some((m) => byId.get(m)?.data.risk === "medium")
        ? "medium"
        : "low";
    const nombre = PLURAL[tipo as EntityType] ?? tipo;
    metaNodes.push({
      data: {
        id: key,
        meta: true,
        // El chip sigue dibujado con el grupo abierto: es lo que se clickea para volver
        // a cerrarlo (▸ abre, ▾ cierra).
        open: abierto,
        members,
        subject: sujeto,
        rel,
        tipo,
        count: members.length,
        risk: risk as GraphNodeData["risk"],
        short: abierto ? `▾ ${members.length} ${nombre}` : `${members.length} ${nombre} ▸`,
      },
    });
    if (abierto) {
      handles.push({
        data: {
          id: `handle:${key}`,
          source: key,
          target: sujeto,
          handle: true,
        },
      });
    } else {
      for (const m of members) folded.set(m, key);
    }
  }

  if (!metaNodes.length) return { nodes, edges };

  const outNodes = nodes.filter((n) => !folded.has(n.data.id)).concat(metaNodes);
  const outEdges = edges.map((e) => {
    const source = folded.get(e.data.source) ?? e.data.source;
    const target = folded.get(e.data.target) ?? e.data.target;
    if (source === e.data.source && target === e.data.target) return e;
    return { data: { ...e.data, source, target } };
  });

  // Las aristas redirigidas al meta-nodo quedan paralelas entre sí: se vuelven a
  // agregar. Los `handles` se suman después para no fundirse con una conexión real.
  return { nodes: outNodes, edges: aggregateEdges(outEdges).concat(handles) };
}

// Orquestación

export interface ViewOptions {
  /** Nodos desde los que se mide el salto (objetivos de la alerta o el buscado). */
  seeds: string[];
  /** Meta-nodos que el analista abrió. */
  expanded: ReadonlySet<string>;
  /** Nodo seleccionado: nunca se pliega, para no perderlo de vista. */
  selected?: string | null;
  /** Plegar objetos hoja en meta-nodos. */
  collapse: boolean;
}

export interface ViewResult extends GraphElements {
  resumen: {
    nodos0: number;
    nodos1: number;
    aristas0: number;
    aristas1: number;
    metas: number;
  };
}

/**
 * Del grafo que devuelve la API al que se dibuja: agregar aristas → plegar objetos →
 * medir saltos → decorar. Plegar antes de agregar dejaría aristas paralelas hacia el
 * meta-nodo; medir antes de plegar daría distancias de nodos que ya no están.
 *
 * Devuelve nodos y aristas ordenados por `id`: es parte de lo que hace que un mismo
 * incidente se dibuje siempre igual.
 */
export function applyView(data: GraphElements, opts: ViewOptions): ViewResult {
  const nodos0 = data.elements.nodes.length;
  const aristas0 = data.elements.edges.length;

  // Sólo aristas con los dos extremos presentes: Cytoscape lanza ante una colgante.
  const present = new Set(data.elements.nodes.map((n) => n.data.id));
  const sane = data.elements.edges.filter(
    (e) => present.has(e.data.source) && present.has(e.data.target),
  );

  let nodes = data.elements.nodes;
  let edges = aggregateEdges(sane);

  if (opts.collapse) {
    const keep = new Set<string>(opts.selected ? [opts.selected] : []);
    ({ nodes, edges } = collapseObjects(nodes, edges, { expanded: opts.expanded, keep }));
  }

  const hop = hopDistances(nodes, edges, opts.seeds);
  const metas = nodes.filter((n) => n.data.meta).length;

  const outNodes = nodes
    .map(({ data: d }) => {
      const tipo = d.meta ? (d.tipo as EntityType) : entityTypeOf(d.id, d.labels);
      const h = hop.get(d.id) ?? 99;
      return {
        data: {
          ...d,
          tipo,
          // Un meta-nodo es un chip de texto, sin pictograma. Un host o una IP usa la clase
          // elegida y, si no hay, la sugerida, tenue. `claseSinElegir` significa «nadie
          // eligió la clase», aunque el rol tampoco sugiera ninguna.
          ...(d.meta ? {} : { icono: iconKeyOf(tipo, d.clase ?? d.clase_sugerida) }),
          claseSinElegir: !d.meta && tieneClase(tipo) && !d.clase,
          sujeto: isSubject(tipo),
          hop: h,
          short: (d.short as string) ?? shortLabel(d.id),
          // Etiqueta permanente sólo donde hace falta; el resto aparece al pasar por
          // encima o al seleccionar.
          showLabel: Boolean(
            d.meta || d.risk === "incident" || d.risk === "high" || d.retained || h === 0,
          ),
        },
      };
    })
    .sort((a, b) => (a.data.id < b.data.id ? -1 : a.data.id > b.data.id ? 1 : 0));

  const outEdges: Array<{ data: GraphEdgeData }> = edges
    .map(({ data: d }) => ({
      data: {
        ...d,
        // Ancho por volumen, acotado. `mapData` extrapola fuera del rango y dibujaría
        // aristas enormes con un `count` alto.
        peso: Math.min(5, 1.2 + Math.log2(1 + Number(d.count ?? 0))),
      },
    }))
    .sort((a, b) => (a.data.id < b.data.id ? -1 : a.data.id > b.data.id ? 1 : 0));

  return {
    // `truncated` y `meta` son del servidor: dicen cuánto había antes del recorte.
    truncated: data.truncated,
    meta: data.meta,
    elements: { nodes: outNodes, edges: outEdges },
    resumen: {
      nodos0,
      nodos1: outNodes.length,
      aristas0,
      // Las aristas auxiliares no se cuentan: el contador habla de conexiones reales.
      aristas1: outEdges.filter((e) => !e.data.handle).length,
      metas,
    },
  };
}
