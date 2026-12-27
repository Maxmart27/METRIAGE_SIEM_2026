import { useCallback, useEffect, useMemo, useRef } from "react";
import type cytoscape from "cytoscape";
import CytoscapeComponent from "react-cytoscapejs";
import { COLORS, graphColors } from "@tokens";
import type { GraphElements } from "@/api/types";
import { useTheme } from "@/hooks/useTheme";
import { ICON_KEYS, OPACIDAD_SIN_ELEGIR, iconDataUri } from "@/lib/graphIcons";
import { isMetaNode } from "@/lib/graphView";

/** Paleta con colores resueltos: el canvas de Cytoscape no lee variables CSS. */
type Palette = ReturnType<typeof graphColors>;

/**
 * Hoja de estilos del grafo, función del tema. Otro tema produce otra hoja, y
 * `react-cytoscapejs` la aplica sin remontar el grafo ni volver a correr el layout.
 *
 * Cada nodo se lee en tres canales (pictogramas en `lib/graphIcons.ts`):
 *  - el dibujo dice qué es: pleno si un analista eligió la clase, tenue si es la
 *    sugerida;
 *  - el color y el grosor del aro dicen el riesgo;
 *  - la forma del aro separa sujetos (redondo) de objetos (cuadrado).
 * El interior tapa las aristas que pasan por detrás.
 */
const buildStyles = (g: Palette) => [
  {
    selector: "node",
    style: {
      // Objeto: aro cuadrado. La regla de los sujetos lo redondea.
      shape: "rectangle",
      "background-color": g.panel,
      "background-opacity": 1,
      // El pictograma ocupa poco más de la mitad del nodo para no rozar el aro
      // redondo. La imagen sale de la regla de cada `icono`.
      "background-fit": "none",
      "background-width": "58%",
      "background-height": "58%",
      "background-position-x": "50%",
      "background-position-y": "50%",
      // Sin etiqueta por defecto: con decenas de nodos, etiquetarlos a todos vuelve
      // ilegible el grafo. Las reglas de abajo la agregan donde hace falta.
      label: "",
      color: g.nodeLabel,
      "font-size": 9,
      "font-family": "JetBrains Mono, monospace",
      "text-valign": "bottom",
      "text-margin-y": 5,
      "text-wrap": "ellipsis",
      "text-max-width": 96,
      // Halo, para leer la etiqueta sobre una arista.
      "text-background-color": g.panel,
      "text-background-opacity": 0.88,
      "text-background-padding": 2,
      "text-background-shape": "rectangle",
      // Al alejar no se dibujan: se lee mejor y el render es más barato.
      "min-zoomed-font-size": 8,
      "text-events": "no",
      width: 28,
      height: 28,
      "border-width": 1.8,
      "border-color": g.low,
    },
  },
  // Sujeto: aro redondo.
  { selector: "node[?sujeto]", style: { shape: "ellipse" } },
  // Una regla por `icono` y no un `data(...)`: el color de los data URI depende del tema.
  ...ICON_KEYS.map((k) => ({
    selector: `node[icono="${k}"]`,
    style: { "background-image": iconDataUri(k, g.nodeIcon) },
  })),
  // Host o IP cuya clase nadie eligió: el dibujo va tenue («a confirmar en la
  // ficha»). El aro, que es el riesgo, no se atenúa.
  { selector: "node[?claseSinElegir]", style: { "background-image-opacity": OPACIDAD_SIN_ELEGIR } },
  // Etiqueta sólo donde importa
  { selector: "node[?showLabel]", style: { label: "data(short)", "z-index": 10 } },
  {
    selector: "node:selected, node.focused, node.hover",
    style: { label: "data(short)", "z-index": 30, "font-size": 10 },
  },
  // Riesgo: color y grosor del aro, y tamaño del nodo
  {
    selector: 'node[risk="incident"]',
    style: {
      "border-color": g.incident,
      "border-width": 3.6,
      width: 40,
      height: 40,
      "font-size": 10,
    },
  },
  {
    selector: 'node[risk="high"]',
    style: { "border-color": g.high, "border-width": 2.6, width: 32, height: 32 },
  },
  { selector: 'node[risk="medium"]', style: { "border-color": g.medium, "border-width": 2.2 } },
  { selector: 'node[risk="low"]', style: { "border-color": g.low } },
  // Meta-nodo: un grupo de objetos plegado. El borde punteado indica que se abre.
  {
    selector: "node[?meta]",
    style: {
      shape: "rectangle",
      "background-color": g.meta,
      "border-color": g.metaBorder,
      "border-width": 2,
      "border-style": "dashed",
      width: "data(metaWidth)",
      height: 26,
      label: "data(short)",
      "text-valign": "center",
      "text-margin-y": 0,
      "text-max-width": 140,
      "font-size": 9,
    },
  },
  // Grupo abierto: el mismo chip, hueco y con la flecha al revés (▾). Es el control
  // para volver a plegarlo.
  {
    selector: "node[?open]",
    style: {
      "background-opacity": 0.25,
      "border-style": "dotted",
    },
  },
  {
    selector: "edge",
    style: {
      width: "data(peso)",
      "line-color": g.edge,
      "curve-style": "bezier",
      // Abanico para las paralelas que queden después de la agregación.
      "control-point-step-size": 18,
      "target-arrow-shape": "none",
    },
  },
  // Un estilo por `estado`, que calcula la API (`_ESTADOS` en routers/graph.py).
  // Cada par tiene uno solo, así que estas reglas no compiten.
  // Backbone validado: atenuado y no oculto, porque es la referencia de lo normal.
  {
    selector: 'edge[estado="backbone"]',
    style: { "line-color": g.edgeValidated, opacity: 0.3, "z-index": 0 },
  },
  // Actividad sobre un par autorizado: el matiz del backbone, sin atenuar.
  {
    selector: 'edge[estado="autorizada"]',
    style: { "line-color": g.edgeActive, "line-style": "solid", opacity: 1, "z-index": 1 },
  },
  // Nueva, pero no es evidencia de esta alerta: punteado fino y atenuado, para no
  // confundirla con el motivo.
  {
    selector: 'edge[estado="nueva"]',
    style: {
      "line-color": g.edgeSuspicious,
      "line-style": "dashed",
      width: 1.2,
      opacity: 0.45,
      "z-index": 2,
    },
  },
  // Motivo de la alerta (sin alerta, la novedad del activo): punteada, sin flecha.
  {
    selector: 'edge[estado="motivo"]',
    style: { "line-color": g.edgeSuspicious, "line-style": "dashed", opacity: 1, "z-index": 3 },
  },
  // Graduada al backbone por el veredicto de un analista.
  {
    selector: 'edge[estado="graduada"]',
    style: { "line-color": g.edgeGraduated, "line-style": "solid", opacity: 1 },
  },
  // Confirmada maliciosa por un analista: gana sobre los demás estilos. Comparte el
  // rojo del motivo y se distingue por ser sólida, con flecha y con halo ámbar.
  {
    selector: 'edge[estado="confirmada"]',
    style: {
      "line-color": g.edgeConfirmed,
      "line-style": "solid",
      "target-arrow-shape": "triangle",
      "target-arrow-color": g.edgeConfirmed,
      "arrow-scale": 0.8,
      "underlay-color": g.edgeConfirmedHalo,
      "underlay-opacity": 0.3,
      "underlay-padding": 3,
      opacity: 1,
      "z-index": 20,
    },
  },
  // Evidencia de la alerta que ya no está en el grafo y se recupera de PostgreSQL.
  { selector: "edge[?evidence]", style: { "line-dash-pattern": [2, 4] } },
  // Activo conservado por un analista: aro doble, con el color del riesgo. Es una
  // propiedad del nodo y nunca una arista, que contaminaría la máscara de novedad
  // (ADR-2). Va después de las reglas de riesgo para ganarles el ancho.
  { selector: "node[?retained]", style: { "border-style": "double", "border-width": 4.5 } },
  // Seleccionado: un segundo aro por fuera, para no tapar el borde, que es el riesgo.
  {
    selector: "node:selected",
    style: {
      "outline-color": g.selected,
      "outline-width": 3,
      "outline-offset": 2,
      "outline-opacity": 1,
    },
  },
  // Arista seleccionada: se resalta y abre su ficha.
  {
    selector: "edge:selected",
    style: { "line-color": g.selected, width: 3.5, opacity: 1, "z-index": 30 },
  },
  // Tirante del grupo abierto: mantiene el chip junto a su sujeto en el layout. No
  // es una conexión del grafo, así que se dibuja apenas y no se puede seleccionar.
  {
    selector: "edge[?handle]",
    style: {
      "line-color": g.metaBorder,
      "line-style": "dotted",
      width: 1,
      opacity: 0.35,
      "target-arrow-shape": "none",
      events: "no",
      "z-index": 0,
    },
  },
  // Foco (ver `aplicarFoco`). No lleva `events: "no"`: hay que poder clickear un
  // elemento atenuado para mover el foco.
  { selector: ".dimmed", style: { opacity: 0.1, "text-opacity": 0, "z-index": 0 } },
  {
    selector: "edge.focused",
    style: {
      opacity: 1,
      "z-index": 25,
      label: "data(type)",
      "font-size": 8,
      "text-rotation": "autorotate",
      color: g.nodeLabel,
      "text-background-color": g.panel,
      "text-background-opacity": 0.9,
      "text-background-padding": 2,
    },
  },
];

/**
 * El layout corre en dos fases:
 *
 * 1. Semilla (`concentric`): anillos por distancia de salto. Con los elementos
 *    ordenados por `id` en `applyView`, da siempre las mismas posiciones.
 * 2. Relajación (`cose` con `randomize: false`): parte de esa semilla, así que es
 *    determinista, y acorta las aristas.
 *
 * Los anillos solos no alcanzan: cada arista cruza el círculo como una cuerda y hay
 * más del doble de cruces (`npm run check:graph` lo mide). A cambio, el radio final
 * no indica el salto.
 */
const LAYOUT_SEMILLA = {
  name: "concentric",
  animate: false,
  padding: 36,
  concentric: (n: cytoscape.NodeSingular) => 100 - (Number(n.data("hop")) || 0),
  levelWidth: () => 1, // un anillo por salto exacto
  minNodeSpacing: 28,
  spacingFactor: 1.1,
  avoidOverlap: true,
  nodeDimensionsIncludeLabels: true,
  startAngle: (3 / 2) * Math.PI,
  clockwise: true,
  sort: (a: cytoscape.NodeSingular, b: cytoscape.NodeSingular) =>
    a.id().localeCompare(b.id()),
};

const LAYOUT_RELAJADO = {
  name: "cose",
  animate: false,
  // Parte de la semilla y no de posiciones al azar.
  randomize: false,
  padding: 36,
  idealEdgeLength: 90,
  edgeElasticity: 60,
  nodeRepulsion: 18000,
  nodeOverlap: 16,
  componentSpacing: 120,
  gravity: 0.55,
  numIter: 1500,
  initialTemp: 180,
  coolingFactor: 0.95,
  nestingFactor: 1.2,
  nodeDimensionsIncludeLabels: true,
};

/** Semilla y relajación. Con `animate: false` las dos son síncronas: al volver ya
 *  están las posiciones finales. */
function acomodar(cy: cytoscape.Core): void {
  cy.layout(LAYOUT_SEMILLA).run();
  cy.layout(LAYOUT_RELAJADO).run();
  cy.fit(undefined, 30);
}

interface Props {
  data: GraphElements;
  onSelectNode?: (id: string) => void;
  /** Doble clic sobre un nodo: expande a K+1. */
  onExpandNode?: (id: string) => void;
  /** Clic sobre una conexión: abre su ficha (recibe sus extremos). */
  onSelectEdge?: (src: string, dst: string) => void;
  /** Clic sobre un meta-nodo: lo abre o lo cierra, sin consultar la API. */
  onToggleMeta?: (id: string) => void;
  /** Expone la instancia para los controles + − ⤢ de la página. */
  onReady?: (cy: cytoscape.Core) => void;
}

export function CytoscapeGraph({
  data,
  onSelectNode,
  onExpandNode,
  onSelectEdge,
  onToggleMeta,
  onReady,
}: Props) {
  const cyRef = useRef<cytoscape.Core | null>(null);
  const lastTap = useRef<{ id: string; at: number }>({ id: "", at: 0 });
  /** Id del elemento enfocado. Se guarda el id porque un refetch puede destruir el
   *  elemento. */
  const focused = useRef<string | null>(null);

  // Una hoja por tema, memoizada: con otra identidad en cada render,
  // `react-cytoscapejs` volvería a aplicar todo el estilo.
  const { theme } = useTheme();
  const styles = useMemo(() => buildStyles(graphColors(theme)), [theme]);

  // Memoizado por `data`, para que `react-cytoscapejs` no recalcule su diff sin necesidad.
  const elements = useMemo(() => {
    const nodes = data.elements.nodes.map((n) => ({
      data: {
        ...n.data,
        // El chip del meta-nodo crece con su texto.
        metaWidth: 30 + String(n.data.short ?? "").length * 5.4,
      },
    }));
    const ids = new Set(nodes.map((n) => n.data.id));
    // Cytoscape lanza ante una arista con un extremo inexistente: se descarta la
    // arista y se dibuja el resto.
    const edges = data.elements.edges.filter(
      (e) => ids.has(e.data.source) && ids.has(e.data.target),
    );
    if (edges.length !== data.elements.edges.length) {
      console.warn(
        `[metriage] ${data.elements.edges.length - edges.length} arista(s) con extremos ausentes en el subgrafo`,
      );
    }
    return CytoscapeComponent.normalizeElements({ nodes, edges });
  }, [data]);

  // Firma del subgrafo: un refresco con los mismos nodos y aristas no reacomoda el
  // canvas bajo el mouse.
  const signature = useMemo(
    () =>
      (elements as { data?: { id?: string } }[])
        .map((e) => e.data?.id ?? "")
        .join("|"),
    [elements],
  );

  /**
   * Atenúa todo lo que no sea el vecindario de lo seleccionado.
   *
   * Escribe clases a mano sobre el canvas. Es seguro mientras los elementos que
   * construye este componente nunca declaren `classes`: el `patch` de
   * `react-cytoscapejs` sólo las toca si difieren entre renders.
   */
  const aplicarFoco = useCallback((cy: cytoscape.Core, id: string | null) => {
    cy.batch(() => {
      cy.elements().removeClass("dimmed focused");
      if (!id) return;
      const sel = cy.getElementById(id);
      if (!sel || sel.empty()) return;
      // Dos variables aparte: `isNode()` es un type guard y TypeScript reduciría la
      // colección a `never` en la rama `else`.
      const comoNodo = sel as unknown as cytoscape.NodeSingular;
      const comoArista = sel as unknown as cytoscape.EdgeSingular;
      const barrio = sel.isNode()
        ? comoNodo.closedNeighborhood()
        : comoArista.connectedNodes().union(comoArista);
      barrio.addClass("focused");
      cy.elements().difference(barrio).addClass("dimmed");
    });
  }, []);

  // Sólo `CytoscapeComponent` agrega o quita elementos: calcula su diff contra las
  // props anteriores, y mutar el canvas por fuera lo desincroniza. Acá sólo se corre
  // el layout cuando cambió el conjunto de elementos, porque el patch no lo hace.
  useEffect(() => {
    const cy = cyRef.current;
    if (!cy || cy.destroyed() || cy.elements().length === 0) return;
    acomodar(cy);
    // El patch pudo quitar el elemento enfocado: se reaplica contra el grafo nuevo y,
    // si ya no está, `aplicarFoco` limpia el foco.
    aplicarFoco(cy, focused.current);
  }, [signature, aplicarFoco]);

  // El canvas cambia de tamaño con el breakpoint `xl:` y con la pantalla completa.
  useEffect(() => {
    const cy = cyRef.current;
    const cont = cy && !cy.destroyed() ? cy.container() : null;
    if (!cont) return;
    let t: number | undefined;
    const ro = new ResizeObserver(() => {
      window.clearTimeout(t);
      t = window.setTimeout(() => {
        const c = cyRef.current;
        if (c && !c.destroyed()) c.resize();
      }, 80);
    });
    ro.observe(cont);
    return () => {
      window.clearTimeout(t);
      ro.disconnect();
    };
  }, [signature]);

  // `CytoscapeComponent` destruye la instancia al desmontar: se suelta la referencia.
  useEffect(() => () => void (cyRef.current = null), []);

  // `react-cytoscapejs` invoca la prop `cy` en cada actualización, no sólo al
  // montar: de ahí el `removeListener` antes de registrar.
  const init = useCallback(
    (cy: cytoscape.Core) => {
      cyRef.current = cy;
      cy.removeListener("tap");
      cy.removeListener("mouseover");
      cy.removeListener("mouseout");

      cy.on("tap", "node", (evt) => {
        const node = evt.target as cytoscape.NodeSingular;
        const id = node.id();
        const now = Date.now();
        const doble = lastTap.current.id === id && now - lastTap.current.at < 300;
        lastTap.current = doble ? { id: "", at: 0 } : { id, at: now };

        // Un meta-nodo no existe en Neo4j: se abre o se cierra, y no se pide su ficha.
        if (isMetaNode(id)) {
          onToggleMeta?.(id);
          return;
        }
        if (doble) {
          onExpandNode?.(id);
          return;
        }
        focused.current = id;
        aplicarFoco(cy, id);
        onSelectNode?.(id);
      });

      cy.on("tap", "edge", (evt) => {
        const e = evt.target as cytoscape.EdgeSingular;
        focused.current = e.id();
        aplicarFoco(cy, e.id());
        onSelectEdge?.(e.data("source"), e.data("target"));
      });

      // Tocar el fondo limpia el foco.
      cy.on("tap", (evt) => {
        if (evt.target !== cy) return;
        focused.current = null;
        aplicarFoco(cy, null);
      });

      // El nombre de cualquier nodo aparece al pasar por encima.
      cy.on("mouseover", "node", (evt) =>
        (evt.target as cytoscape.NodeSingular).addClass("hover"),
      );
      cy.on("mouseout", "node", (evt) =>
        (evt.target as cytoscape.NodeSingular).removeClass("hover"),
      );

      onReady?.(cy);
    },
    [onSelectNode, onExpandNode, onSelectEdge, onToggleMeta, onReady, aplicarFoco],
  );

  return (
    <CytoscapeComponent
      elements={elements}
      stylesheet={styles}
      layout={LAYOUT_SEMILLA}
      style={{ width: "100%", height: "100%", backgroundColor: COLORS.panel }}
      minZoom={0.2}
      maxZoom={3}
      wheelSensitivity={0.2}
      cy={init}
    />
  );
}
