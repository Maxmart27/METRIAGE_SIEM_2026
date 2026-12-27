/**
 * Verificación de `src/lib/graphView.ts`: las transformaciones de presentación
 * del grafo de incidentes. Compila los módulos TS en memoria con el esbuild que
 * trae Vite y los ejerce con Node, sin sumar un runner de tests.
 *
 *   npm run check:graph
 *
 * El fixture es una respuesta real de `GET /graph/incident/{id}?k=2` (36 nodos,
 * 225 aristas), con las aristas paralelas por protocolo y los objetos de grado 2
 * que estas transformaciones resuelven.
 */
import { build } from "esbuild";
import { readFileSync } from "node:fs";
import { fileURLToPath, pathToFileURL } from "node:url";
import { dirname, join } from "node:path";

const aqui = dirname(fileURLToPath(import.meta.url));

/** Compila un módulo TS en memoria y lo importa. */
async function cargar(...ruta) {
  const { outputFiles } = await build({
    entryPoints: [join(aqui, "..", "src", "lib", ...ruta)],
    bundle: true,
    format: "esm",
    write: false,
    logLevel: "error",
  });
  return import("data:text/javascript;base64," + Buffer.from(outputFiles[0].text).toString("base64"));
}

const mod = await cargar("graphView.ts");
const {
  applyView,
  aggregateEdges,
  shortLabel,
  entityTypeOf,
  isMetaNode,
  etiquetaEstado,
  iconKeyOf,
  CLASES_ACTIVO,
} = mod;
const { ICON_KEYS, ICON_BODY, iconDataUri } = await cargar("graphIcons.ts");

const fixture = JSON.parse(
  readFileSync(join(aqui, "fixtures", "inc4995-k2.json"), "utf-8"),
);
const semillas = fixture.elements.nodes
  .filter((n) => n.data.risk === "incident")
  .map((n) => n.data.id);
const correr = (opts = {}) =>
  applyView(JSON.parse(JSON.stringify(fixture)), {
    seeds: semillas,
    expanded: new Set(),
    selected: null,
    collapse: true,
    ...opts,
  });

let fallos = 0;
const check = (nombre, ok, detalle = "") => {
  if (!ok) fallos++;
  console.log(`${ok ? "  ok  " : "FALLA"}  ${nombre}${detalle ? `  — ${detalle}` : ""}`);
};

const a = correr();
const b = correr();

// Determinismo: el mismo incidente se dibuja siempre igual.
check(
  "determinismo — dos corridas producen el mismo grafo",
  JSON.stringify(a.elements) === JSON.stringify(b.elements),
);
const ids = a.elements.nodes.map((n) => n.data.id);
check(
  "nodos ordenados por id (lo que ancla el layout concéntrico)",
  JSON.stringify(ids) === JSON.stringify([...ids].sort()),
);
const eids = a.elements.edges.map((e) => e.data.id);
check("aristas ordenadas por id", JSON.stringify(eids) === JSON.stringify([...eids].sort()));

// No se pierde ni se inventa nada
const presentes = new Set(ids);
const colgando = a.elements.edges.filter(
  (e) => !presentes.has(e.data.source) || !presentes.has(e.data.target),
);
check(
  "ninguna arista con un extremo ausente (Cytoscape lanza y tumba la pantalla)",
  colgando.length === 0,
  `${colgando.length} colgando`,
);
const sumaCruda = fixture.elements.edges.reduce((s, e) => s + Number(e.data.count ?? 0), 0);
const agregadas = aggregateEdges(fixture.elements.edges);
const sumaAgg = agregadas.reduce((s, e) => s + Number(e.data.count ?? 0), 0);
check(
  "agregar aristas conserva la suma de `count`",
  sumaCruda === sumaAgg,
  `${sumaCruda} vs ${sumaAgg}`,
);
check(
  "la multiplicidad total iguala las aristas crudas",
  agregadas.reduce((s, e) => s + Number(e.data.multiplicity), 0) ===
    fixture.elements.edges.length,
);

// El plegado no puede esconder al objetivo de la alerta: es lo que el analista
// tiene que ver.
const objetivo = a.elements.nodes.find((n) => n.data.risk === "incident");
check(
  "el objetivo de la alerta sigue dibujado y etiquetado",
  Boolean(objetivo) && objetivo.data.showLabel === true,
  objetivo?.data.id,
);
const crudo = new Map(fixture.elements.nodes.map((n) => [n.data.id, n.data]));
const miembros = a.elements.nodes.filter((n) => n.data.meta).flatMap((n) => n.data.members);
check(
  "ningún objetivo ni activo conservado quedó plegado",
  miembros.every((m) => crudo.get(m)?.risk !== "incident" && !crudo.get(m)?.retained),
  `${miembros.length} miembros plegados`,
);

// El plegado agrupa, no esconde
const meta = a.elements.nodes.find((n) => n.data.meta);
check("se formó al menos un meta-nodo sobre el fixture", Boolean(meta), meta?.data.short);
if (meta) {
  check("el id del meta-nodo se reconoce como tal", isMetaNode(meta.data.id));
  const abierto = correr({ expanded: new Set([meta.data.id]) });
  check(
    "expandirlo devuelve todos sus miembros",
    meta.data.members.every((m) => abierto.elements.nodes.some((n) => n.data.id === m)),
    `${meta.data.members.length} miembros`,
  );
  // Plegar y replegar: el chip sigue dibujado con el grupo abierto porque es lo
  // que se clickea para volver a cerrarlo.
  const chip = abierto.elements.nodes.find((n) => n.data.id === meta.data.id);
  check("con el grupo abierto, el chip sigue dibujado", Boolean(chip));
  check("el chip abierto se marca como abierto", chip?.data.open === true);
  check(
    "la flecha del chip indica hacia donde va el click",
    String(meta.data.short).includes("\u25b8") && String(chip?.data.short).includes("\u25be"),
    `cerrado "${meta.data.short}"  abierto "${chip?.data.short}"`,
  );
  const tirante = abierto.elements.edges.find((e) => e.data.handle);
  check("el chip abierto queda atado a su sujeto", Boolean(tirante));
  check(
    "el tirante no cuenta como conexion",
    abierto.resumen.aristas1 ===
      abierto.elements.edges.filter((e) => !e.data.handle).length,
  );
  check(
    "replegar vuelve EXACTAMENTE al estado plegado",
    JSON.stringify(correr().elements) === JSON.stringify(a.elements),
  );

}
const sinColapso = correr({ collapse: false });
check(
  "sin colapso no queda ningún meta-nodo",
  sinColapso.elements.nodes.every((n) => !n.data.meta),
);

// Identidad y etiquetas
check("shortLabel acorta la clave del ADR-10", shortLabel("usuario:demo:u.corp012") === "u.corp012");
check("shortLabel deja entera la IP legacy", shortLabel("10.20.1.14") === "10.20.1.14");
check("entityTypeOf cae al prefijo cuando no hay labels", entityTypeOf("url:demo:/a/b") === "url");
check("entityTypeOf de una IP desnuda da `ip`", entityTypeOf("10.20.1.14") === "ip");
check(
  "entityTypeOf prefiere la etiqueta específica sobre el ancla `:Host`",
  entityTypeOf("x", ["Activo", "Host", "Usuario"]) === "usuario",
);

// Pictogramas. La clase de un host o una IP la resuelve la API
// (`services/soc_api/clase_activo.py`, con sus tests); acá se verifica cómo se
// dibuja lo que llega.
check(
  "cada clase de host/IP tiene su dibujo; «otro» y lo desconocido, la caja",
  iconKeyOf("host", "workstation") === "workstation" &&
    iconKeyOf("ip", "servidor") === "servidor" &&
    iconKeyOf("ip", "basedatos") === "basedatos" &&
    iconKeyOf("host", "red") === "red" &&
    iconKeyOf("host", "otro") === "equipo" &&
    iconKeyOf("ip") === "equipo" &&
    iconKeyOf("ip", "impresora") === "equipo" &&
    iconKeyOf("ip", "toString") === "equipo", // una clave heredada no es una clase
);
check(
  "la ficha ofrece las cinco clases y cada una dibuja algo distinto de la caja salvo «otro»",
  CLASES_ACTIVO.length === 5 &&
    CLASES_ACTIVO.every(({ clase }) => (iconKeyOf("host", clase) === "equipo") === (clase === "otro")),
);
check(
  "usuario y cuenta comparten la persona, y la clase no cambia lo que no es host/IP",
  iconKeyOf("usuario") === "usuario" &&
    iconKeyOf("cuenta") === "usuario" &&
    iconKeyOf("usuario", "servidor") === "usuario" &&
    iconKeyOf("url", "red") === "url" &&
    iconKeyOf("objeto_db") === "basedatos",
);
const TIPOS_ADR10 = ["ip", "host", "usuario", "cuenta", "proceso", "archivo", "url", "objeto_db"];
check(
  "los ocho tipos del ADR-10 tienen pictograma",
  TIPOS_ADR10.every((t) => ICON_KEYS.includes(iconKeyOf(t))),
);
const SVG_COLOR = "#4fa3d9";
const malos = ICON_KEYS.filter((k) => {
  const uri = iconDataUri(k, SVG_COLOR);
  const svg = decodeURIComponent(uri.slice(uri.indexOf(",") + 1));
  const aperturas = (svg.match(/</g) ?? []).length;
  const cierres = (svg.match(/>/g) ?? []).length;
  return !(
    ICON_BODY[k].length > 0 &&
    uri.startsWith("data:image/svg+xml") &&
    !uri.includes("#") && // un `#` sin escapar corta el URI
    svg.startsWith("<svg") &&
    svg.endsWith("</svg>") &&
    aperturas === cierres &&
    svg.includes(`stroke="${SVG_COLOR}"`) &&
    !svg.includes("currentColor") // un data URI no hereda color: tiene que venir resuelto
  );
});
check(
  "cada pictograma da un data URI bien formado y con el color resuelto",
  malos.length === 0,
  malos.length ? `mal: ${malos.join(", ")}` : `${ICON_KEYS.length} pictogramas`,
);

// Los tres estados de un host o una IP: clase elegida (pleno), sólo sugerida
// (tenue) y ninguna (caja tenue).
const conClases = JSON.parse(JSON.stringify(fixture));
const hostsDelFixture = conClases.elements.nodes.filter(
  (n) => n.data.labels?.includes("Ip") || n.data.labels?.includes("Host"),
);
const [elegido, sugerido, ninguno] = hostsDelFixture;
Object.assign(elegido.data, { clase: "servidor", clase_sugerida: "workstation" });
Object.assign(sugerido.data, { clase: null, clase_sugerida: "workstation" });
Object.assign(ninguno.data, { clase: null, clase_sugerida: null });
const anotada = applyView(conClases, { seeds: semillas, expanded: new Set(), selected: null, collapse: false });
const nodoAnotado = (id) => anotada.elements.nodes.find((n) => n.data.id === id).data;
check(
  "con clase elegida: su dibujo, pleno (la sugerida no la pisa)",
  nodoAnotado(elegido.data.id).icono === "servidor" && !nodoAnotado(elegido.data.id).claseSinElegir,
);
check(
  "sin elegir: la sugerida, tenue",
  nodoAnotado(sugerido.data.id).icono === "workstation" && nodoAnotado(sugerido.data.id).claseSinElegir,
);
check(
  "sin elegir ni sugerencia: la caja, también tenue",
  nodoAnotado(ninguno.data.id).icono === "equipo" && nodoAnotado(ninguno.data.id).claseSinElegir,
);
const dibujados = a.elements.nodes.filter((n) => !n.data.meta);
const SUJETOS = ["ip", "host", "usuario", "cuenta"];
check(
  "todo nodo dibujado lleva un pictograma conocido y la forma de su aro",
  dibujados.every(
    (n) => ICON_KEYS.includes(n.data.icono) && n.data.sujeto === SUJETOS.includes(n.data.tipo),
  ),
  `${dibujados.length} nodos`,
);
check(
  "sólo un host/IP puede quedar tenue: el resto se dibuja por su tipo",
  dibujados.every((n) => !n.data.claseSinElegir || ["ip", "host"].includes(n.data.tipo)),
);
check(
  "un meta-nodo no lleva pictograma ni queda tenue (es un chip de texto)",
  a.elements.nodes
    .filter((n) => n.data.meta)
    .every((n) => n.data.icono === undefined && !n.data.claseSinElegir),
);

// Un par con varias relaciones se dibuja con el estado de mayor prioridad.
const estadoDelPar = (...estados) =>
  aggregateEdges(
    estados.map((estado, i) => ({
      data: { id: `r${i}`, source: "u", target: "dc", ...(estado ? { estado } : {}) },
    })),
  )[0].data.estado;
check("backbone + actividad sobre el par = autorizada", estadoDelPar("backbone", "autorizada") === "autorizada");
check("backbone + evidencia de la alerta = motivo", estadoDelPar("autorizada", "backbone", "motivo") === "motivo");
check("graduada gana al motivo (el analista ya la autorizó)", estadoDelPar("motivo", "graduada") === "graduada");
check("confirmada gana a todo", estadoDelPar("graduada", "confirmada", "motivo") === "confirmada");
check("sin estado (no toca al sujeto) pierde contra el backbone", estadoDelPar(undefined, "backbone") === "backbone");
check(
  "una respuesta sin `estado` agrega sin inventarlo",
  agregadas.every((e) => e.data.estado === undefined),
);
check(
  "sin alerta, el motivo se llama «conexión nueva»",
  etiquetaEstado("motivo", true) === "motivo de esta alerta" &&
    etiquetaEstado("motivo", false) === "conexión nueva",
);

// La reducción, medida. Si deja de cumplirse, hay que volver a medir de dónde
// salen las aristas.
const r = a.resumen;
const caida = Math.round((1 - r.aristas1 / r.aristas0) * 100);
check(
  "la agregación saca al menos el 30 % de las aristas",
  caida >= 30,
  `${r.aristas0} → ${r.aristas1} (-${caida} %)`,
);

// Se ejerce el layout real (Cytoscape headless). Los anillos concéntricos solos
// convierten cada arista en una cuerda que cruza el círculo, por eso se miden
// los cruces contra ellos.
const { default: cytoscape } = await import("cytoscape");

const SEMILLA = {
  name: "concentric",
  animate: false,
  padding: 36,
  concentric: (n) => 100 - (Number(n.data("hop")) || 0),
  levelWidth: () => 1,
  minNodeSpacing: 28,
  spacingFactor: 1.1,
  avoidOverlap: true,
  nodeDimensionsIncludeLabels: true,
  startAngle: (3 / 2) * Math.PI,
  clockwise: true,
  sort: (x, y) => x.id().localeCompare(y.id()),
};
const RELAJADO = {
  name: "cose",
  animate: false,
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

function acomodar(vista, { relajar = true } = {}) {
  const cy = cytoscape({
    headless: true,
    elements: {
      nodes: vista.elements.nodes.map((n) => ({ data: { ...n.data } })),
      edges: vista.elements.edges,
    },
    // Los tamaños de `buildStyles` (CytoscapeGraph.tsx): el layout cuenta el nodo
    // entero, y un nodo más grande reparte distinto.
    style: [
      { selector: "node", style: { width: 28, height: 28 } },
      { selector: 'node[risk="incident"]', style: { width: 40, height: 40 } },
      { selector: 'node[risk="high"]', style: { width: 32, height: 32 } },
    ],
  });
  cy.layout(SEMILLA).run();
  if (relajar) cy.layout(RELAJADO).run();
  return cy;
}

const huella = (cy) =>
  cy
    .nodes()
    .map((n) => `${n.id()}:${Math.round(n.position("x"))},${Math.round(n.position("y"))}`)
    .sort()
    .join("|");

function cruces(cy) {
  const P = {};
  cy.nodes().forEach((n) => (P[n.id()] = n.position()));
  const segs = cy
    .edges()
    .map((e) => [P[e.data("source")], P[e.data("target")]])
    .filter((s) => s[0] && s[1]);
  const lado = (p, q, z) => Math.sign((q.y - p.y) * (z.x - q.x) - (q.x - p.x) * (z.y - q.y));
  let n = 0;
  for (let i = 0; i < segs.length; i++) {
    for (let j = i + 1; j < segs.length; j++) {
      const [p1, q1] = segs[i];
      const [p2, q2] = segs[j];
      // Dos aristas que comparten un extremo se tocan por definición.
      const comparten = [p1, q1].some((u) =>
        [p2, q2].some((w) => Math.abs(u.x - w.x) < 0.01 && Math.abs(u.y - w.y) < 0.01),
      );
      if (comparten) continue;
      if (lado(p1, q1, p2) !== lado(p1, q1, q2) && lado(p2, q2, p1) !== lado(p2, q2, q1)) n++;
    }
  }
  return n;
}

check(
  "el layout es determinista — tres corridas dan las mismas posiciones",
  huella(acomodar(a)) === huella(acomodar(correr())) &&
    huella(acomodar(a)) === huella(acomodar(correr())),
);

const cruzAnillos = cruces(acomodar(a, { relajar: false }));
const cruzRelajado = cruces(acomodar(a));
check(
  "relajar desde la semilla cruza menos aristas que el anillo solo",
  cruzRelajado < cruzAnillos,
  `anillos ${cruzAnillos} -> sembrado ${cruzRelajado}`,
);


console.log(
  `\n${r.nodos0} nodos / ${r.aristas0} aristas  →  ${r.nodos1} nodos / ${r.aristas1} aristas ` +
    `(${r.metas} meta-nodo/s)`,
);
console.log(fallos ? `\n${fallos} verificación(es) en rojo` : "\ngrafo: todas las verificaciones en verde");
process.exit(fallos ? 1 : 0);
