// Tokens de diseño: única fuente de los colores, para los dos temas.


/** @type {Record<"dark" | "light", Record<string, string>>} */
export const THEMES = {
  dark: {
    bg: "#0a1526", 
    bar: "#0c1a2e", 
    panel: "#0d1b30", 
    "panel-alt": "#0f2038", 
    "row-sel": "#102336",
    "table-head": "#142a44", 

    border: "#2f5f92",
    "border-soft": "#244a72", 
    "border-hair": "#1c3a5c", 
    "border-dim": "#16304f", 

    "nav-active": "#1e4c8a",
    "on-accent": "#cddbe9",
    accent: "#4fa3d9",
    "accent-alt": "#00bcff",

    txt: "#c9def0",
    "txt-strong": "#cddbe9",
    muted: "#8fb2d6", 
    "muted-2": "#6f93b8", 
    "muted-3": "#5f85ac", 

    // Severidad
    critical: "#ffb900",
    high: "#ff6467",
    medium: "#00bcff",
    low: "#05df72",
    "crit-bg": "#2a1f08", // fondo del indicador «críticos activos»
    ok: "#05df72",
    warn: "#ffb900",

    // Grafo: rellenos de nodo y aristas
    "node-incident": "#ffb900",
    "node-high": "#ff6467",
    "node-medium": "#4fa3d9",
    "node-low": "#4a6f96",
    edge: "#16304f",
    "edge-validated": "#244a72",
    // Conexión autorizada en uso: mismo matiz que el backbone, ≈ 3,1:1 sobre `panel`.
    "edge-active": "#3d6a99",
  },

  light: {
    bg: "#f0f4f9",
    bar: "#eaf0f7",
    panel: "#ffffff",
    "panel-alt": "#f5f8fc",
    "row-sel": "#e3edf8",
    "table-head": "#e4ecf5",

    border: "#6f8fb0", // 3,4:1 sobre blanco (borde de control)
    "border-soft": "#9db4cc",
    "border-hair": "#c3d2e2",
    "border-dim": "#dbe5ef",

    "nav-active": "#2f5f92",
    "on-accent": "#ffffff", // 6,6:1 sobre `nav-active`
    accent: "#1f6fab",
    "accent-alt": "#0072a8",

    txt: "#0e1d2e",
    "txt-strong": "#020d1a",
    // En claro, `muted` es el más oscuro de los tres; en oscuro, el más claro.
    muted: "#3f4d7a",
    "muted-2": "#4c5585",
    "muted-3": "#525a8a",

    // Severidad: legibles como texto sobre blanco (≥ 4,5:1) y separados entre sí
    // (ΔE ≥ 11) con protanopía, deuteranopía y tritanopía.
    critical: "#9a5b00",
    high: "#c42b32",
    medium: "#0b6aa0",
    low: "#117a43",
    "crit-bg": "#fff4d6",
    ok: "#117a43",
    warn: "#9a5b00",

    // Los rellenos de nodo no son texto: van vivos, con contorno oscuro.
    "node-incident": "#a87600",
    "node-high": "#e5484d",
    "node-medium": "#326ea0",
    "node-low": "#496461",
    edge: "#b4c6da",
    "edge-validated": "#8da6c2",
    "edge-active": "#5f7fa3", // ≈ 4,2:1 sobre blanco
  },
};

export const THEME_NAMES = Object.keys(THEMES);

// Cómo ve los tokens cada consumidor

/** Color vivo: se resuelve en el navegador según el tema activo. */
const live = (name) => `rgb(var(--c-${name}))`;
/** Igual, con el hueco que Tailwind rellena para los modificadores como `/40`. */
const tailwind = (name) => `rgb(var(--c-${name}) / <alpha-value>)`;

/** Mapa anidado de colores (`border.hair`, `muted[2]`…) para el resolvedor que se le pase. */
const nested = (f) => ({
  bg: f("bg"),
  bar: f("bar"),
  panel: f("panel"),
  "panel-alt": f("panel-alt"),
  "row-sel": f("row-sel"),
  "table-head": f("table-head"),

  border: {
    DEFAULT: f("border"),
    soft: f("border-soft"),
    hair: f("border-hair"),
    dim: f("border-dim"),
  },

  "nav-active": f("nav-active"),
  "on-accent": f("on-accent"),
  accent: f("accent"),
  "accent-alt": f("accent-alt"),

  txt: f("txt"),
  "txt-strong": f("txt-strong"),
  muted: { DEFAULT: f("muted"), 2: f("muted-2"), 3: f("muted-3") },

  critical: f("critical"),
  high: f("high"),
  medium: f("medium"),
  low: f("low"),
  "crit-bg": f("crit-bg"),
  ok: f("ok"),
  warn: f("warn"),
});

/** Para `tailwind.config.js`: genera las clases (`bg-panel`, `border-high/40`…). */
export const TAILWIND_COLORS = nested(tailwind);

/**
 * Para DOM, SVG, Recharts y estilos inline: valores que cambian con el tema. No
 * sirven para el canvas de Cytoscape (usar `graphColors()`) ni para concatenarles
 * un sufijo hex (usar `withAlpha()`).
 */
export const COLORS = nested(live);

/** `withAlpha("critical", 0.33)` → `rgb(var(--c-critical) / 0.33)` */
export const withAlpha = (name, alpha) => `rgb(var(--c-${name}) / ${alpha})`;

// Colores del grafo y de los gráficos: clave de uso → token.
const GRAPH_TOKENS = {
  incident: "node-incident",
  high: "node-high",
  medium: "node-medium",
  low: "node-low",
  nodeBorder: "border",
  // Un solo color para todos los pictogramas: el tipo se lee por el dibujo y el
  // riesgo por el aro. ≈ 6,2:1 en oscuro y ≈ 5,4:1 en claro, sobre `panel`.
  nodeIcon: "accent",
  nodeLabel: "txt-strong",
  selected: "accent-alt",
  edge: "edge",
  edgeValidated: "edge-validated",
  // Conexión autorizada en uso: el matiz del backbone sin atenuar, para no
  // competir con el rojo de lo que motivó la alerta.
  edgeActive: "edge-active",
  edgeSuspicious: "high",
  edgeGraduated: "low",
  // La confirmada (la firmó un analista) y la que motivó la alerta (la dedujo el
  // sistema) comparten el rojo. Se distinguen por trazo, flecha y este halo ámbar.
  edgeConfirmed: "high",
  edgeConfirmedHalo: "node-incident",
  // Meta-nodo (grupo de objetos plegado). Relleno del chip y su borde.
  meta: "nav-active",
  metaBorder: "accent",
};

const CHART_TOKENS = {
  critical: "critical",
  high: "high",
  medium: "medium",
  low: "low",
  grid: "border-dim",
  axis: "muted-2",
  tooltipBg: "panel",
  tooltipBorder: "border",
};

/**
 * Resuelve cada clave de uso (`incident`, `grid`…) con `f(nombreDeToken)`.
 * @template {Record<string, string>} T
 * @param {T} tokens
 * @param {(name: string) => string} f
 * @returns {{ [K in keyof T]: string }}
 */
const mapTokens = (tokens, f) =>
  /** @type {any} */ (
    Object.fromEntries(Object.entries(tokens).map(([k, name]) => [k, f(name)]))
  );

/** Colores de las leyendas del grafo (vivos, para DOM y SVG). */
export const GRAPH = mapTokens(GRAPH_TOKENS, live);

/** Series de Recharts, vivas. */
export const CHART = mapTokens(CHART_TOKENS, live);

/**
 * Hex resueltos para el canvas de Cytoscape, que no lee variables CSS.
 * @param {"dark" | "light"} theme
 */
export function graphColors(theme) {
  const t = THEMES[theme] ?? THEMES.dark;
  return { ...mapTokens(GRAPH_TOKENS, (name) => t[name]), panel: t.panel };
}

// Variables CSS por tema (las emite el plugin de `tailwind.config.js`)

const channels = (hex) =>
  [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16)).join(" ");

/**
 * `{ "color-scheme": "dark", "--c-bg": "10 21 38", … }`
 * @param {"dark" | "light"} theme
 * @returns {Record<string, string>}
 */
export function themeVars(theme) {
  const t = THEMES[theme];
  /** @type {Record<string, string>} */
  const vars = { "color-scheme": theme };
  for (const [name, hex] of Object.entries(t)) vars[`--c-${name}`] = channels(hex);
  return vars;
}

export const FONTS = {
  sans: ['"Inter"', "system-ui", "-apple-system", '"Segoe UI"', "Roboto", "sans-serif"],
  mono: ['"JetBrains Mono"', '"IBM Plex Mono"', "ui-monospace", "SFMono-Regular", "Menlo", "monospace"],
};
