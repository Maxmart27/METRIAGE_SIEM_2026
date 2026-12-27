// Tipos de `design-tokens.js`, que es JS plano porque lo importa
// `tailwind.config.js` desde Node.

export type ThemeName = "dark" | "light";

export interface BorderScale {
  DEFAULT: string;
  soft: string;
  hair: string;
  dim: string;
}

export interface MutedScale {
  DEFAULT: string;
  2: string;
  3: string;
}

interface ColorMap {
  bg: string;
  bar: string;
  panel: string;
  "panel-alt": string;
  "row-sel": string;
  "table-head": string;
  border: BorderScale;
  "nav-active": string;
  "on-accent": string;
  accent: string;
  "accent-alt": string;
  txt: string;
  "txt-strong": string;
  muted: MutedScale;
  critical: string;
  high: string;
  medium: string;
  low: string;
  "crit-bg": string;
  ok: string;
  warn: string;
}

/** Nombre → hex de cada tema (fuente de las variables `--c-*`). */
export declare const THEMES: Record<ThemeName, Record<string, string>>;
export declare const THEME_NAMES: string[];

/** Colores vivos (`rgb(var(--c-…))`): DOM, SVG, Recharts, estilos inline. */
export declare const COLORS: ColorMap;
/** Sólo para `tailwind.config.js`: con el hueco `<alpha-value>`. */
export declare const TAILWIND_COLORS: ColorMap;

export declare function withAlpha(name: string, alpha: number | string): string;

export interface GraphPalette {
  incident: string;
  high: string;
  medium: string;
  low: string;
  nodeBorder: string;
  nodeIcon: string;
  nodeLabel: string;
  selected: string;
  edge: string;
  edgeValidated: string;
  edgeActive: string;
  edgeSuspicious: string;
  edgeGraduated: string;
  edgeConfirmed: string;
  edgeConfirmedHalo: string;
  meta: string;
  metaBorder: string;
}

/** Leyendas del grafo (vivos). */
export declare const GRAPH: GraphPalette;
/** Hex resueltos para el canvas de Cytoscape (no lee variables CSS). */
export declare function graphColors(theme: ThemeName): GraphPalette & { panel: string };

export declare const CHART: {
  critical: string;
  high: string;
  medium: string;
  low: string;
  grid: string;
  axis: string;
  tooltipBg: string;
  tooltipBorder: string;
};

export declare function themeVars(theme: ThemeName): Record<string, string>;

export declare const FONTS: { sans: string[]; mono: string[] };
