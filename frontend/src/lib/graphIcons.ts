/**
 * Pictogramas de los nodos del grafo. Cada dato del nodo tiene su canal: el dibujo
 * dice qué es; el color y el grosor del aro, el riesgo; la forma del aro, si es
 * sujeto (redondo) u objeto (cuadrado).
 *
 * Un solo marcado sirve a dos consumidores: el canvas de Cytoscape recibe un data
 * URI con el color resuelto (`iconDataUri`), porque no lee variables CSS; la leyenda
 * lo incrusta en el DOM y hereda el color por `currentColor` (`ICON_BODY`).
 *
 * Sin React, para que `scripts/check-graph.mjs` lo ejerza con Node.
 */

/**
 * Las nueve figuras. `ip` y `host` se dibujan por su clase (ver `iconKeyOf`);
 * `usuario` y `cuenta` comparten la persona.
 */
export const ICON_KEYS = [
  "workstation",
  "servidor",
  "basedatos",
  "red",
  "equipo",
  "usuario",
  "url",
  "archivo",
  "proceso",
] as const;
export type IconKey = (typeof ICON_KEYS)[number];

/** Intensidad del dibujo de un host o una IP cuya clase nadie eligió. La usan el canvas y la leyenda. */
export const OPACIDAD_SIN_ELEGIR = 0.45;

/** Grilla del dibujo: 24 × 24, como `components/icons.tsx`. */
const GRILLA = 24;
/** Más grueso que los íconos de la interfaz (1,8): acá se ven a ~16 px. */
const TRAZO = 2;

/**
 * Marcado de cada figura, sin el `<svg>` que la envuelve y que define el trazo. Lo
 * macizo lleva `fill="currentColor"` explícito. Entre las partes de una figura
 * quedan al menos 2 unidades: con menos, el hueco se cierra a 16 px.
 */
export const ICON_BODY: Record<IconKey, string> = {
  // monitor de escritorio
  workstation: '<rect x="2.5" y="4" width="19" height="12.5"/><path d="M12 16.5V20M7.5 20h9"/>',

  // dos unidades de rack, cada una con su led y su ranura
  servidor:
    '<rect x="3" y="3" width="18" height="7"/><rect x="3" y="14" width="18" height="7"/>' +
    '<path d="M11 6.5h7M11 17.5h7"/>' +
    '<rect x="6" y="5.5" width="2" height="2" fill="currentColor" stroke="none"/>' +
    '<rect x="6" y="16.5" width="2" height="2" fill="currentColor" stroke="none"/>',

  // cilindro: tapa, cuerpo y una banda al medio
  basedatos:
    '<ellipse cx="12" cy="5.5" rx="8" ry="2.8"/>' +
    '<path d="M4 5.5v13c0 1.55 3.58 2.8 8 2.8s8-1.25 8-2.8v-13"/>' +
    '<path d="M4 12c0 1.55 3.58 2.8 8 2.8s8-1.25 8-2.8"/>',

  // busto: cabeza y hombros con la base plana
  usuario:
    '<circle cx="12" cy="7" r="3.3"/>' +
    '<path d="M4.5 21v-1.5c0-3.4 3.4-5.5 7.5-5.5s7.5 2.1 7.5 5.5V21z"/>',

  // globo: contorno, meridiano y ecuador
  url: '<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="3.8" ry="9"/><path d="M3 12h18"/>',

  // hoja con la esquina doblada y dos renglones
  archivo:
    '<path d="M6 2.5h8.5L19 7v14.5H6z"/><path d="M14.5 2.5V7H19"/><path d="M9.5 12.5h6M9.5 16.5h6"/>',

  // engranaje de 8 dientes (radio 10 / 7,4; flancos de ±7° y ±11,5°) con su eje
  proceso:
    '<path d="M10.52 4.75L10.78 2.07L13.22 2.07L13.48 4.75L16.08 5.83L18.16 4.12L19.88 5.84L18.17 7.92' +
    "L19.25 10.52L21.93 10.78L21.93 13.22L19.25 13.48L18.17 16.08L19.88 18.16L18.16 19.88L16.08 18.17" +
    "L13.48 19.25L13.22 21.93L10.78 21.93L10.52 19.25L7.92 18.17L5.84 19.88L4.12 18.16L5.83 16.08" +
    'L4.75 13.48L2.07 13.22L2.07 10.78L4.75 10.52L5.83 7.92L4.12 5.84L5.84 4.12L7.92 5.83z"/>' +
    '<circle cx="12" cy="12" r="3"/>',

  // un nodo arriba y dos abajo unidos por un bus: un equipo de red
  red:
    '<rect x="9" y="2.5" width="6" height="5.5"/>' +
    '<rect x="2.5" y="16" width="6" height="5.5"/><rect x="15.5" y="16" width="6" height="5.5"/>' +
    '<path d="M12 8v4M5.5 16v-4h13v4"/>',

  // una caja: «otro», o un equipo sin clasificar cuyo rol no sugiere nada
  equipo:
    '<path d="M12 2.5l8.5 4.75v9.5L12 21.5l-8.5-4.75v-9.5z"/>' +
    '<path d="M3.5 7.25L12 12l8.5-4.75M12 12v9.5"/>',
};

/** El `<svg>` completo con el color resuelto: un data URI no hereda `currentColor`. */
export function iconSvg(key: IconKey, color: string): string {
  const cuerpo = ICON_BODY[key].split("currentColor").join(color);
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${GRILLA}" height="${GRILLA}" ` +
    `viewBox="0 0 ${GRILLA} ${GRILLA}" fill="none" stroke="${color}" stroke-width="${TRAZO}" ` +
    `stroke-linecap="butt" stroke-linejoin="miter">${cuerpo}</svg>`
  );
}

/**
 * Para `background-image` de Cytoscape. Lleva tamaño explícito (Firefox no dibuja un
 * SVG sin él) y se codifica porque el `#` de un color hex corta el URI.
 */
export function iconDataUri(key: IconKey, color: string): string {
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(iconSvg(key, color))}`;
}

/** Atributos del `<svg>` de la leyenda: los mismos que arma `iconSvg`. */
export const ICON_SVG_ATTRS = {
  viewBox: `0 0 ${GRILLA} ${GRILLA}`,
  fill: "none",
  stroke: "currentColor",
  strokeWidth: TRAZO,
  strokeLinecap: "butt",
  strokeLinejoin: "miter",
} as const;
