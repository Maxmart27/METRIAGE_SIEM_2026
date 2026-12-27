/** @type {import('tailwindcss').Config} */
// La paleta vive en `design-tokens.js`: no se agregan colores en este archivo.
import plugin from "tailwindcss/plugin";
import { FONTS, TAILWIND_COLORS, themeVars } from "./design-tokens.js";

export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    // Bordes rectos: se reemplaza la escala (no `extend`) para que `rounded-md` y
    // similares no generen CSS. Sólo queda el círculo de los puntos de estado.
    borderRadius: {
      none: "0",
      DEFAULT: "0",
      full: "9999px",
    },
    extend: {
      colors: TAILWIND_COLORS,
      fontFamily: FONTS,
      // Los bordes usan un solo trazo de 1 px (el de Tailwind): la jerarquía la da el color.
      letterSpacing: {
        label: ".14em", // etiquetas de sección de la barra superior
        mono: ".1em", // etiquetas en monoespaciada
      },
    },
  },
  plugins: [
    // Variables CSS de cada tema, generadas desde `THEMES`. Son selectores de
    // atributo para que un subárbol pueda llevar `data-theme="light"` propio. El
    // claro va después de `:root` (oscuro) para ganar el empate de especificidad.
    plugin(({ addBase }) => {
      addBase({
        ':root, [data-theme="dark"]': themeVars("dark"),
        '[data-theme="light"]': themeVars("light"),
      });
    }),
  ],
};
