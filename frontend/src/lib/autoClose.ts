// Qué regla determinista actuó sobre una alerta: la cerró o propuso cerrarla.
// Espejo de `services/common/auto_close.py`; `tests/test_backend.py` verifica que
// las claves coincidan.

import type { AutoCloseRule } from "@/api/types";

export interface AutoCloseMeta {
  /** Rótulo corto, en minúscula (badge del listado, ficha del nodo). */
  short: string;
  /** Encabezado del recuadro en el detalle del incidente. */
  heading: string;
  /** Qué hace la regla, en una frase que el analista pueda auditar. */
  what: string;
  /** `true`: la regla deja la alerta cerrada; `false`: sólo propone el cierre. */
  closes: boolean;
}

export const AUTO_CLOSE_RULES: Record<AutoCloseRule, AutoCloseMeta> = {
  feedback_fp_sin_novedad: {
    short: "cerrada por regla determinista de supresión",
    heading: "CERRADA POR REGLA DETERMINISTA DE SUPRESIÓN",
    what:
      "Un analista ya había resuelto este activo como falso positivo y en esta ventana " +
      "no estableció ninguna conexión estructuralmente nueva. Es una regla determinista " +
      "basada en la topología del grafo (no hay aprendizaje): cerró la alerta sin " +
      "revisión humana; si aparece una conexión nueva, deja de aplicar.",
    closes: true,
  },
  severidad_auto_resuelta: {
    short: "cierre propuesto por regla de severidad",
    heading: "CIERRE PROPUESTO POR REGLA DE SEVERIDAD",
    what:
      "La severidad de la alerta está configurada para auto-resolución " +
      "(Configuración → Auto-resolución). La regla propone el cierre, pero la alerta " +
      "sigue abierta hasta que un analista la revisa.",
    closes: false,
  },
};

/** Metadatos de la regla, o `null` si ninguna actuó o el valor es desconocido. */
export function autoCloseMeta(rule: AutoCloseRule | null | undefined): AutoCloseMeta | null {
  return rule ? (AUTO_CLOSE_RULES[rule] ?? null) : null;
}
