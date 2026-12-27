import { useSyncExternalStore } from "react";
import * as theme from "@/lib/theme";

/** Tema aplicado, tema guardado y las acciones de la pantalla de Accesibilidad. */
export function useTheme() {
  const s = useSyncExternalStore(theme.subscribe, theme.getTheme, theme.getTheme);
  return {
    theme: s.applied,
    saved: s.saved,
    /** Hay una vista previa sin guardar. */
    dirty: s.applied !== s.saved,
    preview: theme.preview,
    save: theme.save,
    revert: theme.revert,
  };
}
