import { useSyncExternalStore } from "react";
import * as inv from "@/lib/investigation";

/**
 * Vista reactiva de la sesión de investigación. La bandeja, el grafo y el análisis
 * comparten la cola y el cursor.
 */
export function useInvestigation() {
  const state = useSyncExternalStore(
    inv.subscribe,
    inv.getInvestigation,
    inv.getEmptySnapshot,
  );

  const total = state.ids.length;
  return {
    ids: state.ids,
    index: state.index,
    total,
    /** ID del incidente en foco, o `null` si la cola está vacía. */
    current: state.ids[state.index] ?? null,
    /** Posición desde 1, para el rótulo `2 / 3`. */
    position: total ? state.index + 1 : 0,
    hasPrev: state.index > 0,
    hasNext: state.index < total - 1,
    startedAt: state.startedAt,
    isSelected: (id: number) => state.ids.includes(id),
    // Acciones: funciones de módulo, de referencia estable.
    setQueue: inv.setQueue,
    toggle: inv.toggle,
    remove: inv.remove,
    clear: inv.clear,
    goTo: inv.goTo,
    next: inv.next,
    prev: inv.prev,
    focus: inv.focusIncident,
  };
}
