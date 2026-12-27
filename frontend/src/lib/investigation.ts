// Sesión de investigación: la cola de incidentes elegidos y su cursor de navegación.

const KEY = "metriage.investigation";

export interface InvestigationState {
  /** IDs de alerta en el orden en que los marcó el analista. */
  ids: number[];
  /** Cursor dentro de `ids`, acotado a [0, ids.length-1] (0 si está vacía). */
  index: number;
  startedAt: string;
}

const EMPTY: InvestigationState = { ids: [], index: 0, startedAt: "" };

// `useSyncExternalStore` compara la referencia de `getSnapshot`: un objeto nuevo en
// cada llamada provocaría un bucle de renders. Se cachea y se invalida al escribir.
let cache: InvestigationState | null = null;
const listeners = new Set<() => void>();

function read(): InvestigationState {
  try {
    const raw = sessionStorage.getItem(KEY);
    if (!raw) return EMPTY;
    const parsed = JSON.parse(raw) as Partial<InvestigationState>;
    const ids = Array.isArray(parsed.ids)
      ? parsed.ids.filter((n): n is number => typeof n === "number")
      : [];
    return {
      ids,
      index: clamp(typeof parsed.index === "number" ? parsed.index : 0, ids.length),
      startedAt: typeof parsed.startedAt === "string" ? parsed.startedAt : "",
    };
  } catch {
    return EMPTY; // sessionStorage bloqueado o JSON corrupto
  }
}

function clamp(index: number, length: number): number {
  if (length === 0) return 0;
  return Math.min(Math.max(0, index), length - 1);
}

function write(next: InvestigationState): void {
  const state: InvestigationState = {
    ids: next.ids,
    index: clamp(next.index, next.ids.length),
    startedAt: next.ids.length ? next.startedAt || new Date().toISOString() : "",
  };
  cache = state;
  try {
    sessionStorage.setItem(KEY, JSON.stringify(state));
  } catch {
    /* modo privado o cuota: el estado sigue en memoria */
  }
  listeners.forEach((l) => l());
}

export function getInvestigation(): InvestigationState {
  if (cache === null) cache = read();
  return cache;
}

export function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}

/** Snapshot de servidor de `useSyncExternalStore`: nunca toca `sessionStorage`. */
export function getEmptySnapshot(): InvestigationState {
  return EMPTY;
}

/** Reemplaza la cola completa; `startAt` ubica el cursor. */
export function setQueue(ids: number[], startAt = 0): void {
  const unique = [...new Set(ids)];
  write({ ids: unique, index: startAt, startedAt: new Date().toISOString() });
}

/** Marca o desmarca un incidente. */
export function toggle(id: number): void {
  const { ids, index, startedAt } = getInvestigation();
  const next = ids.includes(id) ? ids.filter((x) => x !== id) : [...ids, id];
  // Al quitar uno anterior al cursor, el cursor se corre para no cambiar de incidente.
  const removedBefore = ids.includes(id) && ids.indexOf(id) < index;
  write({ ids: next, index: removedBefore ? index - 1 : index, startedAt });
}

/** Quita un incidente. */
export function remove(id: number): void {
  const { ids, index, startedAt } = getInvestigation();
  if (!ids.includes(id)) return;
  const pos = ids.indexOf(id);
  write({ ids: ids.filter((x) => x !== id), index: pos < index ? index - 1 : index, startedAt });
}

/** Vacía la sesión. */
export function clear(): void {
  write({ ...EMPTY });
}

export function goTo(index: number): void {
  const s = getInvestigation();
  write({ ...s, index });
}

export function next(): void {
  const s = getInvestigation();
  write({ ...s, index: s.index + 1 }); // `write` acota: no da la vuelta
}

export function prev(): void {
  const s = getInvestigation();
  write({ ...s, index: s.index - 1 });
}

export function isSelected(id: number): boolean {
  return getInvestigation().ids.includes(id);
}

/**
 * Enfoca `id` en la cola: si ya está, mueve el cursor; si no, arranca una sesión
 * nueva con ese solo incidente.
 */
export function focusIncident(id: number): void {
  const { ids } = getInvestigation();
  const pos = ids.indexOf(id);
  if (pos >= 0) goTo(pos);
  else setQueue([id]);
}
