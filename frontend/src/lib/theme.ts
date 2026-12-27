// Tema de la interfaz: el aplicado, el guardado por usuario y la vista previa.

export type Theme = "dark" | "light";

export interface ThemeState {
  applied: Theme;
  saved: Theme;
  user: string | null;
}

const DEFAULT_THEME: Theme = "dark";


const LAST_KEY = "metriage.theme.last";


const userKey = (user: string) => `metriage.theme:user:${user}`;

function isTheme(v: unknown): v is Theme {
  return v === "dark" || v === "light";
}

function read(key: string): Theme | null {
  try {
    const v = localStorage.getItem(key);
    return isTheme(v) ? v : null;
  } catch {
    return null;
  }
}

function write(key: string, theme: Theme): void {
  try {
    localStorage.setItem(key, theme);
  } catch {
    /* almacenamiento bloqueado: el tema sigue en memoria hasta recargar */
  }
}

function paint(theme: Theme): void {
  document.documentElement.dataset.theme = theme;
}

const initial = read(LAST_KEY) ?? DEFAULT_THEME;
let state: ThemeState = { applied: initial, saved: initial, user: null };
paint(state.applied);

const listeners = new Set<() => void>();

function set(next: ThemeState): void {
  state = next;
  paint(next.applied);
  listeners.forEach((l) => l());
}

export function getTheme(): ThemeState {
  return state;
}

export function subscribe(cb: () => void): () => void {
  listeners.add(cb);
  return () => listeners.delete(cb);
}


export function bindUser(user: string | null): void {
  if (user === state.user) return;
  const saved = (user ? read(userKey(user)) : read(LAST_KEY)) ?? DEFAULT_THEME;
  
  if (user) write(LAST_KEY, saved);
  set({ applied: saved, saved, user });
}

/** Vista previa instantánea; no se guarda. */
export function preview(theme: Theme): void {
  if (theme !== state.applied) set({ ...state, applied: theme });
}


export function save(): void {
  const theme = state.applied;
  if (state.user) write(userKey(state.user), theme);
  write(LAST_KEY, theme);
  set({ ...state, saved: theme });
}

/** Descarta la vista previa y vuelve a lo guardado. */
export function revert(): void {
  if (state.applied !== state.saved) set({ ...state, applied: state.saved });
}
