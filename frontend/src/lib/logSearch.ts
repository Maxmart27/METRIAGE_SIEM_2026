// Búsqueda de logs (`/search`): rangos, fechas en UTC y el atajo «Ver logs
// relacionados». La URL es la fuente de verdad: el link reproduce la búsqueda.

import type { AlertListItem, Pillar } from "@/api/types";

/** Clase de evidencia (ADR-11): los cuatro sensores de las máscaras. */
export const PILLAR_LABELS: Record<Pillar, string> = {
  identity: "Identidad",
  host: "Host",
  network: "Red",
  appdb: "App/BD",
};

export function pillarLabel(pillar: string): string {
  return PILLAR_LABELS[pillar as Pillar] ?? pillar;
}

export const OUTCOME_LABELS: Record<string, string> = {
  success: "éxito",
  failure: "fallo",
  unknown: "desconocido",
};

/** Rangos relativos (`?range=`), resueltos contra el reloj en cada búsqueda. */
export const RANGE_PRESETS = [
  { key: "15m", label: "Últimos 15 min", ms: 15 * 60_000 },
  { key: "1h", label: "Última hora", ms: 60 * 60_000 },
  { key: "24h", label: "Últimas 24 h", ms: 24 * 60 * 60_000 },
  { key: "7d", label: "Últimos 7 días", ms: 7 * 24 * 60 * 60_000 },
] as const;

export const DEFAULT_RANGE = "24h";

/**
 * Rango de una búsqueda: el absoluto (`start` y `end`) si la URL lo trae; si no, el
 * relativo de `range` resuelto ahora.
 */
export function resolveRange(params: URLSearchParams): { start: string; end: string } {
  const start = params.get("start");
  const end = params.get("end");
  if (start && end) return { start, end };
  const preset =
    RANGE_PRESETS.find((r) => r.key === params.get("range")) ??
    RANGE_PRESETS.find((r) => r.key === DEFAULT_RANGE)!;
  const now = Date.now();
  return { start: new Date(now - preset.ms).toISOString(), end: new Date(now).toISOString() };
}

/** ISO → valor de `<input type="datetime-local">`, en UTC como toda la interfaz. */
export function toUtcInput(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString().slice(0, 19);
}

/** Valor de `<input type="datetime-local">` leído como UTC → ISO, o `null`. */
export function fromUtcInput(value: string): string | null {
  if (!value) return null;
  const withSeconds = value.length === 16 ? `${value}:00` : value;
  const d = new Date(`${withSeconds}Z`);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * Rango horario de los logs que formaron un incidente. El fin es el de la última
 * ventana que lo observó. Una alerta deduplicada (`occurrences > 1`) sólo guarda la
 * ventana más reciente, así que el inicio de la primera se reconstruye como
 * `created_at − duración`: la inferencia puntúa al cerrar cada ventana.
 *
 * Se redondea a segundos hacia afuera, que es la precisión del formulario.
 */
export function relatedLogsRange(
  a: Pick<AlertListItem, "created_at" | "window">,
): { start: string; end: string } {
  const ws = new Date(a.window.start).getTime();
  const we = new Date(a.window.end).getTime();
  const created = new Date(a.created_at).getTime();
  const start = Number.isFinite(created) ? Math.min(ws, created - (we - ws)) : ws;
  return {
    start: new Date(Math.floor(start / 1000) * 1000).toISOString(),
    end: new Date(Math.ceil(we / 1000) * 1000).toISOString(),
  };
}

/** Ruta de «Ver logs relacionados»: el activo de la alerta en su rango horario. */
export function relatedLogsPath(
  a: Pick<AlertListItem, "id" | "created_at" | "window" | "target_nodes">,
): string {
  const { start, end } = relatedLogsRange(a);
  const p = new URLSearchParams();
  p.set("alert", String(a.id));
  a.target_nodes.forEach((n) => p.append("node", n));
  p.set("start", start);
  p.set("end", end);
  return `/search?${p.toString()}`;
}

/**
 * Pares `origen|destino` de la evidencia (`target_edges`), en los dos sentidos: la
 * conexión es no dirigida.
 */
export function evidencePairs(edges: Array<Record<string, unknown>>): Set<string> {
  const out = new Set<string>();
  for (const e of edges) {
    const src = typeof e.src === "string" ? e.src : null;
    const dst = typeof e.dst === "string" ? e.dst : null;
    if (src && dst) {
      out.add(`${src}|${dst}`);
      out.add(`${dst}|${src}`);
    }
  }
  return out;
}
