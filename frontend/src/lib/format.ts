// Formato y metadatos de presentación compartidos. Los colores salen de
// `design-tokens.js`.

import { COLORS } from "@tokens";
import type { Severity } from "@/api/types";

export interface SeverityMeta {
  /** Etiqueta en la píldora, en mayúsculas. */
  label: string;
  /** Clases de Tailwind de la píldora (borde, fondo tenue y texto). */
  cls: string;
  /** Clase de fondo para el punto/indicador. */
  dot: string;
  /** Color CSS vivo (`rgb(var(--c-…))`), para SVG y estilos inline. */
  hex: string;
}

export const SEVERITY_META: Record<Severity, SeverityMeta> = {
  critical: {
    label: "CRITICAL",
    cls: "border border-critical bg-critical/15 text-critical",
    dot: "bg-critical",
    hex: COLORS.critical,
  },
  high: {
    label: "HIGH",
    cls: "border border-high bg-high/15 text-high",
    dot: "bg-high",
    hex: COLORS.high,
  },
  medium: {
    label: "MEDIUM",
    cls: "border border-medium bg-medium/15 text-medium",
    dot: "bg-medium",
    hex: COLORS.medium,
  },
  low: {
    label: "LOW",
    cls: "border border-low bg-low/15 text-low",
    dot: "bg-low",
    hex: COLORS.low,
  },
};

const FALLBACK_SEVERITY: SeverityMeta = {
  label: "—",
  cls: "border border-border-soft bg-muted/10 text-muted",
  dot: "bg-muted",
  hex: COLORS.muted.DEFAULT,
};

/** Tolera severidades desconocidas: `severity` es TEXT sin constraint. */
export function severityMeta(severity: string | null | undefined): SeverityMeta {
  if (!severity) return FALLBACK_SEVERITY;
  return SEVERITY_META[severity as Severity] ?? FALLBACK_SEVERITY;
}

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

/**
 * Clases de la píldora de estado. Los estados son editables (`POST /statuses`): uno
 * desconocido usa el estilo neutro.
 */
export function statusClass(status: string | null | undefined): string {
  switch (status) {
    case "resolved":
      return "border border-low/50 bg-low/15 text-low";
    case "containment":
      return "border border-high/50 bg-high/15 text-high";
    case "investigating":
    case "in_progress":
      return "border border-accent/50 bg-accent/15 text-accent";
    case "open":
    default:
      return "border border-border-soft bg-muted/10 text-txt-strong";
  }
}

/** Antigüedad legible: «ahora», «14m», «1h 12m», «3d 4h»; «—» si la fecha falta o no es válida. */
export function timeAgo(iso: string | null | undefined): string {
  if (!iso) return "—";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "—";

  const secs = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (secs < 60) return "ahora";

  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m`;

  const hours = Math.floor(mins / 60);
  if (hours < 24) {
    const rem = mins % 60;
    return rem ? `${hours}h ${String(rem).padStart(2, "0")}m` : `${hours}h`;
  }

  const days = Math.floor(hours / 24);
  const remH = hours % 24;
  return remH ? `${days}d ${remH}h` : `${days}d`;
}

/** Hora corta en UTC («14:26 UTC»). */
export function utcTime(d: Date | string | null | undefined): string {
  if (!d) return "—";
  const date = typeof d === "string" ? new Date(d) : d;
  if (Number.isNaN(date.getTime())) return "—";
  return `${String(date.getUTCHours()).padStart(2, "0")}:${String(
    date.getUTCMinutes(),
  ).padStart(2, "0")} UTC`;
}

const MESES = ["Ene", "Feb", "Mar", "Abr", "May", "Jun", "Jul", "Ago", "Sep", "Oct", "Nov", "Dic"];

/** Fecha y hora en UTC, para cabeceras («Ago 07 14:26:02 UTC»). */
export function utcStamp(d: Date | string | null | undefined): string {
  if (!d) return "—";
  const date = typeof d === "string" ? new Date(d) : d;
  if (Number.isNaN(date.getTime())) return "—";
  const hh = String(date.getUTCHours()).padStart(2, "0");
  const mm = String(date.getUTCMinutes()).padStart(2, "0");
  const ss = String(date.getUTCSeconds()).padStart(2, "0");
  return `${MESES[date.getUTCMonth()]} ${String(date.getUTCDate()).padStart(2, "0")} ${hh}:${mm}:${ss} UTC`;
}

/**
 * Marca de tiempo de un evento, en UTC y con milisegundos («Oct 04 07:05:01.802»)
 * para poder ordenar dos eventos del mismo segundo. El «UTC» va en la cabecera.
 */
export function logStamp(d: Date | string | null | undefined): string {
  if (!d) return "—";
  const date = typeof d === "string" ? new Date(d) : d;
  if (Number.isNaN(date.getTime())) return "—";
  const ms = String(date.getUTCMilliseconds()).padStart(3, "0");
  return `${utcStamp(date).slice(0, -4)}.${ms}`;
}

/** Código legible del incidente: `INC-` y el id con relleno a 4 dígitos. */
export function incidentCode(id: number): string {
  return `INC-${String(id).padStart(4, "0")}`;
}

/** Bytes legibles («4.2 GB»). */
export function humanBytes(n: number | null | undefined): string {
  if (n == null || Number.isNaN(n)) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

/** Minutos legibles para un MTTR («8.5 min», «42 min», «3 h 10 min»). */
export function formatMinutes(m: number): string {
  if (m < 10) return `${m.toFixed(1)} min`;
  const total = Math.round(m);
  if (total < 60) return `${total} min`;
  const h = Math.floor(total / 60);
  const r = total % 60;
  return r ? `${h} h ${r} min` : `${h} h`;
}

/** Nombre a mostrar de un analista; sin `full_name`, el usuario. */
export function analystName(
  full: string | null | undefined,
  username?: string | null,
): string {
  return full?.trim() || username?.trim() || "sin asignar";
}
