import { useState } from "react";
import { utcStamp } from "@/lib/format";

interface Props {
  buckets: Array<{ t: string; count: number }>;
  stepSeconds: number;
  /** Fin del rango buscado: la última barra no se estira más allá. */
  end: string;
  /** Clic en una barra: acota la búsqueda a ese intervalo. */
  onPick: (start: string, end: string) => void;
  /** Hay una búsqueda nueva en vuelo: se conserva el dibujo, atenuado. */
  dimmed?: boolean;
}

/** «Oct 04 07:05:00 – 07:05:10 UTC»; con fecha en los dos extremos si cambia el día. */
function spanLabel(from: string, to: string): string {
  const a = utcStamp(from);
  const b = utcStamp(to);
  return `${a.slice(0, -4)} – ${a.slice(0, 6) === b.slice(0, 6) ? b.slice(7) : b}`;
}

function stepLabel(s: number): string {
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${s / 60} min`;
  if (s < 86_400) return `${s / 3600} h`;
  return `${s / 86_400} d`;
}

/**
 * Eventos por intervalo en el rango buscado. La columna entera responde al hover, al
 * foco y al clic, no sólo lo pintado. La lectura va en la cabecera.
 */
export function LogHistogram({ buckets, stepSeconds, end, onPick, dimmed }: Props) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...buckets.map((b) => b.count));
  const endMs = new Date(end).getTime();

  const bounds = (i: number) => {
    const from = new Date(buckets[i].t).getTime();
    const to = Math.min(from + stepSeconds * 1000, endMs);
    return { from: new Date(from).toISOString(), to: new Date(to).toISOString() };
  };

  const h = hover !== null ? buckets[hover] : null;

  return (
    <section
      className={`flex flex-col gap-2 border border-border px-3 py-2.5 transition-opacity ${
        dimmed ? "opacity-60" : ""
      }`}
    >
      <header className="flex flex-wrap items-baseline justify-between gap-2">
        <span className="text-[13px]">Eventos por intervalo</span>
        <span className="font-mono text-[10.5px] text-muted-2" aria-live="polite">
          {h ? (
            <>
              <strong className="text-[12px] text-txt-strong">
                {h.count.toLocaleString("es-AR")}
              </strong>{" "}
              eventos · {spanLabel(bounds(hover!).from, bounds(hover!).to)}
            </>
          ) : (
            <>
              intervalo de {stepLabel(stepSeconds)} · pico{" "}
              {max.toLocaleString("es-AR")} · clic en una barra para acotar
            </>
          )}
        </span>
      </header>

      <div
        className="flex h-[64px] items-end gap-[2px] border-b border-border-dim"
        onMouseLeave={() => setHover(null)}
      >
        {buckets.map((b, i) => (
          <button
            key={b.t}
            type="button"
            disabled={!b.count}
            onMouseEnter={() => setHover(i)}
            onFocus={() => setHover(i)}
            onBlur={() => setHover(null)}
            onClick={() => {
              const { from, to } = bounds(i);
              onPick(from, to);
            }}
            aria-label={`${b.count} eventos desde ${utcStamp(b.t)}`}
            className="flex h-full min-w-0 flex-1 items-end outline-none disabled:cursor-default
                       focus-visible:bg-panel-alt"
          >
            <span
              className={`block w-full transition-colors ${
                hover === i ? "bg-accent" : "bg-accent/55"
              }`}
              style={{ height: b.count ? `${Math.max(3, (b.count / max) * 100)}%` : 0 }}
            />
          </button>
        ))}
      </div>

      <div className="flex justify-between font-mono text-[10px] text-muted-3">
        <span>{buckets.length ? utcStamp(buckets[0].t) : "—"}</span>
        <span>{utcStamp(end)}</span>
      </div>
    </section>
  );
}
