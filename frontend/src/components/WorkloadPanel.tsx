import type { WorkloadAnalyst } from "@/api/types";
import { formatMinutes } from "@/lib/format";

/** Rendimiento en una línea: MTTR y escalaciones. Sin veredictos, el MTTR se omite. */
export function performanceLine(a: WorkloadAnalyst): string {
  const partes: string[] = [];
  if (a.mttr_min !== null) partes.push(`MTTR ${formatMinutes(a.mttr_min)} · ${a.resolved_count} res.`);
  if (a.escalations_out) partes.push(`escaló ${a.escalations_out}`);
  if (a.escalations_in) {
    partes.push(
      `recibió ${a.escalations_in}${a.escalations_in_sla ? ` (${a.escalations_in_sla} por SLA)` : ""}`,
    );
  }
  return partes.join(" · ");
}

/** Carga por analista: nombre, abiertas y críticas, barra y rendimiento. */
export function WorkloadPanel({
  analysts,
  onPick,
}: {
  analysts: WorkloadAnalyst[];
  onPick?: (id: number) => void;
}) {
  if (!analysts.length) {
    return <div className="py-5 text-center text-[13px] text-muted">Sin carga asignada.</div>;
  }
  const max = Math.max(1, ...analysts.map((a) => a.open));

  return (
    <div className="flex flex-col gap-2.5">
      {analysts.map((a) => {
        const rendimiento = performanceLine(a);
        return (
          <button
            key={a.id}
            onClick={() => onPick?.(a.id)}
            disabled={!onPick}
            className="flex flex-col gap-1 text-left disabled:cursor-default"
          >
            <div className="flex items-center justify-between text-[12.5px]">
              <span className="truncate">{a.name ?? "—"}</span>
              <span className="shrink-0 font-mono text-[10.5px] text-muted-2">
                {a.open} open{a.critical ? ` · ${a.critical} crit` : ""}
              </span>
            </div>
            <div className="h-2 overflow-hidden border border-border">
              <div
                className={`h-full ${a.critical ? "bg-high" : "bg-border"}`}
                style={{ width: `${(a.open / max) * 100}%` }}
              />
            </div>
            {rendimiento && (
              <span className="truncate font-mono text-[10px] text-muted-2">{rendimiento}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}
