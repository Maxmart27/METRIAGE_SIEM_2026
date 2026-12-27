import { useCallback } from "react";
import type { AlertListItem } from "@/api/types";
import { useArrowKeys } from "@/hooks/useArrowKeys";
import { useInvestigation } from "@/hooks/useInvestigation";
import { incidentCode } from "@/lib/format";
import { SeverityPill } from "./SeverityPill";

interface Props {
  /** El incidente en foco, ya cargado por la pantalla. */
  alert: Pick<AlertListItem, "id" | "title" | "severity"> | null;
  variant: "graph" | "analysis";
}

/**
 * Paginador `‹ 2 / 3 ›` de la cola de investigación, compartido por el grafo y el
 * análisis: el cursor es el mismo en las dos pantallas. También responde a ←/→.
 */
export function InvestigationPager({ alert, variant }: Props) {
  const { position, total, hasPrev, hasNext, next, prev, ids, index, goTo } =
    useInvestigation();

  const onPrev = useCallback(() => prev(), [prev]);
  const onNext = useCallback(() => next(), [next]);
  useArrowKeys(onPrev, onNext, total > 1);

  if (total === 0) return null;

  const counter =
    variant === "analysis"
      ? `análisis ${position} / ${total} de la sesión`
      : `${position} / ${total}`;

  return (
    <div className="flex h-9 items-center justify-between gap-2 border border-border px-2">
      <button
        onClick={onPrev}
        disabled={!hasPrev}
        aria-label="Incidente anterior"
        className="grid h-6 w-[26px] place-items-center border border-border
                   text-[13px] transition-colors hover:bg-nav-active hover:text-on-accent
                   disabled:opacity-30 disabled:hover:bg-transparent"
      >
        ‹
      </button>

      <div className="flex min-w-0 items-center gap-2.5 font-mono text-[12.5px]">
        <span className="font-bold">{alert ? incidentCode(alert.id) : "…"}</span>
        <span className="truncate text-muted-2">{alert?.title ?? ""}</span>
        {alert && <SeverityPill severity={alert.severity} />}
      </div>

      <div className="flex items-center gap-2.5">
        {/* Progreso de la cola: cada barra salta a su incidente. */}
        <div className="hidden gap-1 sm:flex">
          {ids.map((id, i) => (
            <button
              key={id}
              onClick={() => goTo(i)}
              aria-label={`Ir a ${incidentCode(id)}`}
              className={`h-[5px] w-4 transition-colors ${
                i === index ? "bg-border" : "bg-border-soft hover:bg-border"
              }`}
            />
          ))}
        </div>
        <span className="whitespace-nowrap font-mono text-[11px] text-muted-2">
          {counter}
        </span>
        <button
          onClick={onNext}
          disabled={!hasNext}
          aria-label="Incidente siguiente"
          className="grid h-6 w-[26px] place-items-center border border-border
                     text-[13px] transition-colors hover:bg-nav-active hover:text-on-accent
                     disabled:opacity-30 disabled:hover:bg-transparent"
        >
          ›
        </button>
      </div>
    </div>
  );
}
