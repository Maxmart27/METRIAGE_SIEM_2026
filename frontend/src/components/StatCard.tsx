import type { ReactNode } from "react";

interface Props {
  label: string;
  value: ReactNode;
  hint?: string;
  accent?: "default" | "critical" | "low";
}

const HINT_COLOR = {
  default: "text-muted-2",
  critical: "text-critical",
  low: "text-muted-2",
};

/** Indicador: rótulo, número grande y pie de contexto. */
export function StatCard({ label, value, hint, accent = "default" }: Props) {
  return (
    <div
      className={`flex flex-col gap-1.5 border border-border px-3.5 py-3 ${
        accent === "critical" ? "bg-crit-bg" : ""
      }`}
    >
      <span className="font-mono text-[9.5px] uppercase tracking-[.12em] text-muted">
        {label}
      </span>
      <span className="font-mono text-[28px] font-bold leading-none text-txt">{value}</span>
      {hint && (
        <span className={`font-mono text-[10.5px] ${HINT_COLOR[accent]}`}>{hint}</span>
      )}
    </div>
  );
}
