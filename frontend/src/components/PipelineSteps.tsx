// Pasos de la detección de un incidente. Los dos primeros están siempre completos
// porque la alerta existe; la explicación queda en curso hasta que se genera.

interface Props {
  /** `subgraph.method` de la explicación; `undefined` = todavía no hay. */
  method?: string;
  /** Ventana de inferencia (por ejemplo, «5m»). */
  window?: string;
  hasExplanation: boolean;
  hasText: boolean;
}

type State = "ok" | "pending";

export function PipelineSteps({ method, window: win, hasExplanation, hasText }: Props) {
  const trained = method === "gnnexplainer";
  // Sin explicación todavía no se sabe qué motor puntuó la alerta.
  const known = method !== undefined;
  const ventana = `ventana ${win ?? "—"}`;

  const steps: Array<{ name: string; tech: string; state: State }> = [
    { name: "Ingesta y parsing", tech: "Drain3 · plantilla estable", state: "ok" },
    {
      name: "Grafo espaciotemporal",
      tech: !known
        ? ventana
        : `${trained ? "STGCN" : "detector determinista"} · ${ventana}`,
      state: "ok",
    },
    {
      name: "Explicación",
      tech: !known
        ? "en espera"
        : trained
          ? "GNNExplainer · máscaras"
          : "heurística de cold-start",
      state: hasExplanation ? "ok" : "pending",
    },
    {
      name: "Redacción",
      tech: "NLG por plantillas · sin LLM",
      state: hasText ? "ok" : "pending",
    },
  ];

  return (
    <div className="flex flex-col gap-2">
      {steps.map((s, i) => (
        <div
          key={s.name}
          className={`flex items-center justify-between gap-3 pb-1.5 ${
            i < steps.length - 1 ? "border-b border-dashed border-border-dim" : ""
          }`}
        >
          <div>
            <div className="text-[13px]">{s.name}</div>
            <div className="font-mono text-[10px] text-muted-2">{s.tech}</div>
          </div>
          <span
            title={s.state === "ok" ? "completado" : "en curso"}
            className={`h-[9px] w-[9px] shrink-0 rounded-full ${
              s.state === "ok" ? "bg-low" : "animate-pulse bg-critical"
            }`}
          />
        </div>
      ))}
    </div>
  );
}
