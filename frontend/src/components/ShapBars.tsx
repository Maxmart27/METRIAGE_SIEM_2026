import { COLORS } from "@tokens";

import type { Explanation } from "@/api/types";
import { IG_METHOD, featureLabel } from "@/lib/features";

// Barras de importancia de features, con dos lecturas que no se mezclan (ADR-15):
//   - Integrated Gradients (`feature_attribution`): con signo. Relleno = aumenta el
//     riesgo; hueco = lo reduce. Suman `logit − logit de referencia`.
//   - Sin atribución firmada: la magnitud de la máscara de GNNExplainer (`features`),
//     sin signo, así que no se afirma si aumenta o reduce.

/** Cuántas barras se muestran: con Integrated Gradients la mayoría vale 0. */
const MAX_BARRAS = 8;

export function ShapBars({ explanation }: { explanation: Explanation }) {
  const firmada =
    explanation.method === IG_METHOD &&
    Object.keys(explanation.feature_attribution ?? {}).length > 0;
  const valores = firmada ? explanation.feature_attribution! : explanation.features;

  const entries = Object.entries(valores)
    .filter(([, v]) => !firmada || Math.abs(v) > 1e-9)
    .sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]) || a[0].localeCompare(b[0]))
    .slice(0, MAX_BARRAS);
  if (!entries.length) {
    return <div className="text-[13px] text-muted">Sin contribuciones.</div>;
  }
  const max = Math.max(0.0001, ...entries.map(([, v]) => Math.abs(v)));
  const params = explanation.params ?? {};
  const logit = typeof params.logit === "number" ? params.logit : null;
  const base = typeof params.baseline_logit === "number" ? params.baseline_logit : null;
  const suma = Object.values(valores).reduce((acc, v) => acc + v, 0);

  return (
    <div className="flex flex-col gap-2">
      <div className="font-mono text-[10px] tracking-mono text-muted-2">
        {firmada
          ? "INTEGRATED GRADIENTS · atribución firmada, derivada del modelo"
          : explanation.method === "unavailable"
            ? "SIN ATRIBUCIÓN FIRMADA (cold-start: no hay modelo servido) · máscara de GNNExplainer"
            : "MÁSCARA DE GNNEXPLAINER · magnitud sin signo"}
      </div>

      {entries.map(([name, value]) => {
        const pct = (Math.abs(value) / max) * 100;
        const positive = value >= 0;
        const fill = firmada ? (positive ? COLORS.accent : COLORS.panel) : COLORS.muted[3];
        const ink = firmada ? (positive ? COLORS.accent : COLORS.muted[2]) : COLORS.muted.DEFAULT;
        return (
          <div
            key={name}
            className="grid grid-cols-[150px_1fr_52px] items-center gap-2 text-[12.5px]"
          >
            <span className="truncate" title={`${featureLabel(name)} (${name})`}>
              {featureLabel(name)}
            </span>
            <div className="h-[15px] w-full">
              <div
                className="h-full border border-border"
                style={{ width: `${Math.max(pct, 2)}%`, background: fill }}
              />
            </div>
            <span className="text-right font-mono text-[11px]" style={{ color: ink }}>
              {firmada && (positive ? "+" : "−")}
              {Math.abs(value).toFixed(2)}
            </span>
          </div>
        );
      })}

      {firmada ? (
        <>
          <div className="flex gap-4 pt-1 font-mono text-[10px] text-muted-2">
            <span className="flex items-center gap-1.5">
              <span
                className="h-2.5 w-3.5 border border-border"
                style={{ background: COLORS.accent }}
              />
              relleno = aumenta el riesgo
            </span>
            <span className="flex items-center gap-1.5">
              <span
                className="h-2.5 w-3.5 border border-border"
                style={{ background: COLORS.panel }}
              />
              hueco = lo reduce
            </span>
          </div>
          <div className="font-mono text-[10px] text-muted-2">
            Σ = {suma >= 0 ? "+" : "−"}
            {Math.abs(suma).toFixed(2)}
            {logit !== null && base !== null && (
              <>
                {" "}= logit {logit.toFixed(2)} − referencia {base.toFixed(2)}
              </>
            )}
            {" "}· frente al mismo activo sin novedad y con todo validado
          </div>
        </>
      ) : (
        <div className="pt-1 font-mono text-[10px] text-muted-2">
          magnitud de la máscara de GNNExplainer · sin signo
        </div>
      )}
    </div>
  );
}
