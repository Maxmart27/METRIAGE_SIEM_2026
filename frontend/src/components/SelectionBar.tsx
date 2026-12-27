import { useNavigate } from "react-router-dom";
import { useInvestigation } from "@/hooks/useInvestigation";
import { incidentCode } from "@/lib/format";

/**
 * Barra de la selección. Siempre montada y con la misma altura, para que la tabla no
 * salte al marcar o desmarcar. «Fusionar en un incidente» aparece con dos o más
 * marcados y sólo si se recibe `onMerge`.
 */
export function SelectionBar({ onMerge }: { onMerge?: () => void }) {
  const { ids, total, remove, clear } = useInvestigation();
  const navigate = useNavigate();

  return (
    <div className="flex min-h-[46px] flex-wrap items-center gap-2.5 border border-border bg-panel-alt px-3 py-2">
      <span className="font-mono text-[10px] tracking-mono text-muted">
        SELECCIÓN ACTIVA ({total})
      </span>

      {total === 0 ? null : (
        <>
          <div className="flex flex-wrap gap-1.5">
            {ids.map((id) => (
              <span
                key={id}
                className="flex items-center gap-1.5 border border-border
                           px-2.5 py-0.5 font-mono text-[11px]"
              >
                {incidentCode(id)}
                <button
                  onClick={() => remove(id)}
                  aria-label={`Quitar ${incidentCode(id)}`}
                  className="text-muted-2 transition-colors hover:text-high"
                >
                  ✕
                </button>
              </span>
            ))}
          </div>

          <div className="ml-auto flex gap-2">
            <button onClick={clear} className="btn-ghost">
              Limpiar
            </button>
            {onMerge && total >= 2 && (
              <button onClick={onMerge} className="btn-ghost">
                Fusionar en un incidente ({total})
              </button>
            )}
            <button
              onClick={() => navigate("/graph?mode=investigation")}
              className="btn"
            >
              Investigar en grafo →
            </button>
          </div>
        </>
      )}
    </div>
  );
}
