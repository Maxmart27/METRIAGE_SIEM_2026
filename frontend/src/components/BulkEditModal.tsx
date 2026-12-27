import { useState } from "react";
import { api } from "@/api/client";
import type {
  AlertStatus,
  AnalystUser,
  FeedbackResult,
  ProposalResult,
  Verdict,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { incidentCode } from "@/lib/format";
import { Modal } from "./Modal";

interface Props {
  ids: number[]; // toda la selección, también la de otras páginas
  analysts: AnalystUser[];
  statuses: AlertStatus[];
  onClose: () => void;
  /** Recarga el listado; `aviso` dice cuántos veredictos quedaron sólo propuestos. */
  onApplied: (aviso?: string) => void;
}

interface Failure {
  id: number;
  error: string;
}

const SIN_CAMBIOS = "";

/**
 * «Editar selección»: asignación, estado y resolución en lote. Hace un PATCH por
 * alerta, más el POST de feedback si corresponde, y un error individual no aborta el
 * resto.
 */
export function BulkEditModal({ ids, analysts, statuses, onClose, onApplied }: Props) {
  const { can } = useAuth();
  // Con sólo `feedback:propose`, la API responde 202 y el veredicto espera aprobación.
  const propone = !can("feedback:write") && can("feedback:propose");

  const [assignee, setAssignee] = useState<string>(SIN_CAMBIOS);
  const [status, setStatus] = useState<string>(SIN_CAMBIOS);
  const [deliver, setDeliver] = useState(false);
  const [verdict, setVerdict] = useState<Verdict>("true_positive");
  const [notes, setNotes] = useState("");

  const [progress, setProgress] = useState<number | null>(null);
  const [failures, setFailures] = useState<Failure[]>([]);
  const [proposed, setProposed] = useState(0);

  const nothingToDo = assignee === SIN_CAMBIOS && status === SIN_CAMBIOS && !deliver;

  async function apply() {
    setProgress(0);
    const errs: Failure[] = [];
    let propuestos = 0;

    for (let i = 0; i < ids.length; i += 1) {
      const id = ids[i];
      try {
        const patch: Record<string, unknown> = {};
        if (assignee !== SIN_CAMBIOS) patch.assigned_to = Number(assignee);
        // Al entregar resolución, el estado lo fija la API (`resolved`): mandar otro lo pisaría.
        if (status !== SIN_CAMBIOS && !deliver) patch.status = status;
        if (Object.keys(patch).length) await api.patch(`/alerts/${id}`, patch);

        if (deliver) {
          const res = await api.post<FeedbackResult | ProposalResult>(`/alerts/${id}/feedback`, {
            verdict,
            notes: notes.trim() || null,
          });
          if (res.status === "proposed") propuestos += 1;
        }
      } catch (e) {
        errs.push({ id, error: e instanceof Error ? e.message : "error" });
      }
      setProgress(i + 1);
    }

    setFailures(errs);
    setProposed(propuestos);
    // También con errores: las que sí pasaron ya cambiaron.
    onApplied(
      propuestos
        ? `${propuestos} veredicto(s) propuesto(s): no cambian el grafo hasta que se aprueben.`
        : undefined,
    );
    if (errs.length === 0) onClose();
  }

  const running = progress !== null && progress < ids.length;

  return (
    <Modal
      title="Editar selección"
      subtitle={`${ids.length} incidente${ids.length === 1 ? "" : "s"} · ${ids
        .map(incidentCode)
        .join(", ")}`}
      onClose={onClose}
    >
      <div className="flex flex-col gap-4">
        {/* 1. Asignación */}
        <div className="flex flex-col gap-1.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            1 · PERSONA ASIGNADA
          </span>
          <select
            value={assignee}
            onChange={(e) => setAssignee(e.target.value)}
            className="ctl h-[34px] w-full bg-panel text-[13px]"
          >
            <option value={SIN_CAMBIOS}>— sin cambios —</option>
            {analysts.map((a) => (
              <option key={a.id} value={a.id}>
                {a.full_name ?? a.username}
                {a.team ? ` — ${a.team}` : ""}
              </option>
            ))}
          </select>
        </div>

        {/* 2. Estado */}
        <div className="flex flex-col gap-1.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">2 · ESTADO</span>
          <div className="flex flex-wrap gap-1.5">
            {statuses.map((s) => {
              const active = status === s.name;
              return (
                <button
                  key={s.name}
                  disabled={deliver}
                  title={deliver ? "Lo fija la resolución (RESOLVED); no se puede elegir otro" : undefined}
                  onClick={() => setStatus(active ? SIN_CAMBIOS : s.name)}
                  className={`px-3 py-1 font-mono text-[11px] transition-colors
                    disabled:cursor-not-allowed disabled:opacity-40 ${
                      active
                        ? "border border-border bg-nav-active font-bold text-on-accent"
                        : "border border-border-soft text-muted hover:border-border"
                    }`}
                >
                  {s.display}
                </button>
              );
            })}
          </div>
        </div>

        {/* 3. Resolución */}
        <div className="flex flex-col gap-2 border-t border-dashed border-border-soft pt-3">
          <label className="flex cursor-pointer select-none items-center gap-2">
            <input
              type="checkbox"
              checked={deliver}
              onChange={(e) => setDeliver(e.target.checked)}
              className="h-[15px] w-[15px]"
            />
            <span className="font-mono text-[10px] tracking-mono text-muted">
              3 · {propone ? "PROPONER RESOLUCIÓN" : "ENTREGAR RESOLUCIÓN (CAMBIA EL GRAFO)"}
            </span>
          </label>

          {deliver && (
            <>
              <div className="flex gap-1.5">
                {(
                  [
                    ["true_positive", "Verdadero positivo"],
                    ["false_positive", "Falso positivo"],
                  ] as const
                ).map(([v, label]) => (
                  <button
                    key={v}
                    onClick={() => setVerdict(v)}
                    className={`flex-1 py-1.5 text-[13px] transition-colors ${
                      verdict === v
                        ? "border border-border bg-nav-active text-on-accent"
                        : "border border-border-soft text-muted hover:border-border"
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <textarea
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                rows={3}
                placeholder="Nota de resolución — qué se verificó, qué acción se tomó…"
                className="w-full resize-none border border-border bg-transparent
                           p-2 text-[12.5px] outline-none placeholder:text-muted-3 focus:border-accent"
              />

              <p className="border border-dashed border-critical/60 px-2.5 py-1.5
                            font-mono text-[10.5px] leading-relaxed text-critical">
                {verdict === "false_positive" ? (
                  <>
                    Gradúa las conexiones a <b>[:MANTIENE_AUTORIZADO]</b> (backbone validado).
                  </>
                ) : (
                  <>
                    Marca las conexiones como <b>[:CONFIRMADO_MALICIOSO]</b>: las alertas
                    futuras sobre el activo suben un escalón de severidad.
                  </>
                )}{" "}
                {propone
                  ? "Queda propuesto: el grafo no cambia hasta que lo apruebe personal interno."
                  : "Se puede revertir, con motivo, desde el análisis de cada incidente."}
              </p>
            </>
          )}
        </div>

        {/* Errores del lote */}
        {failures.length > 0 && (
          <div className="border border-high/60 p-2 font-mono text-[11px] text-high">
            {ids.length - failures.length - proposed} aplicados,{" "}
            {proposed > 0 && `${proposed} propuestos, `}
            {failures.length} fallaron:
            <ul className="mt-1 space-y-0.5">
              {failures.map((f) => (
                <li key={f.id}>
                  {incidentCode(f.id)} — {f.error}
                </li>
              ))}
            </ul>
          </div>
        )}

        {/* Pie */}
        <div className="flex items-center justify-between gap-3 border-t border-border-dim pt-3">
          <span className="font-mono text-[10.5px] text-muted-2">
            {running
              ? `aplicando ${progress}/${ids.length}…`
              : `se aplica a ${ids.length} · 1 PATCH por alerta`}
          </span>
          <div className="flex gap-2">
            <button onClick={onClose} disabled={running} className="btn-ghost px-3.5">
              Cancelar
            </button>
            <button
              onClick={apply}
              disabled={running || nothingToDo}
              className="btn px-3.5"
              title={nothingToDo ? "Elegí al menos un cambio" : undefined}
            >
              Aplicar a {ids.length}
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}
