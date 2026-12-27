// Agrupación de alertas en un incidente. Las absorbidas pasan al estado `merged` y la
// principal reúne sus activos, conexiones y técnicas MITRE con la severidad máxima; su
// veredicto cubre a todas. Mientras siga abierta, una absorbida se puede desagrupar y
// vuelve a su estado anterior. Las reglas viven en `services/common/fusion.py`.

import { useEffect, useState } from "react";
import { ApiError, api } from "@/api/client";
import type { AlertDetail, AlertListItem, MergeResult, Severity } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { incidentCode, SEVERITY_ORDER, timeAgo } from "@/lib/format";
import { Modal } from "./Modal";
import { SeverityPill } from "./SeverityPill";

/** Más alta = número mayor; una desconocida queda última. */
function rango(s: string | null | undefined): number {
  const i = SEVERITY_ORDER.indexOf(s as Severity);
  return i < 0 ? -1 : SEVERITY_ORDER.length - i;
}

/**
 * La principal que propone el modal: primero una que ya agrupa otras, que no puede ser
 * absorbida; después la de mayor severidad y, a igualdad, la más antigua.
 */
export function sugerirPrincipal(alertas: AlertListItem[]): number {
  const orden = [...alertas].sort(
    (a, b) =>
      Number(b.merged_count > 0) - Number(a.merged_count > 0) ||
      rango(b.severity) - rango(a.severity) ||
      a.created_at.localeCompare(b.created_at) ||
      a.id - b.id,
  );
  return orden[0].id;
}

function mensaje(e: unknown, porDefecto: string): string {
  return e instanceof ApiError ? e.message : porDefecto;
}

interface MergeModalProps {
  ids: number[];
  /** Las que ya están cargadas en pantalla; el resto se pide a la API. */
  known?: AlertListItem[];
  /** Principal por defecto (la del panel desde el que se abrió). */
  preferred?: number;
  onClose: () => void;
  onMerged: (r: MergeResult) => void;
}

/** «Fusionar en un incidente»: elegir la principal y ver el resultado antes de confirmar. */
export function MergeModal({ ids, known = [], preferred, onClose, onMerged }: MergeModalProps) {
  const [alertas, setAlertas] = useState<AlertListItem[] | null>(null);
  const [principal, setPrincipal] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let vigente = true;
    const cargadas = new Map(known.map((a) => [a.id, a]));
    Promise.all(
      ids.map((id) => cargadas.get(id) ?? api.get<AlertDetail>(`/alerts/${id}`)),
    )
      .then((lista) => {
        if (!vigente) return;
        setAlertas(lista);
        setPrincipal(
          preferred !== undefined && ids.includes(preferred) ? preferred : sugerirPrincipal(lista),
        );
      })
      .catch((e) => vigente && setError(mensaje(e, "No se pudieron cargar las alertas.")));
    return () => {
      vigente = false;
    };
    // Se carga una vez, al abrir.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const severidad = (alertas ?? []).reduce<Severity | null>(
    (max, a) => (rango(a.severity) > rango(max) ? a.severity : max),
    null,
  );
  const activos = new Set((alertas ?? []).flatMap((a) => a.target_nodes)).size;
  const tecnicas = [...new Set((alertas ?? []).flatMap((a) => a.mitre.map((m) => m.id)))];
  const sugerida = alertas?.length ? sugerirPrincipal(alertas) : null;

  const fusionar = async () => {
    if (principal === null) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<MergeResult>("/alerts/merge", {
        target_id: principal,
        source_ids: ids.filter((i) => i !== principal),
      });
      onMerged(r);
    } catch (e) {
      setError(mensaje(e, "No se pudo fusionar."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={`Fusionar ${ids.length} alertas en un incidente`}
      subtitle="la principal absorbe a las demás"
      onClose={onClose}
    >
      {!alertas ? (
        error ? (
          <p className="text-[12.5px] text-critical">{error}</p>
        ) : (
          <p className="font-mono text-[11px] text-muted">cargando…</p>
        )
      ) : (
        <div className="flex flex-col gap-3">
          <fieldset className="flex flex-col gap-1">
            <legend className="mb-1 font-mono text-[10px] tracking-mono text-muted">
              PRINCIPAL
            </legend>
            {alertas.map((a) => (
              <label
                key={a.id}
                className="flex cursor-pointer items-center gap-2 py-0.5 text-[12.5px]"
              >
                <input
                  type="radio"
                  name="principal"
                  checked={principal === a.id}
                  onChange={() => setPrincipal(a.id)}
                  className="h-3.5 w-3.5 shrink-0"
                />
                <span className="w-[68px] shrink-0 font-mono text-[11px]">{incidentCode(a.id)}</span>
                <SeverityPill severity={a.severity} />
                <span className="min-w-0 flex-1 truncate" title={a.title ?? ""}>
                  {a.title ?? "—"}
                </span>
                {a.id === sugerida && (
                  <span className="shrink-0 font-mono text-[10px] text-muted-2">sugerida</span>
                )}
              </label>
            ))}
          </fieldset>

          <div className="border-t border-dashed border-border-soft pt-2.5 font-mono text-[11.5px]">
            <span className="text-muted">Resultado: </span>
            {severidad ?? "—"} · {activos} activo(s) · {tecnicas.join(", ") || "sin MITRE"}
          </div>
          <p className="border border-dashed border-high/60 px-2.5 py-1.5 text-[12px] leading-snug text-high">
            ⚠ El veredicto sobre la principal cubre a las {ids.length}: un falso positivo gradúa
            al backbone todas las conexiones del grupo. Mientras siga abierta, se puede desagrupar.
          </p>
          {error && <p className="text-[12px] text-critical">{error}</p>}

          <div className="flex justify-end gap-2">
            <button onClick={onClose} className="btn-ghost">
              Cancelar
            </button>
            <button onClick={fusionar} disabled={busy || principal === null} className="btn">
              {busy ? "Fusionando…" : "Fusionar"}
            </button>
          </div>
        </div>
      )}
    </Modal>
  );
}

/** Desagrupa una absorbida: `unmerge(id)` devuelve el mensaje para mostrar. */
export function useUnmerge(onDone: () => void) {
  const [busy, setBusy] = useState<number | null>(null);
  const unmerge = async (id: number): Promise<string> => {
    setBusy(id);
    try {
      const r = await api.post<MergeResult>(`/alerts/${id}/unmerge`);
      onDone();
      return `${incidentCode(id)} desagrupada de ${incidentCode(r.alert_id)}.`;
    } catch (e) {
      return `${incidentCode(id)}: ${mensaje(e, "no se pudo desagrupar")}`;
    } finally {
      setBusy(null);
    }
  };
  return { unmerge, busy };
}

/**
 * Panel del análisis: si la alerta está absorbida, a qué incidente pertenece; si es una
 * principal, las que absorbió, cada una con «desagrupar».
 */
export function MergedPanel({
  alert: d,
  onChanged,
  onOpen,
}: {
  alert: AlertDetail;
  onChanged: () => void;
  onOpen: (id: number) => void;
}) {
  const { can } = useAuth();
  const { unmerge, busy } = useUnmerge(onChanged);
  const [msg, setMsg] = useState<string | null>(null);
  const puede = can("alerts:write");

  if (d.merged_into) {
    const p = d.merged_into;
    return (
      <section className="flex flex-wrap items-center gap-x-3 gap-y-1.5 border border-border bg-panel-alt p-3">
        <div className="min-w-0 flex-1">
          <div className="font-mono text-[10px] tracking-mono text-muted">
            FUSIONADA EN {incidentCode(p.id)}
          </div>
          <p className="mt-1 truncate text-[13px]" title={p.title ?? ""}>
            {p.title ?? "Incidente"}
          </p>
          <p className="mt-0.5 text-[12px] text-muted">
            El veredicto y la guía de respuesta se trabajan en la principal, que cubre a todo el
            grupo.
          </p>
        </div>
        <button onClick={() => onOpen(p.id)} className="btn">
          Ir a la principal →
        </button>
        {puede && (
          <button
            onClick={async () => setMsg(await unmerge(d.id))}
            disabled={busy !== null}
            className="btn-ghost"
          >
            Desagrupar
          </button>
        )}
        {msg && <p className="w-full font-mono text-[11px] text-muted">{msg}</p>}
      </section>
    );
  }

  if (!d.merged.length) return null;
  return (
    <section className="border border-border p-3">
      <div className="mb-1.5 font-mono text-[10px] tracking-mono text-muted">
        ALERTAS FUSIONADAS EN ESTE INCIDENTE ({d.merged.length})
      </div>
      {d.merged.map((m) => (
        <div key={m.id} className="flex items-center gap-2.5 py-1 text-[12.5px]">
          <button
            onClick={() => onOpen(m.id)}
            className="w-[68px] shrink-0 text-left font-mono text-[11px] text-accent hover:underline"
          >
            {incidentCode(m.id)}
          </button>
          <span className="min-w-0 flex-1 truncate" title={m.title ?? ""}>
            {m.title ?? "—"}
          </span>
          <SeverityPill severity={m.severity} />
          <span className="w-[52px] shrink-0 font-mono text-[11px] text-muted-2">
            {timeAgo(m.created_at)}
          </span>
          {puede && (
            <button
              onClick={async () => setMsg(await unmerge(m.id))}
              disabled={busy !== null}
              className="shrink-0 font-mono text-[11px] text-accent hover:text-txt disabled:opacity-50"
            >
              desagrupar
            </button>
          )}
        </div>
      ))}
      {msg && <p className="mt-1 font-mono text-[11px] text-muted">{msg}</p>}
    </section>
  );
}
