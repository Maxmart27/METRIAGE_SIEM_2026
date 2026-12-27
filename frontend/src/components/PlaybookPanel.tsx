// Guía de respuesta de un incidente: los playbooks que le tocan por sus técnicas MITRE,
// uno por pestaña, con los pasos por fase para marcar. El primer paso marcado copia la
// plantilla para la alerta; si después se edita, la alerta sigue con su copia
// (`outdated` lo avisa).

import { useEffect, useState } from "react";
import { ApiError, api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { AlertGuide, GuideStep } from "@/api/types";
import { timeAgo } from "@/lib/format";
import { PHASES } from "@/lib/playbooks";
import { Empty, ErrorMsg, Loading } from "./States";

export function PlaybookPanel({ alertId }: { alertId: number }) {
  const guide = useApi<AlertGuide>(() => api.get(`/alerts/${alertId}/playbook`), [alertId]);
  const [tab, setTab] = useState(0);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    setTab(0);
    setMsg(null);
  }, [alertId]);

  const g = guide.data;
  const items = g?.items ?? [];
  const item = items[Math.min(tab, items.length - 1)];
  const hechos = items.reduce((n, i) => n + i.done, 0);
  const total = items.reduce((n, i) => n + i.total, 0);

  const toggle = async (step: GuideStep) => {
    if (!item) return;
    setBusy(step.key);
    setMsg(null);
    try {
      await api.post(
        `/alerts/${alertId}/playbook/${item.playbook_id}/steps/${encodeURIComponent(step.key)}`,
        { done: !step.done, version: item.version },
      );
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : "No se pudo guardar el paso.");
    } finally {
      setBusy(null);
      guide.reload();
    }
  };

  return (
    <section className="panel flex h-full flex-col gap-3 p-5">
      <div className="flex items-center justify-between font-mono text-[10px] tracking-mono text-muted">
        <span>GUÍA DE RESPUESTA</span>
        {total > 0 && (
          <span className={hechos === total ? "text-low" : ""}>
            {hechos}/{total} pasos
          </span>
        )}
      </div>

      {guide.loading ? (
        <Loading />
      ) : guide.error ? (
        <ErrorMsg error={guide.error} />
      ) : !item ? (
        <Empty label="Ningún playbook activo para las técnicas de este incidente." />
      ) : (
        <>
          {items.length > 1 && (
            <div className="flex flex-wrap gap-1.5" role="tablist">
              {items.map((i, n) => (
                <button
                  key={i.playbook_id}
                  role="tab"
                  aria-selected={i === item}
                  onClick={() => setTab(n)}
                  className={`border px-2 py-0.5 font-mono text-[11px] ${
                    i === item ? "border-accent text-accent" : "border-border text-muted"
                  }`}
                >
                  {i.name} {i.done}/{i.total}
                </button>
              ))}
            </div>
          )}
          {items.length === 1 && <div className="text-[13.5px]">{item.name}</div>}

          <div className="flex flex-col gap-2.5">
            {PHASES.map(({ key, label }) => {
              const pasos = item.steps.filter((s) => s.phase === key);
              if (!pasos.length) return null;
              return (
                <div key={key} className="flex flex-col gap-1">
                  <span className="font-mono text-[9.5px] tracking-mono text-muted-2">{label}</span>
                  {pasos.map((s) => (
                    <label
                      key={s.key}
                      className={`flex items-start gap-2 text-[12.5px] leading-snug ${
                        g?.editable ? "cursor-pointer" : ""
                      }`}
                      title={s.done && s.done_by ? `${s.done_by} · ${timeAgo(s.done_at)}` : undefined}
                    >
                      <input
                        type="checkbox"
                        checked={s.done}
                        disabled={!g?.editable || busy !== null}
                        onChange={() => toggle(s)}
                        className="mt-0.5 h-3.5 w-3.5 shrink-0"
                      />
                      <span className={s.done ? "text-muted" : ""}>
                        {s.text}
                        {s.done && s.done_by_initials && (
                          <span className="ml-1.5 font-mono text-[10px] text-muted-2">
                            {s.done_by_initials} · {timeAgo(s.done_at)}
                          </span>
                        )}
                      </span>
                    </label>
                  ))}
                </div>
              );
            })}
          </div>

          {item.outdated && (
            <p className="font-mono text-[10.5px] text-muted-2">
              El líder actualizó este playbook; este incidente sigue con la versión {item.version},
              la que estaba vigente cuando se marcó el primer paso.
            </p>
          )}
          {!g?.editable && (
            <p className="font-mono text-[10.5px] text-muted-2">
              {g?.merged_into_id
                ? "Fusionada: la guía se sigue en la principal."
                : "Sólo lectura: marcar pasos pide el permiso alerts:write."}
            </p>
          )}
          {msg && <p className="text-[12px] text-critical">{msg}</p>}
        </>
      )}
    </section>
  );
}
