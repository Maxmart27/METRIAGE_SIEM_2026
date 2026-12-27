import { useState } from "react";
import { ApiError, api } from "@/api/client";
import type { RevealResult } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { Modal } from "@/components/Modal";
import { utcTime } from "@/lib/format";

/**
 * Identidades protegidas de una alerta: los seudónimos de `masked_entities`. Quien tiene
 * `pii:reveal` puede revelar uno con motivo; queda en la auditoría, vence solo y,
 * mientras dura, se ve en claro en todas las pantallas.
 */
export function RevealPanel({
  alertId,
  aliases,
  onRevealed,
}: {
  alertId: number;
  aliases: string[];
  onRevealed: () => void;
}) {
  const { can } = useAuth();
  const [target, setTarget] = useState<string | null>(null);
  const [reason, setReason] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!aliases.length) return null;
  const puede = can("pii:reveal");

  const confirmar = async () => {
    if (!target || !reason.trim()) return;
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<RevealResult>("/privacy/reveal", {
        alert_id: alertId,
        alias: target,
        reason: reason.trim(),
      });
      setTarget(null);
      setReason("");
      setMsg(
        `Revelado hasta ${utcTime(r.expires_at)}: queda en la auditoría.`,
      );
      onRevealed();
    } catch (e) {
      setMsg(
        e instanceof ApiError && e.status === 403
          ? "No podés revelar esa identidad (falta el permiso o no es de esta alerta)."
          : "No se pudo revelar.",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="flex flex-col gap-2 border border-border p-3.5">
      <span className="font-mono text-[10px] tracking-mono text-muted">
        IDENTIDADES PROTEGIDAS
      </span>
      <p className="text-[12.5px] leading-relaxed text-muted">
        Tu rol ve estas identidades con seudónimo. El mismo activo tiene el mismo
        seudónimo en todas las pantallas, así que podés correlacionar sin saber quién es.
        {puede
          ? " Si la investigación lo necesita, revelá una con un motivo: queda registrado."
          : " Para verlas en claro hace falta el permiso de revelar."}
      </p>
      <ul className="flex flex-wrap gap-2">
        {aliases.map((a) => (
          <li
            key={a}
            className="flex items-center gap-2 border border-border-soft px-2 py-1
                       font-mono text-[11.5px] text-txt-strong"
          >
            <span title="seudónimo">{a}</span>
            {puede && (
              <button className="btn-ghost h-auto px-1.5 py-0.5" onClick={() => setTarget(a)}>
                Revelar
              </button>
            )}
          </li>
        ))}
      </ul>
      {msg && <p className="font-mono text-[11px] text-muted-2">{msg}</p>}

      {target && (
        <Modal
          title="Revelar una identidad"
          subtitle={`${target} · incidente ${alertId}`}
          onClose={() => setTarget(null)}
        >
          <div className="flex flex-col gap-3">
            <p className="text-[12.5px] leading-relaxed text-muted">
              El motivo queda en la auditoría junto con tu usuario. La identidad se
              ve en claro por un rato y después vuelve a quedar protegida.
            </p>
            <textarea
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              maxLength={500}
              rows={3}
              placeholder="Por qué necesitás ver esta identidad (obligatorio)"
              aria-label="Motivo para revelar"
              className="w-full border border-border bg-panel-alt px-3 py-2 text-sm
                         focus:border-accent/50 focus:outline-none"
            />
            <div className="flex justify-end gap-2">
              <button className="btn-ghost" onClick={() => setTarget(null)}>
                Cancelar
              </button>
              <button
                className="btn"
                disabled={busy || !reason.trim()}
                onClick={confirmar}
              >
                Revelar
              </button>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}
