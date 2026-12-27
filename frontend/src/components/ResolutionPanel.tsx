// Cierre de la alerta por el analista y su consecuencia en el grafo:
//   - falso positivo: las conexiones gradúan a [:MANTIENE_AUTORIZADO] y la alerta no se
//     repite mientras no aparezca una conexión nueva;
//   - amenaza confirmada: quedan [:CONFIRMADO_MALICIOSO] y las alertas futuras sobre el
//     activo suben de severidad.
//
// Se revierte con motivo obligatorio. Quien sólo tiene `feedback:propose` propone el
// veredicto sin tocar el grafo, y lo aprueba otra persona con `feedback:approve` (ADR-27).

import { useState } from "react";
import { api, ApiError } from "@/api/client";
import type {
  AlertDetail,
  FeedbackResult,
  ProposalResult,
  Resolution,
  RevertResult,
  Verdict,
  VerdictProposal,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { autoCloseMeta } from "@/lib/autoClose";
import { incidentCode } from "@/lib/format";

const VERDICTS: Array<{
  v: Verdict;
  label: string;
  hint: string;
  cls: string;
}> = [
  {
    v: "false_positive",
    label: "Falso positivo",
    hint: "La actividad es legítima. Las conexiones gradúan al backbone validado.",
    cls: "border-low/50 text-low hover:bg-low/10",
  },
  {
    v: "true_positive",
    label: "Amenaza confirmada",
    hint: "Es un incidente real. Las conexiones quedan marcadas como maliciosas.",
    cls: "border-critical/50 text-critical hover:bg-critical/10",
  },
  {
    v: "inconclusive",
    label: "No concluyente",
    hint: "Se registra el veredicto sin modificar el grafo.",
    cls: "border-border text-muted hover:bg-panel-alt",
  },
];

interface Props {
  alert: AlertDetail;
  onResolved?: () => void;
}

const VERDICT_LABEL: Record<string, string> = Object.fromEntries(
  VERDICTS.map((v) => [v.v, v.label]),
);

export function ResolutionPanel({ alert, onResolved }: Props) {
  const { me, can } = useAuth();
  const [notes, setNotes] = useState("");
  const [sending, setSending] = useState<Verdict | null>(null);
  const [result, setResult] = useState<FeedbackResult | null>(null);
  const [proposed, setProposed] = useState<ProposalResult | null>(null);
  const [reverted, setReverted] = useState<RevertResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Activos que el analista declara parte de la empresa: `id → razón`. Sin razón, la API
  // responde 422.
  const [retain, setRetain] = useState<Record<string, string>>({});

  // Ya la cerró una persona: sólo lectura. Las propuestas automáticas siguen abiertas.
  const closed = alert.resolution !== null && !alert.resolution.auto;

  const assets = alert.target_nodes ?? [];
  const toggleRetain = (id: string) =>
    setRetain((cur) => {
      if (id in cur) {
        const { [id]: _, ...rest } = cur;
        return rest;
      }
      return { ...cur, [id]: "" };
    });

  const faltaRazon = Object.entries(retain).find(([, r]) => !r.trim())?.[0] ?? null;

  async function submit(verdict: Verdict) {
    if (faltaRazon) {
      setError(`Falta la razón para conservar ${faltaRazon}.`);
      return;
    }
    setSending(verdict);
    setError(null);
    try {
      const res = await api.post<FeedbackResult | ProposalResult>(`/alerts/${alert.id}/feedback`, {
        verdict,
        notes: notes.trim() || null,
        retain: Object.entries(retain).map(([asset_id, reason]) => ({
          asset_id,
          reason: reason.trim(),
        })),
      });
      if (res.status === "proposed") setProposed(res as ProposalResult);
      else setResult(res as FeedbackResult);
      onResolved?.();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setSending(null);
    }
  }

  if (reverted) return <RevertEffect result={reverted} onDone={() => setReverted(null)} />;
  if (result) return <Effect result={result} />;
  if (proposed) return <ProposedEffect result={proposed} />;

  const canWrite = can("feedback:write");
  const canPropose = !canWrite && can("feedback:propose");
  const pending = alert.proposals ?? [];
  const mine = pending.find((p) => p.proposed_by === me?.id) ?? null;

  if (closed) {
    return (
      <section className="panel p-5">
        <div className="mb-2 font-mono text-[10px] tracking-mono text-muted">
          RESOLUCIÓN DEL ANALISTA
        </div>
        <div className="text-sm space-y-1">
          <div>
            Veredicto: <span className="font-mono text-accent">{alert.resolution!.verdict}</span>
            <span className="ml-2 text-[11px] text-muted">
              · {new Date(alert.resolution!.resolved_at).toLocaleString()}
            </span>
          </div>
          {alert.resolution!.notes && <p className="text-muted">{alert.resolution!.notes}</p>}
          {alert.resolution!.graduated_edges.length > 0 && (
            <p className="text-low text-[12px]">
              ✓ {alert.resolution!.graduated_edges.length} conexión(es) graduada(s) - esta alerta no volverá a la bandeja mientras el activo no establezca
              una conexión novedosa.
            </p>
          )}
          {(alert.resolution!.confirmed_edges ?? []).length > 0 && (
            <p className="text-critical text-[12px]">
              ✓ {alert.resolution!.confirmed_edges.length} conexión(es) marcada(s) como
              maliciosa(s) - las alertas futuras sobre este activo subirán un escalón de criticidad.
            </p>
          )}
        </div>
        <RevertBox
          alertId={alert.id}
          resolution={alert.resolution!}
          onReverted={(r) => {
            setReverted(r);
            onResolved?.();
          }}
        />
      </section>
    );
  }

  const pendientes = pending.length > 0 && (
    <PendingProposals
      alertId={alert.id}
      proposals={pending}
      onDecided={(r) => {
        if (r) setResult(r);
        onResolved?.();
      }}
    />
  );

  if (!canWrite && !canPropose) {
    return (
      <section className="panel p-5">
        <div className="mb-1 font-mono text-[10px] tracking-mono text-muted">
          RESOLUCIÓN DEL ANALISTA
        </div>
        <p className="text-[12px] text-muted">Tu rol no emite veredictos sobre las alertas.</p>
        {pendientes}
      </section>
    );
  }

  if (mine) {
    return (
      <section className="panel p-5">
        <div className="mb-1 font-mono text-[10px] tracking-mono text-muted">
          PROPUESTA PENDIENTE
        </div>
        <p className="text-[12.5px]">
          Propusiste{" "}
          <span className="font-mono text-accent">
            {VERDICT_LABEL[mine.verdict] ?? mine.verdict}
          </span>{" "}
          el {new Date(mine.created_at).toLocaleString()}.
        </p>
        <p className="mt-1 text-[12px] text-muted">
          No toca el grafo ni la alerta hasta que la apruebe personal interno de la
          organización (doble aprobación, ADR-27).
        </p>
      </section>
    );
  }

  return (
    <section className="panel p-5">
      <div className="mb-1 font-mono text-[10px] tracking-mono text-muted">
        {canPropose ? "PROPONER VEREDICTO" : "RESOLUCIÓN DEL ANALISTA"}
      </div>
      <p className="text-[12px] text-muted mb-4">
        {canPropose
          ? "Tu veredicto queda propuesto: lo aprueba personal interno de la organización, distinto de vos, antes de tocar el grafo."
          : "El veredicto alimenta el grafo de la red empresarial."}
      </p>

      {/* Qué regla determinista escribió la resolución */}
      {alert.resolution?.auto && (
        <p className="text-[12px] text-low mb-3">
          {autoCloseMeta(alert.auto_close_rule)?.closes
            ? "La cerró la regla determinista de supresión"
            : "Una regla propuso cerrarla"}{" "}
          (<span className="font-mono">{alert.auto_close_rule ?? "regla desconocida"}</span>,
          veredicto {alert.resolution.verdict}).Confirma o corrige la resolución de la regla según tu criterio.
        </p>
      )}

      <textarea
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        placeholder="Notas del triaje (opcional): qué verificaste, con quién lo validaste…"
        rows={3}
        className="w-full bg-panel-alt border border-border px-3 py-2 text-sm
                   focus:outline-none focus:border-accent/50 mb-3"
      />

      {/* Conservar activos */}
      {assets.length > 0 && (
        <div className="mb-3 border border-dashed border-border p-3">
          <div className="font-mono text-[10px] tracking-mono text-muted">
            CONSERVAR EN EL INVENTARIO
          </div>
          <p className="mt-1 mb-2 text-[12px] leading-snug text-muted">
            Un activo conservado queda en la memoria de la red empresarial y no se poda
            nunca. Los que no marques se podan cuando pasen los días de inactividad que
            fija el SOC.
          </p>
          <div className="flex flex-col gap-1.5">
            {assets.map((id) => (
              <div key={id} className="flex flex-col gap-1">
                <label className="flex items-center gap-2 text-[13px]">
                  <input
                    type="checkbox"
                    checked={id in retain}
                    onChange={() => toggleRetain(id)}
                    aria-label={`Conservar ${id}`}
                  />
                  <span className="font-mono">{id}</span>
                </label>
                {id in retain && (
                  <input
                    value={retain[id]}
                    onChange={(e) => setRetain({ ...retain, [id]: e.target.value })}
                    placeholder={`Por qué ${id} forma parte de la empresa (obligatorio)`}
                    className="ml-6 border border-border bg-panel-alt px-2 py-1
                               text-[12.5px] focus:border-accent/50 focus:outline-none"
                  />
                )}
              </div>
            ))}
          </div>
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
        {VERDICTS.map((v) => (
          <button
            key={v.v}
            onClick={() => submit(v.v)}
            disabled={sending !== null}
            title={v.hint}
            className={`border px-3 py-2.5 text-sm text-left transition-colors
                        disabled:opacity-50 disabled:cursor-not-allowed ${v.cls}`}
          >
            <div className="font-medium">
              {sending === v.v ? "Enviando…" : canPropose ? `Proponer: ${v.label}` : v.label}
            </div>
            <div className="text-[11px] text-muted mt-0.5 leading-snug">{v.hint}</div>
          </button>
        ))}
      </div>

      {error && <p className="text-critical text-[12px] mt-3">Error: {error}</p>}
      {pendientes}
    </section>
  );
}

/** La propuesta quedó registrada, sin efecto todavía. */
function ProposedEffect({ result }: { result: ProposalResult }) {
  return (
    <section className="panel p-5 border-accent/40">
      <div className="mb-2 font-mono text-[10px] tracking-mono text-muted">
        VEREDICTO PROPUESTO
      </div>
      <p className="text-sm">
        Propuesta #{result.proposal_id}:{" "}
        <span className="font-mono text-accent">
          {VERDICT_LABEL[result.verdict] ?? result.verdict}
        </span>
      </p>
      <p className="mt-2 text-[12px] text-muted">
        Queda pendiente de aprobación. Hasta entonces el grafo y la alerta no cambian; si la
        rechazan, el motivo queda en la auditoría.
      </p>
    </section>
  );
}

/**
 * Veredictos propuestos por terceros. Quien tiene `feedback:approve` y no los propuso
 * los aprueba, o los rechaza con motivo.
 */
function PendingProposals({
  alertId,
  proposals,
  onDecided,
}: {
  alertId: number;
  proposals: VerdictProposal[];
  onDecided: (r: FeedbackResult | null) => void;
}) {
  const { me, can } = useAuth();
  const [rejecting, setRejecting] = useState<number | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const puedeDecidir = can("feedback:approve") && me?.party_id == null;

  async function approve(p: VerdictProposal) {
    setBusy(p.id);
    setError(null);
    try {
      const res = await api.post<FeedbackResult>(
        `/alerts/${alertId}/feedback/proposals/${p.id}/approve`,
        {},
      );
      onDecided(res);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  async function reject(p: VerdictProposal) {
    if (!reason.trim()) {
      setError("El motivo es obligatorio: es lo que lee quien la propuso.");
      return;
    }
    setBusy(p.id);
    setError(null);
    try {
      await api.post(`/alerts/${alertId}/feedback/proposals/${p.id}/reject`, {
        reason: reason.trim(),
      });
      setRejecting(null);
      setReason("");
      onDecided(null);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setBusy(null);
    }
  }

  return (
    <div className="mt-4 border border-dashed border-border p-3">
      <div className="font-mono text-[10px] tracking-mono text-muted">
        PROPUESTAS PENDIENTES DE APROBACIÓN
      </div>
      <ul className="mt-2 space-y-3">
        {proposals.map((p) => {
          const propia = p.proposed_by === me?.id;
          return (
            <li key={p.id} className="text-[12.5px]">
              <div>
                <span className="font-mono text-accent">
                  {VERDICT_LABEL[p.verdict] ?? p.verdict}
                </span>
                <span className="text-muted">
                  {" "}
                  · propuesta por {p.proposed_by_name ?? "—"} ·{" "}
                  {new Date(p.created_at).toLocaleString()}
                </span>
              </div>
              {p.notes && <p className="mt-0.5 text-muted">{p.notes}</p>}
              {p.retain.length > 0 && (
                <p className="mt-0.5 text-[11.5px] text-muted">
                  Conservar: {p.retain.map((r) => `${r.asset_id} (${r.reason})`).join(", ")}
                </p>
              )}
              {puedeDecidir && !propia && (
                <div className="mt-1.5 flex flex-wrap gap-2">
                  <button
                    onClick={() => approve(p)}
                    disabled={busy !== null}
                    className="border border-low/50 px-3 py-1 text-[12px] text-low
                               hover:bg-low/10 disabled:opacity-50"
                  >
                    {busy === p.id && rejecting !== p.id ? "Aplicando…" : "Aprobar y aplicar"}
                  </button>
                  <button
                    onClick={() => {
                      setRejecting(rejecting === p.id ? null : p.id);
                      setError(null);
                    }}
                    disabled={busy !== null}
                    className="border border-border px-3 py-1 text-[12px] text-muted
                               hover:bg-panel-alt disabled:opacity-50"
                  >
                    Rechazar
                  </button>
                </div>
              )}
              {rejecting === p.id && (
                <div className="mt-2 flex flex-col gap-1.5">
                  <textarea
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    rows={2}
                    aria-label="Motivo del rechazo"
                    placeholder="Por qué se rechaza (obligatorio): lo lee quien la propuso"
                    className="w-full border border-border bg-panel-alt px-3 py-2 text-sm
                               focus:border-accent/50 focus:outline-none"
                  />
                  <button
                    onClick={() => reject(p)}
                    disabled={busy !== null || !reason.trim()}
                    className="self-start border border-critical/50 px-3 py-1 text-[12px]
                               text-critical hover:bg-critical/10 disabled:opacity-50"
                  >
                    {busy === p.id ? "Rechazando…" : "Confirmar rechazo"}
                  </button>
                </div>
              )}
            </li>
          );
        })}
      </ul>
      {error && <p className="mt-2 text-[12px] text-critical">Error: {error}</p>}
    </div>
  );
}

/** Qué cambió en el grafo. */
function Effect({ result }: { result: FeedbackResult }) {
  const grad = result.graduated_edges;
  const conf = result.confirmed_edges;
  const kept = result.retained_assets ?? [];
  return (
    <section className="panel p-5 border-accent/40">
      <div className="mb-2 font-mono text-[10px] tracking-mono text-muted">
        BUCLE DE FEEDBACK APLICADO
      </div>
      <div className="text-sm space-y-2">
        <div>
          Veredicto registrado: <span className="font-mono text-accent">{result.verdict}</span>
        </div>

        {grad.length > 0 && (
          <div className="text-low">
            ✓ {grad.length} conexión(es) graduada(s) al backbone validado
            <span className="font-mono text-[11px] text-muted"> [:MANTIENE_AUTORIZADO]</span>
            <ul className="font-mono text-[11px] text-muted mt-1 space-y-0.5">
              {grad.map((e) => (
                <li key={`${e.src}-${e.dst}`}>{e.src} ↔ {e.dst}</li>
              ))}
            </ul>
            <p className="text-[12px] text-muted mt-2">
              La próxima ventana de inferencia suprimirá esta alerta mientras el activo no
              establezca una conexión estructuralmente nueva.
            </p>
          </div>
        )}

        {conf.length > 0 && (
          <div className="text-critical">
            ✓ {conf.length} conexión(es) marcada(s) como maliciosa(s)
            <span className="font-mono text-[11px] text-muted"> [:CONFIRMADO_MALICIOSO]</span>
            <ul className="font-mono text-[11px] text-muted mt-1 space-y-0.5">
              {conf.map((e) => (
                <li key={`${e.src}-${e.dst}`}>{e.src} ↔ {e.dst}</li>
              ))}
            </ul>
            <p className="text-[12px] text-muted mt-2">
              Las alertas futuras sobre este activo subirán un escalón de criticidad.
            </p>
          </div>
        )}

        {kept.length > 0 && (
          <div className="text-accent">
            ✓ {kept.length} activo(s) conservado(s) en la memoria de la red
            <ul className="font-mono text-[11px] text-muted mt-1 space-y-0.5">
              {kept.map((a) => (
                <li key={a.asset_id}>
                  {a.asset_id} — {a.reason}
                </li>
              ))}
            </ul>
            <p className="text-[12px] text-muted mt-2">
              No se podan por inactividad: quedan en el inventario hasta que un analista
              los dé de baja.
            </p>
          </div>
        )}

        {grad.length === 0 && conf.length === 0 && kept.length === 0 && (
          <p className="text-muted text-[12px]">
            El veredicto quedó registrado en la auditoría; el grafo no se modificó.
          </p>
        )}
      </div>
    </section>
  );
}

/** Roles que pueden revertir la resolución de otro analista (`_REVERT_ROLES` en feedback.py). */
const REVERT_ROLES = new Set(["lead", "admin"]);

/**
 * «Revertir veredicto». Lo ve quien puede hacerlo: el autor, un lead o admin, o un
 * superusuario. El motivo es obligatorio.
 */
function RevertBox({
  alertId,
  resolution,
  onReverted,
}: {
  alertId: number;
  resolution: Resolution;
  onReverted: (r: RevertResult) => void;
}) {
  const { me, can } = useAuth();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const allowed =
    !!me &&
    can("feedback:write") &&
    (me.is_superuser ||
      me.id === resolution.analyst_id ||
      me.roles.some((r) => REVERT_ROLES.has(r)));
  if (!allowed) return null;

  async function submit() {
    if (!reason.trim()) {
      setError("El motivo es obligatorio: sin motivo no se revierte.");
      return;
    }
    setSending(true);
    setError(null);
    try {
      const res = await api.post<RevertResult>(`/alerts/${alertId}/feedback/revert`, {
        reason: reason.trim(),
      });
      onReverted(res);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setSending(false);
    }
  }

  if (!open) {
    return (
      <button
        onClick={() => setOpen(true)}
        className="mt-4 border border-border px-3 py-1.5 text-[12px] text-muted
                   transition-colors hover:bg-panel-alt"
      >
        Revertir veredicto
      </button>
    );
  }

  return (
    <div className="mt-4 border border-dashed border-border p-3">
      <div className="font-mono text-[10px] tracking-mono text-muted">REVERTIR VEREDICTO</div>
      <p className="mt-1 mb-2 text-[12px] leading-snug text-muted">
        Se eliminan del grafo las conexiones que este veredicto graduó (salvo las que otra
        resolución vigente también cita), y la alerta vuelve a esperar un veredicto. Toda actividad se registra en la auditoria.
      </p>
      <textarea
        value={reason}
        onChange={(e) => setReason(e.target.value)}
        placeholder="Por qué se revierte (obligatorio): qué se verificó después, quién lo corrigió…"
        rows={2}
        aria-label="Motivo del revert"
        className="w-full border border-border bg-panel-alt px-3 py-2 text-sm
                   focus:border-accent/50 focus:outline-none"
      />
      <div className="mt-2 flex gap-2">
        <button
          onClick={submit}
          disabled={sending || !reason.trim()}
          className="border border-critical/50 px-3 py-1.5 text-[12px] text-critical
                     transition-colors hover:bg-critical/10 disabled:cursor-not-allowed
                     disabled:opacity-50"
        >
          {sending ? "Revirtiendo…" : "Confirmar revert"}
        </button>
        <button
          onClick={() => {
            setOpen(false);
            setError(null);
          }}
          disabled={sending}
          className="border border-border px-3 py-1.5 text-[12px] text-muted
                     transition-colors hover:bg-panel-alt"
        >
          Cancelar
        </button>
      </div>
      {error && <p className="mt-2 text-[12px] text-critical">Error: {error}</p>}
    </div>
  );
}

/** Qué deshizo la reversión en el grafo y en la bandeja. */
function RevertEffect({ result, onDone }: { result: RevertResult; onDone: () => void }) {
  const removed = result.removed_edges;
  const kept = result.kept_edges;
  const back = result.unsuppressed_alerts;
  return (
    <section className="panel p-5 border-accent/40">
      <div className="mb-2 font-mono text-[10px] tracking-mono text-muted">VEREDICTO REVERTIDO</div>
      <div className="text-sm space-y-2">
        <div>
          Se revirtió <span className="font-mono text-accent">{result.verdict}</span>
          <span className="text-muted"> — {result.reason}</span>
        </div>

        {removed.length > 0 && (
          <div>
            ✓ {removed.length} conexión(es) borrada(s) del grafo
            <ul className="font-mono text-[11px] text-muted mt-1 space-y-0.5">
              {removed.map((e) => (
                <li key={`${e.rel}-${e.src}-${e.dst}`}>
                  {e.src} → {e.dst} [:{e.rel}]
                </li>
              ))}
            </ul>
          </div>
        )}

        {kept.length > 0 && (
          <div className="text-muted">
            {kept.length} conexión(es) se conservan: otra resolución vigente también las cita
            <ul className="font-mono text-[11px] mt-1 space-y-0.5">
              {kept.map((e) => (
                <li key={`${e.rel}-${e.src}-${e.dst}`}>
                  {e.src} → {e.dst} [:{e.rel}]
                </li>
              ))}
            </ul>
          </div>
        )}

        {back.length > 0 && (
          <p className="text-[12px]">
            {back.length} alerta(s) que este veredicto había cerrado por regla vuelven a la
            bandeja: {back.map(incidentCode).join(", ")}.
          </p>
        )}

        <p className="text-[12px] text-muted">
          {result.reopened
            ? `La alerta queda en ${result.alert_status} y espera un nuevo veredicto.`
            : "Queda otro veredicto de analista vigente sobre esta alerta: sigue resuelta por ése."}
        </p>

        <button
          onClick={onDone}
          className="border border-border px-3 py-1.5 text-[12px] text-muted
                     transition-colors hover:bg-panel-alt"
        >
          Continuar
        </button>
      </div>
    </section>
  );
}
