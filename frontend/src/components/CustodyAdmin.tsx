// Configuración → Custodia (ADR-26): el estado del sellado de la evidencia y las
// preservaciones legales. Una persona pide la preservación (`evidence:hold`) y otra la
// aprueba (`evidence:approve`): ahí los eventos se copian a la bóveda sin vencimiento,
// con su prueba de inclusión. El paquete pericial (ZIP) incluye su verificador.

import { useState } from "react";
import { api, ApiError } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { EvidenceStatus, ItemsResponse, LegalHold } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { timeAgo, utcStamp } from "@/lib/format";
import { fromUtcInput } from "@/lib/logSearch";
import { Empty, ErrorMsg, Loading } from "./States";
import { Field } from "./UserModals";

const ESTADO: Record<LegalHold["state"], { label: string; cls: string }> = {
  pending: { label: "pendiente", cls: "border-high/60 text-high" },
  active: { label: "vigente", cls: "border-low/60 text-low" },
  rejected: { label: "rechazada", cls: "border-border-soft text-muted" },
  released: { label: "liberada", cls: "border-border-soft text-muted" },
};

function errorDe(e: unknown): string {
  return e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e);
}

function lista(texto: string): string[] {
  return texto
    .split(/[,\s]+/)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function CustodySection() {
  const { me, can } = useAuth();
  const puedePedir = can("evidence:hold");
  const puedeDecidir = can("evidence:approve");
  const ve = puedePedir || puedeDecidir || can("audit:read");
  const estado = useApi(() => api.get<EvidenceStatus>("/evidence/status"), [], { enabled: ve });
  const holds = useApi(() => api.get<ItemsResponse<LegalHold>>("/evidence/holds"), [], {
    enabled: puedePedir || puedeDecidir,
  });
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nueva, setNueva] = useState(false);

  if (!ve) {
    return (
      <p className="text-[13px] text-muted">
        La custodia de la evidencia pide <span className="font-mono">evidence:hold</span>,{" "}
        <span className="font-mono">evidence:approve</span> o{" "}
        <span className="font-mono">audit:read</span>.
      </p>
    );
  }

  async function accion(h: LegalHold, que: "approve" | "reject" | "release") {
    setError(null);
    setMsg(null);
    let reason: string | null = null;
    if (que !== "approve") {
      reason = window.prompt(
        que === "reject"
          ? "Motivo del rechazo (obligatorio, queda en la auditoría):"
          : "Motivo de la liberación (obligatorio). La bóveda NO se borra:",
      );
      if (!reason?.trim()) return;
    }
    try {
      const r = await api.post<LegalHold>(`/evidence/holds/${h.id}/${que}`, { reason });
      setMsg(
        que === "approve"
          ? `Preservación ${h.id} aprobada: ${r.copia?.eventos ?? 0} evento(s) copiados a la bóveda` +
              (r.copia?.lotes_que_no_verifican.length
                ? ` · ATENCIÓN: ${r.copia.lotes_que_no_verifican.length} lote(s) ya no verifican`
                : ".")
          : `Preservación ${h.id} ${que === "reject" ? "rechazada" : "liberada"}.`,
      );
      holds.reload();
      estado.reload();
    } catch (e) {
      setError(errorDe(e));
    }
  }

  async function descargar(h: LegalHold) {
    setError(null);
    try {
      await api.download(`/evidence/holds/${h.id}/package`, `preservacion-${h.id}.zip`);
      setMsg(`Paquete de la preservación ${h.id} descargado. Firmá su MANIFIESTO (ver LEEME.txt).`);
    } catch (e) {
      setError(errorDe(e));
    }
  }

  const s = estado.data;
  return (
    <>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-[15px]">Custodia de la evidencia</h2>
        {puedePedir && (
          <button className="btn" onClick={() => setNueva(!nueva)}>
            {nueva ? "Cancelar" : "+ Pedir preservación"}
          </button>
        )}
      </div>

      <section className="mb-4 flex flex-col gap-1.5 border border-border p-3.5 text-[12.5px]">
        <span className="text-[13.5px]">Sellado</span>
        {estado.loading ? (
          <Loading />
        ) : estado.error ? (
          <ErrorMsg error={estado.error} />
        ) : s?.ultimo_sello ? (
          <>
            <span>
              Último sello <span className="font-mono">#{s.ultimo_sello.seq}</span> · época hasta{" "}
              {utcStamp(s.ultimo_sello.hasta)} · hace {timeAgo(s.ultimo_sello.sealed_at)} ·{" "}
              {s.ultimo_sello.batches} lote(s) · audit_log hasta el eslabón{" "}
              {s.ultimo_sello.audit_seq ?? "—"}
            </span>
            <span className="font-mono text-[11px] text-muted">
              clave {s.ultimo_sello.key_id} ·{" "}
              {s.ultimo_sello.tsa ? "con sello de tiempo de la TSA interna" : "sin TSA configurada"} ·{" "}
              {s.sellos} sello(s) en total
            </span>
          </>
        ) : (
          <span className="text-high">
            Todavía no hay sellos: el sellador corre con el perfil <span className="font-mono">custodia</span>{" "}
            y necesita su clave (docs/custodia.md). Sin sellos, la evidencia es verificable pero no
            está anclada a una firma.
          </span>
        )}
      </section>

      {msg && (
        <div className="mb-3 border border-dashed border-low/60 px-3 py-1.5 font-mono text-[11px] text-low">
          {msg}
        </div>
      )}
      {error && (
        <div className="mb-3 border border-dashed border-high/70 px-3 py-1.5 font-mono text-[11px] text-high">
          {error}
        </div>
      )}

      {nueva && (
        <NuevaPreservacion
          onCreada={(h) => {
            setNueva(false);
            setMsg(`Preservación ${h.id} pedida: la tiene que aprobar otra persona.`);
            holds.reload();
            estado.reload();
          }}
        />
      )}

      {(puedePedir || puedeDecidir) &&
        (holds.loading ? (
          <Loading />
        ) : holds.error ? (
          <ErrorMsg error={holds.error} />
        ) : (holds.data?.items ?? []).length === 0 ? (
          <Empty label="No hay preservaciones." />
        ) : (
          <div className="flex flex-col gap-2">
            {(holds.data?.items ?? []).map((h) => {
              const propia = h.requested_by === me?.id;
              return (
                <div key={h.id} className="border border-border p-3 text-[12.5px]">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <span>
                      <span className="font-mono">#{h.id}</span> · {h.case_ref}{" "}
                      <span className={`ml-1 border px-1.5 py-px font-mono text-[9.5px] ${ESTADO[h.state].cls}`}>
                        {ESTADO[h.state].label}
                      </span>
                    </span>
                    <span className="font-mono text-[10.5px] text-muted">
                      pidió {h.requested_by_name} · {timeAgo(h.requested_at)}
                      {h.decided_by_name ? ` · decidió ${h.decided_by_name}` : ""}
                    </span>
                  </div>
                  <p className="mt-1 text-muted">{h.reason}</p>
                  <p className="mt-1 font-mono text-[10.5px] text-muted">
                    {h.alert_ids.length ? `alertas ${h.alert_ids.join(", ")} · ` : ""}
                    {h.nodes.length} activo(s) · {utcStamp(h.desde)} → {utcStamp(h.hasta)}
                    {h.copied_events != null ? ` · ${h.copied_events} evento(s) en la bóveda` : ""}
                  </p>
                  {(h.decision_reason || h.release_reason) && (
                    <p className="mt-1 text-[11.5px] text-muted">
                      {h.release_reason ? `Liberada: ${h.release_reason}` : `Decisión: ${h.decision_reason}`}
                    </p>
                  )}
                  <div className="mt-2 flex flex-wrap gap-2">
                    {h.state === "pending" && puedeDecidir && !propia && (
                      <>
                        <button className="btn-ghost px-2.5 text-[12px] text-low" onClick={() => accion(h, "approve")}>
                          Aprobar y copiar a la bóveda
                        </button>
                        <button className="btn-ghost px-2.5 text-[12px]" onClick={() => accion(h, "reject")}>
                          Rechazar
                        </button>
                      </>
                    )}
                    {h.state === "pending" && propia && (
                      <span className="text-[11.5px] text-muted">
                        La aprueba otra persona con <span className="font-mono">evidence:approve</span>.
                      </span>
                    )}
                    {(h.state === "active" || h.state === "released") && puedeDecidir && (
                      <button className="btn-ghost px-2.5 text-[12px]" onClick={() => descargar(h)}>
                        Descargar paquete pericial
                      </button>
                    )}
                    {h.state === "active" && puedeDecidir && (
                      <button className="btn-ghost px-2.5 text-[12px]" onClick={() => accion(h, "release")}>
                        Liberar
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        ))}
    </>
  );
}

function NuevaPreservacion({ onCreada }: { onCreada: (h: LegalHold) => void }) {
  const [caso, setCaso] = useState("");
  const [motivo, setMotivo] = useState("");
  const [alertas, setAlertas] = useState("");
  const [nodos, setNodos] = useState("");
  const [desde, setDesde] = useState("");
  const [hasta, setHasta] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const ids = lista(alertas).map(Number).filter((n) => Number.isInteger(n) && n > 0);
  const listo = caso.trim().length >= 2 && motivo.trim().length >= 10 && (ids.length > 0 || lista(nodos).length > 0);

  async function pedir() {
    if (!listo || saving) return;
    setSaving(true);
    setError(null);
    try {
      const h = await api.post<LegalHold>("/evidence/holds", {
        case_ref: caso.trim(),
        reason: motivo.trim(),
        alert_ids: ids,
        nodes: lista(nodos),
        desde: fromUtcInput(desde),
        hasta: fromUtcInput(hasta),
      });
      onCreada(h);
    } catch (e) {
      setError(errorDe(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="mb-4 flex flex-col gap-3 border border-dashed border-accent/60 p-3.5">
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="CAUSA / EXPEDIENTE" value={caso} onChange={setCaso} autoFocus placeholder="Causa 1234/2026" />
        <Field label="ALERTAS" value={alertas} onChange={setAlertas} placeholder="412, 418" hint="números, separados por coma" />
        <Field label="ACTIVOS ADEMÁS" value={nodos} onChange={setNodos} placeholder="10.20.1.14" hint="opcional" />
        <div className="grid grid-cols-2 gap-2">
          <label className="flex flex-col gap-1">
            <span className="font-mono text-[10px] tracking-mono text-muted">DESDE (UTC)</span>
            <input type="datetime-local" value={desde} onChange={(e) => setDesde(e.target.value)} className="ctl h-[34px] bg-panel text-[12px]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-mono text-[10px] tracking-mono text-muted">HASTA (UTC)</span>
            <input type="datetime-local" value={hasta} onChange={(e) => setHasta(e.target.value)} className="ctl h-[34px] bg-panel text-[12px]" />
          </label>
        </div>
      </div>
      <label className="flex flex-col gap-1">
        <span className="font-mono text-[10px] tracking-mono text-muted">MOTIVO</span>
        <textarea
          value={motivo}
          onChange={(e) => setMotivo(e.target.value)}
          rows={2}
          placeholder="Para qué se preserva (mín. 10 caracteres): queda en la auditoría"
          className="w-full border border-border bg-panel-alt px-3 py-2 text-sm focus:border-accent/50 focus:outline-none"
        />
      </label>
      <span className="text-[11.5px] text-muted">
        Sin rango se preserva la ventana de las alertas con una hora de margen. No se copia nada hasta
        que otra persona la apruebe.
      </span>
      {error && <span className="text-[12px] text-high">{error}</span>}
      <button className="btn self-start px-4" onClick={pedir} disabled={!listo || saving}>
        {saving ? "Pidiendo…" : "Pedir preservación"}
      </button>
    </section>
  );
}
