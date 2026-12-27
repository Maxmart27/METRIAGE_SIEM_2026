// Configuración → Backbone (ADR-29): el backbone de un despliegue nuevo. Un admin
// abre un período de observación, revisa la propuesta que arma el sistema al vencer
// el plazo y la aprueba con exclusiones. Recién entonces se siembra, y lo sembrado se
// revierte por lote o por par.
//
// Leer exige `backbone:read` y cambiar algo, `admin:all`, siempre sin alcance. La API
// aplica las mismas reglas: acá sólo se ocultan los botones.

import { type ReactNode, useEffect, useState } from "react";
import { api, ApiError } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  BackboneProposal,
  BackboneProposalDetail,
  BackboneSettings,
  BackboneStatus,
  DirectorySync,
  ItemsResponse,
  ObservationPeriod,
  ProposalCounts,
  ProposalOrigin,
  RetainedAlert,
  SeedBatch,
  SeedBatchDetail,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { timeAgo, utcTime } from "@/lib/format";
import { Modal } from "./Modal";
import { SeverityPill } from "./SeverityPill";
import { Empty, ErrorMsg, Loading } from "./States";

const MOTIVOS: Record<string, string> = {
  fuera_del_alcance: "fuera del alcance",
  externo: "extremo externo",
  fallida: "sólo logins fallidos",
  repeticion: "repetición insuficiente",
  amenaza: "amenaza confirmada",
  ya_en_backbone: "ya es backbone",
  ya_propuesto: "ya propuesto",
  periodo_abierto: "espera a su período",
};

const ORIGENES: Record<ProposalOrigin, string> = {
  observed: "observado",
  directory: "directorio",
};

const ESTADOS_PERIODO: Record<string, string> = {
  open: "abierto",
  in_review: "en revisión",
  approved: "aprobado",
  cancelled: "cancelado",
};

function errorDe(e: unknown, defecto: string): string {
  return e instanceof ApiError ? e.message : defecto;
}

function Card({ titulo, children }: { titulo: string; children: ReactNode }) {
  return (
    <section className="flex flex-col gap-2 border border-border p-3.5">
      <span className="font-mono text-[10px] tracking-mono text-muted">{titulo}</span>
      {children}
    </section>
  );
}

function Aviso({ texto, tono = "high" }: { texto: string; tono?: "high" | "low" }) {
  return (
    <div
      className={`border border-dashed px-3 py-1.5 font-mono text-[11px] ${
        tono === "low" ? "border-low/60 text-low" : "border-high/70 text-high"
      }`}
    >
      {texto}
    </div>
  );
}

function alcanceDe(p: ObservationPeriod): string {
  if (p.global) return "global";
  return [...p.cidrs, ...p.assets].join(", ");
}

export function BackboneSection() {
  const { me, can } = useAuth();
  const lector = can("backbone:read") && !me?.restricted;
  const admin = can("admin:all") && !me?.restricted;
  const estado = useApi(() => api.get<BackboneStatus>("/backbone/status"), [], {
    enabled: lector,
    pollMs: 30_000,
  });
  const [version, setVersion] = useState(0);
  const refrescar = () => {
    setVersion((v) => v + 1);
    estado.reload();
  };

  return (
    <>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-[15px]">Backbone</h2>
      </div>
      <p className="mb-3 text-[12px] leading-snug text-muted">
        El backbone es la topología validada contra la que se mide la novedad: una conexión que
        no está en él es «nunca vista». En un despliegue nuevo está vacío. Un período de
        observación junta lo que pasa en la red durante el plazo, y al vencer arma una propuesta
        con lo observado y lo del directorio. Nada se siembra hasta que un admin la aprueba, y
        lo sembrado se puede revertir.
      </p>

      {!lector ? (
        <Empty label="Esta sección pide el permiso backbone:read y no tener alcance restringido." />
      ) : estado.loading ? (
        <Loading />
      ) : estado.error ? (
        <ErrorMsg error={estado.error} />
      ) : (
        <div className="flex flex-col gap-3">
          {estado.data && <EstadoCard estado={estado.data} />}
          <PeriodosCard admin={admin} version={version} onCambio={refrescar} />
          <PropuestasCard admin={admin} version={version} onCambio={refrescar} />
          <LotesCard admin={admin} version={version} onCambio={refrescar} />
          <RetenidasCard version={version} />
          <DirectorioCard estado={estado.data} />
          <ConfigCard admin={admin} />
        </div>
      )}
    </>
  );
}

function EstadoCard({ estado }: { estado: BackboneStatus }) {
  const vivos = estado.periods.filter((p) => p.status === "open" || p.status === "in_review");
  return (
    <Card titulo="ESTADO">
      {estado.live_backbone_empty ? (
        <Aviso
          texto={
            vivos.length
              ? "El backbone vivo está vacío, y hay un período de observación en curso."
              : "El backbone vivo está vacío: todo el tráfico de la red se ve como nunca visto. Abrí un período de observación."
          }
        />
      ) : (
        <Aviso tono="low" texto="El backbone vivo tiene pares validados." />
      )}
      <div className="grid grid-cols-2 gap-2 font-mono text-[11px] sm:grid-cols-4">
        <span>períodos vivos: {vivos.length}</span>
        <span>propuestas pendientes: {estado.pending_proposals}</span>
        <span>reevaluaciones en cola: {estado.pending_reevaluations}</span>
        <span>directorio: {estado.directory.enabled ? "configurado" : "apagado"}</span>
      </div>
    </Card>
  );
}

function PeriodosCard({
  admin,
  version,
  onCambio,
}: {
  admin: boolean;
  version: number;
  onCambio: () => void;
}) {
  const periodos = useApi(() => api.get<ItemsResponse<ObservationPeriod>>("/backbone/periods"), [
    version,
  ]);
  const [cidrs, setCidrs] = useState("");
  const [activos, setActivos] = useState("");
  const [cancelar, setCancelar] = useState<ObservationPeriod | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const lista = (t: string) =>
    t
      .split(/[\s,;]+/)
      .map((x) => x.trim())
      .filter(Boolean);

  const abrir = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<ObservationPeriod>("/backbone/periods", {
        cidrs: lista(cidrs),
        assets: lista(activos),
      });
      setMsg(`Período ${r.id} abierto (${r.global ? "global" : "acotado"}), vence ${utcTime(r.ends_at)}.`);
      setCidrs("");
      setActivos("");
      onCambio();
    } catch (e) {
      setMsg(errorDe(e, "No se pudo abrir el período."));
    } finally {
      setBusy(false);
    }
  };

  const items = periodos.data?.items ?? [];
  return (
    <Card titulo="PERÍODOS DE OBSERVACIÓN">
      {admin && (
        <div className="flex flex-col gap-2 border border-dashed border-border-soft p-2.5">
          <span className="text-[12px] text-muted">
            Sin rangos ni activos, el período es global. Acotado, se retienen sólo las alertas de
            su alcance: el resto de la red sigue alertando normal.
          </span>
          <div className="grid gap-2 sm:grid-cols-2">
            <input
              className="ctl h-[32px]"
              placeholder="rangos CIDR (10.30.0.0/16, …)"
              value={cidrs}
              onChange={(e) => setCidrs(e.target.value)}
              aria-label="Rangos CIDR del alcance"
            />
            <input
              className="ctl h-[32px]"
              placeholder="activos (host::ws01, usuario::jdoe, …)"
              value={activos}
              onChange={(e) => setActivos(e.target.value)}
              aria-label="Activos del alcance"
            />
          </div>
          <div className="flex items-center gap-3">
            <button className="btn" disabled={busy} onClick={abrir}>
              Abrir período
            </button>
            {msg && <span className="text-[12px] text-muted">{msg}</span>}
          </div>
        </div>
      )}
      {periodos.loading ? (
        <Loading />
      ) : periodos.error ? (
        <ErrorMsg error={periodos.error} />
      ) : !items.length ? (
        <Empty label="Todavía no se abrió ningún período." />
      ) : (
        <div className="flex flex-col">
          {items.map((p) => (
            <div
              key={p.id}
              className="grid grid-cols-[40px_90px_1fr_auto] items-center gap-2 border-b border-border-dim py-1.5 text-[12px]"
            >
              <span className="font-mono text-muted-2">#{p.id}</span>
              <span className="font-mono text-[11px]">{ESTADOS_PERIODO[p.status] ?? p.status}</span>
              <span className="min-w-0 truncate" title={alcanceDe(p)}>
                {alcanceDe(p)}
                <span className="ml-2 font-mono text-[10px] text-muted-2">
                  {utcTime(p.opened_at)} → {utcTime(p.ends_at)} · {p.retained ?? 0} retenida(s)
                  {p.reeval_status === "pending" && " · reevaluación en cola"}
                  {p.reeval_status === "done" && p.reeval_result &&
                    ` · reevaluado: ${p.reeval_result.a_bandeja} a la bandeja, ${p.reeval_result.historico} histórico`}
                  {p.reeval_status === "failed" && ` · reevaluación fallida: ${p.reeval_error ?? ""}`}
                </span>
              </span>
              {admin && (p.status === "open" || p.status === "in_review") ? (
                <button className="btn-ghost h-auto px-2 py-0.5 text-[11px]" onClick={() => setCancelar(p)}>
                  Cancelar
                </button>
              ) : (
                <span />
              )}
            </div>
          ))}
        </div>
      )}
      {cancelar && (
        <CancelarModal
          periodo={cancelar}
          onClose={() => setCancelar(null)}
          onHecho={() => {
            setCancelar(null);
            onCambio();
          }}
        />
      )}
    </Card>
  );
}

function CancelarModal({
  periodo,
  onClose,
  onHecho,
}: {
  periodo: ObservationPeriod;
  onClose: () => void;
  onHecho: () => void;
}) {
  const [motivo, setMotivo] = useState("");
  const [error, setError] = useState<string | null>(null);
  const confirmar = async () => {
    try {
      await api.post(`/backbone/periods/${periodo.id}/cancel`, { reason: motivo.trim() || null });
      onHecho();
    } catch (e) {
      setError(errorDe(e, "No se pudo cancelar."));
    }
  };
  return (
    <Modal title={`Cancelar el período #${periodo.id}`} onClose={onClose}>
      <p className="mb-2 text-[12.5px] text-muted">
        Sus alertas retenidas quedan como histórico: no se reevalúan ni pasan a la bandeja. Si
        tenía una propuesta pendiente, se descarta.
      </p>
      <input
        className="ctl mb-2 h-[34px] w-full"
        placeholder="motivo (opcional)"
        value={motivo}
        onChange={(e) => setMotivo(e.target.value)}
      />
      {error && <Aviso texto={error} />}
      <div className="mt-2 flex gap-2">
        <button className="btn" onClick={confirmar}>
          Cancelar el período
        </button>
        <button className="btn-ghost" onClick={onClose}>
          Volver
        </button>
      </div>
    </Modal>
  );
}

function Conteos({ titulo, c }: { titulo: string; c?: ProposalCounts }) {
  if (!c) return null;
  const filtrados = Object.entries(c.filtrados ?? {});
  return (
    <div className="flex flex-col gap-0.5 font-mono text-[11px]">
      <span>
        {titulo}: <b>{c.entran}</b> entran
        {filtrados.length > 0 &&
          ` · filtrados: ${filtrados.map(([k, n]) => `${MOTIVOS[k] ?? k} ${n}`).join(", ")}`}
      </span>
      {c.por_clase &&
        Object.entries(c.por_clase).map(([clase, v]) => (
          <span key={clase} className="pl-3 text-muted-2">
            {clase}: {v.entran} entran
            {Object.keys(v.filtrados).length > 0 &&
              ` · ${Object.entries(v.filtrados)
                .map(([k, n]) => `${MOTIVOS[k] ?? k} ${n}`)
                .join(", ")}`}
          </span>
        ))}
    </div>
  );
}

function PropuestasCard({
  admin,
  version,
  onCambio,
}: {
  admin: boolean;
  version: number;
  onCambio: () => void;
}) {
  const propuestas = useApi(
    () => api.get<ItemsResponse<BackboneProposal>>("/backbone/proposals"),
    [version],
  );
  const [abierta, setAbierta] = useState<number | null>(null);
  const items = propuestas.data?.items ?? [];
  return (
    <Card titulo="PROPUESTAS">
      {propuestas.loading ? (
        <Loading />
      ) : propuestas.error ? (
        <ErrorMsg error={propuestas.error} />
      ) : !items.length ? (
        <Empty label="No hay propuestas: se arman al vencer un período o al sincronizar el directorio." />
      ) : (
        items.map((p) => (
          <div key={p.id} className="flex items-center justify-between gap-2 border-b border-border-dim py-1.5">
            <div className="flex min-w-0 flex-col">
              <span className="text-[12.5px]">
                #{p.id} · {p.origin === "observation" ? `período #${p.period_id}` : "directorio"} ·{" "}
                {p.pairs} par(es) ·{" "}
                <span className="font-mono text-[11px]">
                  {p.status === "pending" ? "pendiente" : p.status === "approved" ? `aprobada (lote #${p.batch_id})` : "descartada"}
                </span>
              </span>
              <Conteos titulo="observado" c={p.summary.observed} />
              <Conteos titulo="directorio" c={p.summary.directory} />
            </div>
            <button className="btn-ghost h-auto px-2 py-0.5 text-[11px]" onClick={() => setAbierta(p.id)}>
              {admin && p.status === "pending" ? "Revisar" : "Ver"}
            </button>
          </div>
        ))
      )}
      {abierta !== null && (
        <PropuestaModal
          id={abierta}
          admin={admin}
          onClose={() => setAbierta(null)}
          onAprobada={() => {
            setAbierta(null);
            onCambio();
          }}
        />
      )}
    </Card>
  );
}

function PropuestaModal({
  id,
  admin,
  onClose,
  onAprobada,
}: {
  id: number;
  admin: boolean;
  onClose: () => void;
  onAprobada: () => void;
}) {
  const [offset, setOffset] = useState(0);
  const detalle = useApi(
    () => api.get<BackboneProposalDetail>(`/backbone/proposals/${id}?limit=200&offset=${offset}`),
    [id, offset],
  );
  const [pares, setPares] = useState<Set<string>>(new Set());
  const [activos, setActivos] = useState<string[]>([]);
  const [activo, setActivo] = useState("");
  const [origenes, setOrigenes] = useState<Set<ProposalOrigin>>(new Set());
  const [confirmar, setConfirmar] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const d = detalle.data;
  const editable = admin && d?.status === "pending";
  const clave = (a: string, b: string) => `${a}|${b}`;

  const alternar = (a: string, b: string) => {
    const copia = new Set(pares);
    const k = clave(a, b);
    if (copia.has(k)) copia.delete(k);
    else copia.add(k);
    setPares(copia);
  };

  const aprobar = async () => {
    setError(null);
    try {
      await api.post(`/backbone/proposals/${id}/approve`, {
        exclude_pairs: [...pares].map((k) => k.split("|")),
        exclude_assets: activos,
        exclude_origins: [...origenes],
      });
      onAprobada();
    } catch (e) {
      setError(errorDe(e, "No se pudo aprobar."));
      setConfirmar(false);
    }
  };

  return (
    <Modal title={`Propuesta #${id}`} subtitle={d ? `${d.total} par(es)` : undefined} onClose={onClose} width="max-w-[900px]">
      {detalle.loading ? (
        <Loading />
      ) : detalle.error || !d ? (
        <ErrorMsg error={detalle.error ?? "sin datos"} />
      ) : (
        <div className="flex flex-col gap-2.5">
          <Conteos titulo="observado" c={d.summary.observed} />
          <Conteos titulo="directorio" c={d.summary.directory} />
          {editable && (
            <div className="flex flex-col gap-2 border border-dashed border-border-soft p-2">
              <span className="font-mono text-[10px] tracking-mono text-muted">EXCLUSIONES</span>
              <div className="flex flex-wrap items-center gap-3 text-[12px]">
                {(Object.keys(ORIGENES) as ProposalOrigin[]).map((o) => (
                  <label key={o} className="flex items-center gap-1.5">
                    <input
                      type="checkbox"
                      checked={origenes.has(o)}
                      onChange={() => {
                        const copia = new Set(origenes);
                        if (copia.has(o)) copia.delete(o);
                        else copia.add(o);
                        setOrigenes(copia);
                      }}
                    />
                    todo lo {ORIGENES[o]}
                  </label>
                ))}
              </div>
              <div className="flex items-center gap-2">
                <input
                  className="ctl h-[30px] flex-1"
                  placeholder="excluir un activo y todos sus pares (host::ws01)"
                  value={activo}
                  onChange={(e) => setActivo(e.target.value)}
                />
                <button
                  className="btn-ghost h-auto px-2 py-1 text-[11px]"
                  onClick={() => {
                    const v = activo.trim();
                    if (v && !activos.includes(v)) setActivos([...activos, v]);
                    setActivo("");
                  }}
                >
                  Agregar
                </button>
              </div>
              {activos.length > 0 && (
                <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                  {activos.map((a) => (
                    <button
                      key={a}
                      className="border border-border px-1.5"
                      onClick={() => setActivos(activos.filter((x) => x !== a))}
                      title="quitar"
                    >
                      {a} ×
                    </button>
                  ))}
                </div>
              )}
            </div>
          )}

          <div className="max-h-[42vh] overflow-y-auto border border-border">
            <div className="grid grid-cols-[28px_1fr_1fr_120px_90px_70px] gap-2 border-b border-border bg-table-head px-2 py-1.5 font-mono text-[9.5px] tracking-mono text-muted">
              <div />
              <div>ORIGEN DE LA ARISTA</div>
              <div>DESTINO</div>
              <div>CLASE</div>
              <div>DE DÓNDE</div>
              <div>DÍAS · OC.</div>
            </div>
            {d.items.map((p) => (
              <div
                key={clave(p.a, p.b)}
                className="grid grid-cols-[28px_1fr_1fr_120px_90px_70px] items-center gap-2 border-b border-border-dim px-2 py-1 font-mono text-[11px]"
              >
                <input
                  type="checkbox"
                  aria-label={`excluir ${p.src} ↔ ${p.dst}`}
                  disabled={!editable}
                  checked={editable ? pares.has(clave(p.a, p.b)) : p.excluded !== null}
                  onChange={() => alternar(p.a, p.b)}
                  title={p.excluded ? `excluido por ${p.excluded}` : "excluir este par"}
                />
                <span className="truncate" title={p.src}>{p.src}</span>
                <span className="truncate" title={p.dst}>{p.dst}</span>
                <span className="truncate text-muted-2">{p.rels.join(", ") || "—"}</span>
                <span className="text-muted-2">{p.origins.map((o) => ORIGENES[o] ?? o).join(" + ")}</span>
                <span className="text-muted-2">{p.days} · {p.occurrences}</span>
              </div>
            ))}
          </div>
          <div className="flex items-center gap-2 text-[11px]">
            <button className="btn-ghost h-auto px-2 py-0.5" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - 200))}>
              ← anteriores
            </button>
            <button className="btn-ghost h-auto px-2 py-0.5" disabled={offset + 200 >= d.total} onClick={() => setOffset(offset + 200)}>
              siguientes →
            </button>
            <span className="text-muted-2">
              {offset + 1}–{Math.min(offset + 200, d.total)} de {d.total}
            </span>
          </div>

          {error && <Aviso texto={error} />}
          {editable &&
            (confirmar ? (
              <div className="flex flex-col gap-2 border border-dashed border-high/70 p-2 text-[12.5px]">
                <span>
                  Se siembra como backbone validado todo lo propuesto menos {pares.size} par(es),{" "}
                  {activos.length} activo(s) y {origenes.size} origen(es) excluidos. Las alertas
                  retenidas del período se reevalúan con el backbone nuevo. Se puede revertir por
                  lote o por par.
                </span>
                <div className="flex gap-2">
                  <button className="btn" onClick={aprobar}>
                    Aprobar y sembrar
                  </button>
                  <button className="btn-ghost" onClick={() => setConfirmar(false)}>
                    Volver
                  </button>
                </div>
              </div>
            ) : (
              <button className="btn self-start" onClick={() => setConfirmar(true)}>
                Aprobar…
              </button>
            ))}
          {!admin && d.status === "pending" && (
            <span className="text-[12px] text-muted">Aprobar pide rol admin.</span>
          )}
        </div>
      )}
    </Modal>
  );
}

function LotesCard({
  admin,
  version,
  onCambio,
}: {
  admin: boolean;
  version: number;
  onCambio: () => void;
}) {
  const lotes = useApi(() => api.get<ItemsResponse<SeedBatch>>("/backbone/batches"), [version]);
  const [abierto, setAbierto] = useState<number | null>(null);
  const items = lotes.data?.items ?? [];
  return (
    <Card titulo="LOTES SEMBRADOS">
      {lotes.loading ? (
        <Loading />
      ) : lotes.error ? (
        <ErrorMsg error={lotes.error} />
      ) : !items.length ? (
        <Empty label="Todavía no se aprobó ninguna propuesta." />
      ) : (
        items.map((b) => (
          <div key={b.id} className="flex items-center justify-between gap-2 border-b border-border-dim py-1.5 text-[12.5px]">
            <span className="min-w-0 truncate">
              #{b.id} · {b.active_pairs}/{b.pairs} par(es) vigentes ·{" "}
              <span className="font-mono text-[11px] text-muted-2">
                {b.source} · aprobado por {b.approved_by ?? "—"} {timeAgo(b.approved_at)}
                {b.reverted_at && ` · revertido por ${b.reverted_by ?? "—"}: ${b.revert_reason ?? ""}`}
              </span>
            </span>
            <button className="btn-ghost h-auto px-2 py-0.5 text-[11px]" onClick={() => setAbierto(b.id)}>
              {admin && !b.reverted_at ? "Revertir…" : "Ver"}
            </button>
          </div>
        ))
      )}
      {abierto !== null && (
        <LoteModal
          id={abierto}
          admin={admin}
          onClose={() => setAbierto(null)}
          onRevertido={onCambio}
        />
      )}
    </Card>
  );
}

function LoteModal({
  id,
  admin,
  onClose,
  onRevertido,
}: {
  id: number;
  admin: boolean;
  onClose: () => void;
  onRevertido: () => void;
}) {
  const detalle = useApi(() => api.get<SeedBatchDetail>(`/backbone/batches/${id}?limit=500`), [id]);
  const [motivo, setMotivo] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const d = detalle.data;

  const revertir = async (par?: { a: string; b: string }) => {
    setMsg(null);
    if (!motivo.trim()) {
      setMsg("Revertir exige un motivo.");
      return;
    }
    try {
      const r = par
        ? await api.post<{ deleted: number }>(`/backbone/batches/${id}/pairs/revert`, { ...par, reason: motivo })
        : await api.post<{ deleted: number }>(`/backbone/batches/${id}/revert`, { reason: motivo });
      setMsg(`Revertido: ${r.deleted} arista(s) borradas del backbone.`);
      detalle.reload();
      onRevertido();
    } catch (e) {
      setMsg(errorDe(e, "No se pudo revertir."));
    }
  };

  return (
    <Modal title={`Lote #${id}`} subtitle={d?.source} onClose={onClose} width="max-w-[820px]">
      {detalle.loading ? (
        <Loading />
      ) : detalle.error || !d ? (
        <ErrorMsg error={detalle.error ?? "sin datos"} />
      ) : (
        <div className="flex flex-col gap-2.5">
          {admin && !d.reverted_at && (
            <div className="flex flex-col gap-2 border border-dashed border-border-soft p-2">
              <span className="text-[12px] text-muted">
                Revertir borra sólo las aristas de este lote. El backbone de los datasets, el de la
                demo y lo graduado por un analista no se tocan nunca.
              </span>
              <input
                className="ctl h-[32px]"
                placeholder="motivo (obligatorio)"
                value={motivo}
                onChange={(e) => setMotivo(e.target.value)}
              />
              <button className="btn self-start" onClick={() => revertir()}>
                Revertir el lote entero
              </button>
            </div>
          )}
          {msg && <Aviso tono="low" texto={msg} />}
          <div className="max-h-[45vh] overflow-y-auto border border-border">
            {d.items.map((p) => (
              <div
                key={`${p.a}|${p.b}`}
                className="grid grid-cols-[1fr_1fr_90px_auto] items-center gap-2 border-b border-border-dim px-2 py-1 font-mono text-[11px]"
              >
                <span className="truncate" title={p.src}>{p.src}</span>
                <span className="truncate" title={p.dst}>{p.dst}</span>
                <span className="text-muted-2">{p.origins.map((o) => ORIGENES[o] ?? o).join(" + ")}</span>
                {p.reverted_at ? (
                  <span className="text-muted-3" title={p.revert_reason ?? ""}>revertido</span>
                ) : admin && !d.reverted_at ? (
                  <button className="btn-ghost h-auto px-2 py-0.5 text-[10.5px]" onClick={() => revertir({ a: p.a, b: p.b })}>
                    revertir par
                  </button>
                ) : (
                  <span />
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </Modal>
  );
}

function RetenidasCard({ version }: { version: number }) {
  const [periodo, setPeriodo] = useState("");
  const retenidas = useApi(
    () =>
      api.get<{ items: RetainedAlert[]; total: number }>(
        `/backbone/retained?limit=200${periodo ? `&period_id=${encodeURIComponent(periodo)}` : ""}`,
      ),
    [version, periodo],
  );
  const items = retenidas.data?.items ?? [];
  return (
    <Card titulo="ALERTAS RETENIDAS">
      <p className="text-[12px] text-muted">
        Durante un período, las alertas de su alcance se calculan y se guardan acá, una por activo
        y por día: no entran a la bandeja, al SLA ni a los KPIs. Al aprobar, la última ventana de
        cada activo se reevalúa con el backbone nuevo.
      </p>
      <input
        className="ctl h-[30px] w-40"
        placeholder="período #"
        value={periodo}
        onChange={(e) => setPeriodo(e.target.value.replace(/\D/g, ""))}
        aria-label="Filtrar por período"
      />
      {retenidas.loading ? (
        <Loading />
      ) : retenidas.error ? (
        <ErrorMsg error={retenidas.error} />
      ) : !items.length ? (
        <Empty label="No hay alertas retenidas." />
      ) : (
        <div className="max-h-[40vh] overflow-y-auto">
          {items.map((r) => (
            <div
              key={r.id}
              className="grid grid-cols-[86px_70px_1fr_70px_auto] items-center gap-2 border-b border-border-dim py-1 text-[12px]"
            >
              <span className="font-mono text-[11px] text-muted-2">{r.day}</span>
              <SeverityPill severity={r.severity} />
              <span className="min-w-0 truncate" title={r.title ?? r.asset}>
                <span className="font-mono">{r.asset}</span>
                <span className="ml-2 text-muted-2">{r.novel_edges} arista(s) nueva(s)</span>
              </span>
              <span className="font-mono text-[11px]">
                {r.score.toFixed(3)} ×{r.occurrences}
              </span>
              <span className="font-mono text-[10.5px] text-muted-2">
                período #{r.period_id}
                {r.promoted_alert_id && ` → alerta #${r.promoted_alert_id}`}
              </span>
            </div>
          ))}
          {retenidas.data && retenidas.data.total > items.length && (
            <span className="text-[11px] text-muted-2">
              {items.length} de {retenidas.data.total}
            </span>
          )}
        </div>
      )}
    </Card>
  );
}

function DirectorioCard({ estado }: { estado: BackboneStatus | null }) {
  const syncs = useApi(() => api.get<{ enabled: boolean; items: DirectorySync[] }>("/backbone/directory"));
  const dir = estado?.directory;
  const ultima = syncs.data?.items[0] ?? null;
  return (
    <Card titulo="DIRECTORIO (LDAP/AD)">
      {!dir?.enabled ? (
        <p className="text-[12px] text-muted">
          Apagado: sin LDAP_URL, la propuesta de un período sale sólo de lo observado.
        </p>
      ) : (
        <>
          {dir.tls_disabled && (
            <Aviso texto="El directorio se lee SIN TLS (flag de desarrollo LDAP_PERMITIR_SIN_TLS): la contraseña del bind viaja en claro." />
          )}
          {!ultima ? (
            <Empty label="Todavía no hubo ninguna sincronización." />
          ) : (
            <div className="font-mono text-[11px]">
              última sincronización {timeAgo(ultima.started_at)} ·{" "}
              {ultima.ok === false ? (
                <span className="text-high">falló: {ultima.error}</span>
              ) : ultima.ok ? (
                `${ultima.users} usuarios · ${ultima.computers} equipos · ${ultima.pairs} pares · ${ultima.new_pairs} nuevos a propuesta`
              ) : (
                "en curso"
              )}
              {!ultima.tls && " · sin TLS"}
            </div>
          )}
        </>
      )}
    </Card>
  );
}

function ConfigCard({ admin }: { admin: boolean }) {
  const config = useApi(() => api.get<BackboneSettings>("/backbone/settings"));
  const [form, setForm] = useState<BackboneSettings | null>(null);
  const [rangos, setRangos] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    if (config.data) {
      setForm(config.data);
      setRangos(config.data.internal_ranges.join(", "));
    }
  }, [config.data]);

  if (config.error && !form) return <ErrorMsg error={config.error} />;
  if (config.loading || !form) return <Loading />;

  const numero = (k: keyof BackboneSettings, label: string, unidad: string) => (
    <label className="flex items-center gap-2 text-[12px]">
      <span className="w-56 font-mono text-[10px] tracking-mono text-muted">{label}</span>
      <input
        type="number"
        min={1}
        disabled={!admin}
        value={form[k] as number}
        onChange={(e) => setForm({ ...form, [k]: Number(e.target.value) })}
        className="ctl w-24"
      />
      <span className="font-mono text-[11px] text-muted-2">{unidad}</span>
    </label>
  );

  const guardar = async () => {
    setMsg(null);
    try {
      await api.put("/backbone/settings", {
        ...form,
        internal_ranges: rangos
          .split(/[\s,;]+/)
          .map((x) => x.trim())
          .filter(Boolean),
      });
      setMsg("Guardado. Rige para los períodos que se abran desde ahora.");
      config.reload();
    } catch (e) {
      setMsg(errorDe(e, "No se pudo guardar."));
    }
  };

  return (
    <Card titulo="CONFIGURACIÓN">
      {numero("observation_days", "PLAZO DEL PERÍODO", "días")}
      {numero("observation_min_days", "DÍAS DISTINTOS MÍNIMOS", "días")}
      {numero("observation_min_occurrences", "OCURRENCIAS MÍNIMAS POR DÍA", "eventos")}
      {numero("directory_sync_hours", "SINCRONIZACIÓN DEL DIRECTORIO", "horas")}
      <label className="flex items-center gap-2 text-[12px]">
        <span className="w-56 font-mono text-[10px] tracking-mono text-muted">ZONA DEL «DÍA»</span>
        <input
          disabled={!admin}
          value={form.timezone}
          onChange={(e) => setForm({ ...form, timezone: e.target.value })}
          className="ctl h-[30px] w-64"
        />
      </label>
      <label className="flex flex-col gap-1 text-[12px]">
        <span className="font-mono text-[10px] tracking-mono text-muted">
          RANGOS PROPIOS (además de RFC 1918: la DMZ pública, IPv6)
        </span>
        <input
          disabled={!admin}
          value={rangos}
          onChange={(e) => setRangos(e.target.value)}
          className="ctl h-[30px]"
          placeholder="200.1.1.0/24, fd00::/8"
        />
      </label>
      {admin ? (
        <div className="flex items-center gap-3">
          <button className="btn px-4" onClick={guardar}>
            Guardar
          </button>
          {msg && <span className="text-[12px] text-muted">{msg}</span>}
        </div>
      ) : (
        <span className="text-[12px] text-muted">Sólo lectura: cambiarla pide rol admin.</span>
      )}
    </Card>
  );
}
