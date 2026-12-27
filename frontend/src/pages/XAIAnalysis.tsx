import { useEffect } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { AlertDetail, EngineStatus, ModelInfo, SocSettings } from "@/api/types";
import { ConfidenceGauge } from "@/components/ConfidenceGauge";
import { EscalateButton, EscalationNotice, SlaBadge } from "@/components/Escalation";
import { IncidentReportButton } from "@/components/IncidentReport";
import { InvestigationPager } from "@/components/InvestigationPager";
import { MergedPanel } from "@/components/Merge";
import { PipelineSteps } from "@/components/PipelineSteps";
import { PlaybookPanel } from "@/components/PlaybookPanel";
import { ResolutionPanel } from "@/components/ResolutionPanel";
import { RevealPanel } from "@/components/RevealPanel";
import { ShapBars } from "@/components/ShapBars";
import { StatusPill } from "@/components/StatusPill";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { useInvestigation } from "@/hooks/useInvestigation";
import { autoCloseMeta } from "@/lib/autoClose";
import { incidentCode, utcStamp } from "@/lib/format";

/** Cada cuánto se consulta mientras falta la explicación. */
const POLL_WAITING_MS = 10_000;

/**
 * Qué regla determinista actuó sobre esta alerta: la de supresión la cierra; la de
 * severidad sólo propone el cierre.
 */
function AutoCloseNotice({ d }: { d: AlertDetail }) {
  const meta = autoCloseMeta(d.auto_close_rule);
  if (!meta) return null;
  return (
    <section
      className={`border p-3 ${
        meta.closes ? "border-low/50 bg-low/5" : "border-border bg-panel-alt"
      }`}
    >
      <div
        className={`font-mono text-[10px] tracking-mono ${meta.closes ? "text-low" : "text-muted"}`}
      >
        {meta.heading} · {d.auto_close_rule}
      </div>
      <p className="mt-1 text-[13px]">{d.suppressed_reason ?? meta.what}</p>
      {meta.closes
        ? d.prior_alert_id && (
            <p className="mt-1 font-mono text-[11px] text-muted-2">
              resolución de origen: {incidentCode(d.prior_alert_id)}
            </p>
          )
        : (
            <p className="mt-1 font-mono text-[11px] text-muted-2">
              {d.auto_resolution_proposed
                ? "pendiente de revisión del analista"
                : "propuesta ya revisada por un analista"}
            </p>
          )}
    </section>
  );
}

function durationText(startIso: string, endIso: string): string {
  const secs = Math.max(0, (new Date(endIso).getTime() - new Date(startIso).getTime()) / 1000);
  return `${Math.floor(secs / 60)}m ${String(Math.floor(secs % 60)).padStart(2, "0")}s`;
}

/**
 * Qué motor puntúa, según lo que publica la inferencia: un checkpoint promovido puede estar
 * rechazado (ADR-12), y entonces puntúa el detector determinista.
 */
function EngineBadge({ engine, model }: { engine?: EngineStatus; model: ModelInfo | null }) {
  let cls = "border-border-soft text-muted";
  let label = "motor sin observación";
  let title = engine?.note ?? "no se pudo leer el estado del motor de inferencia";

  if (engine?.served) {
    // El motor puede servir otro checkpoint que el promovido (`STGCN_CHECKPOINT`).
    const promovido = engine.matches_promoted ? model : null;
    cls = "border-low text-low";
    label = promovido
      ? `modelo validado · ${promovido.name} ${promovido.version}`
      : `modelo no promovido · ${engine.checkpoint ?? "—"}`;
    title = promovido
      ? `checkpoint promovido · ${promovido.training_data_ref ?? "sin referencia"}`
      : "la inferencia sirve un checkpoint que no es el promovido";
  } else if (engine?.served === false) {
    cls = "border-critical text-critical";
    label = `detector determinista · ${engine.checkpoint ? "checkpoint rechazado" : "sin checkpoint"}`;
    title = engine.reason ?? "la inferencia usa el detector determinista de arranque en frío";
  }
  if (engine?.stale && engine.age_sec !== null) {
    cls = "border-high text-high";
    title = `dato viejo (${engine.age_sec} s): la inferencia puede estar caída · ${title}`;
  }

  return (
    <span
      className={`flex h-[30px] shrink-0 items-center border px-2.5 font-mono text-[11px] ${cls}`}
      title={title}
    >
      {label}
    </span>
  );
}

/** Análisis de IA explicable. Comparte la cola de investigación con el grafo. */
export function XAIAnalysis() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const investigation = useInvestigation();

  const deepLink = params.get("incident");
  useEffect(() => {
    if (deepLink) {
      // Un `?incident=` no numérico no debe abrir una investigación sobre NaN.
      const pedido = Number(deepLink);
      if (Number.isInteger(pedido) && pedido > 0) investigation.focus(pedido);
      const next = new URLSearchParams(params);
      next.delete("incident");
      setParams(next, { replace: true });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deepLink]);

  const id = investigation.current;

  const detail = useApi<AlertDetail | null>(
    () => (id ? api.get(`/alerts/${id}`) : Promise.resolve(null)),
    [id],
  );
  const settings = useApi<SocSettings>(() => api.get("/settings"));

  const d = detail.data;

  // Sólo consulta periódicamente hasta que llega la explicación.
  const waiting = Boolean(d && !d.explanation);
  const pending = useApi<AlertDetail | null>(
    () => (waiting && id ? api.get(`/alerts/${id}`) : Promise.resolve(null)),
    [waiting, id],
    { pollMs: POLL_WAITING_MS, enabled: waiting },
  );
  useEffect(() => {
    if (pending.data?.explanation) detail.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pending.data?.explanation]);

  if (!id) {
    return (
      <Empty label="Marcá incidentes en la bandeja para analizarlos acá." />
    );
  }

  const threshold = settings.data?.alert_threshold ?? 0.8;
  const passed = (d?.score ?? 0) >= threshold;

  return (
    <div className="flex flex-col gap-3">
      {/* Cabecera: estado del modelo */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="min-w-0 flex-1">
          <InvestigationPager alert={d ?? null} variant="analysis" />
        </div>
        {!settings.loading && (
          <EngineBadge engine={settings.data?.engine} model={settings.data?.model ?? null} />
        )}
      </div>

      {detail.loading ? (
        <Loading />
      ) : detail.error ? (
        <ErrorMsg error={detail.error} />
      ) : !d ? (
        <Empty label="Incidente no encontrado." />
      ) : (
        <>
          {/* Estado y fecha */}
          <div className="flex flex-wrap items-center gap-2.5">
            <StatusPill status={d.status} />
            <span className="font-mono text-[10.5px] text-muted-2">
              {utcStamp(d.created_at)}
            </span>
            {/* Plazo de atención y escalación al líder */}
            <span className="font-mono text-[10.5px]">
              <SlaBadge alert={d} />
            </span>
            <span className="ml-auto flex flex-wrap items-start gap-2">
              {/* Informe técnico en PDF */}
              <IncidentReportButton alertId={d.id} />
              <EscalateButton alert={d} onEscalated={detail.reload} />
            </span>
          </div>

          {/* Regla determinista que actuó sobre esta alerta */}
          <AutoCloseNotice d={d} />
          {d.severity_reason && (
            <section className="border border-critical/50 bg-crit-bg p-3">
              <div className="font-mono text-[10px] tracking-mono text-critical">
                CRITICIDAD ESCALADA
              </div>
              <p className="mt-1 text-[13px]">{d.severity_reason}</p>
              {d.prior_alert_id && (
                <p className="mt-1 font-mono text-[11px] text-muted-2">
                  incidente de origen: {incidentCode(d.prior_alert_id)}
                </p>
              )}
            </section>
          )}
          <EscalationNotice alert={d} />
          {/* Grupo del incidente: la principal o las absorbidas */}
          <MergedPanel
            alert={d}
            onChanged={detail.reload}
            onOpen={(alertId) => investigation.focus(alertId)}
          />

          {/* Tres columnas */}
          <div className="flex flex-col items-stretch gap-3 lg:flex-row">
            <section className="flex w-full shrink-0 flex-col items-center gap-2.5
                                border border-border p-3.5 lg:w-[250px]">
              <span className="font-mono text-[10px] tracking-mono text-muted">
                SCORE DE CONFIANZA
              </span>
              <ConfidenceGauge value={d.confidence} severity={d.severity} />
              <span
                className={`font-mono text-[10.5px] ${passed ? "text-low" : "text-muted-2"}`}
              >
                threshold {threshold.toFixed(2)} · {passed ? "PASSED" : "BAJO UMBRAL"}
              </span>
            </section>

            <section className="min-w-0 flex-1 border border-border p-3.5">
              <div className="mb-2.5 font-mono text-[10px] tracking-mono text-muted">
                PIPELINE DE DETECCIÓN
              </div>
              <PipelineSteps
                method={d.explanation?.subgraph.method}
                window={settings.data?.inference_window}
                hasExplanation={Boolean(d.explanation)}
                hasText={Boolean(d.explanation?.text)}
              />
            </section>

            <section className="flex w-full shrink-0 flex-col gap-2 border
                                border-border p-3.5 lg:w-[230px]">
              <span className="font-mono text-[10px] tracking-mono text-muted">METADATOS</span>
              <Meta k="MITRE ATT&CK" v={d.mitre.map((m) => m.id).join(", ") || "—"} />
              <Meta k="ACTIVOS AFECTADOS" v={`${d.affected_assets.length} activo(s)`} />
              <Meta
                k="CONEXIONES CORRELACIONADAS"
                v={String(d.target_edges.length)}
              />
              <Meta k="VENTANA" v={durationText(d.window.start, d.window.end)} />
              <Meta
                k="REOBSERVADO"
                v={d.occurrences > 1 ? `${d.occurrences} ventanas` : "1 ventana"}
              />
              <Meta
                k="RELACIONADOS"
                v={d.correlated.map((c) => incidentCode(c.id)).join(", ") || "—"}
              />
              <button
                onClick={() => navigate("/graph?mode=investigation")}
                className="btn-ghost mt-auto h-auto py-1.5"
              >
                Ver grafo del incidente →
              </button>
            </section>
          </div>

          {/* Features y justificación */}
          <section className="flex flex-col gap-4 border border-border p-3.5 lg:flex-row">
            <div className="flex min-w-0 flex-1 flex-col gap-2.5">
              <div className="text-[14px]">Importancia de features</div>
              {d.explanation ? (
                <>
                  <ShapBars explanation={d.explanation} />
                  <AlcanceDeLaExplicacion params={d.explanation.params} />
                </>
              ) : (
                <Empty label="Generando la explicación..." />
              )}
            </div>

            <div className="flex w-full shrink-0 flex-col gap-2.5 lg:w-[330px]">
              <span className="font-mono text-[10px] tracking-mono text-muted">
                JUSTIFICACIÓN (NLG DETERMINISTA)
              </span>
              <p className="flex-1 border border-dashed border-border-soft p-2.5
                            text-[12.5px] leading-relaxed text-txt-strong">
                {d.explanation?.text ??
                  "La justificación se está redactando..."}
              </p>
            </div>
          </section>

          {/* Identidades que el rol ve con seudónimo */}
          <RevealPanel
            alertId={d.id}
            aliases={d.masked_entities ?? []}
            onRevealed={detail.reload}
          />

          {/* Guía de respuesta y cierre del analista. Una alerta absorbida se trabaja en su
              principal. */}
          {!d.merged_into_id && (
            <div className="flex flex-col items-stretch gap-3 lg:flex-row">
              <div className="min-w-0 lg:flex-1">
                <PlaybookPanel alertId={d.id} />
              </div>
              <div className="min-w-0 lg:flex-1 [&>section]:h-full">
                <ResolutionPanel alert={d} onResolved={detail.reload} />
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}

/**
 * Qué parte del grafo cubre la explicación. `target_share`: fracción de la atribución que
 * cae en el propio activo. `truncated`: el tope de tamaño del subgrafo K-hop dejó vecinos
 * afuera.
 */
function AlcanceDeLaExplicacion({ params }: { params?: Record<string, unknown> }) {
  if (!params) return null;
  const share = typeof params.target_share === "number" ? params.target_share : null;
  const truncated = params.truncated === true;
  const nodos = typeof params.subgraph_nodes === "number" ? params.subgraph_nodes : null;
  const saltos = typeof params.k_hops === "number" ? params.k_hops : null;
  if (share === null && !truncated) return null;
  return (
    <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-muted-2">
      {share !== null && (
        <span title="Fracción de |atribución| que cae en la fila del propio activo">
          en el propio activo: {(share * 100).toFixed(0)} %
        </span>
      )}
      {truncated && (
        <span className="text-medium" title="El tope de tamaño del subgrafo dejó vecinos afuera">
          subgrafo recortado{nodos !== null ? ` a ${nodos} nodos` : ""}
          {saltos !== null ? ` (${saltos} saltos)` : ""}
        </span>
      )}
    </div>
  );
}

function Meta({ k, v }: { k: string; v: string }) {
  return (
    <div className="font-mono text-[11.5px] leading-relaxed text-txt-strong">
      <div className="text-[9.5px] tracking-mono text-muted-2">{k}</div>
      {v}
    </div>
  );
}
