import { useNavigate } from "react-router-dom";
import { api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  AlertPage,
  DashboardSummary,
  TrendPoint,
  WorkloadAnalyst,
} from "@/api/types";
import { SeverityPill } from "@/components/SeverityPill";
import { StatCard } from "@/components/StatCard";
import { StatusPill } from "@/components/StatusPill";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { TrendChart } from "@/components/TrendChart";
import { WorkloadPanel } from "@/components/WorkloadPanel";
import { useInvestigation } from "@/hooks/useInvestigation";
import { incidentCode, timeAgo, utcTime } from "@/lib/format";

const POLL_MS = 15_000;
const GRID = "grid grid-cols-[84px_1fr_88px_96px_78px_56px] gap-2.5 px-3.5 items-center";

/** Dashboard operacional (exige `dashboard:read`). */
export function Dashboard() {
  const navigate = useNavigate();
  const investigation = useInvestigation();

  const summary = useApi(() => api.get<DashboardSummary>("/dashboard/summary"), [], {
    pollMs: POLL_MS,
  });
  const trend = useApi(() => api.get<{ series: TrendPoint[] }>("/dashboard/trend?days=14"));
  const workload = useApi(() => api.get<{ analysts: WorkloadAnalyst[] }>("/dashboard/workload"), [], {
    pollMs: POLL_MS,
  });
  const recent = useApi(() => api.get<AlertPage>("/alerts?limit=5"), [], { pollMs: POLL_MS });

  const s = summary.data;
  const openIncident = (id: number) => {
    investigation.focus(id);
    navigate(`/graph?incident=${id}`);
  };

  return (
    <div className="flex flex-col gap-3">
      {summary.error && <ErrorMsg error={summary.error} />}

      {/* Indicadores */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Incidentes abiertos" value={s?.open ?? "—"} hint="activos ahora" />
        <StatCard
          label="Críticos activos"
          value={s?.critical_active ?? "—"}
          hint="requiere atención inmediata"
          accent="critical"
        />
        {/* Sólo veredictos humanos; sin ninguno no se muestra «0 min» */}
        <StatCard
          label="MTTR promedio"
          value={s?.mttr_alerts ? `${s.mttr_min} min` : "—"}
          hint={
            s?.mttr_alerts
              ? `tiempo medio hasta el veredicto del analista · ${s.mttr_alerts} alertas`
              : "sin veredictos de analista todavía"
          }
        />
        {/* Sólo cierres por la regla determinista de supresión */}
        <StatCard
          label="Cerrados por regla de supresión"
          value={s ? `${s.rule_closed_pct} %` : "—"}
          hint={
            s
              ? `${s.rule_closed} de ${s.closed_total} cerrados · FP previo sin novedad`
              : "regla: FP previo sin novedad"
          }
        />
      </div>

      {/* Efecto de los veredictos sobre el grafo y la bandeja */}
      <div className="flex flex-wrap items-center justify-between gap-3
                      border border-border bg-panel-alt px-3.5 py-3">
        <div className="flex items-baseline gap-3">
          <span className="font-mono text-[9.5px] uppercase tracking-[.12em] text-muted">
            Cerradas por regla de supresión
          </span>
          <span className="font-mono text-[28px] font-bold leading-none text-low">
            {s?.suppressed_by_feedback ?? "—"}
          </span>
        </div>
        <span className="font-mono text-[10.5px] text-muted-2">
          {s
            ? `${s.graduated_edges} conexiones graduadas al backbone · ${s.confirmed_edges} confirmadas maliciosas · ${s.rule_proposals_pending} cierres propuestos por severidad sin revisar`
            : "efecto del feedback del analista sobre el grafo"}
        </span>
      </div>

      {/* Recientes, tendencia y carga */}
      <div className="flex flex-col items-stretch gap-3 xl:flex-row">
        <section className="flex min-w-0 flex-1 flex-col border border-border">
          <header className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
            <span className="text-[14px]">Incidentes recientes</span>
            <span className="font-mono text-[10.5px] text-muted-2">
              {utcTime(recent.lastUpdated ?? undefined)} {recent.refreshing ? "⟳" : ""}
            </span>
          </header>

          <div className={`${GRID} border-b border-border-dim py-1.5 font-mono
                           text-[9.5px] tracking-mono text-muted-2`}>
            <div>ID</div>
            <div>TÍTULO</div>
            <div>SEVERIDAD</div>
            <div>ESTADO</div>
            <div>ANALISTA</div>
            <div>HACE</div>
          </div>

          {recent.loading ? (
            <Loading />
          ) : recent.error ? (
            <ErrorMsg error={recent.error} />
          ) : !recent.data?.items.length ? (
            <Empty label="Sin incidentes. El sistema está escuchando." />
          ) : (
            recent.data.items.map((a) => (
              <button
                key={a.id}
                onClick={() => openIncident(a.id)}
                className={`${GRID} border-b border-border-dim py-2.5 text-left
                            text-[12.5px] transition-colors hover:bg-panel-alt`}
              >
                <span className="font-mono text-[11px] text-accent">{incidentCode(a.id)}</span>
                <span className="truncate" title={a.title ?? ""}>
                  {a.title ?? "—"}
                </span>
                <SeverityPill severity={a.severity} />
                <StatusPill status={a.status} />
                <span className="truncate text-[11.5px] text-muted">{a.analyst ?? "—"}</span>
                <span className="font-mono text-[10.5px] text-muted-2">
                  {timeAgo(a.created_at)}
                </span>
              </button>
            ))
          )}

          <button
            onClick={() => navigate("/incidents")}
            className="border-t border-border-dim py-2.5 text-center text-[12.5px]
                       text-muted transition-colors hover:text-txt"
          >
            Ver los {recent.data?.total ?? 0} incidentes →
          </button>
        </section>

        <div className="flex w-full shrink-0 flex-col gap-3 xl:w-[300px]">
          <section className="flex flex-col gap-2 border border-border p-3">
            <div className="flex items-center justify-between">
              <span className="text-[13.5px]">Tendencia 14 días</span>
            </div>
            {trend.loading ? (
              <Loading />
            ) : (
              <TrendChart data={trend.data?.series ?? []} height={140} />
            )}
          </section>

          <section className="flex flex-1 flex-col gap-2.5 border border-border p-3">
            <span className="text-[13.5px]">Carga por analista</span>
            {workload.loading ? (
              <Loading />
            ) : (
              <WorkloadPanel
                analysts={workload.data?.analysts ?? []}
                onPick={(id) => navigate(`/incidents?analyst=${id}`)}
              />
            )}
            <button
              onClick={() => navigate("/incidents")}
              className="btn-ghost mt-auto h-auto w-full py-1.5"
            >
              Reasignar carga →
            </button>
          </section>
        </div>
      </div>
    </div>
  );
}
