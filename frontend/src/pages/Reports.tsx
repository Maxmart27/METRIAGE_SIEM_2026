import { useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { CHART, COLORS } from "@tokens";
import { ApiError, api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  AlertPage,
  DashboardSummary,
  ItemsResponse,
  Team,
  TrendPoint,
  WorkloadAnalyst,
} from "@/api/types";
import { StatCard } from "@/components/StatCard";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { formatMinutes, SEVERITY_ORDER } from "@/lib/format";

const PERIODS = [
  { days: 7, label: "últimos 7 días" },
  { days: 14, label: "últimos 14 días" },
  { days: 30, label: "últimos 30 días" },
];

/** Exportaciones contra `/alerts/export.csv`. */
const EXPORTS = [
  { label: "Todos los incidentes del período", query: "", file: "incidentes.csv" },
  { label: "Sólo críticos", query: "severity=critical", file: "incidentes-criticos.csv" },
  { label: "Resueltos (auditoría de triaje)", query: "status=resolved", file: "incidentes-resueltos.csv" },
  {
    // Todos los incidentes, más los que cerró la regla determinista de supresión. La
    // columna `regla_automatica` del CSV dice cuál regla actuó.
    label: "Todos, incluidos los cerrados por regla determinista de supresión",
    query: "include_suppressed=true",
    file: "incidentes-con-cerrados-por-regla.csv",
  },
];

const TOOLTIP_STYLE = {
  background: CHART.tooltipBg,
  border: `1px solid ${CHART.tooltipBorder}`,
  borderRadius: 0,
  fontSize: 11,
};

const PERF_GRID =
  "grid grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)_repeat(6,minmax(0,0.8fr))] gap-2.5 px-3.5 items-center";

/**
 * Reportes del período elegido: indicadores, rendimiento por analista, exportaciones CSV y
 * reporte ejecutivo en PDF. Abiertos y críticos activos son siempre la foto actual.
 */
export function Reports() {
  const [days, setDays] = useState(30);
  const [team, setTeam] = useState("");
  const [severity, setSeverity] = useState("");
  const [pdfBusy, setPdfBusy] = useState(false);
  const [pdfError, setPdfError] = useState<string | null>(null);

  const summary = useApi(
    () => api.get<DashboardSummary>(`/dashboard/summary?days=${days}`),
    [days],
  );
  const trend = useApi(
    () => api.get<{ series: TrendPoint[] }>(`/dashboard/trend?days=${days}`),
    [days],
  );
  const workload = useApi(
    () => api.get<{ analysts: WorkloadAnalyst[] }>(`/dashboard/workload?days=${days}`),
    [days],
  );
  const teams = useApi(() => api.get<ItemsResponse<Team>>("/teams"));

  const filterQuery = useMemo(() => {
    const p = new URLSearchParams({ days: String(days) });
    if (team) p.set("team", team);
    if (severity) p.set("severity", severity);
    return p.toString();
  }, [days, team, severity]);

  // `limit=1`: sólo se lee `total` con los filtros aplicados.
  const totals = useApi(
    () => api.get<AlertPage>(`/alerts?limit=1&${filterQuery}`),
    [filterQuery],
  );

  const s = summary.data;
  const analysts = workload.data?.analysts ?? [];
  // El gráfico sólo muestra a quien tiene un promedio.
  const mttrData = analysts
    .filter((a) => a.mttr_min !== null)
    .map((a) => ({ name: a.name ?? "—", mttr: a.mttr_min as number }));
  const periodLabel = PERIODS.find((p) => p.days === days)?.label ?? `últimos ${days} días`;

  const exportPdf = async () => {
    setPdfBusy(true);
    setPdfError(null);
    try {
      await api.download(`/reports/executive.pdf?days=${days}`, `reporte-ejecutivo-${days}d.pdf`);
    } catch (e) {
      setPdfError(e instanceof ApiError ? e.message : "No se pudo generar el PDF.");
    } finally {
      setPdfBusy(false);
    }
  };

  return (
    <div className="flex flex-col gap-3">
      {/* Filtros */}
      <div className="flex flex-wrap items-center gap-2">
        <select
          value={days}
          onChange={(e) => setDays(Number(e.target.value))}
          className="ctl bg-panel"
        >
          {PERIODS.map((p) => (
            <option key={p.days} value={p.days}>
              Período: {p.label}
            </option>
          ))}
        </select>

        <select value={team} onChange={(e) => setTeam(e.target.value)} className="ctl-soft bg-panel">
          <option value="">Equipo: todos</option>
          {(teams.data?.items ?? []).map((t) => (
            <option key={t.id} value={t.name}>
              {t.name}
            </option>
          ))}
        </select>

        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="ctl-soft bg-panel"
        >
          <option value="">Severidad: todas</option>
          {SEVERITY_ORDER.map((sv) => (
            <option key={sv} value={sv}>
              {sv}
            </option>
          ))}
        </select>

        <div className="ml-auto flex flex-col items-end gap-1">
          <button
            onClick={exportPdf}
            disabled={pdfBusy}
            title="Reporte ejecutivo del período elegido (los filtros de equipo y severidad no se aplican)"
            className="btn"
          >
            {pdfBusy ? "Generando…" : "Exportar reporte ejecutivo (PDF)"}
          </button>
          {pdfError && <span className="font-mono text-[10.5px] text-critical">{pdfError}</span>}
        </div>
      </div>

      {summary.error && <ErrorMsg error={summary.error} />}

      {/* Indicadores */}
      <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
        <StatCard label="Total incidentes" value={totals.data?.total ?? "—"} hint={periodLabel} />
        {/* Sólo veredictos humanos. No se compara con el SLA, que mide hasta la primera
            acción humana y no hasta el veredicto. */}
        <StatCard
          label="MTTR promedio"
          value={s?.mttr_alerts ? `${s.mttr_min} min` : "—"}
          hint={
            s?.mttr_alerts
              ? `hasta el veredicto del analista · ${s.mttr_alerts} alertas`
              : "sin veredictos de analista en el período"
          }
        />
        <StatCard
          label="Cerrados por regla de supresión"
          value={s ? `${s.rule_closed_pct} %` : "—"}
          hint={
            s
              ? `${s.rule_closed} de ${s.closed_total} cerrados · FP previo sin novedad`
              : "regla: FP previo sin novedad"
          }
        />
        {/* Un total y no por analista: el plazo sólo vence sobre alertas sin asignar */}
        <StatCard
          label="SLA vencidos"
          value={s?.sla_breached ?? "—"}
          hint="sin respuesta dentro del plazo de su severidad"
          accent={s?.sla_breached ? "critical" : undefined}
        />
      </div>

      {/* Gráficos */}
      <div className="flex flex-col items-stretch gap-2.5 lg:flex-row">
        <section className="flex min-w-0 flex-1 flex-col gap-2 border border-border p-3.5">
          <span className="text-[13.5px]">Incidentes por severidad — {days} días</span>
          {trend.loading ? (
            <Loading />
          ) : (
            <ResponsiveContainer width="100%" height={170}>
              <BarChart
                data={trend.data?.series ?? []}
                margin={{ top: 6, right: 8, left: -22, bottom: 0 }}
              >
                <CartesianGrid stroke={CHART.grid} strokeDasharray="3 3" vertical={false} />
                <XAxis
                  dataKey="day"
                  tick={{ fill: CHART.axis, fontSize: 10 }}
                  stroke={CHART.grid}
                  tickFormatter={(d: string) => d.slice(5)}
                />
                <YAxis
                  tick={{ fill: CHART.axis, fontSize: 10 }}
                  stroke={CHART.grid}
                  allowDecimals={false}
                />
                <Tooltip
                  cursor={{ fill: CHART.grid, fillOpacity: 0.4 }}
                  contentStyle={TOOLTIP_STYLE}
                  labelStyle={{ color: CHART.axis }}
                />
                <Legend
                  wrapperStyle={{ fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
                  iconSize={8}
                />
                <Bar dataKey="critical" name="crítico" stackId="s" fill={CHART.critical} />
                <Bar dataKey="high" name="alto" stackId="s" fill={CHART.high} />
                <Bar dataKey="medium" name="medio" stackId="s" fill={CHART.medium} />
                <Bar dataKey="low" name="bajo" stackId="s" fill={CHART.low} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </section>

        <section className="flex min-w-0 flex-1 flex-col gap-2 border border-border p-3.5">
          <span className="text-[13.5px]">MTTR por analista — {days} días</span>
          {workload.loading ? (
            <Loading />
          ) : !mttrData.length ? (
            <div className="flex h-[170px] items-center justify-center text-center text-[12.5px] text-muted">
              Sin veredictos de analista en el período.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height={Math.max(170, mttrData.length * 26)}>
              <BarChart
                data={mttrData}
                layout="vertical"
                margin={{ top: 6, right: 12, left: 4, bottom: 0 }}
              >
                <CartesianGrid stroke={CHART.grid} strokeDasharray="3 3" horizontal={false} />
                <XAxis
                  type="number"
                  tick={{ fill: CHART.axis, fontSize: 10 }}
                  stroke={CHART.grid}
                  unit=" min"
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={110}
                  tick={{ fill: CHART.axis, fontSize: 10 }}
                  stroke={CHART.grid}
                />
                <Tooltip
                  cursor={{ fill: CHART.grid, fillOpacity: 0.4 }}
                  contentStyle={TOOLTIP_STYLE}
                  labelStyle={{ color: CHART.axis }}
                  formatter={(v: number) => [formatMinutes(v), "MTTR"]}
                />
                <Bar dataKey="mttr" name="MTTR" fill={COLORS.accent} />
              </BarChart>
            </ResponsiveContainer>
          )}
        </section>
      </div>

      {/* Rendimiento por analista */}
      <section className="flex flex-col border border-border">
        <header className="flex flex-wrap items-baseline justify-between gap-2 border-b border-border px-3.5 py-2.5">
          <span className="text-[14px]">Rendimiento por analista</span>
          <span className="font-mono text-[10.5px] text-muted-2">
            abiertos y críticos: ahora · el resto: {periodLabel}
          </span>
        </header>
        {workload.error ? (
          <ErrorMsg error={workload.error} />
        ) : workload.loading ? (
          <Loading />
        ) : !analysts.length ? (
          <Empty label="Ningún analista tuvo carga, veredictos ni escalaciones en el período." />
        ) : (
          <div className="overflow-x-auto">
            <div className="min-w-[640px]">
              <div
                className={`${PERF_GRID} border-b border-border-dim py-1.5 font-mono
                            text-[9.5px] tracking-mono text-muted-2`}
              >
                <div>ANALISTA</div>
                <div>EQUIPO</div>
                <div className="text-right">ABIERTOS</div>
                <div className="text-right">CRÍTICOS</div>
                <div className="text-right">RESUELTOS</div>
                <div className="text-right">MTTR</div>
                <div className="text-right">ESCALÓ</div>
                <div className="text-right" title="Las que le escalaron como líder; entre paréntesis, por SLA vencido">
                  LE ESCALARON
                </div>
              </div>
              {analysts.map((a) => (
                <div
                  key={a.id}
                  className={`${PERF_GRID} border-b border-border-dim py-2 text-[12.5px]`}
                >
                  <span className="truncate">{a.name ?? "—"}</span>
                  <span className="truncate text-muted">{a.team ?? "—"}</span>
                  <span className="text-right font-mono">{a.open}</span>
                  <span className={`text-right font-mono ${a.critical ? "text-critical" : ""}`}>
                    {a.critical}
                  </span>
                  <span className="text-right font-mono">{a.resolved_count}</span>
                  <span className="text-right font-mono">
                    {a.mttr_min !== null ? formatMinutes(a.mttr_min) : "—"}
                  </span>
                  <span className="text-right font-mono">{a.escalations_out}</span>
                  <span className="text-right font-mono">
                    {a.escalations_in}
                    {a.escalations_in_sla ? (
                      <span className="text-high"> ({a.escalations_in_sla} SLA)</span>
                    ) : null}
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Exportaciones */}
      <section className="flex flex-col border border-border">
        <header className="flex items-center justify-between border-b border-border px-3.5 py-2.5">
          <span className="text-[14px]">Exportaciones disponibles</span>
        </header>

        {EXPORTS.map((e, i) => {
          const qs = [filterQuery, e.query].filter(Boolean).join("&");
          return (
            <div
              key={e.label}
              className={`grid grid-cols-[1fr_90px] items-center gap-2.5 px-3.5 py-2.5
                          text-[12.5px] ${
                            i < EXPORTS.length - 1 ? "border-b border-border-dim" : ""
                          }`}
            >
              <span>{e.label}</span>
              <button
                onClick={() => api.download(`/alerts/export.csv?${qs}`, e.file)}
                className="text-left text-muted transition-colors hover:text-accent"
              >
                Descargar
              </button>
            </div>
          );
        })}
      </section>
    </div>
  );
}
