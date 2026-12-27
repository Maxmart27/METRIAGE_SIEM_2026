import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  AlertListItem,
  AlertPage,
  AlertStatus,
  AnalystUser,
  ItemsResponse,
  MergedAlert,
  Team,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { BulkEditModal } from "@/components/BulkEditModal";
import { SlaBadge } from "@/components/Escalation";
import { FilterSelect } from "@/components/FilterSelect";
import { downloadIncidentReport } from "@/components/IncidentReport";
import { MergeModal, useUnmerge } from "@/components/Merge";
import { RowActionsMenu } from "@/components/RowActionsMenu";
import { SelectionBar } from "@/components/SelectionBar";
import { SeverityPill } from "@/components/SeverityPill";
import { StatusPill } from "@/components/StatusPill";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { IconAI, IconBell, IconExternal, IconGraph, IconLogs } from "@/components/icons";
import { useInvestigation } from "@/hooks/useInvestigation";
import { AUTO_CLOSE_RULES, autoCloseMeta } from "@/lib/autoClose";
import { incidentCode, SEVERITY_ORDER, timeAgo } from "@/lib/format";
import { relatedLogsPath } from "@/lib/logSearch";

const PAGE_SIZE = 50;
const POLL_MS = 10_000; // los incidentes nuevos aparecen sin recargar

/** Rejilla de la tabla, idéntica en la cabecera y las filas. */
const GRID =
  "grid grid-cols-[88px_1fr_92px_106px_74px_92px_62px_48px] gap-2.5 px-3 items-center";

export function Incidents() {
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const investigation = useInvestigation();

  // La URL es la fuente de verdad de los filtros: el link reproduce la vista.
  const status = params.get("status") ?? "";
  const severity = params.get("severity") ?? "";
  const team = params.get("team") ?? "";
  const analyst = params.get("analyst") ?? "";
  const q = params.get("q") ?? "";
  const showSuppressed = params.get("suppressed") === "1";
  const offset = Number(params.get("offset") ?? 0);

  const setParam = (key: string, value: string) => {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    if (key !== "offset") next.delete("offset"); // filtrar vuelve a la página 1
    setParams(next, { replace: true });
  };

  // Espera a que se deje de escribir antes de consultar la API.
  const [qDraft, setQDraft] = useState(q);
  useEffect(() => setQDraft(q), [q]);
  useEffect(() => {
    if (qDraft === q) return;
    const id = window.setTimeout(() => setParam("q", qDraft), 300);
    return () => window.clearTimeout(id);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [qDraft]);

  const query = useMemo(() => {
    const p = new URLSearchParams();
    if (status) p.set("status", status);
    if (severity) p.set("severity", severity);
    if (team) p.set("team", team);
    if (analyst) p.set("analyst", analyst);
    if (q) p.set("q", q);
    if (showSuppressed) p.set("include_suppressed", "true");
    p.set("limit", String(PAGE_SIZE));
    p.set("offset", String(offset));
    return p.toString();
  }, [status, severity, team, analyst, q, showSuppressed, offset]);

  const alerts = useApi(() => api.get<AlertPage>(`/alerts?${query}`), [query], {
    pollMs: POLL_MS,
  });
  const statuses = useApi(() => api.get<ItemsResponse<AlertStatus>>("/statuses"));
  // `retained` (ADR-29) nunca está en la bandeja: ni se filtra ni se asigna desde acá.
  const estados = (statuses.data?.items ?? []).filter((s) => s.name !== "retained");
  const users = useApi(() => api.get<ItemsResponse<AnalystUser>>("/users"));
  const teams = useApi(() => api.get<ItemsResponse<Team>>("/teams"));

  const [bulkOpen, setBulkOpen] = useState(false);
  const { can } = useAuth();
  const [aviso, setAviso] = useState<string | null>(null);

  // Agrupación desde la barra de selección y acordeón de las absorbidas
  const [mergeOpen, setMergeOpen] = useState(false);
  const [abiertas, setAbiertas] = useState<ReadonlySet<number>>(() => new Set());
  const { unmerge, busy: desagrupando } = useUnmerge(() => alerts.reload());
  const alternar = (id: number) =>
    setAbiertas((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  // «Escalar al líder» desde el menú de la fila. El resultado, o el 409 de la API (cerrada,
  // ya escalada, sin líder activo), se muestra en la línea de conteo.
  const escalate = async (id: number) => {
    setAviso(null);
    try {
      await api.post(`/alerts/${id}/escalate`);
      setAviso(`${incidentCode(id)} escalado al líder.`);
    } catch (e) {
      setAviso(`${incidentCode(id)}: ${e instanceof ApiError ? e.message : "no se pudo escalar"}`);
    }
    alerts.reload();
  };

  // Informe técnico en PDF desde el menú de la fila; un error va en la misma línea.
  const report = async (id: number) => {
    setAviso(null);
    try {
      await downloadIncidentReport(id);
    } catch (e) {
      setAviso(`${incidentCode(id)}: ${e instanceof ApiError ? e.message : "no se pudo generar el informe"}`);
    }
  };

  const items = alerts.data?.items ?? [];
  const total = alerts.data?.total ?? 0;
  const selectedItems = items.filter((a) => investigation.isSelected(a.id));

  // Tres estados de «seleccionar todas las visibles»
  const allRef = useRef<HTMLInputElement>(null);
  const visibleSelected = selectedItems.length;
  useEffect(() => {
    if (allRef.current) {
      allRef.current.indeterminate =
        visibleSelected > 0 && visibleSelected < items.length;
    }
  }, [visibleSelected, items.length]);

  const toggleAllVisible = () => {
    // Marca sólo la página visible, no los `total` registros.
    if (visibleSelected === items.length) {
      items.forEach((a) => investigation.isSelected(a.id) && investigation.toggle(a.id));
    } else {
      items.forEach((a) => !investigation.isSelected(a.id) && investigation.toggle(a.id));
    }
  };

  const investigate = (id: number) => {
    investigation.focus(id);
    navigate(`/graph?incident=${id}`);
  };

  return (
    <div className="flex flex-col gap-3">
      <SelectionBar onMerge={can("alerts:write") ? () => setMergeOpen(true) : undefined} />

      {/* Barra de filtros */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[230px] flex-1">
          <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 font-mono text-muted">
            ⌕
          </span>
          <input
            value={qDraft}
            onChange={(e) => setQDraft(e.target.value)}
            placeholder="Filtrar por texto — matchea ID, descripción, host, IP…"
            className="ctl w-full pl-7"
          />
        </div>

        <FilterSelect
          label="Severidad"
          value={severity}
          onChange={(v) => setParam("severity", v)}
          options={SEVERITY_ORDER.map((s) => ({ value: s, label: s }))}
        />
        <FilterSelect
          label="Estado"
          value={status}
          onChange={(v) => setParam("status", v)}
          options={estados.map((s) => ({
            value: s.name,
            label: s.display,
          }))}
        />
        <FilterSelect
          label="Equipo"
          value={team}
          onChange={(v) => setParam("team", v)}
          options={(teams.data?.items ?? []).map((t) => ({ value: t.name, label: t.name }))}
        />
        <FilterSelect
          label="Analista"
          value={analyst}
          onChange={(v) => setParam("analyst", v)}
          options={(users.data?.items ?? []).map((u) => ({
            value: String(u.id),
            label: u.full_name ?? u.username,
          }))}
        />

        <button
          onClick={() => setBulkOpen(true)}
          disabled={investigation.total === 0}
          className="btn"
        >
          Editar selección ({investigation.total})
        </button>
        <button
          onClick={() => api.download(`/alerts/export.csv?${query}`, "incidentes.csv")}
          className="btn-ghost"
        >
          Exportar CSV
        </button>
      </div>

      {/* Línea de conteo */}
      <div className="flex items-center justify-between font-mono text-[11px] text-muted">
        <label className="flex cursor-pointer select-none items-center gap-2">
          <input
            ref={allRef}
            type="checkbox"
            checked={items.length > 0 && visibleSelected === items.length}
            onChange={toggleAllVisible}
            className="h-3.5 w-3.5"
          />
          Seleccionar todas las visibles ({items.length})
        </label>

        <div className="flex items-center gap-3">
          {aviso && <span className="text-txt-strong">{aviso}</span>}
          <label
            className="flex cursor-pointer select-none items-center gap-1.5"
            title="Incluye las alertas que cerró la regla determinista de supresión (feedback_fp_sin_novedad): un analista ya resolvió ese activo como falso positivo y no hubo ninguna conexión nueva"
          >
            <input
              type="checkbox"
              checked={showSuppressed}
              onChange={(e) => setParam("suppressed", e.target.checked ? "1" : "")}
              className="h-3.5 w-3.5"
            />
            Ver cerradas por regla determinista de supresión
          </label>
          <span>
            {items.length} de {total} registros
            {alerts.refreshing && <span className="ml-2 text-accent">⟳</span>}
          </span>
        </div>
      </div>

      {/* Tabla */}
      <div className="overflow-hidden border border-border">
        <div
          className={`${GRID} border-b border-border bg-table-head py-2 font-mono
                      text-[9.5px] tracking-mono text-muted`}
        >
          <div>ID</div>
          <div>DESCRIPCIÓN</div>
          <div>SEVERIDAD</div>
          <div>ESTADO</div>
          <div>EQUIPO</div>
          <div>ANALISTA</div>
          <div>HACE</div>
          <div className="text-center">SEL</div>
        </div>

        {alerts.loading ? (
          <Loading />
        ) : alerts.error ? (
          <ErrorMsg error={alerts.error} />
        ) : !items.length ? (
          <Empty label="Sin incidentes que coincidan con los filtros." />
        ) : (
          items.map((a) => (
            <Fragment key={a.id}>
              <IncidentRow
                alert={a}
                statuses={estados}
                selected={investigation.isSelected(a.id)}
                onToggle={() => investigation.toggle(a.id)}
                onGraph={() => investigate(a.id)}
                onAnalysis={() => {
                  investigation.focus(a.id);
                  navigate(`/analysis?incident=${a.id}`);
                }}
                onLogs={() => navigate(relatedLogsPath(a))}
                onEscalate={
                  can("alerts:write") && !a.escalated_at && !a.suppressed
                    ? () => escalate(a.id)
                    : undefined
                }
                onReport={can("alerts:export") ? () => report(a.id) : undefined}
                expanded={abiertas.has(a.id)}
                onToggleExpand={a.merged_count > 0 ? () => alternar(a.id) : undefined}
              />
              {abiertas.has(a.id) &&
                a.merged.map((m, i) => (
                  <AbsorbedRow
                    key={m.id}
                    m={m}
                    last={i === a.merged.length - 1}
                    onOpen={() => {
                      investigation.focus(m.id);
                      navigate(`/analysis?incident=${m.id}`);
                    }}
                    onUnmerge={
                      can("alerts:write")
                        ? async () => setAviso(await unmerge(m.id))
                        : undefined
                    }
                    busy={desagrupando !== null}
                  />
                ))}
            </Fragment>
          ))
        )}
      </div>

      {/* Paginación */}
      {total > PAGE_SIZE && (
        <div className="flex items-center justify-center gap-3 font-mono text-[11px] text-muted">
          <button
            disabled={offset === 0}
            onClick={() => setParam("offset", String(Math.max(0, offset - PAGE_SIZE)))}
            className="btn-ghost"
          >
            ‹ anteriores
          </button>
          <span>
            {offset + 1}–{Math.min(offset + PAGE_SIZE, total)} de {total}
          </span>
          <button
            disabled={offset + PAGE_SIZE >= total}
            onClick={() => setParam("offset", String(offset + PAGE_SIZE))}
            className="btn-ghost"
          >
            siguientes ›
          </button>
        </div>
      )}

      {/* Modales */}
      {mergeOpen && (
        <MergeModal
          ids={investigation.ids}
          known={items}
          onClose={() => setMergeOpen(false)}
          onMerged={(r) => {
            setMergeOpen(false);
            // Las absorbidas salen de la bandeja y también de la selección.
            r.merged.forEach((id) => investigation.isSelected(id) && investigation.remove(id));
            setAviso(`Fusionadas en ${incidentCode(r.alert_id)} · severidad ${r.severity ?? "—"}.`);
            setAbiertas((prev) => new Set(prev).add(r.alert_id));
            alerts.reload();
          }}
        />
      )}
      {bulkOpen && (
        <BulkEditModal
          ids={investigation.ids}
          analysts={users.data?.items ?? []}
          statuses={estados}
          onClose={() => setBulkOpen(false)}
          onApplied={(aviso) => {
            setAviso(aviso ?? null);
            alerts.reload();
          }}
        />
      )}
    </div>
  );
}

function IncidentRow({
  alert: a,
  statuses,
  selected,
  onToggle,
  onGraph,
  onAnalysis,
  onLogs,
  onEscalate,
  onReport,
  expanded = false,
  onToggleExpand,
}: {
  alert: AlertListItem;
  statuses: AlertStatus[];
  selected: boolean;
  onToggle: () => void;
  onGraph: () => void;
  onAnalysis: () => void;
  onLogs: () => void;
  /** Sin permiso o ya escalada: no se ofrece. */
  onEscalate?: () => void;
  /** Sin `alerts:export` no se ofrece. */
  onReport?: () => void;
  /** Sólo en la principal de un grupo: despliega sus absorbidas. */
  expanded?: boolean;
  onToggleExpand?: () => void;
}) {
  const display = statuses.find((s) => s.name === a.status)?.display;

  return (
    <div
      className={`${GRID} border-b border-border-dim py-2.5 text-[13px] transition-colors
                  hover:bg-panel-alt ${selected ? "bg-row-sel" : ""}`}
    >
      <div className="flex items-center gap-1">
        {onToggleExpand ? (
          <button
            onClick={onToggleExpand}
            aria-expanded={expanded}
            aria-label={`${expanded ? "Ocultar" : "Ver"} las alertas fusionadas en ${incidentCode(a.id)}`}
            className="w-3 shrink-0 font-mono text-[11px] text-muted hover:text-txt"
          >
            {expanded ? "▾" : "▸"}
          </button>
        ) : (
          <span className="w-3 shrink-0" />
        )}
        <button
          onClick={onGraph}
          className="text-left font-mono text-[11.5px] text-accent hover:underline"
        >
          {incidentCode(a.id)}
        </button>
      </div>

      <div className="min-w-0">
        <div className="truncate" title={a.title ?? ""}>
          {a.title ?? a.description ?? "—"}
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
          {a.ip && <span className="text-muted-2">{a.ip}</span>}
          {a.occurrences > 1 && (
            <span className="text-muted-3" title="ventanas de inferencia que lo reobservaron">
              ×{a.occurrences}
            </span>
          )}
          {a.merged_count > 0 && (
            <span className="text-muted" title={`Absorbió ${a.merged_count} alerta(s)`}>
              ⊕ {a.merged_count}
            </span>
          )}
          {/* Cuál de las dos reglas deterministas actuó */}
          {a.suppressed ? (
            <span
              className="text-low"
              title={`feedback_fp_sin_novedad — ${a.suppressed_reason ?? ""}`}
            >
              ● {AUTO_CLOSE_RULES.feedback_fp_sin_novedad.short}
              {a.prior_alert_id ? ` (${incidentCode(a.prior_alert_id)})` : ""}
            </span>
          ) : a.severity_reason ? (
            <span className="text-critical" title={a.severity_reason}>
              ▲ criticidad escalada por veredicto previo
            </span>
          ) : a.auto_resolution_proposed ? (
            <span
              className="text-muted"
              title={`${a.auto_close_rule ?? "regla desconocida"} — ${
                autoCloseMeta(a.auto_close_rule)?.what ?? ""
              }`}
            >
              ● {autoCloseMeta(a.auto_close_rule)?.short ?? "cierre propuesto por regla"} ·
              pendiente de revisión
            </span>
          ) : null}
          {/* Escalada, SLA vencido o lo que queda de plazo */}
          <SlaBadge alert={a} />
        </div>
      </div>

      <SeverityPill severity={a.severity} />
      <StatusPill status={a.status} display={display} />
      <span className="truncate text-[12px] text-muted">{a.team ?? "—"}</span>
      <span className="truncate text-[12px]">{a.analyst ?? "—"}</span>
      <span className="font-mono text-[11px] text-muted-2">{timeAgo(a.created_at)}</span>

      <div className="flex items-center justify-center gap-1.5">
        <RowActionsMenu
          label={`Acciones de ${incidentCode(a.id)}`}
          actions={[
            {
              label: "análisis IA",
              icon: <IconAI width={14} height={14} />,
              onSelect: onAnalysis,
            },
            {
              label: "Ver grafo",
              icon: <IconGraph width={14} height={14} />,
              onSelect: onGraph,
            },
            {
              label: "Ver logs",
              icon: <IconLogs width={14} height={14} />,
              onSelect: onLogs,
            },
            ...(onEscalate
              ? [
                  {
                    label: "Escalar al líder",
                    icon: <IconBell width={14} height={14} />,
                    onSelect: onEscalate,
                  },
                ]
              : []),
            ...(onReport
              ? [
                  {
                    label: "Informe técnico (PDF)",
                    icon: <IconExternal width={14} height={14} />,
                    onSelect: onReport,
                  },
                ]
              : []),
          ]}
        />
        <input
          type="checkbox"
          checked={selected}
          onChange={onToggle}
          aria-label={`Seleccionar ${incidentCode(a.id)}`}
          className="h-[15px] w-[15px]"
        />
      </div>
    </div>
  );
}
/**
 * Una alerta absorbida, debajo de su principal: una línea a lo ancho, sin equipo ni
 * analista, porque la trabaja la principal.
 */
function AbsorbedRow({
  m,
  last,
  onOpen,
  onUnmerge,
  busy,
}: {
  m: MergedAlert;
  last: boolean;
  onOpen: () => void;
  /** Sin permiso: no se ofrece. */
  onUnmerge?: () => void;
  busy: boolean;
}) {
  return (
    <div
      className="flex items-center gap-2.5 border-b border-border-dim bg-panel-alt py-1.5
                 pl-[18px] pr-3 font-mono text-[11px]"
    >
      <span className="text-muted-2">{last ? "└" : "├"}</span>
      <button onClick={onOpen} className="shrink-0 text-accent hover:underline">
        {incidentCode(m.id)}
      </button>
      <span className="min-w-0 flex-1 truncate font-sans text-[12.5px]" title={m.title ?? ""}>
        {m.title ?? "—"}
      </span>
      <SeverityPill severity={m.severity} />
      <span className="w-[56px] shrink-0 text-muted-2">{timeAgo(m.created_at)}</span>
      {onUnmerge && (
        <button
          onClick={onUnmerge}
          disabled={busy}
          className="shrink-0 text-accent hover:text-txt disabled:opacity-50"
        >
          desagrupar
        </button>
      )}
    </div>
  );
}
