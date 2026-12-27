import { useEffect, useMemo, useRef, useState, type FormEvent, type ReactNode } from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { AlertDetail, LogEvent, LogSearchResponse } from "@/api/types";
import { FilterSelect } from "@/components/FilterSelect";
import { LogHistogram } from "@/components/LogHistogram";
import { SeverityPill } from "@/components/SeverityPill";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { useInvestigation } from "@/hooks/useInvestigation";
import { humanBytes, incidentCode, logStamp, utcStamp } from "@/lib/format";
import {
  DEFAULT_RANGE,
  OUTCOME_LABELS,
  PILLAR_LABELS,
  RANGE_PRESETS,
  evidencePairs,
  fromUtcInput,
  pillarLabel,
  resolveRange,
  toUtcInput,
} from "@/lib/logSearch";

const PAGE_SIZE = 100;
const MAX_OFFSET = 10_000; // igual que `MAX_OFFSET` en `routers/logs.py`

/** Rejilla de la tabla, idéntica en la cabecera y las filas. */
const GRID =
  "grid grid-cols-[150px_64px_minmax(0,0.8fr)_minmax(0,1fr)_minmax(0,1fr)_64px_minmax(0,1.5fr)] gap-2.5 px-3 items-center";

/** Los filtros que se mandan a la API. `alert` no está: es contexto de pantalla. */
const SEARCH_KEYS = ["q", "node", "pillar", "outcome", "origin", "range", "start", "end", "offset"];

type Mutate = (p: URLSearchParams) => void;

/**
 * Búsqueda de logs (`GET /logs/search`). La URL es la búsqueda: «Ver logs relacionados»
 * llega con el activo y el rango puestos (`?alert=&node=&start=&end=`), y con `alert` se
 * marcan las filas que son evidencia de la alerta (`target_edges`).
 */
export function LogSearch() {
  const navigate = useNavigate();
  const investigation = useInvestigation();
  const [params, setParams] = useSearchParams();

  const q = params.get("q") ?? "";
  const nodes = params.getAll("node");
  const pillar = params.get("pillar") ?? "";
  const outcome = params.get("outcome") ?? "";
  const origin = params.get("origin") ?? "";
  const offset = Number(params.get("offset") ?? 0);
  const absolute = Boolean(params.get("start") && params.get("end"));
  const rangeKey = absolute ? "custom" : params.get("range") ?? DEFAULT_RANGE;
  const alertId = Number(params.get("alert")) || null;

  const searchKey = useMemo(() => {
    const p = new URLSearchParams();
    SEARCH_KEYS.forEach((k) => params.getAll(k).forEach((v) => p.append(k, v)));
    return p.toString();
  }, [params]);

  // Un rango relativo se resuelve al pedir: repetir la búsqueda trae lo que llegó
  // entretanto.
  const res = useApi(() => {
    const { start, end } = resolveRange(params);
    const p = new URLSearchParams({ start, end, limit: String(PAGE_SIZE), offset: String(offset) });
    if (q) p.set("q", q);
    nodes.forEach((n) => p.append("node", n));
    if (pillar) p.set("pillar", pillar);
    if (outcome) p.set("outcome", outcome);
    if (origin) p.set("origin", origin);
    return api.get<LogSearchResponse>(`/logs/search?${p.toString()}`);
  }, [searchKey]);

  const alertRes = useApi(() => api.get<AlertDetail>(`/alerts/${alertId}`), [alertId], {
    enabled: alertId !== null,
  });
  // `useApi` no limpia `data` al deshabilitarse: sin este control quedaría marcada la
  // evidencia del incidente anterior.
  const context = alertId !== null && alertRes.data?.id === alertId ? alertRes.data : null;
  const evidence = useMemo(() => evidencePairs(context?.target_edges ?? []), [context]);

  // Borradores del formulario
  const [qDraft, setQDraft] = useState(q);
  useEffect(() => setQDraft(q), [q]);

  // Las fechas muestran el rango efectivo: el de la URL si es absoluto, o el que resolvió
  // la última búsqueda.
  const shownStart = absolute ? params.get("start") : res.data?.start ?? null;
  const shownEnd = absolute ? params.get("end") : res.data?.end ?? null;
  const [startDraft, setStartDraft] = useState(toUtcInput(shownStart));
  const [endDraft, setEndDraft] = useState(toUtcInput(shownEnd));
  const [datesDirty, setDatesDirty] = useState(false);
  useEffect(() => {
    setStartDraft(toUtcInput(shownStart));
    setEndDraft(toUtcInput(shownEnd));
    setDatesDirty(false);
  }, [shownStart, shownEnd]);

  const [formError, setFormError] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  useEffect(() => setExpanded(new Set()), [searchKey]);
  const tableRef = useRef<HTMLDivElement>(null);

  /** Búsqueda nueva desde la página 1. Si la URL no cambia, se repite igual. */
  const commit = (mutate: Mutate) => {
    const next = new URLSearchParams(params);
    mutate(next);
    next.delete("offset");
    setFormError(null);
    if (next.toString() === params.toString()) res.reload();
    else setParams(next);
  };

  /**
   * Aplica todo el formulario más `extra`. Con `ignoreDates`, `extra` fija el rango y las
   * fechas a medio editar se descartan.
   */
  const submit = (extra?: Mutate, { ignoreDates = false } = {}) => {
    let range: { start: string; end: string } | null = null;
    if (datesDirty && !ignoreDates) {
      const start = fromUtcInput(startDraft);
      const end = fromUtcInput(endDraft);
      if (!start || !end) return setFormError("Completá las dos fechas (UTC).");
      if (start >= end) return setFormError("El inicio tiene que ser anterior al fin.");
      range = { start, end };
    }
    commit((p) => {
      setOrDelete(p, "q", qDraft.trim());
      if (range) setAbsolute(p, range.start, range.end);
      extra?.(p);
    });
  };

  const addNode = (id: string) =>
    submit((p) => {
      if (!p.getAll("node").includes(id)) p.append("node", id);
    });
  const removeNode = (id: string) =>
    submit((p) => {
      const rest = p.getAll("node").filter((n) => n !== id);
      p.delete("node");
      rest.forEach((n) => p.append("node", n));
    });

  const goPage = (next: number) => {
    const p = new URLSearchParams(params);
    setOrDelete(p, "offset", next ? String(next) : "");
    setParams(p);
    tableRef.current?.scrollIntoView({ block: "start" });
  };

  const openIncident = (path: "/analysis" | "/graph") => {
    if (alertId === null) return;
    investigation.focus(alertId);
    navigate(`${path}?incident=${alertId}`);
  };

  const data = res.data;
  const items = data?.items ?? [];
  const total = data?.total ?? 0;
  const hasFilters = SEARCH_KEYS.some((k) => k !== "offset" && params.has(k));

  return (
    <div className="flex flex-col gap-3">
      {alertId !== null && (
        <AlertContextBar
          id={alertId}
          alert={context}
          error={alertRes.error}
          onAnalysis={() => openIncident("/analysis")}
          onGraph={() => openIncident("/graph")}
          onClear={() => {
            const p = new URLSearchParams(params);
            p.delete("alert");
            setParams(p);
          }}
        />
      )}

      {/* Barra de búsqueda */}
      <form
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          submit();
        }}
        className="flex flex-col gap-2"
      >
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[240px] flex-1">
            <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 font-mono text-muted">
              ⌕
            </span>
            <input
              value={qDraft}
              onChange={(e) => setQDraft(e.target.value)}
              placeholder="Buscar en los logs — mensaje, host, usuario, origen, destino…"
              aria-label="Texto a buscar"
              maxLength={200}
              className="ctl w-full pl-7"
            />
          </div>

          <select
            value={datesDirty ? "custom" : rangeKey}
            onChange={(e) =>
              submit(
                (p) => {
                  p.set("range", e.target.value);
                  p.delete("start");
                  p.delete("end");
                },
                { ignoreDates: true },
              )
            }
            aria-label="Rango horario"
            className="ctl bg-panel text-txt"
          >
            {RANGE_PRESETS.map((r) => (
              <option key={r.key} value={r.key}>
                {r.label}
              </option>
            ))}
            <option value="custom" disabled>
              Rango personalizado
            </option>
          </select>

          <DateField
            label="desde"
            value={startDraft}
            onChange={(v) => {
              setStartDraft(v);
              setDatesDirty(true);
            }}
          />
          <DateField
            label="hasta"
            value={endDraft}
            onChange={(v) => {
              setEndDraft(v);
              setDatesDirty(true);
            }}
          />
          <span className="font-mono text-[10.5px] text-muted-3">UTC</span>

          <button type="submit" className="btn">
            Buscar
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <FilterSelect
            label="Pilar"
            allLabel="todos"
            value={pillar}
            onChange={(v) => submit((p) => setOrDelete(p, "pillar", v))}
            options={Object.entries(PILLAR_LABELS).map(([value, label]) => ({
              value,
              label: `Pilar: ${label}`,
            }))}
          />
          <FilterSelect
            label="Resultado"
            allLabel="todos"
            value={outcome}
            onChange={(v) => submit((p) => setOrDelete(p, "outcome", v))}
            options={Object.entries(OUTCOME_LABELS).map(([value, label]) => ({
              value,
              label: `Resultado: ${label}`,
            }))}
          />
          <FilterSelect
            label="Origen"
            allLabel="todo"
            value={origin}
            onChange={(v) => submit((p) => setOrDelete(p, "origin", v))}
            options={[
              { value: "live", label: "Origen: telemetría en vivo" },
              { value: "corpus", label: "Origen: corpus de datasets" },
            ]}
          />

          {nodes.map((n) => (
            <span
              key={n}
              className="flex h-8 max-w-[340px] items-center gap-2 border border-accent/60
                         bg-accent/10 pl-2.5 pr-1.5 font-mono text-[11.5px]"
            >
              <span className="text-muted-2">activo</span>
              <span className="truncate" title={n}>
                {n}
              </span>
              <button
                type="button"
                onClick={() => removeNode(n)}
                aria-label={`Quitar el filtro por ${n}`}
                className="px-1 text-muted transition-colors hover:text-txt"
              >
                ✕
              </button>
            </span>
          ))}

          {hasFilters && (
            <button
              type="button"
              onClick={() => {
                const p = new URLSearchParams();
                if (params.get("alert")) p.set("alert", params.get("alert")!);
                setParams(p);
              }}
              className="btn-ghost"
            >
              Limpiar filtros
            </button>
          )}
        </div>

        {formError && <p className="text-[12.5px] text-high">{formError}</p>}
      </form>

      {/* Histograma */}
      {data && (
        <LogHistogram
          buckets={data.histogram.buckets}
          stepSeconds={data.histogram.step_seconds}
          end={data.end}
          dimmed={res.refreshing}
          onPick={(start, end) =>
            submit((p) => setAbsolute(p, start, end), { ignoreDates: true })
          }
        />
      )}

      {/* Línea de conteo */}
      <div
        ref={tableRef}
        className="flex scroll-mt-4 flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-muted"
      >
        <span>
          {total
            ? `${(offset + 1).toLocaleString("es-AR")}–${(offset + items.length).toLocaleString(
                "es-AR",
              )} de ${total.toLocaleString("es-AR")} eventos`
            : data
              ? "0 eventos"
              : ""}
          {res.refreshing && <span className="ml-2 text-accent">⟳</span>}
        </span>
        <span className="flex items-center gap-3">
          {context && evidence.size > 0 && (
            <span className="flex items-center gap-1.5">
              <span aria-hidden="true" className="inline-block h-3 w-[3px] bg-high" />
              evidencia de {incidentCode(context.id)}
            </span>
          )}
          {data && (
            <span>
              {utcStamp(data.start)} → {utcStamp(data.end)}
            </span>
          )}
        </span>
      </div>

      {/* Tabla */}
      <div className="overflow-x-auto border border-border">
        <div className="min-w-[960px]">
          <div
            className={`${GRID} border-b border-border bg-table-head py-2 font-mono
                        text-[9.5px] tracking-mono text-muted`}
          >
            <div>HORA (UTC)</div>
            <div>PILAR</div>
            <div>EVENTO</div>
            <div>ORIGEN</div>
            <div>DESTINO</div>
            <div>RESULTADO</div>
            <div>MENSAJE</div>
          </div>

          {res.loading ? (
            <Loading label="Buscando en ClickHouse…" />
          ) : res.error ? (
            <div className="p-3">
              <ErrorMsg error={res.error} />
            </div>
          ) : !items.length ? (
            <Empty label="Sin eventos que coincidan en el rango. Probá ampliarlo o quitar filtros." />
          ) : (
            <div className={`transition-opacity ${res.refreshing ? "opacity-60" : ""}`}>
              {items.map((ev) => (
                <LogRow
                  key={ev.event_id}
                  ev={ev}
                  open={expanded.has(ev.event_id)}
                  evidence={evidence.has(`${ev.src_ip}|${ev.dst_ip}`)}
                  onToggle={() =>
                    setExpanded((prev) => {
                      const next = new Set(prev);
                      if (next.has(ev.event_id)) next.delete(ev.event_id);
                      else next.add(ev.event_id);
                      return next;
                    })
                  }
                  onPivot={addNode}
                  onGraph={(id) => navigate(`/graph?q=${encodeURIComponent(id)}`)}
                />
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Paginación */}
      {total > PAGE_SIZE && (
        <div className="flex flex-wrap items-center justify-center gap-3 font-mono text-[11px] text-muted">
          <button
            disabled={offset === 0}
            onClick={() => goPage(Math.max(0, offset - PAGE_SIZE))}
            className="btn-ghost"
          >
            ‹ anteriores
          </button>
          <span>
            {(offset + 1).toLocaleString("es-AR")}–
            {Math.min(offset + PAGE_SIZE, total).toLocaleString("es-AR")} de{" "}
            {total.toLocaleString("es-AR")}
          </span>
          <button
            disabled={offset + PAGE_SIZE >= total || offset + PAGE_SIZE > MAX_OFFSET}
            onClick={() => goPage(offset + PAGE_SIZE)}
            className="btn-ghost"
          >
            siguientes ›
          </button>
          {offset + PAGE_SIZE > MAX_OFFSET && offset + PAGE_SIZE < total && (
            <span className="text-muted-2">acotá la búsqueda para ver más</span>
          )}
        </div>
      )}
    </div>
  );
}

function setOrDelete(p: URLSearchParams, key: string, value: string) {
  if (value) p.set(key, value);
  else p.delete(key);
}

function setAbsolute(p: URLSearchParams, start: string, end: string) {
  p.set("start", start);
  p.set("end", end);
  p.delete("range");
}

function eventLabel(ev: LogEvent): string {
  return [ev.event_type, ev.action].filter(Boolean).join(" · ") || "—";
}

function DateField({
  label,
  value,
  onChange,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
}) {
  return (
    <label className="flex items-center gap-1.5 font-mono text-[10.5px] text-muted">
      {label}
      <input
        type="datetime-local"
        step={1}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="ctl font-mono text-[12px]"
      />
    </label>
  );
}

/** Banda de contexto cuando se llega desde «Ver logs relacionados». */
function AlertContextBar({
  id,
  alert,
  error,
  onAnalysis,
  onGraph,
  onClear,
}: {
  id: number;
  alert: AlertDetail | null;
  error: string | null;
  onAnalysis: () => void;
  onGraph: () => void;
  onClear: () => void;
}) {
  const edges = alert?.target_edges.length ?? 0;
  return (
    <div
      className="flex flex-wrap items-center justify-between gap-3 border border-border
                 bg-panel-alt px-3.5 py-2.5"
    >
      <div className="flex min-w-0 flex-col gap-0.5">
        <span className="font-mono text-[9.5px] uppercase tracking-[.12em] text-muted">
          Logs relacionados al incidente
        </span>
        <span className="flex min-w-0 items-center gap-2 text-[13.5px]">
          <span className="font-mono text-[12px] text-accent">{incidentCode(id)}</span>
          {alert && <SeverityPill severity={alert.severity} />}
          <span className="truncate" title={alert?.title ?? ""}>
            {alert?.title ?? (error ? `no se pudo cargar: ${error}` : "…")}
          </span>
        </span>
        {alert && (
          <span className="font-mono text-[10.5px] text-muted-2">
            activo {alert.target_nodes.join(", ") || "—"} · observado en {alert.occurrences}{" "}
            {alert.occurrences === 1 ? "ventana" : "ventanas"} de inferencia
            {edges > 0 &&
              ` · ${edges} ${edges === 1 ? "conexión" : "conexiones"} de evidencia marcadas en la tabla`}
          </span>
        )}
      </div>
      <div className="flex items-center gap-2">
        <button type="button" onClick={onAnalysis} className="btn-ghost">
          Análisis IA
        </button>
        <button type="button" onClick={onGraph} className="btn-ghost">
          Ver en el grafo
        </button>
        <button
          type="button"
          onClick={onClear}
          title="Quitar el contexto del incidente (la búsqueda queda)"
          aria-label="Quitar el contexto del incidente"
          className="btn-ghost px-2.5"
        >
          ✕
        </button>
      </div>
    </div>
  );
}

function LogRow({
  ev,
  open,
  evidence,
  onToggle,
  onPivot,
  onGraph,
}: {
  ev: LogEvent;
  open: boolean;
  evidence: boolean;
  onToggle: () => void;
  onPivot: (id: string) => void;
  onGraph: (id: string) => void;
}) {
  return (
    <div className="border-b border-border-dim">
      <div
        onClick={onToggle}
        className={`relative ${GRID} cursor-pointer py-2 text-[12.5px] transition-colors
                    hover:bg-panel-alt ${open ? "bg-row-sel" : ""}`}
      >
        {evidence && (
          <span aria-hidden="true" className="absolute inset-y-0 left-0 w-[3px] bg-high" />
        )}
        <button
          type="button"
          aria-expanded={open}
          onClick={(e) => {
            e.stopPropagation();
            onToggle();
          }}
          title={ev.event_time}
          className="flex items-center gap-1.5 text-left font-mono text-[11px] text-muted-2
                     transition-colors hover:text-txt"
        >
          <span aria-hidden="true" className="text-[9px] text-muted-3">
            {open ? "▾" : "▸"}
          </span>
          {logStamp(ev.event_time)}
          {evidence && <span className="sr-only"> (evidencia del incidente)</span>}
        </button>
        <span className="truncate font-mono text-[10.5px] text-muted">{pillarLabel(ev.pillar)}</span>
        <span className="truncate font-mono text-[11px]" title={eventLabel(ev)}>
          {eventLabel(ev)}
        </span>
        <Endpoint id={ev.src_ip} port={ev.src_port} onPivot={onPivot} />
        <Endpoint id={ev.dst_ip} port={ev.dst_port} onPivot={onPivot} />
        <OutcomeCell value={ev.outcome} />
        <span className="truncate font-mono text-[11px] text-muted-2" title={ev.raw_message}>
          {ev.raw_message || "—"}
        </span>
      </div>

      {open && <LogDetail ev={ev} onPivot={onPivot} onGraph={onGraph} />}
    </div>
  );
}

/** Un extremo del evento. Un clic suma ese activo a la búsqueda. */
function Endpoint({
  id,
  port,
  onPivot,
}: {
  id: string;
  port: number;
  onPivot: (id: string) => void;
}) {
  if (!id) return <span className="text-muted-3">—</span>;
  return (
    <span className="flex min-w-0 items-baseline font-mono text-[11px]">
      <button
        type="button"
        onClick={(e) => {
          e.stopPropagation();
          onPivot(id);
        }}
        title={`Filtrar por ${id}`}
        className="truncate text-left transition-colors hover:text-accent hover:underline"
      >
        {id}
      </button>
      {port > 0 && <span className="shrink-0 text-muted-3">:{port}</span>}
    </span>
  );
}

function OutcomeCell({ value }: { value: string }) {
  const cls =
    value === "success" ? "text-low" : value === "failure" ? "text-high" : "text-muted-3";
  return (
    <span className={`font-mono text-[11px] ${cls}`}>
      {value === "unknown" || !value ? "—" : OUTCOME_LABELS[value] ?? value}
    </span>
  );
}

function LogDetail({
  ev,
  onPivot,
  onGraph,
}: {
  ev: LogEvent;
  onPivot: (id: string) => void;
  onGraph: (id: string) => void;
}) {
  const endpoint = (id: string, port: number) => (id ? `${id}${port > 0 ? `:${port}` : ""}` : "—");
  const fields: Array<[string, ReactNode]> = [
    ["Evento", ev.event_id],
    ["Hora del evento", `${logStamp(ev.event_time)} UTC`],
    ["Hora de ingesta", ev.ingest_time ? `${logStamp(ev.ingest_time)} UTC` : "—"],
    ["Pilar", pillarLabel(ev.pillar)],
    ["Tipo · acción", eventLabel(ev)],
    ["Resultado", OUTCOME_LABELS[ev.outcome] ?? (ev.outcome || "—")],
    ["Host emisor", ev.host || "—"],
    ["Usuario", ev.user || "—"],
    ["Origen", endpoint(ev.src_ip, ev.src_port)],
    ["Destino", endpoint(ev.dst_ip, ev.dst_port)],
    ["Protocolo", ev.proto || "—"],
    ["Bytes entrada / salida", `${humanBytes(ev.in_bytes)} / ${humanBytes(ev.out_bytes)}`],
    ["Procedencia", ev.dataset ? `corpus · ${ev.dataset}` : "telemetría en vivo"],
    ["Log key", ev.log_key_hash ?? "—"],
  ];

  return (
    <div className="flex flex-col gap-4 border-t border-border-dim bg-panel-alt px-4 py-3 lg:flex-row">
      <dl className="grid min-w-0 flex-1 grid-cols-[150px_minmax(0,1fr)] gap-x-3 gap-y-1 text-[12px]">
        {fields.map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="text-muted">{k}</dt>
            <dd className="break-all font-mono text-[11.5px]">{v}</dd>
          </div>
        ))}
      </dl>

      <div className="flex min-w-0 flex-1 flex-col gap-3">
        <DetailBlock label="Mensaje crudo">{ev.raw_message || "—"}</DetailBlock>
        {ev.template && <DetailBlock label="Plantilla (Drain3)">{ev.template}</DetailBlock>}
        <div className="flex flex-wrap gap-2">
          {ev.src_ip && (
            <button type="button" onClick={() => onPivot(ev.src_ip)} className="btn-ghost">
              Filtrar por origen
            </button>
          )}
          {ev.dst_ip && (
            <button type="button" onClick={() => onPivot(ev.dst_ip)} className="btn-ghost">
              Filtrar por destino
            </button>
          )}
          {ev.src_ip && (
            <button type="button" onClick={() => onGraph(ev.src_ip)} className="btn-ghost">
              Origen en el grafo
            </button>
          )}
          {ev.dst_ip && (
            <button type="button" onClick={() => onGraph(ev.dst_ip)} className="btn-ghost">
              Destino en el grafo
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

function DetailBlock({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="font-mono text-[9.5px] uppercase tracking-[.12em] text-muted">{label}</span>
      <pre
        className="whitespace-pre-wrap break-all border border-border-dim bg-panel p-2
                   font-mono text-[11.5px] leading-relaxed"
      >
        {children}
      </pre>
    </div>
  );
}
