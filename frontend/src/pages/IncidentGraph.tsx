import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type cytoscape from "cytoscape";
import { useNavigate, useSearchParams } from "react-router-dom";
import { api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  AlertDetail,
  AlertListItem,
  AlertPage,
  AnalystUser,
  EdgeContext,
  GraphElements,
  GraphSearchResult,
  ItemsResponse,
  NodeContext,
} from "@/api/types";
import { CytoscapeGraph } from "@/components/CytoscapeGraph";
import { useAuth } from "@/auth/AuthContext";
import { EscalateButton } from "@/components/Escalation";
import { AssetPanel, EdgePanel } from "@/components/GraphPanels";
import { GraphLegend } from "@/components/GraphLegend";
import { InvestigationPager } from "@/components/InvestigationPager";
import { MergeModal } from "@/components/Merge";
import { SeverityPill } from "@/components/SeverityPill";
import { StatusPill } from "@/components/StatusPill";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { useInvestigation } from "@/hooks/useInvestigation";
import { incidentCode, timeAgo, utcTime } from "@/lib/format";
import { applyView, etiquetaEstado, isMetaNode } from "@/lib/graphView";

const EMPTY: GraphElements = { elements: { nodes: [], edges: [] } };
const RECENTS_KEY = "metriage.graph.recents";

type Tab = "search" | "investigation";

/**
 * Grafo de incidentes, en dos modos: «Búsqueda general» explora cualquier activo con
 * K-hop; «Investigación (N)» recorre la cola marcada en la bandeja.
 */
export function IncidentGraph() {
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const investigation = useInvestigation();

  const deepLink = params.get("incident");
  const initialTab: Tab =
    params.get("mode") === "investigation" || deepLink || investigation.total > 0
      ? "investigation"
      : "search";

  const [tab, setTab] = useState<Tab>(initialTab);
  const [k, setK] = useState(2);
  const [queryDraft, setQueryDraft] = useState(params.get("q") ?? "");
  const [searchTerm, setSearchTerm] = useState(params.get("q") ?? "");
  const [nodeId, setNodeId] = useState<string | null>(null);
  /** Conexión tocada en el canvas (excluyente con el nodo). */
  const [edge, setEdge] = useState<{ src: string; dst: string } | null>(null);
  /** Meta-nodos que el analista abrió. Vive en la página para sobrevivir a una
   *  recarga del grafo. */
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(() => new Set());
  const [collapse, setCollapse] = useState(true);
  const [fullscreen, setFullscreen] = useState(false);
  const [recents, setRecents] = useState<string[]>(() => {
    try {
      return JSON.parse(localStorage.getItem(RECENTS_KEY) ?? "[]");
    } catch {
      return [];
    }
  });

  const cyRef = useRef<cytoscape.Core | null>(null);

  // Enlace directo `?incident=N`: enfoca ese incidente en la cola.
  useEffect(() => {
    if (!deepLink) return;
    // Un `?incident=` no numérico no debe abrir una investigación sobre NaN.
    const id = Number(deepLink);
    if (Number.isInteger(id) && id > 0) {
      investigation.focus(id);
      setTab("investigation");
    }
    const next = new URLSearchParams(params);
    next.delete("incident");
    next.delete("mode");
    setParams(next, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deepLink]);

  const currentId = investigation.current;
  const inInvestigation = tab === "investigation" && currentId !== null;

  // La dependencia es la URL y no las variables que la componen: en investigación no
  // incluye `nodeId`, y tocar un nodo no debe volver a pedir el mismo subgrafo.
  const graphUrl = inInvestigation
    ? `/graph/incident/${currentId}?k=${k}`
    : nodeId
      ? `/graph/node/${encodeURIComponent(nodeId)}?k=${k}`
      : null;

  const graph = useApi<GraphElements>(
    () => (graphUrl ? api.get(graphUrl) : Promise.resolve(EMPTY)),
    [graphUrl],
  );

  const detail = useApi<AlertDetail | null>(
    () => (currentId ? api.get(`/alerts/${currentId}`) : Promise.resolve(null)),
    [currentId],
  );

  // La ficha se pide para cualquier nodo tocado, también en una investigación. Un
  // meta-nodo no existe en Neo4j: la API respondería una ficha vacía con
  // `in_graph: false`, así que no se pide.
  const context = useApi<NodeContext | null>(
    () =>
      nodeId && !isMetaNode(nodeId)
        ? api.get(`/graph/node/${encodeURIComponent(nodeId)}/context`)
        : Promise.resolve(null),
    [nodeId],
  );

  const edgeCtx = useApi<EdgeContext | null>(
    () =>
      edge
        ? api.get(
            `/graph/edge?src=${encodeURIComponent(edge.src)}&dst=${encodeURIComponent(edge.dst)}`,
          )
        : Promise.resolve(null),
    [edge?.src, edge?.dst],
  );

  // Para el desplegable «asignado a» de la ficha.
  const users = useApi<ItemsResponse<AnalystUser>>(() => api.get("/users"));

  const results = useApi<GraphSearchResult>(
    () =>
      searchTerm
        ? api.get(`/graph/search?q=${encodeURIComponent(searchTerm)}`)
        : Promise.resolve({ count: 0, items: [] }),
    [searchTerm],
  );

  // Sin cola ni búsqueda se ofrecen los incidentes recientes como punto de partida.
  const idle = !inInvestigation && !nodeId && !searchTerm;
  const suggested = useApi<AlertPage | null>(
    () => (idle ? api.get(`/alerts?limit=6`) : Promise.resolve(null)),
    [idle],
  );

  const pickNode = useCallback((id: string) => {
    setEdge(null); // nodo y conexión son excluyentes en el panel
    setNodeId(id);
    setRecents((prev) => {
      const next = [id, ...prev.filter((x) => x !== id)].slice(0, 6);
      try {
        localStorage.setItem(RECENTS_KEY, JSON.stringify(next));
      } catch {
        /* modo privado o cuota: los recientes siguen en memoria */
      }
      return next;
    });
  }, []);

  const pickEdge = useCallback((src: string, dst: string) => {
    setEdge({ src, dst });
  }, []);

  const expandNode = useCallback(
    (id: string) => {
      pickNode(id);
      setK((prev) => Math.min(prev + 1, 4)); // doble clic = K+1
    },
    [pickNode],
  );

  /** Abre o cierra un grupo plegado, sin consultar la API. */
  const toggleMeta = useCallback((id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }, []);

  // El subgrafo de un incidente siempre se puede dibujar: la API agrega la evidencia
  // de la alerta aunque el grafo ya la haya podado.
  const openIncident = useCallback((id: number) => {
    investigation.setQueue([id]);
    setTab("investigation");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // Pantalla completa: `Esc` para salir.
  useEffect(() => {
    if (!fullscreen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setFullscreen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [fullscreen]);

  // Estable: `react-cytoscapejs` invoca la prop `cy` en cada actualización.
  const handleReady = useCallback((cy: cytoscape.Core) => {
    cyRef.current = cy;
  }, []);

  // El canvas puede haberse desmontado: los controles operan sólo sobre una
  // instancia viva.
  const withCy = useCallback(
    (fn: (cy: cytoscape.Core) => void) => () => {
      const cy = cyRef.current;
      if (cy && !cy.destroyed()) fn(cy);
    },
    [],
  );

  const nodes = graph.data?.elements.nodes ?? [];
  const edges = graph.data?.elements.edges ?? [];
  const hasGraph = nodes.length > 0;

  // Del grafo que devuelve la API al que se dibuja (`lib/graphView.ts`).
  const view = useMemo(() => {
    const raw = graph.data ?? EMPTY;
    const seeds = inInvestigation
      ? raw.elements.nodes.filter((n) => n.data.risk === "incident").map((n) => n.data.id)
      : nodeId
        ? [nodeId]
        : [];
    return applyView(raw, { seeds, expanded, selected: nodeId, collapse });
  }, [graph.data, inInvestigation, nodeId, expanded, collapse]);

  // El estado con que el canvas dibuja la conexión tocada, para que la ficha diga lo
  // mismo. Sale de la vista, donde cada par tiene un solo estado.
  const edgeEstado = useMemo(() => {
    if (!edge) return undefined;
    const estado = view.elements.edges.find(
      ({ data: d }) =>
        (d.source === edge.src && d.target === edge.dst) ||
        (d.source === edge.dst && d.target === edge.src),
    )?.data.estado;
    return estado ? etiquetaEstado(estado, inInvestigation) : undefined;
  }, [view, edge, inInvestigation]);

  return (
    <div className="flex flex-col gap-3">
      {/* Barra superior: pestañas, buscador o paginador, y K-hop */}
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex overflow-hidden border border-border">
          <button
            onClick={() => setTab("search")}
            className={`px-3.5 py-1.5 text-[13px] transition-colors ${
              tab === "search" ? "bg-nav-active text-on-accent" : "text-muted hover:text-txt"
            }`}
          >
            Búsqueda general
          </button>
          <button
            onClick={() => setTab("investigation")}
            disabled={investigation.total === 0}
            title={investigation.total === 0 ? "Marcá incidentes en la bandeja" : undefined}
            className={`border-l border-border px-3.5 py-1.5 text-[13px] transition-colors
              disabled:cursor-not-allowed disabled:opacity-40 ${
                tab === "investigation"
                  ? "bg-nav-active text-on-accent"
                  : "text-muted hover:text-txt"
              }`}
          >
            Investigación ({investigation.total})
          </button>
        </div>

        {tab === "search" ? (
          <form
            onSubmit={(e) => {
              e.preventDefault();
              setSearchTerm(queryDraft.trim());
            }}
            className="flex flex-1 items-center gap-2"
          >
            <div className="flex h-[34px] flex-1 items-center gap-2 border border-border px-2.5">
              <span className="font-mono text-muted">⌕</span>
              <input
                value={queryDraft}
                onChange={(e) => setQueryDraft(e.target.value)}
                placeholder="usuario · IP · host · hash · proceso…"
                className="flex-1 bg-transparent font-mono text-[12px] outline-none placeholder:text-muted-3"
              />
            </div>
          </form>
        ) : (
          <div className="flex-1">
            <InvestigationPager
              alert={detail.data ?? null}
              variant="graph"
            />
          </div>
        )}

        <label className="flex h-[34px] items-center gap-1.5 border border-border px-2.5 font-mono text-[12px]">
          K-hop:
          <select
            value={k}
            onChange={(e) => setK(Number(e.target.value))}
            className="bg-transparent outline-none"
            title="Profundidad del subgrafo"
          >
            {[1, 2, 3, 4].map((n) => (
              <option key={n} value={n} className="bg-panel">
                {n}
              </option>
            ))}
          </select>
        </label>

        {inInvestigation && (
          <button
            onClick={() => navigate("/analysis")}
            className="btn-ghost h-[34px]"
          >
            Ver análisis IA →
          </button>
        )}
      </div>

      {/* Activos recientes */}
      {tab === "search" && recents.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px] text-muted-2">
          <span>recientes:</span>
          {recents.map((r) => (
            <button
              key={r}
              onClick={() => pickNode(r)}
              className="border border-border-soft px-2.5 py-0.5
                         transition-colors hover:border-border hover:text-txt"
            >
              {r}
            </button>
          ))}
        </div>
      )}

      {/* Canvas y panel */}
      <div className="flex flex-col items-stretch gap-3 xl:flex-row">
        <div
          className={
            fullscreen
              ? "fixed inset-0 z-50 overflow-hidden border border-border bg-panel"
              : "relative h-[calc(100vh-290px)] max-h-[820px] min-h-[440px] min-w-0 flex-1 overflow-hidden border border-border"
          }
        >
          {/* Leyenda: sólo con un grafo dibujado */}
          {hasGraph && <GraphLegend inInvestigation={inInvestigation} />}

          {/* Contador: lo que se dibuja y lo que hay */}
          {hasGraph && (
            <div className="absolute right-2.5 top-2.5 z-10 flex items-center gap-2
                            border border-border-soft bg-panel/95 px-2.5 py-1
                            font-mono text-[10px] text-txt-strong">
              <span>
                {inInvestigation ? incidentCode(currentId!) : nodeId} ·{" "}
                {view.resumen.nodos1 === view.resumen.nodos0
                  ? `${nodes.length} nodos`
                  : `${view.resumen.nodos1}/${view.resumen.nodos0} nodos`}{" "}
                ·{" "}
                {view.resumen.aristas1 === view.resumen.aristas0
                  ? `${edges.length} conexiones`
                  : `${view.resumen.aristas1}/${view.resumen.aristas0} conexiones`}{" "}
                · {utcTime(new Date())}
              </span>
              {view.truncated && (
                <span
                  className="text-critical"
                  title={`El servidor recortó el subgrafo: había ${view.meta?.nodes_total} nodos y ${view.meta?.edges_total} aristas. Bajá el K-hop para ver menos y completo.`}
                >
                  · recortado de {view.meta?.nodes_total}
                </span>
              )}
              <button
                onClick={() => setCollapse((v) => !v)}
                title="Plegar los objetos (binarios, URLs, archivos) en grupos expandibles"
                className={`border px-1.5 py-0.5 transition-colors ${
                  collapse
                    ? "border-accent text-accent"
                    : "border-border-soft text-muted-2 hover:text-txt"
                }`}
              >
                ⊟ agrupar
              </button>
              {/* Repliega todos los grupos abiertos; cada chip cierra sólo el suyo. */}
              {expanded.size > 0 && (
                <button
                  onClick={() => setExpanded(new Set())}
                  title="Volver a plegar todos los grupos abiertos"
                  className="border border-border-soft px-1.5 py-0.5
                             text-muted-2 transition-colors hover:border-accent hover:text-accent"
                >
                  ▾ replegar {expanded.size}
                </button>
              )}
            </div>
          )}

          {/* Controles + − ⤢ */}
          {hasGraph && (
            <div className="absolute bottom-8 right-2.5 z-10 flex flex-col gap-1.5">
              {(
                [
                  ["+", withCy((cy) => cy.zoom(cy.zoom() * 1.3))],
                  ["−", withCy((cy) => cy.zoom(cy.zoom() / 1.3))],
                  ["⤢", withCy((cy) => cy.fit(undefined, 30))],
                  ["⛶", () => setFullscreen((v) => !v)],
                ] as const
              ).map(([label, fn]) => (
                <button
                  key={label}
                  onClick={fn}
                  className="grid h-[26px] w-[26px] place-items-center
                             border border-border bg-panel text-[12px]
                             transition-colors hover:bg-nav-active hover:text-on-accent"
                >
                  {label}
                </button>
              ))}
            </div>
          )}

          {hasGraph && (
            <div className="pointer-events-none absolute bottom-2 left-0 right-0 z-10 text-center
                            font-mono text-[10.5px] text-muted-2">
              {inInvestigation
                ? "sólo entidades relacionadas a ESTA alerta · sin exploración libre"
                : "arrastrar, zoom, doble click = expandir K-hop"}
            </div>
          )}

          {/* El canvas sigue montado mientras haya algo dibujado: desmontarlo
              destruye Cytoscape y se pierden la selección, el foco y el encuadre. */}
          {graph.loading && !hasGraph ? (
            <Loading />
          ) : graph.error && !hasGraph ? (
            nodeId && !inInvestigation ? (
              <AssetGone id={nodeId} onBack={() => setNodeId(null)} />
            ) : (
              <ErrorMsg error={graph.error} />
            )
          ) : hasGraph ? (
            <CytoscapeGraph
              data={view}
              onSelectNode={pickNode}
              onExpandNode={expandNode}
              onSelectEdge={pickEdge}
              onToggleMeta={toggleMeta}
              onReady={handleReady}
            />
          ) : inInvestigation ? (
            <Empty label="El incidente todavía no tiene grafo. ¿Corrió la ingesta?" />
          ) : (
            <SearchResults
              results={results.data}
              loading={results.loading || suggested.loading}
              onPick={pickNode}
              searched={!!searchTerm}
              suggestions={suggested.data?.items ?? []}
              onPickIncident={openIncident}
            />
          )}
        </div>

        {/* Panel derecho */}
        <aside className="flex w-full shrink-0 flex-col gap-3 overflow-y-auto
                          border border-border p-3 xl:w-[280px]">
          {/* Muestra lo último que se tocó en el canvas (conexión o nodo) y, si no
              se tocó nada, el incidente en foco. */}
          {edge ? (
            edgeCtx.loading ? (
              <Loading />
            ) : edgeCtx.data ? (
              <EdgePanel
                ctx={edgeCtx.data}
                estadoEnLienzo={edgeEstado}
                onSaved={edgeCtx.reload}
                onClose={() => setEdge(null)}
                onSelectNode={pickNode}
              />
            ) : (
              <Empty label="Sin datos de esta conexión." />
            )
          ) : nodeId ? (
            context.loading ? (
              <Loading />
            ) : context.data ? (
              <AssetPanel
                ctx={context.data}
                users={users.data?.items ?? []}
                // Ficha y lienzo se recargan juntos: el grafo no tiene polling, y la
                // clase o la retención cambian cómo se dibuja el nodo.
                onSaved={() => {
                  context.reload();
                  graph.reload();
                }}
                onOpenInvestigation={(ids) => {
                  investigation.setQueue(ids);
                  setTab("investigation");
                }}
                onExpand={() => setK((p) => Math.min(p + 1, 4))}
                canExpand={k < 4}
              />
            ) : (
              <Empty label="Sin contexto para este activo." />
            )
          ) : inInvestigation ? (
            detail.loading ? (
              <Loading />
            ) : detail.data ? (
              <IncidentPanel
                d={detail.data}
                onAnalysis={() => navigate("/analysis")}
                onChanged={detail.reload}
              />
            ) : null
          ) : (
            <p className="text-[12.5px] leading-relaxed text-muted">
              Buscá un activo (IP, host, usuario) para ver su subgrafo K-hop, o marcá
              incidentes en la bandeja para investigarlos en la pestaña
              «Investigación».
            </p>
          )}
        </aside>
      </div>
    </div>
  );
}

function IncidentPanel({
  d,
  onAnalysis,
  onChanged,
}: {
  d: AlertDetail;
  onAnalysis: () => void;
  /** Recarga el detalle tras escalar o agrupar. */
  onChanged: () => void;
}) {
  const { can } = useAuth();
  // «Vincular» agrupa la alerta correlacionada en este incidente.
  const [vincular, setVincular] = useState<number | null>(null);
  return (
    <>
      <div className="flex flex-col gap-1">
        <span className="font-mono text-[14px] font-bold">{incidentCode(d.id)}</span>
        <span className="text-[13px] text-txt-strong">{d.title ?? "Incidente"}</span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        <SeverityPill severity={d.severity} />
        <StatusPill status={d.status} />
      </div>

      <p className="border border-dashed border-border-soft p-2
                    text-[12.5px] leading-relaxed text-txt-strong">
        {d.description ?? "Sin descripción."}
        {d.explanation && ` Confianza del modelo ${d.confidence} %.`}
        {d.correlated.length > 0 &&
          ` Correlacionado con ${d.correlated.map((c) => incidentCode(c.id)).join(", ")}.`}
        {d.mitre.length > 0 && ` MITRE ${d.mitre.map((m) => m.id).join(", ")}.`}
      </p>

      <div className="grid grid-cols-2 gap-2 font-mono text-[11px] text-txt-strong">
        <Field k="CONEXIONES" v={String(d.target_edges.length)} />
        <Field k="ANALISTA" v={d.analyst ?? "sin asignar"} />
        <Field k="ENTORNO" v={d.environment ?? "—"} />
        <Field k="DETECTADO" v={timeAgo(d.created_at)} />
      </div>

      <div className="flex flex-col gap-1.5 border-t border-dashed border-border-soft pt-2.5">
        <span className="font-mono text-[10px] tracking-mono text-muted">ACCIONES RÁPIDAS</span>
        <button onClick={onAnalysis} className="btn-ghost h-auto py-1.5 text-left">
          Abrir análisis IA completo
        </button>
        <EscalateButton
          alert={d}
          onEscalated={onChanged}
          className="btn-ghost h-auto w-full py-1.5 text-left"
        />
        {can("alerts:write") &&
          !d.merged_into_id &&
          d.correlated.slice(0, 1).map((c) => (
            <button
              key={c.id}
              onClick={() => setVincular(c.id)}
              title={`Fusionar ${incidentCode(c.id)} en un solo incidente con este`}
              className="btn-ghost h-auto py-1.5 text-left"
            >
              Vincular a {incidentCode(c.id)}
            </button>
          ))}
      </div>

      {vincular !== null && (
        <MergeModal
          ids={[d.id, vincular]}
          preferred={d.id}
          onClose={() => setVincular(null)}
          onMerged={() => {
            setVincular(null);
            onChanged();
          }}
        />
      )}
    </>
  );
}

function Field({ k, v }: { k: string; v: string }) {
  return (
    <div>
      <div className="text-[9.5px] tracking-mono text-muted-2">{k}</div>
      <div className="truncate" title={v}>
        {v}
      </div>
    </div>
  );
}

/**
 * Aviso de que el activo ya no está en el grafo. La poda lo borra por inactividad
 * (ADR-8), así que no es un error de la API.
 */
function AssetGone({ id, onBack }: { id: string; onBack: () => void }) {
  return (
    <div className="flex h-full flex-col items-center justify-center gap-3 px-6 text-center">
      <div className="font-mono text-[13px] text-txt-strong">{id}</div>
      <p className="max-w-md text-[12.5px] leading-relaxed text-muted">
        Este activo ya no está en el grafo: la poda borra los que pasan sin actividad
        los días que fija el SOC, salvo los conservados y los que tienen conexiones
        validadas. Si participó de un incidente, abrilo desde la bandeja — el subgrafo
        del incidente conserva sus conexiones.
      </p>
      <button onClick={onBack} className="btn-ghost h-auto py-1.5">
        Volver a la búsqueda
      </button>
    </div>
  );
}

function SearchResults({
  results,
  loading,
  onPick,
  searched,
  suggestions,
  onPickIncident,
}: {
  results: GraphSearchResult | null;
  loading: boolean;
  onPick: (id: string) => void;
  /** Ya se ejecutó una búsqueda (distingue «sin resultados» del estado inicial). */
  searched: boolean;
  suggestions: AlertListItem[];
  onPickIncident: (id: number) => void;
}) {
  if (loading) return <Loading />;
  const items = results?.items ?? [];

  // Estado inicial: los incidentes recientes.
  if (!searched && !items.length) {
    if (!suggestions.length) {
      return <Empty label="Escribí un término y presioná Enter para buscar activos." />;
    }
    return (
      <div className="max-h-full overflow-y-auto p-3">
        <div className="mb-2 font-mono text-[10px] tracking-mono text-muted-2">
          INCIDENTES RECIENTES — ABRIR SU GRAFO
        </div>
        <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
          {suggestions.map((a) => (
            <button
              key={a.id}
              onClick={() => onPickIncident(a.id)}
              className="border border-border-soft bg-panel-alt p-2.5 text-left
                         transition-colors hover:border-accent"
            >
              <div className="flex items-center gap-2">
                <span className="font-mono text-[12.5px] text-accent">
                  {incidentCode(a.id)}
                </span>
                <SeverityPill severity={a.severity} />
              </div>
              <div className="truncate text-[11.5px] text-muted">
                {a.title ?? a.ip ?? "incidente"}
              </div>
            </button>
          ))}
        </div>
        <p className="mt-3 text-[11.5px] text-muted-3">
          O buscá un activo por IP, host o usuario en la barra de arriba.
        </p>
      </div>
    );
  }

  if (!items.length) {
    return <Empty label="Ningún activo coincide con la búsqueda." />;
  }
  return (
    <div className="grid max-h-full grid-cols-2 gap-2 overflow-y-auto p-3 pt-24 md:grid-cols-3">
      {items.map((n) => (
        <button
          key={n.id}
          onClick={() => onPick(n.id)}
          className="border border-border-soft bg-panel-alt p-2.5 text-left
                     transition-colors hover:border-accent"
        >
          <div className="truncate font-mono text-[12.5px] text-accent">{n.id}</div>
          <div className="truncate text-[11px] text-muted">
            {n.name ?? n.labels?.join(", ")}
          </div>
        </button>
      ))}
    </div>
  );
}
