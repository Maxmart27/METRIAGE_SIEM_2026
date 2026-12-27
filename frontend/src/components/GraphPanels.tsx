import { useEffect, useState } from "react";
import { api } from "@/api/client";
import { useAuth } from "@/auth/AuthContext";
import type {
  AnalystUser,
  AssetPatch,
  AssetSourceFields,
  AssetSources,
  ClaseActivo,
  EdgeContext,
  NodeContext,
} from "@/api/types";
import { autoCloseMeta } from "@/lib/autoClose";
import { incidentCode, timeAgo, utcTime } from "@/lib/format";
import { CLASES_ACTIVO, etiquetaDeClase } from "@/lib/graphView";
import { SeverityPill } from "./SeverityPill";
import { StatusPill } from "./StatusPill";

// Fichas del grafo: el historial de un nodo o de una conexión y los datos que el
// analista puede completar. Se guardan en PostgreSQL (`asset_metadata`,
// `edge_metadata`) y no en Neo4j, para que sobrevivan a la poda. Desde acá también
// se conserva un activo, lo que lo excluye de la poda.

const VERDICT_LABEL: Record<string, string> = {
  true_positive: "amenaza confirmada",
  false_positive: "falso positivo",
  inconclusive: "no concluyente",
};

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

/** Valor de ficha: si está vacío, lo dice. */
function Editable({ k, v }: { k: string; v: string | null }) {
  return (
    <div>
      <div className="text-[9.5px] tracking-mono text-muted-2">{k}</div>
      <div className={v ? "truncate" : "text-muted-3"} title={v ?? ""}>
        {v || "sin dato"}
      </div>
    </div>
  );
}

function Label({ children }: { children: React.ReactNode }) {
  return (
    <span className="font-mono text-[10px] tracking-mono text-muted">{children}</span>
  );
}

const inputCls =
  "w-full border border-border-soft bg-panel-alt px-2 py-1 " +
  "text-[12px] text-txt outline-none focus:border-accent";

// Ficha del activo (nodo)
export function AssetPanel({
  ctx,
  users,
  onSaved,
  onOpenInvestigation,
  onExpand,
  canExpand,
}: {
  ctx: NodeContext;
  users: AnalystUser[];
  onSaved: () => void;
  onOpenInvestigation: (ids: number[]) => void;
  onExpand: () => void;
  canExpand: boolean;
}) {
  const { can } = useAuth();
  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState<AssetPatch>({});
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Cambiar de activo descarta la edición en curso.
  useEffect(() => {
    setEditing(false);
    setError(null);
  }, [ctx.id]);

  const startEdit = () => {
    // `name`, `role` y `owner` traen primero el valor del directorio; el formulario
    // edita los del analista, que se guardan aparte.
    const propios = ctx.fuentes?.analista;
    setForm({
      display_name: (propios ? propios.display_name : ctx.name) ?? "",
      role: (propios ? propios.role : ctx.role) ?? "",
      criticality: ctx.criticality ?? "",
      owner: (propios ? propios.owner : ctx.owner) ?? "",
      assigned_to: ctx.assigned_to,
      notes: ctx.notes ?? "",
      // La elegida, nunca la sugerida: guardar otro dato la confirmaría sin querer.
      ...(ctx.admite_clase ? { clase: ctx.clase ?? null } : {}),
    });
    setError(null);
    setEditing(true);
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await api.put(`/graph/node/${encodeURIComponent(ctx.id)}`, form);
      setEditing(false);
      onSaved();
    } catch (e) {
      setError((e as Error)?.message ?? "no se pudo guardar");
    } finally {
      setSaving(false);
    }
  };

  const abiertos = ctx.incidents.filter((i) => !i.suppressed).map((i) => i.id);

  return (
    <>
      <div className="flex items-center justify-between gap-2">
        <Label>NODO SELECCIONADO</Label>
        {!editing && (
          <button onClick={startEdit} className="btn-ghost h-auto px-2 py-0.5 text-[11px]">
            Editar ficha
          </button>
        )}
      </div>

      <div className="flex flex-col gap-0.5">
        <span className="font-mono text-[14px] font-bold">{ctx.name ?? ctx.id}</span>
        <span className="font-mono text-[11px] text-muted-2">
          {ctx.id}
          {ctx.role ? ` · ${ctx.role}` : ""}
        </span>
        {/* La clase con la que se dibuja el nodo: la elegida o, si no hay, la
            sugerida. Sale de la misma función que anota el subgrafo. */}
        {ctx.admite_clase && (
          <span className="font-mono text-[11px] text-muted-2">
            clase:{" "}
            {ctx.clase
              ? etiquetaDeClase(ctx.clase)
              : ctx.clase_sugerida
                ? `sin elegir · sugerida: ${etiquetaDeClase(ctx.clase_sugerida)}`
                : "sin elegir"}
          </span>
        )}
        {!ctx.in_graph && (
          <span className="text-[10.5px] text-muted-3">
            fuera del grafo vivo (podado por inactividad)
          </span>
        )}
      </div>

      <RetentionBlock ctx={ctx} onSaved={onSaved} />

      {editing ? (
        // Formulario de la ficha
        <div className="flex flex-col gap-2 border border-border-soft p-2">
          <div className="flex flex-col gap-0.5">
            <Label>NOMBRE</Label>
            <input
              className={inputCls}
              value={form.display_name ?? ""}
              placeholder="p. ej. SRV-FILE-01"
              onChange={(e) => setForm({ ...form, display_name: e.target.value })}
            />
          </div>
          <div className="flex flex-col gap-0.5">
            <Label>ROL</Label>
            <input
              className={inputCls}
              value={form.role ?? ""}
              placeholder="p. ej. File Server"
              onChange={(e) => setForm({ ...form, role: e.target.value })}
            />
          </div>
          {ctx.admite_clase && (
            // Lista cerrada: define el dibujo del nodo. Sin clase elegida, la
            // sugerida va marcada pero no preseleccionada; con una elegida no se
            // avisa aunque el rol sugiera otra.
            <div className="flex flex-col gap-0.5">
              <Label>CLASE</Label>
              <select
                className={inputCls}
                value={form.clase ?? ""}
                onChange={(e) =>
                  setForm({ ...form, clase: (e.target.value || null) as ClaseActivo | null })
                }
              >
                <option value="" className="bg-panel">
                  sin elegir
                </option>
                {CLASES_ACTIVO.map(({ clase, etiqueta }) => (
                  <option key={clase} value={clase} className="bg-panel">
                    {etiqueta}
                    {!ctx.clase && clase === ctx.clase_sugerida ? " · sugerida" : ""}
                  </option>
                ))}
              </select>
            </div>
          )}
          <div className="flex flex-col gap-0.5">
            <Label>CRITICIDAD</Label>
            <select
              className={inputCls}
              value={form.criticality ?? ""}
              onChange={(e) => setForm({ ...form, criticality: e.target.value })}
            >
              <option value="" className="bg-panel">
                sin definir
              </option>
              {["alta", "media", "baja"].map((c) => (
                <option key={c} value={c} className="bg-panel">
                  {c}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-0.5">
            <Label>DUEÑO DEL ACTIVO</Label>
            <input
              className={inputCls}
              value={form.owner ?? ""}
              placeholder="área o persona responsable"
              onChange={(e) => setForm({ ...form, owner: e.target.value })}
            />
          </div>
          {can("privacy:admin") && (
            // Un activo de infraestructura no identifica a una persona: se ve en
            // claro aunque el rol no vea hosts de usuario.
            <label className="flex items-start gap-2 text-[11.5px] text-muted">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={form.infraestructura ?? Boolean(ctx.infraestructura)}
                onChange={(e) => setForm({ ...form, infraestructura: e.target.checked })}
              />
              <span>
                Infraestructura: no identifica a una persona (servidor, DC). Se muestra en
                claro a todos los roles.
              </span>
            </label>
          )}
          <div className="flex flex-col gap-0.5">
            <Label>ASIGNADO A (SOC)</Label>
            <select
              className={inputCls}
              value={form.assigned_to ?? ""}
              onChange={(e) =>
                setForm({
                  ...form,
                  assigned_to: e.target.value ? Number(e.target.value) : null,
                })
              }
            >
              <option value="" className="bg-panel">
                sin asignar
              </option>
              {users.map((u) => (
                <option key={u.id} value={u.id} className="bg-panel">
                  {u.full_name ?? u.username}
                </option>
              ))}
            </select>
          </div>
          <div className="flex flex-col gap-0.5">
            <Label>NOTAS</Label>
            <textarea
              className={`${inputCls} min-h-[54px] resize-y`}
              value={form.notes ?? ""}
              placeholder="contexto útil para el próximo analista"
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </div>

          {error && <div className="text-[11.5px] text-high">{error}</div>}

          <div className="flex gap-1.5">
            <button onClick={save} disabled={saving} className="btn h-auto flex-1 py-1.5">
              {saving ? "Guardando…" : "Guardar"}
            </button>
            <button
              onClick={() => setEditing(false)}
              disabled={saving}
              className="btn-ghost h-auto py-1.5"
            >
              Cancelar
            </button>
          </div>
        </div>
      ) : (
        // Vista de la ficha
        <>
          <div className="grid grid-cols-2 gap-2 font-mono text-[11px] text-txt-strong">
            <Editable k="DUEÑO" v={ctx.owner} />
            <Editable k="ASIGNADO A" v={ctx.assigned_to_name} />
            <Editable k="CRITICIDAD" v={ctx.criticality} />
            <Field
              k="EVENTOS 24H"
              v={ctx.events_24h === null ? "—" : ctx.events_24h.toLocaleString("es-AR")}
            />
            <Field k="PRIMER EVENTO" v={utcTime(ctx.first_event)} />
            <Field k="ÚLTIMO" v={utcTime(ctx.last_event)} />
            <Field k="BACKBONE" v={`${ctx.degree.backbone} aristas`} />
            <Field k="ACTIVIDAD" v={`${ctx.degree.activity} aristas`} />
          </div>

          {ctx.fuentes && <AssetSourcesBlock fuentes={ctx.fuentes} />}

          {ctx.notes && (
            <p className="border border-dashed border-border-soft p-2
                          text-[12px] leading-relaxed text-txt-strong">
              {ctx.notes}
            </p>
          )}
          {ctx.updated_by && (
            <span className="font-mono text-[9.5px] text-muted-3">
              ficha editada por {ctx.updated_by} · {timeAgo(ctx.updated_at)}
            </span>
          )}
        </>
      )}

      {/* Historial de incidentes y cómo se resolvieron */}
      <div className="flex flex-col gap-1.5 border-t border-dashed border-border-soft pt-2.5">
        <Label>HISTORIAL DE INCIDENTES ({ctx.incidents.length})</Label>
        {ctx.incidents.length === 0 ? (
          <span className="text-[12px] text-muted-3">
            este activo nunca generó una alerta
          </span>
        ) : (
          ctx.incidents.slice(0, 6).map((i) => (
            <div
              key={i.id}
              className="flex flex-col gap-1 border border-border-soft px-2 py-1.5"
            >
              <div className="flex items-center gap-1.5">
                <span className="font-mono text-[11px]">{incidentCode(i.id)}</span>
                <SeverityPill severity={i.severity} />
                <StatusPill status={i.status} />
                {i.suppressed && (
                  <span
                    className="font-mono text-[9px] text-low"
                    title="feedback_fp_sin_novedad"
                  >
                    cerrada por regla
                  </span>
                )}
              </div>
              <span className="truncate text-[12px] text-muted" title={i.title ?? ""}>
                {i.title}
              </span>
              <span className="font-mono text-[9.5px] text-muted-3">
                {timeAgo(i.created_at)}
                {i.assignee ? ` · ${i.assignee}` : " · sin asignar"}
              </span>

              {i.resolution ? (
                <div className="bg-panel-alt px-1.5 py-1 text-[11px]">
                  <span className="text-txt-strong">
                    {VERDICT_LABEL[i.resolution.verdict] ?? i.resolution.verdict}
                  </span>
                  {/* Resuelta por una regla determinista: se dice cuál */}
                  {i.resolution.auto && !i.resolution.reviewed && (
                    <span className="text-muted-2" title={i.auto_close_rule ?? undefined}>
                      {" · "}
                      {autoCloseMeta(i.auto_close_rule)?.short ?? "escrita por regla"}
                      {autoCloseMeta(i.auto_close_rule)?.closes ? "" : ", sin revisar"}
                    </span>
                  )}
                  {i.resolution.by && (
                    <span className="text-muted-2"> · {i.resolution.by}</span>
                  )}
                  {i.resolution.notes && (
                    <div className="mt-0.5 text-muted">{i.resolution.notes}</div>
                  )}
                </div>
              ) : (
                <span className="text-[11px] text-muted-3">sin resolución todavía</span>
              )}
            </div>
          ))
        )}
      </div>

      <div className="mt-auto flex flex-col gap-1.5 pt-2">
        <button
          onClick={() => onOpenInvestigation(abiertos)}
          disabled={abiertos.length === 0}
          className="btn h-auto py-1.5"
        >
          Abrir en modo investigación
        </button>
        <button onClick={onExpand} disabled={!canExpand} className="btn-ghost h-auto py-1.5">
          Expandir vecinos (K+1)
        </button>
      </div>
    </>
  );
}

// Retención del activo: conservarlo o dejarlo sujeto a la poda
function RetentionBlock({ ctx, onSaved }: { ctx: NodeContext; onSaved: () => void }) {
  const [abierto, setAbierto] = useState(false);
  const [razon, setRazon] = useState("");
  const [guardando, setGuardando] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setAbierto(false);
    setRazon("");
    setError(null);
  }, [ctx.id]);

  const enviar = async (retained: boolean) => {
    if (retained && !razon.trim()) {
      setError("hace falta una razón: sin razón el activo no se conserva");
      return;
    }
    setGuardando(true);
    setError(null);
    try {
      await api.put(`/graph/node/${encodeURIComponent(ctx.id)}`, {
        retained,
        retention_reason: retained ? razon.trim() : null,
      });
      setAbierto(false);
      setRazon("");
      onSaved();
    } catch (e) {
      setError((e as Error)?.message ?? "no se pudo guardar");
    } finally {
      setGuardando(false);
    }
  };

  // Cuánto le queda antes de la poda. La API ya resuelve `inactivity_days` (ventana
  // corta si tiene conexiones maliciosas).
  const restante = (() => {
    if (ctx.inactivity_days === null || !ctx.last_seen) return null;
    const dias = (Date.now() - new Date(ctx.last_seen).getTime()) / 86_400_000;
    return Math.max(0, Math.ceil(ctx.inactivity_days - dias));
  })();
  const ventanaCorta = ctx.degree.confirmed > 0;

  if (ctx.retained) {
    return (
      <div className="flex flex-col gap-1 border border-low/60 bg-low/5 p-2">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[10px] tracking-mono text-low">
            ✓ CONSERVADO — NO SE PODA
          </span>
          <button
            onClick={() => enviar(false)}
            disabled={guardando}
            className="btn-ghost h-auto px-2 py-0.5 text-[11px]"
          >
            Dejar de conservar
          </button>
        </div>
        {ctx.retention_reason && (
          <span className="text-[12px] leading-snug text-txt-strong">
            {ctx.retention_reason}
          </span>
        )}
        <span className="font-mono text-[9.5px] text-muted-3">
          {ctx.retained_by ? `por ${ctx.retained_by}` : "sin firma"}
          {ctx.retained_at ? ` · ${timeAgo(ctx.retained_at)}` : ""}
        </span>
        {error && <div className="text-[11.5px] text-high">{error}</div>}
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-1.5 border border-dashed border-border-soft p-2">
      <div className="flex items-center justify-between gap-2">
        <span className="font-mono text-[10px] tracking-mono text-muted">NO CONSERVADO</span>
        {!abierto && (
          <button
            onClick={() => setAbierto(true)}
            className="btn-ghost h-auto px-2 py-0.5 text-[11px]"
          >
            Conservar activo
          </button>
        )}
      </div>

      <span className="text-[11.5px] leading-snug text-muted">
        {ctx.inactivity_days === null
          ? "se poda tras la ventana de inactividad que fije el SOC"
          : restante === null
            ? `se poda tras ${ctx.inactivity_days} días sin actividad`
            : `se poda en ~${restante} día(s) si no vuelve a haber actividad ` +
              `(ventana de ${ctx.inactivity_days})`}
        {ventanaCorta && (
          <span className="text-high">
            {" "}
            · ventana corta: tiene conexiones confirmadas maliciosas
          </span>
        )}
      </span>

      {abierto && (
        <>
          <input
            className={inputCls}
            value={razon}
            autoFocus
            placeholder="por qué forma parte de la empresa (obligatorio)"
            onChange={(e) => setRazon(e.target.value)}
          />
          {error && <div className="text-[11.5px] text-high">{error}</div>}
          <div className="flex gap-1.5">
            <button
              onClick={() => enviar(true)}
              disabled={guardando}
              className="btn h-auto flex-1 py-1.5"
            >
              {guardando ? "Guardando…" : "Conservar"}
            </button>
            <button
              onClick={() => setAbierto(false)}
              disabled={guardando}
              className="btn-ghost h-auto py-1.5"
            >
              Cancelar
            </button>
          </div>
        </>
      )}
    </div>
  );
}

/** Origen por campo de la ficha: si el directorio y el analista difieren, muestra los dos. */
function AssetSourcesBlock({ fuentes }: { fuentes: AssetSources }) {
  const campos: Array<[keyof AssetSourceFields, string]> = [
    ["display_name", "NOMBRE"],
    ["role", "ROL"],
    ["owner", "DUEÑO"],
  ];
  const filas = campos.filter(([k]) => fuentes.directorio[k] || fuentes.analista[k]);
  if (!filas.length) return null;
  return (
    <div className="flex flex-col gap-1 border border-dashed border-border-soft p-2">
      <span className="font-mono text-[9.5px] tracking-mono text-muted-3">
        ORIGEN DE LA FICHA · directorio sincronizado {timeAgo(fuentes.sincronizado)}
      </span>
      {filas.map(([k, rotulo]) => {
        const ad = fuentes.directorio[k];
        const analista = fuentes.analista[k];
        const difieren = Boolean(ad && analista && ad !== analista);
        return (
          <div key={k} className="grid grid-cols-[64px_1fr] gap-2 font-mono text-[10.5px]">
            <span className="text-muted-2">{rotulo}</span>
            <span className="min-w-0 truncate text-txt-strong">
              {ad && <span title="valor del directorio (LDAP/AD)">AD: {ad}</span>}
              {difieren && <span className="text-muted-2"> · </span>}
              {analista && (!ad || difieren) && (
                <span title="valor cargado por un analista" className={difieren ? "text-medium" : ""}>
                  analista: {analista}
                </span>
              )}
            </span>
          </div>
        );
      })}
    </div>
  );
}

export function EdgePanel({
  ctx,
  estadoEnLienzo,
  onSaved,
  onClose,
  onSelectNode,
}: {
  ctx: EdgeContext;
  /** Cómo la dibuja el canvas (`etiquetaEstado`). `GET /graph/edge` no sabe desde
   *  qué alerta se la mira, así que no puede decir si es su motivo. */
  estadoEnLienzo?: string;
  onSaved: () => void;
  onClose: () => void;
  onSelectNode: (id: string) => void;
}) {
  const [editing, setEditing] = useState(false);
  const [form, setForm] = useState<{ label: string; notes: string }>({
    label: "",
    notes: "",
  });
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setEditing(false);
    setError(null);
  }, [ctx.src, ctx.dst]);

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await api.put(
        `/graph/edge?src=${encodeURIComponent(ctx.src)}&dst=${encodeURIComponent(ctx.dst)}`,
        form,
      );
      setEditing(false);
      onSaved();
    } catch (e) {
      setError((e as Error)?.message ?? "no se pudo guardar");
    } finally {
      setSaving(false);
    }
  };

  // Sin estado del canvas (actividad que no toca al sujeto), usa lo que dice Neo4j.
  const estado =
    estadoEnLienzo ??
    (ctx.confirmed_malicious
      ? "confirmada maliciosa"
      : ctx.graduated
        ? "graduada por analista"
        : ctx.validated
          ? "backbone validado"
          : "actividad no validada");

  return (
    <>
      <div className="flex items-center justify-between gap-2">
        <Label>CONEXIÓN SELECCIONADA</Label>
        <button onClick={onClose} className="btn-ghost h-auto px-2 py-0.5 text-[11px]">
          Cerrar
        </button>
      </div>

      <div className="flex flex-col gap-1">
        {[ctx.src, ctx.dst].map((n, i) => (
          <button
            key={n}
            onClick={() => onSelectNode(n)}
            className="truncate text-left font-mono text-[12.5px] text-accent hover:underline"
            title={`Ver ficha de ${n}`}
          >
            {i === 0 ? "◤ " : "◢ "}
            {n}
          </button>
        ))}
      </div>

      <div className="border border-dashed border-border-soft p-2
                      text-[12px] text-txt-strong">
        {estado}
        {!ctx.in_graph && (
          <span className="text-muted-2">
            {" "}
            · ya no está en el grafo vivo (evidencia de la alerta)
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2 font-mono text-[11px] text-txt-strong">
        <Field k="FLUJOS" v={ctx.flows === null ? "—" : ctx.flows.toLocaleString("es-AR")} />
        <Field
          k="BYTES"
          v={ctx.bytes === null ? "—" : ctx.bytes.toLocaleString("es-AR")}
        />
        <Field k="PROTOCOLO" v={ctx.proto || "—"} />
        <Field k="PUERTOS" v={ctx.ports.length ? ctx.ports.join(", ") : "—"} />
        <Field k="PRIMERO" v={utcTime(ctx.first_seen)} />
        <Field k="ÚLTIMO" v={utcTime(ctx.last_seen)} />
      </div>

      {editing ? (
        <div className="flex flex-col gap-2 border border-border-soft p-2">
          <div className="flex flex-col gap-0.5">
            <Label>ETIQUETA</Label>
            <input
              className={inputCls}
              value={form.label}
              placeholder="p. ej. backup nocturno"
              onChange={(e) => setForm({ ...form, label: e.target.value })}
            />
          </div>
          <div className="flex flex-col gap-0.5">
            <Label>NOTAS</Label>
            <textarea
              className={`${inputCls} min-h-[54px] resize-y`}
              value={form.notes}
              placeholder="qué se verificó sobre esta conexión"
              onChange={(e) => setForm({ ...form, notes: e.target.value })}
            />
          </div>
          {error && <div className="text-[11.5px] text-high">{error}</div>}
          <div className="flex gap-1.5">
            <button onClick={save} disabled={saving} className="btn h-auto flex-1 py-1.5">
              {saving ? "Guardando…" : "Guardar"}
            </button>
            <button
              onClick={() => setEditing(false)}
              disabled={saving}
              className="btn-ghost h-auto py-1.5"
            >
              Cancelar
            </button>
          </div>
        </div>
      ) : (
        <div className="flex flex-col gap-1.5">
          <Editable k="ETIQUETA" v={ctx.label} />
          {ctx.notes && (
            <p className="border border-dashed border-border-soft p-2
                          text-[12px] leading-relaxed text-txt-strong">
              {ctx.notes}
            </p>
          )}
          {ctx.updated_by && (
            <span className="font-mono text-[9.5px] text-muted-3">
              anotada por {ctx.updated_by} · {timeAgo(ctx.updated_at)}
            </span>
          )}
          <button
            onClick={() => {
              setForm({ label: ctx.label ?? "", notes: ctx.notes ?? "" });
              setEditing(true);
            }}
            className="btn-ghost h-auto py-1.5"
          >
            {ctx.label || ctx.notes ? "Editar anotación" : "Anotar conexión"}
          </button>
        </div>
      )}

      <div className="flex flex-col gap-1.5 border-t border-dashed border-border-soft pt-2.5">
        <Label>ALERTAS QUE LA CITAN ({ctx.incidents.length})</Label>
        {ctx.incidents.length === 0 ? (
          <span className="text-[12px] text-muted-3">ninguna</span>
        ) : (
          ctx.incidents.map((i) => (
            <div
              key={i.id}
              className="flex items-center gap-1.5 border border-border-soft px-2 py-1.5"
            >
              <span className="font-mono text-[11px]">{incidentCode(i.id)}</span>
              <SeverityPill severity={i.severity} />
              <span className="min-w-0 flex-1 truncate text-[12px] text-muted">
                {i.title}
              </span>
            </div>
          ))
        )}
      </div>
    </>
  );
}
