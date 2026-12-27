// Configuración → Terceros (ADR-27): los terceros y su acuerdo de tratamiento de datos,
// los alcances y la revisión de accesos. Con un tercero inactivo o fuera de la vigencia
// de su acuerdo no entra ninguna de sus cuentas: lo decide la API en cada petición.

import { useState } from "react";
import { api, ApiError } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { AccessScope, ExternalParty, ItemsResponse, Severity } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { timeAgo, SEVERITY_ORDER } from "@/lib/format";
import { soloFecha } from "./AccessAdmin";
import { Field } from "./UserModals";
import { Modal } from "./Modal";
import { Empty, ErrorMsg, Loading } from "./States";

function errorDe(e: unknown): string {
  return e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e);
}

function Aviso({ children }: { children: string }) {
  return (
    <div
      role="alert"
      className="border border-dashed border-high/70 px-2.5 py-1.5 font-mono text-[10.5px] text-high"
    >
      {children}
    </div>
  );
}

/** «a, b, c» → `["a", "b", "c"]`, sin vacíos. */
function lista(texto: string): string[] {
  return texto
    .split(/[,\n]/)
    .map((x) => x.trim())
    .filter(Boolean);
}

export function PartiesSection() {
  const { can } = useAuth();
  // Sin el permiso no se pide nada: cada 403 queda en la auditoría como un intento.
  const puede = can("parties:admin");
  const parties = useApi(() => api.get<ItemsResponse<ExternalParty>>("/parties"), [], {
    enabled: puede,
  });
  const scopes = useApi(() => api.get<ItemsResponse<AccessScope>>("/scopes"), [], {
    enabled: puede,
  });
  const [editParty, setEditParty] = useState<ExternalParty | "nuevo" | null>(null);
  const [editScope, setEditScope] = useState<AccessScope | "nuevo" | null>(null);
  const [report, setReport] = useState<ExternalParty | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!puede) {
    return (
      <p className="text-[13px] text-muted">
        Administrar terceros pide el permiso <span className="font-mono">parties:admin</span>.
      </p>
    );
  }

  async function borrarAlcance(s: AccessScope) {
    setError(null);
    try {
      await api.del(`/scopes/${s.id}`);
      setMsg(`Alcance «${s.name}» borrado.`);
      scopes.reload();
    } catch (e) {
      setError(errorDe(e));
    }
  }

  const GRID_P = "grid grid-cols-[1fr_130px_150px_70px_150px] gap-2.5 px-3 items-center";
  const GRID_S = "grid grid-cols-[1fr_1.4fr_90px_60px_110px] gap-2.5 px-3 items-center";

  return (
    <>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-[15px]">Terceros</h2>
        <button className="btn" onClick={() => setEditParty("nuevo")}>
          + Alta de tercero
        </button>
      </div>
      <p className="mb-3 text-[12px] leading-snug text-muted">
        Personal de un MSSP o consultora que opera dentro de la red bajo un DPA (ADR-27): ve
        sólo su alcance, con seudónimos, sin exportar ni revelar; sus veredictos quedan
        propuestos hasta que los aprueba personal interno; entra con MFA y su acceso vence
        con el DPA.
      </p>

      {msg && (
        <div className="mb-3 border border-dashed border-low/60 px-3 py-1.5 font-mono text-[11px] text-low">
          {msg}
        </div>
      )}
      {error && <div className="mb-3"><Aviso>{error}</Aviso></div>}

      {parties.loading ? (
        <Loading />
      ) : parties.error ? (
        <ErrorMsg error={parties.error} />
      ) : (parties.data?.items ?? []).length === 0 ? (
        <Empty label="Todavía no hay terceros dados de alta." />
      ) : (
        <div className="overflow-hidden border border-border">
          <div className={`${GRID_P} border-b border-border bg-table-head py-2 font-mono text-[9.5px] tracking-mono text-muted`}>
            <div>TERCERO</div>
            <div>DPA</div>
            <div>VIGENCIA</div>
            <div>CUENTAS</div>
            <div className="text-right">ACCIONES</div>
          </div>
          {(parties.data?.items ?? []).map((p) => (
            <div key={p.id} className={`${GRID_P} border-b border-border-dim py-2.5 text-[13px]`}>
              <div className="min-w-0 truncate">
                {p.name}
                {p.country && (
                  <span className="ml-1.5 font-mono text-[10.5px] text-muted-2">{p.country}</span>
                )}
              </div>
              <div className="truncate font-mono text-[11px] text-muted">{p.dpa_ref}</div>
              <div className="font-mono text-[11px]">
                <span className={p.vigente ? "text-low" : "text-high"}>
                  {p.vigente ? "vigente" : p.active ? "fuera de vigencia" : "inactivo"}
                </span>
                <div className="text-[10px] text-muted-2">
                  {p.dpa_valid_from} → {p.dpa_valid_to}
                </div>
              </div>
              <div className="font-mono text-[12px]">{p.users}</div>
              <div className="flex justify-end gap-2.5 text-[12px]">
                <button className="text-accent hover:text-txt" onClick={() => setEditParty(p)}>
                  Editar
                </button>
                <button className="text-accent hover:text-txt" onClick={() => setReport(p)}>
                  Accesos
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      <div className="mb-3 mt-6 flex items-center justify-between gap-3">
        <h2 className="text-[15px]">Alcances</h2>
        <button className="btn" onClick={() => setEditScope("nuevo")}>
          + Crear alcance
        </button>
      </div>
      <p className="mb-3 text-[12px] leading-snug text-muted">
        Qué alertas ve una cuenta con alcance: las de esos entornos, con algún activo que
        empiece con esos prefijos y desde esa severidad. Una dimensión vacía no restringe.
        Se asignan a cada cuenta en Usuarios y roles → Editar.
      </p>
      {scopes.loading ? (
        <Loading />
      ) : scopes.error ? (
        <ErrorMsg error={scopes.error} />
      ) : (scopes.data?.items ?? []).length === 0 ? (
        <Empty label="Todavía no hay alcances." />
      ) : (
        <div className="overflow-hidden border border-border">
          <div className={`${GRID_S} border-b border-border bg-table-head py-2 font-mono text-[9.5px] tracking-mono text-muted`}>
            <div>ALCANCE</div>
            <div>ENTORNOS · PREFIJOS</div>
            <div>SEVERIDAD</div>
            <div>CUENTAS</div>
            <div className="text-right">ACCIONES</div>
          </div>
          {(scopes.data?.items ?? []).map((s) => (
            <div key={s.id} className={`${GRID_S} border-b border-border-dim py-2.5 text-[13px]`}>
              <div className="min-w-0 truncate" title={s.description ?? undefined}>
                {s.name}
              </div>
              <div className="min-w-0 truncate font-mono text-[11px] text-muted">
                {[...s.environments, ...s.asset_prefixes.map((x) => `${x}…`)].join(" · ") || "—"}
              </div>
              <div className="font-mono text-[11px]">{s.min_severity ? `≥ ${s.min_severity}` : "—"}</div>
              <div className="font-mono text-[12px]">{s.users}</div>
              <div className="flex justify-end gap-2.5 text-[12px]">
                <button className="text-accent hover:text-txt" onClick={() => setEditScope(s)}>
                  Editar
                </button>
                <button
                  className="text-accent hover:text-txt disabled:cursor-not-allowed disabled:text-muted disabled:opacity-40"
                  disabled={s.users > 0}
                  title={s.users > 0 ? "Está asignado: cambiáselo a esas cuentas antes de borrarlo" : "Borrar"}
                  onClick={() => borrarAlcance(s)}
                >
                  Borrar
                </button>
              </div>
            </div>
          ))}
        </div>
      )}

      {editParty && (
        <PartyModal
          party={editParty === "nuevo" ? null : editParty}
          onClose={() => setEditParty(null)}
          onSaved={(m) => {
            setMsg(m);
            parties.reload();
          }}
        />
      )}
      {editScope && (
        <ScopeModal
          scope={editScope === "nuevo" ? null : editScope}
          onClose={() => setEditScope(null)}
          onSaved={(m) => {
            setMsg(m);
            scopes.reload();
          }}
        />
      )}
      {report && <AccessReportModal party={report} onClose={() => setReport(null)} />}
    </>
  );
}

// Alta y edición de un tercero
function PartyModal({
  party,
  onClose,
  onSaved,
}: {
  party: ExternalParty | null;
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const [name, setName] = useState(party?.name ?? "");
  const [dpaRef, setDpaRef] = useState(party?.dpa_ref ?? "");
  const [desde, setDesde] = useState(party?.dpa_valid_from ?? "");
  const [hasta, setHasta] = useState(party?.dpa_valid_to ?? "");
  const [country, setCountry] = useState(party?.country ?? "");
  const [contact, setContact] = useState(party?.contact ?? "");
  const [active, setActive] = useState(party?.active ?? true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const listo = !!dpaRef.trim() && !!desde && !!hasta && (party !== null || name.trim().length >= 2);

  async function guardar() {
    if (!listo || saving) return;
    if (hasta < desde) {
      setError("El DPA vence antes de empezar.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const comun = {
        dpa_ref: dpaRef.trim(),
        dpa_valid_from: desde,
        dpa_valid_to: hasta,
        country: country.trim() || null,
        contact: contact.trim() || null,
      };
      if (party) {
        await api.patch(`/parties/${party.id}`, { ...comun, active });
        onSaved(`Tercero «${party.name}» actualizado.`);
      } else {
        await api.post("/parties", { name: name.trim(), ...comun });
        onSaved(`Tercero «${name.trim()}» dado de alta. Sus cuentas se crean en Usuarios y roles.`);
      }
      onClose();
    } catch (e) {
      setError(errorDe(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={party ? "Editar tercero" : "Alta de tercero"} subtitle={party?.name} onClose={onClose}>
      <div className="flex flex-col gap-3.5">
        <div className="grid gap-3 sm:grid-cols-2">
          {!party && <Field label="NOMBRE" value={name} onChange={setName} autoFocus placeholder="MSSP Ejemplo S.A." />}
          <Field label="REFERENCIA DEL DPA" value={dpaRef} onChange={setDpaRef} placeholder="DPA-2026-014" />
          <label className="flex flex-col gap-1">
            <span className="font-mono text-[10px] tracking-mono text-muted">VIGENTE DESDE</span>
            <input type="date" value={desde} onChange={(e) => setDesde(e.target.value)} className="ctl h-[34px] w-full bg-panel text-[13px]" />
          </label>
          <label className="flex flex-col gap-1">
            <span className="font-mono text-[10px] tracking-mono text-muted">HASTA</span>
            <input type="date" value={hasta} onChange={(e) => setHasta(e.target.value)} className="ctl h-[34px] w-full bg-panel text-[13px]" />
          </label>
          <Field
            label="OPERA DESDE (PAÍS)"
            value={country}
            onChange={setCountry}
            placeholder="AR"
            hint="fuera del país: transferencia internacional"
          />
          <Field label="CONTACTO" value={contact} onChange={setContact} placeholder="responsable del contrato" />
        </div>
        {party && (
          <label className="flex cursor-pointer select-none items-center gap-2">
            <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} className="h-[14px] w-[14px]" />
            <span className="text-[13px]">
              Activo
              {!active && <span className="ml-2 text-[11.5px] text-high">ninguna de sus cuentas entra</span>}
            </span>
          </label>
        )}
        {error && <Aviso>{error}</Aviso>}
        <div className="flex items-center justify-end gap-2 border-t border-border-dim pt-3">
          <button onClick={onClose} disabled={saving} className="btn-ghost px-3.5">
            Cancelar
          </button>
          <button onClick={guardar} disabled={!listo || saving} className="btn px-3.5">
            {saving ? "Guardando…" : party ? "Guardar" : "Dar de alta"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// Alta y edición de un alcance
function ScopeModal({
  scope,
  onClose,
  onSaved,
}: {
  scope: AccessScope | null;
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const [name, setName] = useState(scope?.name ?? "");
  const [envs, setEnvs] = useState((scope?.environments ?? []).join(", "));
  const [prefijos, setPrefijos] = useState((scope?.asset_prefixes ?? []).join(", "));
  const [sev, setSev] = useState<Severity | "">(scope?.min_severity ?? "");
  const [desc, setDesc] = useState(scope?.description ?? "");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const restringe = lista(envs).length > 0 || lista(prefijos).length > 0 || sev !== "";
  const listo = name.trim().length >= 2 && restringe;

  async function guardar() {
    if (!listo || saving) return;
    setSaving(true);
    setError(null);
    try {
      const body = {
        name: name.trim(),
        environments: lista(envs),
        asset_prefixes: lista(prefijos),
        min_severity: sev || null,
        description: desc.trim() || null,
      };
      if (scope) await api.patch(`/scopes/${scope.id}`, body);
      else await api.post("/scopes", body);
      onSaved(`Alcance «${body.name}» guardado.`);
      onClose();
    } catch (e) {
      setError(errorDe(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title={scope ? "Editar alcance" : "Crear alcance"} subtitle={scope?.name} onClose={onClose}>
      <div className="flex flex-col gap-3.5">
        <Field label="NOMBRE" value={name} onChange={setName} autoFocus placeholder="MSSP · red de sucursales" />
        <Field label="ENTORNOS" value={envs} onChange={setEnvs} placeholder="prod, sucursales" hint="separados por coma" />
        <Field
          label="PREFIJOS DE ACTIVO"
          value={prefijos}
          onChange={setPrefijos}
          placeholder="10.20.1., host:corp:suc-"
          hint="el id del activo empieza con alguno"
        />
        <label className="flex flex-col gap-1">
          <span className="font-mono text-[10px] tracking-mono text-muted">SEVERIDAD MÍNIMA</span>
          <select
            value={sev}
            onChange={(e) => setSev(e.target.value as Severity | "")}
            className="ctl h-[34px] w-full bg-panel text-[13px]"
          >
            <option value="">— cualquiera —</option>
            {[...SEVERITY_ORDER].reverse().map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <Field label="DESCRIPCIÓN" value={desc} onChange={setDesc} placeholder="qué cubre el contrato" />
        {!restringe && (
          <span className="text-[11.5px] text-muted">
            Sin entornos, prefijos ni severidad el alcance no restringe nada: si es lo que
            querés, elegí severidad mínima «low».
          </span>
        )}
        {error && <Aviso>{error}</Aviso>}
        <div className="flex items-center justify-end gap-2 border-t border-border-dim pt-3">
          <button onClick={onClose} disabled={saving} className="btn-ghost px-3.5">
            Cancelar
          </button>
          <button onClick={guardar} disabled={!listo || saving} className="btn px-3.5">
            {saving ? "Guardando…" : "Guardar"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// Revisión de accesos
interface AccessReport {
  party: ExternalParty;
  days: number;
  generated_at: string;
  users: Array<{
    id: number;
    username: string;
    full_name: string | null;
    is_active: boolean;
    last_login_at: string | null;
    access_expires_at: string | null;
    mfa_enabled: boolean;
    roles: string[];
    scopes: string[];
    activity: Array<{ action: string; outcome: string | null; count: number; last: string }>;
  }>;
}

function AccessReportModal({ party, onClose }: { party: ExternalParty; onClose: () => void }) {
  const [days, setDays] = useState(90);
  const rep = useApi(
    () => api.get<AccessReport>(`/parties/${party.id}/access-report?days=${days}`),
    [days],
  );

  return (
    <Modal
      title="Revisión de accesos"
      subtitle={`${party.name} · ${party.dpa_ref}`}
      onClose={onClose}
      width="max-w-[760px]"
    >
      <div className="flex flex-col gap-3">
        <div className="flex items-center gap-2 text-[12px] text-muted">
          Actividad de los últimos
          <select
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            className="ctl h-[28px] bg-panel text-[12px]"
          >
            {[30, 90, 180, 365].map((d) => (
              <option key={d} value={d}>
                {d} días
              </option>
            ))}
          </select>
          <span className="ml-auto font-mono text-[10px]">
            evidencia de la revisión periódica · ISO 27001 A.5.18 · PCI DSS 7.2.4
          </span>
        </div>
        {rep.loading ? (
          <Loading />
        ) : rep.error ? (
          <ErrorMsg error={rep.error} />
        ) : (rep.data?.users ?? []).length === 0 ? (
          <Empty label="El tercero no tiene cuentas." />
        ) : (
          <div className="flex max-h-[60vh] flex-col gap-2 overflow-y-auto">
            {(rep.data?.users ?? []).map((u) => (
              <div key={u.id} className="border border-border p-2.5 text-[12.5px]">
                <div className="flex flex-wrap items-baseline justify-between gap-2">
                  <span>
                    {u.full_name ?? u.username}{" "}
                    <span className="font-mono text-[10.5px] text-muted-2">{u.username}</span>
                  </span>
                  <span className="font-mono text-[10.5px]">
                    <span className={u.is_active ? "text-low" : "text-high"}>
                      {u.is_active ? "activa" : "baja"}
                    </span>
                    {" · "}
                    <span className={u.mfa_enabled ? "text-low" : "text-high"}>
                      {u.mfa_enabled ? "MFA" : "sin MFA"}
                    </span>
                    {" · último acceso "}
                    {u.last_login_at ? timeAgo(u.last_login_at) : "nunca"}
                    {" · vence "}
                    {u.access_expires_at ? soloFecha(u.access_expires_at) : "con el DPA"}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[10.5px] text-muted">
                  roles: {u.roles.join(", ") || "—"} · alcances: {u.scopes.join(", ") || "ninguno (no ve alertas)"}
                </div>
                {u.activity.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap gap-1.5">
                    {u.activity.map((a) => (
                      <span
                        key={`${a.action}-${a.outcome}`}
                        title={`última: ${a.last}`}
                        className={`border px-1.5 py-px font-mono text-[10px] ${
                          a.outcome === "success" ? "border-border-soft text-muted" : "border-high/50 text-high"
                        }`}
                      >
                        {a.action}
                        {a.outcome && a.outcome !== "success" ? ` (${a.outcome})` : ""} ×{a.count}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </Modal>
  );
}
