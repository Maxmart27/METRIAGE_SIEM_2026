import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ApiError, api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  AccessScope,
  AlertStatus,
  AnalystUser,
  EngineStatus,
  ExternalParty,
  ItemsResponse,
  ModelInfo,
  PrivacyPolicy,
  RetentionSettings,
  RevealRecord,
  RoleInfo,
  Severity,
  SlaSettings,
  SocSettings,
  Team,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { EditUserModal, MfaCard, soloFecha } from "@/components/AccessAdmin";
import { BackboneSection } from "@/components/BackboneAdmin";
import { CustodySection } from "@/components/CustodyAdmin";
import { PartiesSection } from "@/components/PartiesAdmin";
import { PlaybooksSection } from "@/components/PlaybooksAdmin";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { AuditView } from "@/pages/Audit";
import { ThemePicker } from "@/components/ThemePicker";
import { CreateUserModal, Field as InputField, ResetPasswordModal } from "@/components/UserModals";
import { SEVERITY_ORDER, timeAgo } from "@/lib/format";
import { MIN_PASSWORD_LENGTH, passwordProblem } from "@/lib/password";

type SectionKey =
  | "users"
  | "teams"
  | "model"
  | "retention"
  | "backbone"
  | "privacy"
  | "parties"
  | "custody"
  | "sources"
  | "notifications"
  | "playbooks"
  | "audit"
  | "accessibility";

const SECTIONS: Array<{ key: SectionKey; label: string }> = [
  { key: "users", label: "Usuarios y roles" },
  { key: "teams", label: "Equipos" },
  { key: "model", label: "Modelo IA" },
  { key: "retention", label: "Retención del grafo" },
  { key: "backbone", label: "Backbone" },
  { key: "privacy", label: "Privacidad" },
  { key: "parties", label: "Terceros" },
  { key: "custody", label: "Custodia" },
  { key: "sources", label: "Fuentes de datos" },
  { key: "notifications", label: "Notificaciones y SLA" },
  { key: "playbooks", label: "Playbooks" },
  { key: "audit", label: "Auditoría" },
  { key: "accessibility", label: "Accesibilidad" },
];

function isSection(v: string | null): v is SectionKey {
  return SECTIONS.some((s) => s.key === v);
}

/**
 * Configuración. La sección abierta viaja en la URL (`?section=`) para poder enlazarla:
 * el menú de usuario entra directo a «Usuarios y roles» y a «Accesibilidad».
 */
export function Settings() {
  const [params, setParams] = useSearchParams();
  const raw = params.get("section");
  const section: SectionKey = isSection(raw) ? raw : "users";

  const setSection = (key: SectionKey) => {
    const next = new URLSearchParams(params);
    next.set("section", key);
    setParams(next, { replace: true });
  };

  return (
    <div className="flex flex-col items-stretch gap-0 lg:flex-row">
      <nav className="flex shrink-0 flex-row gap-1 overflow-x-auto border-border-dim pb-3
                      lg:w-[170px] lg:flex-col lg:border-r lg:pb-0 lg:pr-3">
        {SECTIONS.map((s) => (
          <button
            key={s.key}
            onClick={() => setSection(s.key)}
            className={`whitespace-nowrap px-2.5 py-1.5 text-left text-[13px]
              transition-colors ${
                section === s.key
                  ? "border border-border bg-nav-active text-on-accent"
                  : "text-muted hover:text-txt"
              }`}
          >
            {s.label}
          </button>
        ))}
      </nav>

      <div className="min-w-0 flex-1 lg:pl-4">
        {section === "users" && <UsersSection />}
        {section === "teams" && <TeamsSection />}
        {section === "model" && <ModelSection />}
        {section === "retention" && <RetentionSection />}
        {section === "backbone" && <BackboneSection />}
        {section === "privacy" && <PrivacySection />}
        {section === "parties" && <PartiesSection />}
        {section === "custody" && <CustodySection />}
        {section === "sources" && <SourcesSection />}
        {section === "notifications" && <SlaSection />}
        {section === "playbooks" && <PlaybooksSection />}
        {section === "audit" && <AuditView />}
        {section === "accessibility" && (
          <>
            <SectionHeader title="Accesibilidad" />
            <ThemePicker />
          </>
        )}
      </div>
    </div>
  );
}

function SectionHeader({
  title,
  action,
}: {
  title: string;
  action?: { label: string; title: string; onClick?: () => void; disabled?: boolean };
}) {
  return (
    <div className="mb-3 flex items-center justify-between gap-3">
      <h2 className="text-[15px]">{title}</h2>
      {action && (
        <button
          onClick={action.onClick}
          disabled={action.disabled ?? !action.onClick}
          title={action.title}
          className="btn"
        >
          {action.label}
        </button>
      )}
    </div>
  );
}

function UsersSection() {
  const { me, can } = useAuth();
  // Administrar cuentas exige `admin:all`: no hay un permiso más fino.
  const esAdmin = can("admin:all");
  const veTerceros = can("parties:admin");
  // El administrador ve también las cuentas dadas de baja, para poder reactivarlas.
  const users = useApi(() =>
    api.get<ItemsResponse<AnalystUser>>(esAdmin ? "/users?include_inactive=true" : "/users"),
  [esAdmin]);
  const roles = useApi(() => api.get<ItemsResponse<RoleInfo>>("/roles"));
  const teams = useApi(() => api.get<ItemsResponse<Team>>("/teams"));
  const parties = useApi(() => api.get<ItemsResponse<ExternalParty>>("/parties"), [], {
    enabled: veTerceros,
  });
  const scopes = useApi(() => api.get<ItemsResponse<AccessScope>>("/scopes"), [], {
    enabled: veTerceros,
  });

  const [creating, setCreating] = useState(false);
  const [resetting, setResetting] = useState<AnalystUser | null>(null);
  const [editing, setEditing] = useState<AnalystUser | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const GRID = "grid grid-cols-[1fr_120px_100px_104px_170px] gap-2.5 px-3 items-center";

  return (
    <>
      <SectionHeader
        title="Usuarios y roles"
        action={{
          label: "+ Crear usuario",
          title: esAdmin
            ? "Alta con contraseña temporal"
            : "Requiere rol admin",
          onClick: esAdmin ? () => setCreating(true) : undefined,
        }}
      />

      {msg && (
        <div className="mb-3 border border-dashed border-low/60 px-3 py-1.5
                        font-mono text-[11px] text-low">
          {msg}
        </div>
      )}

      {users.loading ? (
        <Loading />
      ) : users.error ? (
        <ErrorMsg error={users.error} />
      ) : (
        <div className="overflow-hidden border border-border">
          <div className={`${GRID} border-b border-border bg-table-head py-2
                           font-mono text-[9.5px] tracking-mono text-muted`}>
            <div>USUARIO</div>
            <div>EQUIPO</div>
            <div>ROL</div>
            <div>ÚLTIMO ACCESO</div>
            <div className="text-right">CONTRASEÑA</div>
          </div>
          {(users.data?.items ?? []).map((u) => (
            <div
              key={u.id}
              className={`${GRID} border-b border-border-dim py-2.5 text-[13px]`}
            >
              <div className={`min-w-0 truncate ${u.is_active === false ? "opacity-50" : ""}`}>
                {u.full_name ?? u.username}{" "}
                <span className="font-mono text-[10.5px] text-muted-2">{u.email}</span>
                {u.is_active === false && (
                  <span className="ml-1.5 border border-border-soft px-1.5 py-px font-mono text-[9px] text-muted">
                    baja
                  </span>
                )}
                {u.party && (
                  <span
                    title={`Tercero (ADR-27)${u.access_expires_at ? ` · vence ${soloFecha(u.access_expires_at)}` : ""}`}
                    className="ml-1.5 border border-accent/60 px-1.5 py-px font-mono text-[9px] text-accent"
                  >
                    {u.party}
                  </span>
                )}
                {u.mfa_enabled && (
                  <span className="ml-1.5 border border-low/60 px-1.5 py-px font-mono text-[9px] text-low">
                    MFA
                  </span>
                )}
                {u.must_change_password && (
                  <span
                    title="Clave temporal: la tiene que cambiar en su próximo ingreso"
                    className="ml-1.5 border border-critical/60 px-1.5 py-px
                               font-mono text-[9px] text-critical"
                  >
                    clave temporal
                  </span>
                )}
              </div>
              <div className="truncate text-[12px] text-muted">{u.team ?? "—"}</div>
              <div className="truncate border border-border-soft px-1.5 py-0.5
                              text-center font-mono text-[10px]">
                {u.roles.join(", ") || "—"}
              </div>
              <div className="font-mono text-[11px] text-muted-2">
                {u.last_login_at ? timeAgo(u.last_login_at) : "nunca"}
              </div>
              <div className="text-right">
                {u.id === me?.id ? (
                  <a
                    href="#mi-cuenta"
                    className="text-[12px] text-muted underline decoration-dotted hover:text-txt"
                  >
                    es tu cuenta
                  </a>
                ) : (
                  <span className="inline-flex gap-2.5">
                    <button
                      onClick={() => setEditing(u)}
                      disabled={!esAdmin}
                      title={
                        esAdmin
                          ? "Roles, equipo, tercero, vencimiento, alcances, MFA y baja"
                          : "Requiere rol admin"
                      }
                      className="text-[12px] text-accent transition-colors hover:text-txt
                                 disabled:cursor-not-allowed disabled:text-muted disabled:opacity-40"
                    >
                      Editar
                    </button>
                    <button
                      onClick={() => setResetting(u)}
                      disabled={!esAdmin}
                      title={esAdmin ? "Resetear la contraseña" : "Requiere rol admin"}
                      className="text-[12px] text-accent transition-colors hover:text-txt
                                 disabled:cursor-not-allowed disabled:text-muted disabled:opacity-40"
                    >
                      Contraseña
                    </button>
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      )}

      <MyAccountCard />
      <MfaCard />

      <div className="mt-3 flex flex-col gap-2 border border-border p-3.5">
        <span className="text-[13.5px]">Permisos por rol</span>
        <div className="mt-1 flex flex-col gap-1.5 font-mono text-[12px]">
          {(roles.data?.items ?? []).map((r) => (
            <div key={r.name} className="flex justify-between gap-4">
              <span>{r.name}</span>
              <span className="truncate text-right text-muted-2" title={r.permissions.join(" · ")}>
                {r.permissions.join(" · ") || "—"}
              </span>
            </div>
          ))}
        </div>
      </div>

      {editing && (
        <EditUserModal
          user={editing}
          teams={teams.data?.items ?? []}
          roles={roles.data?.items ?? []}
          parties={parties.data?.items ?? []}
          scopes={scopes.data?.items ?? []}
          onClose={() => setEditing(null)}
          onSaved={(m) => {
            setMsg(m);
            users.reload();
          }}
        />
      )}

      {creating && (
        <CreateUserModal
          teams={teams.data?.items ?? []}
          roles={roles.data?.items ?? []}
          parties={parties.data?.items ?? []}
          onClose={() => setCreating(false)}
          onCreated={(u) => {
            setMsg(
              `Usuario ${u.username} creado con contraseña Temporal: ` +
                "en su primer ingreso el sistema pedira el cambio.",
            );
            users.reload();
          }}
        />
      )}

      {resetting && (
        <ResetPasswordModal
          user={resetting}
          onClose={() => setResetting(null)}
          onDone={() => {
            setMsg(`Contraseña de ${resetting.username} actualizada.`);
            users.reload();
          }}
        />
      )}
    </>
  );
}

/**
 * Cambio de la contraseña propia. Exige escribir la actual, también a un administrador,
 * para que una sesión robada no se quede con la cuenta.
 */
function MyAccountCard() {
  const { me, changePassword } = useAuth();
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const problema = passwordProblem(next, repeat, current);

  async function guardar() {
    if (problema || !current || saving) return;
    setSaving(true);
    setMsg(null);
    setError(null);
    try {
      await changePassword(current, next);
      setCurrent("");
      setNext("");
      setRepeat("");
      setMsg("Listo: tu contraseña quedó cambiada.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "no se pudo cambiar la contraseña");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section
      id="mi-cuenta"
      className="mt-3 flex flex-col gap-2.5 border border-border p-3.5"
    >
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13.5px]">Mi contraseña</span>
        <span className="font-mono text-[10px] text-muted-2">
          {me?.username} · {me?.roles.join(", ") || "sin rol"}
        </span>
      </div>

      <div className="grid gap-3 sm:grid-cols-3">
        <InputField
          label="ACTUAL"
          value={current}
          onChange={setCurrent}
          type="password"
          autoComplete="current-password"
        />
        <InputField
          label="NUEVA"
          value={next}
          onChange={setNext}
          type="password"
          autoComplete="new-password"
          hint={`mín. ${MIN_PASSWORD_LENGTH}`}
        />
        <InputField
          label="REPETIR"
          value={repeat}
          onChange={setRepeat}
          type="password"
          autoComplete="new-password"
        />
      </div>

      <div className="flex items-center gap-3">
        <button
          onClick={guardar}
          disabled={!current || !!problema || saving}
          title={problema ?? undefined}
          className="btn px-4"
        >
          {saving ? "Guardando…" : "Cambiar mi contraseña"}
        </button>
        {error && <span className="text-[12px] text-high">{error}</span>}
        {!error && problema && repeat && (
          <span className="text-[12px] text-muted-2">{problema}</span>
        )}
        {msg && <span className="text-[12px] text-low">{msg}</span>}
      </div>
    </section>
  );
}

function TeamsSection() {
  const teams = useApi(() => api.get<ItemsResponse<Team>>("/teams"));
  return (
    <>
      <SectionHeader
        title="Equipos"
        action={{ label: "+ Crear equipo", title: "Alta de equipos: no disponible" }}
      />
      {teams.loading ? (
        <Loading />
      ) : (
        <div className="overflow-hidden border border-border">
          {(teams.data?.items ?? []).map((t) => (
            <div
              key={t.id}
              className="flex items-center justify-between border-b border-border-dim
                         px-3 py-2.5 text-[13px]"
            >
              <span>{t.name}</span>
              <span className="font-mono text-[11px] text-muted-2">
                {t.members} analista{t.members === 1 ? "" : "s"}
              </span>
            </div>
          ))}
        </div>
      )}
    </>
  );
}

function ModelSection() {
  const settings = useApi(() => api.get<SocSettings>("/settings"));
  const statuses = useApi(() => api.get<ItemsResponse<AlertStatus>>("/statuses"));
  const [autoSev, setAutoSev] = useState<string[]>([]);
  const [env, setEnv] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    if (settings.data) {
      setAutoSev(settings.data.auto_resolve_severities);
      setEnv(settings.data.default_environment ?? "");
    }
  }, [settings.data]);

  const toggle = (s: string) =>
    setAutoSev((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]));

  const save = async () => {
    setMsg(null);
    try {
      await api.put("/settings", {
        auto_resolve_severities: autoSev,
        default_environment: env,
      });
      setMsg("Guardado.");
      settings.reload();
    } catch (e) {
      setMsg(
        e instanceof ApiError && e.status === 403
          ? "Necesitás rol admin para guardar."
          : "Error al guardar.",
      );
    }
  };

  if (settings.loading) return <Loading />;
  if (settings.error) return <ErrorMsg error={settings.error} />;
  const m = settings.data?.model;

  return (
    <>
      <SectionHeader title="Modelo IA" />

      <div className="flex flex-col gap-3">
        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            CHECKPOINT PROMOVIDO (REGISTRO)
          </span>
          {m ? (
            <div className="grid grid-cols-2 gap-2 font-mono text-[11.5px] sm:grid-cols-4">
              <Field k="NOMBRE" v={m.name} />
              <Field k="VERSIÓN" v={m.version} />
              <Field k="PROMOVIDO" v={timeAgo(m.promoted_at)} />
              <Field k="DATASET" v={m.training_data_ref ?? "—"} />
            </div>
          ) : (
            <p className="text-[12.5px] text-muted">
              Ningún checkpoint marcado como promovido en <b>model_registry</b>.
            </p>
          )}
          <p className="text-[11.5px] leading-relaxed text-muted-2">
            Es la traza de qué se entrenó y con qué métricas. <b>Estar promovido no
            es estar sirviéndose:</b> lo que puntúa está abajo.
          </p>
        </section>

        <EngineCard engine={settings.data?.engine} promoted={m ?? null} />

        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            PARÁMETROS DE INFERENCIA
          </span>
          <div className="grid grid-cols-2 gap-2 font-mono text-[11.5px] sm:grid-cols-3">
            <Field k="UMBRAL DE ALERTA" v={String(settings.data?.alert_threshold ?? "—")} />
            <Field k="VENTANA" v={settings.data?.inference_window ?? "—"} />
            <Field
              k="INTERVALO"
              v={`${settings.data?.inference_interval_sec ?? "—"} s`}
            />
          </div>
        </section>

        <section className="flex flex-col gap-2.5 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">AUTO-RESOLUCIÓN</span>
          <p className="text-[12.5px] text-muted">
            Los incidentes con estas severidades reciben una resolución automática
            propuesta, que un analista debe revisar antes de darla por válida.
          </p>
          <div className="flex flex-wrap gap-1.5">
            {SEVERITY_ORDER.map((s) => (
              <button
                key={s}
                onClick={() => toggle(s)}
                className={`px-3 py-1 font-mono text-[11px] transition-colors ${
                  autoSev.includes(s)
                    ? "border border-border bg-nav-active text-on-accent"
                    : "border border-border-soft text-muted hover:border-border"
                }`}
              >
                {s}
              </button>
            ))}
          </div>

          <label className="mt-1 flex flex-col gap-1">
            <span className="font-mono text-[10px] tracking-mono text-muted">
              ENTORNO POR DEFECTO
            </span>
            <input
              value={env}
              onChange={(e) => setEnv(e.target.value)}
              className="ctl w-full max-w-xs"
            />
          </label>

          <div className="flex items-center gap-3">
            <button onClick={save} className="btn px-4">
              Guardar
            </button>
            {msg && <span className="text-[12px] text-muted">{msg}</span>}
          </div>
        </section>

        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            ESTADOS DE INCIDENTE
          </span>
          <p className="text-[12.5px] text-muted">
            Personalizables por el equipo SOC (los usa el ciclo de vida del incidente).
          </p>
          {(statuses.data?.items ?? []).map((s) => (
            <div
              key={s.name}
              className="flex items-center justify-between border-b border-border-dim py-1.5 text-[13px]"
            >
              <span className="font-mono">{s.display}</span>
              <span className="font-mono text-[10.5px] text-muted-2">
                orden {s.ordinal}
                {s.is_terminal ? " · terminal" : ""}
              </span>
            </div>
          ))}
        </section>
      </div>
    </>
  );
}

/**
 * Qué motor puntúa. El checkpoint promovido en el registro puede no ser el que se sirve:
 * con otro esquema de features, la inferencia lo rechaza y usa el detector determinista
 * (ADR-12). El motor publica el dato en cada pasada; sin una observación, se dice que no
 * se sabe.
 */
function EngineCard({
  engine,
  promoted,
}: {
  engine?: EngineStatus;
  promoted: ModelInfo | null;
}) {
  const H = (
    <span className="font-mono text-[10px] tracking-mono text-muted">MOTOR DE INFERENCIA</span>
  );

  // `served === null` es «el motor no reportó», que no es «no se está sirviendo».
  if (!engine || engine.served === null) {
    return (
      <section className="flex flex-col gap-2 border border-border p-3.5">
        {H}
        <p className="text-[12.5px] leading-relaxed">
          <b className="text-high">Sin observación del motor.</b> No se puede afirmar qué
          se está puntuando
          {promoted ? `: que ${promoted.name} figure promovido no alcanza.` : "."}
        </p>
        {engine?.note && (
          <p className="font-mono text-[11px] leading-relaxed text-muted-2">{engine.note}</p>
        )}
      </section>
    );
  }

  const sirve = engine.served;
  const esquema =
    engine.schema_version || engine.schema_columns !== null
      ? `${engine.schema_version ?? "sin declarar"} · ${engine.schema_columns ?? "?"} col.`
      : "—";

  return (
    <section className="flex flex-col gap-2 border border-border p-3.5">
      {H}
      <p className="text-[13px]">
        Puntúa:{" "}
        <b className={sirve ? "text-low" : "text-critical"}>
          {sirve ? "el STGCN entrenado" : "el baseline determinista de cold-start"}
        </b>
      </p>
      <div className="grid grid-cols-2 gap-2 font-mono text-[11.5px] sm:grid-cols-4">
        <Field k="CHECKPOINT" v={engine.checkpoint ?? "ninguno"} />
        <Field k="ESQUEMA DEL .PT" v={esquema} />
        <Field
          k="ESQUEMA VIGENTE"
          v={`${engine.window_schema_version ?? "—"} · ${engine.window_columns ?? "?"} col.`}
        />
        <Field
          k="OBSERVADO"
          v={engine.observed_at ? timeAgo(engine.observed_at) : "—"}
        />
      </div>

      {engine.stale && (
        <p className="text-[12px] text-high">
          Dato viejo ({engine.age_sec} s): el servicio de inferencia puede estar caído.
        </p>
      )}

      {engine.matches_promoted === false && (
        <p className="text-[12px] leading-relaxed text-high">
          El motor no está mirando el checkpoint promovido
          {promoted ? ` (${promoted.path})` : ""}: manda <code className="font-mono">STGCN_CHECKPOINT</code>.
        </p>
      )}

      {!sirve && engine.reason && (
        <div className="flex flex-col gap-1">
          <span className="font-mono text-[10px] tracking-mono text-muted">MOTIVO</span>
          <pre
            className="max-h-52 overflow-auto border border-border-dim
                       bg-panel-alt/60 p-2.5 font-mono text-[10.5px] leading-relaxed
                       whitespace-pre-wrap text-muted"
          >
            {engine.reason}
          </pre>
        </div>
      )}
    </section>
  );
}

// Privacidad

const CATEGORIA_LABEL: Record<string, string> = {
  usuario: "Usuarios y cuentas",
  host_usuario: "Hosts de usuario",
  host_infra: "Servidores (infraestructura)",
  ip_interna: "IP interna",
  ip_externa: "IP externa",
  url: "URL y endpoints",
  proceso: "Procesos y archivos",
  linea_cruda: "Línea cruda del evento",
  notas: "Notas y dueño del activo",
  personal_soc: "Personal del SOC",
};

const NIVEL_LABEL: Record<string, string> = {
  completo: "completo",
  parcial: "parcial",
  seudonimo: "seudónimo",
  oculto: "oculto",
};

/**
 * Qué datos personales ve cada rol. La edita quien tiene `privacy:admin`; el
 * administrador ve todo. El enmascaramiento es de presentación: no toca la evidencia.
 */
function PrivacySection() {
  const { can } = useAuth();
  const puede = can("privacy:admin");
  const policy = useApi<PrivacyPolicy | null>(
    () => (puede ? api.get("/privacy/policy") : Promise.resolve(null)),
    [puede],
  );
  const reveals = useApi<ItemsResponse<RevealRecord> | null>(
    () => (puede ? api.get("/privacy/reveals?days=30") : Promise.resolve(null)),
    [puede],
  );
  const [cambios, setCambios] = useState<Record<string, string>>({});
  const [msg, setMsg] = useState<string | null>(null);

  if (!puede) {
    return (
      <>
        <SectionHeader title="Privacidad" />
        <Empty label="Configurar la visibilidad de datos personales pide el permiso privacy:admin." />
      </>
    );
  }
  if (policy.loading) return <Loading />;
  if (policy.error) return <ErrorMsg error={policy.error} />;
  const p = policy.data;
  if (!p) return null;

  const roles = p.roles.filter((r) => r.rol !== "admin");
  const valor = (rol: string, cat: string) =>
    cambios[`${rol}|${cat}`] ?? p.roles.find((r) => r.rol === rol)?.niveles[cat] ?? "completo";

  const guardar = async () => {
    setMsg(null);
    const lista = Object.entries(cambios).map(([k, level]) => {
      const [role, category] = k.split("|");
      return { role, category, level };
    });
    if (!lista.length) return;
    try {
      await api.put("/privacy/policy", { cambios: lista });
      setCambios({});
      setMsg("Guardado. Rige desde el próximo pedido de cada analista; queda en la auditoría.");
      policy.reload();
    } catch (e) {
      setMsg(
        e instanceof ApiError && e.status === 422 ? `No se guardó: ${e.message}` : "Error al guardar.",
      );
    }
  };

  return (
    <>
      <SectionHeader
        title="Privacidad"
        action={{
          label: "Guardar",
          title: "Guardar los cambios de la matriz",
          onClick: Object.keys(cambios).length ? guardar : undefined,
        }}
      />
      <div className="flex flex-col gap-3">
        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">QUÉ VE CADA ROL</span>
          <p className="text-[12.5px] leading-relaxed text-muted">
            <b>Seudónimo</b>: el mismo activo tiene el mismo alias en todas las pantallas (se
            correlaciona sin saber quién es). <b>Parcial</b>: una parte legible y única
            (<span className="font-mono">10.20.1.x#…</span>). <b>Oculto</b>: no se muestra. El
            administrador ve todo siempre; la evidencia guardada no se modifica.
          </p>
          {msg && <p className="font-mono text-[11px] text-muted-2">{msg}</p>}
          <div className="overflow-x-auto">
            <table className="w-full text-[12.5px]">
              <thead>
                <tr className="text-left font-mono text-[10px] tracking-mono text-muted-2">
                  <th className="py-1.5 pr-3">CATEGORÍA</th>
                  {roles.map((r) => (
                    <th key={r.rol} className="py-1.5 pr-3">
                      {r.rol.toUpperCase()}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {p.categorias.map((c) => (
                  <tr key={c.nombre} className="border-t border-border-dim">
                    <td className="py-1.5 pr-3">{CATEGORIA_LABEL[c.nombre] ?? c.nombre}</td>
                    {roles.map((r) => (
                      <td key={r.rol} className="py-1.5 pr-3">
                        <select
                          value={valor(r.rol, c.nombre)}
                          onChange={(e) =>
                            setCambios({ ...cambios, [`${r.rol}|${c.nombre}`]: e.target.value })
                          }
                          aria-label={`${CATEGORIA_LABEL[c.nombre] ?? c.nombre} · ${r.rol}`}
                          className="border border-border bg-panel-alt px-1.5 py-0.5 text-[12px]"
                        >
                          {c.niveles.map((n) => (
                            <option key={n} value={n}>
                              {NIVEL_LABEL[n] ?? n}
                            </option>
                          ))}
                        </select>
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            IDENTIDADES REVELADAS · ÚLTIMOS 30 DÍAS
          </span>
          {reveals.loading ? (
            <Loading />
          ) : !reveals.data?.items.length ? (
            <Empty label="Nadie reveló identidades en este período." />
          ) : (
            <ul className="flex flex-col gap-1.5">
              {reveals.data.items.map((r) => (
                <li key={r.id} className="border-t border-border-dim pt-1.5 text-[12.5px]">
                  <span className="font-mono text-[11px] text-muted-2">
                    {timeAgo(r.created_at)} · {r.full_name ?? r.username} · INC-{r.alert_id ?? "—"}
                  </span>
                  <div>
                    <span className="font-mono">{r.entity_id}</span>{" "}
                    <span className="text-muted">({CATEGORIA_LABEL[r.category] ?? r.category})</span>
                  </div>
                  <div className="text-muted">Motivo: {r.reason}</div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  );
}

/**
 * Política de poda del grafo (ADR-8). Los cuatro valores viven en `soc_settings` y el
 * mantenimiento los relee en cada pasada: un cambio rige sin reiniciar nada.
 */
function RetentionSection() {
  const settings = useApi(() => api.get<SocSettings>("/settings"));
  const [form, setForm] = useState<RetentionSettings>({});
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    const d = settings.data;
    if (!d) return;
    setForm({
      node_inactivity_days: d.node_inactivity_days ?? 30,
      malicious_inactivity_days: d.malicious_inactivity_days ?? 3,
      activity_ttl_days: d.activity_ttl_days ?? 3,
      maintenance_interval_min: d.maintenance_interval_min ?? 360,
    });
  }, [settings.data]);

  const save = async () => {
    setMsg(null);
    try {
      await api.put("/settings", form);
      setMsg("Guardado. Rige desde la próxima pasada de mantenimiento.");
      settings.reload();
    } catch (e) {
      setMsg(
        e instanceof ApiError && e.status === 403
          ? "Necesitás rol admin para guardar."
          : e instanceof ApiError && e.status === 422
            ? "Valores fuera de rango (mínimo 1 día · 5 minutos)."
            : "Error al guardar.",
      );
    }
  };

  if (settings.loading) return <Loading />;
  if (settings.error) return <ErrorMsg error={settings.error} />;

  const CAMPOS: Array<{
    k: keyof RetentionSettings;
    label: string;
    unidad: string;
    min: number;
    nota: string;
  }> = [
    {
      k: "node_inactivity_days",
      label: "INACTIVIDAD DE UN ACTIVO",
      unidad: "días",
      min: 1,
      nota: "Días sin actividad tras los que se poda un activo que nadie conservó.",
    },
    {
      k: "malicious_inactivity_days",
      label: "INACTIVIDAD DE UN NODO MALICIOSO",
      unidad: "días",
      min: 1,
      nota:
        "Más corto a propósito: un password spray deja cientos de IPs externas " +
        "confirmadas de una sola vez. Se mide desde la última actividad, así que " +
        "un atacante que sigue apareciendo nunca se poda.",
    },
    {
      k: "activity_ttl_days",
      label: "TTL DE LAS CONEXIONES",
      unidad: "días",
      min: 1,
      nota:
        "Vida de las aristas de actividad. OJO: mueve la ventana de novedad " +
        "estructural que consume la GNN — tocarlo cambia lo que el modelo ve.",
    },
    {
      k: "maintenance_interval_min",
      label: "FRECUENCIA DEL MANTENIMIENTO",
      unidad: "minutos",
      min: 5,
      nota: "Cada cuánto corre la pasada de poda.",
    },
  ];

  return (
    <>
      <SectionHeader title="Retención del grafo" />

      <div className="flex flex-col gap-3">
        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            QUÉ SE CONSERVA
          </span>
          <p className="text-[12.5px] leading-relaxed text-muted">
            Un activo que un analista declaró <b>parte de la empresa</b> (al resolver un
            incidente o desde la ficha del nodo, siempre con una razón) queda en la
            memoria de la red y <b>no se poda nunca</b>. Tampoco se poda el backbone
            validado. El resto se poda cuando pasa su ventana de inactividad.
          </p>
        </section>

        {CAMPOS.map((c) => (
          <section
            key={c.k}
            className="flex flex-col gap-2 border border-border p-3.5"
          >
            <span className="font-mono text-[10px] tracking-mono text-muted">{c.label}</span>
            <div className="flex items-center gap-2">
              <input
                type="number"
                min={c.min}
                value={form[c.k] ?? ""}
                onChange={(e) =>
                  setForm({ ...form, [c.k]: e.target.value ? Number(e.target.value) : undefined })
                }
                aria-label={c.label}
                className="ctl w-24"
              />
              <span className="font-mono text-[11.5px] text-muted-2">{c.unidad}</span>
            </div>
            <p className="text-[12px] leading-relaxed text-muted">{c.nota}</p>
          </section>
        ))}

        <div className="flex items-center gap-3">
          <button onClick={save} className="btn px-4">
            Guardar
          </button>
          {msg && <span className="text-[12px] text-muted">{msg}</span>}
        </div>
      </div>
    </>
  );
}

function SourcesSection() {
  return (
    <>
      <SectionHeader title="Fuentes de datos" />
      <div className="flex flex-col gap-3">
        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">TELEMETRÍA</span>
          <div className="flex flex-col gap-1.5 font-mono text-[12px]">
            {[
              ["Agentes de endpoint", "Fluent Bit / Vector → POST /events (esquema tipo ECS)"],
              ["Cola de ingesta", "Redis Streams · ingest:events"],
              ["Disco forense", "ClickHouse · siem.events"],
              ["Grafo topológico", "Neo4j · backbone [:VALIDADO] + actividad [:CONECTO]"],
            ].map(([k, v]) => (
              <div key={k} className="flex justify-between gap-4">
                <span>{k}</span>
                <span className="truncate text-right text-muted-2">{v}</span>
              </div>
            ))}
          </div>
        </section>
      </div>
    </>
  );
}

/** Etiquetas de severidad del panel de SLA, de la más urgente a la menos. */
const SLA_LABELS: Record<Severity, string> = {
  critical: "CRÍTICA",
  high: "ALTA",
  medium: "MEDIA",
  low: "BAJA",
};

/**
 * Plazos de atención por severidad: el tiempo hasta la primera acción humana. Una alerta
 * vencida se marca y se avisa a los líderes; con la escalación automática, además un
 * líder queda como corresponsable. Editarlos exige `settings:sla`.
 */
function SlaSection() {
  const { can } = useAuth();
  const settings = useApi(() => api.get<SocSettings>("/settings"));
  const [plazos, setPlazos] = useState<Partial<Record<Severity, number>>>({});
  const [auto, setAuto] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const editable = can("settings:sla");

  useEffect(() => {
    const d = settings.data;
    if (!d) return;
    setPlazos({ ...d.sla_minutes_by_severity });
    setAuto(d.sla_auto_escalate);
  }, [settings.data]);

  const completos = SEVERITY_ORDER.every((s) => (plazos[s] ?? 0) >= 1);

  const save = async () => {
    setMsg(null);
    try {
      await api.put("/settings/sla", {
        sla_minutes_by_severity: plazos as Record<Severity, number>,
        sla_auto_escalate: auto,
      } satisfies SlaSettings);
      setMsg("Guardado. Rige para las alertas nuevas; los plazos ya fijados no se mueven.");
      settings.reload();
    } catch (e) {
      setMsg(
        e instanceof ApiError && e.status === 403
          ? "Necesitás el permiso settings:sla (rol lead) para guardar."
          : e instanceof ApiError && e.status === 422
            ? "Cada plazo tiene que ser de al menos 1 minuto."
            : "Error al guardar.",
      );
    }
  };

  if (settings.loading) return <Loading />;
  if (settings.error) return <ErrorMsg error={settings.error} />;

  return (
    <>
      <SectionHeader title="Notificaciones y SLA" />

      <div className="flex flex-col gap-3">
        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">CÓMO FUNCIONA</span>
          <p className="text-[12.5px] leading-relaxed text-muted">
            Cada alerta nace con un <b>plazo de atención</b> según su severidad. El reloj se
            detiene con la primera acción de una persona: asignarla, cambiarle el estado, dar un
            veredicto o escalarla. Si vence sin respuesta, se avisa a los líderes en la campana
            de la barra superior. Los avisos quedan dentro de la consola: no salen por correo ni
            por ningún otro canal.
          </p>
        </section>

        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            PLAZO DE ATENCIÓN POR SEVERIDAD
          </span>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {SEVERITY_ORDER.map((s) => (
              <label key={s} className="flex flex-col gap-1">
                <span className="font-mono text-[9.5px] tracking-mono text-muted-2">
                  {SLA_LABELS[s]}
                </span>
                <span className="flex items-center gap-2">
                  <input
                    type="number"
                    min={1}
                    value={plazos[s] ?? ""}
                    disabled={!editable}
                    onChange={(e) =>
                      setPlazos({
                        ...plazos,
                        [s]: e.target.value ? Number(e.target.value) : undefined,
                      })
                    }
                    aria-label={`Plazo de atención, severidad ${s}`}
                    className="ctl w-24"
                  />
                  <span className="font-mono text-[11.5px] text-muted-2">min</span>
                </span>
              </label>
            ))}
          </div>
        </section>

        <section className="flex flex-col gap-2 border border-border p-3.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">
            ESCALACIÓN AUTOMÁTICA
          </span>
          <label className="flex cursor-pointer select-none items-center gap-2 text-[13px]">
            <input
              type="checkbox"
              checked={auto}
              disabled={!editable}
              onChange={(e) => setAuto(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            Al vencer el plazo, sumar a un líder como corresponsable
          </label>
          <p className="text-[12px] leading-relaxed text-muted">
            Se elige el líder del equipo del analista asignado; si no hay, el que tiene menos
            escalaciones abiertas. Apagada, el vencimiento sólo se marca y se avisa.
          </p>
        </section>

        {editable ? (
          <div className="flex items-center gap-3">
            <button onClick={save} disabled={!completos} className="btn px-4">
              Guardar
            </button>
            {msg && <span className="text-[12px] text-muted">{msg}</span>}
          </div>
        ) : (
          <p className="text-[12px] text-muted">
            Sólo lectura: editar los plazos pide el permiso settings:sla (rol lead).
          </p>
        )}
      </div>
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
