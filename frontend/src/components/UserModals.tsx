import { useState, type ReactNode } from "react";
import { api } from "@/api/client";
import type { AnalystUser, ExternalParty, RoleInfo, Team } from "@/api/types";
import { MIN_PASSWORD_LENGTH, passwordProblem } from "@/lib/password";
import { Modal } from "./Modal";

/** Campo de texto o de clave con su rótulo. */
export function Field({
  label,
  value,
  onChange,
  type = "text",
  placeholder,
  hint,
  autoFocus,
  autoComplete,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  type?: "text" | "password" | "email";
  placeholder?: string;
  hint?: ReactNode;
  autoFocus?: boolean;
  autoComplete?: string;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="flex items-baseline justify-between gap-2">
        <span className="font-mono text-[10px] tracking-mono text-muted">{label}</span>
        {hint && <span className="font-mono text-[9.5px] text-muted-3">{hint}</span>}
      </span>
      <input
        type={type}
        value={value}
        autoFocus={autoFocus}
        autoComplete={autoComplete}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value)}
        className={`ctl h-[34px] w-full ${type === "password" ? "font-mono" : ""}`}
      />
    </label>
  );
}

function Aviso({ children }: { children: ReactNode }) {
  return (
    <div
      role="alert"
      className="border border-dashed border-high/70 px-2.5 py-1.5
                 font-mono text-[10.5px] leading-relaxed text-high"
    >
      {children}
    </div>
  );
}

// Alta de usuario
interface CreateProps {
  teams: Team[];
  roles: RoleInfo[];
  /** Terceros: sólo llegan si quien da el alta los administra. */
  parties?: ExternalParty[];
  onClose: () => void;
  onCreated: (u: AnalystUser) => void;
}

/**
 * Alta de usuario con una contraseña temporal: la cuenta nace con `must_change_password`
 * y no puede usar el sistema hasta reemplazarla en su primer ingreso.
 */
export function CreateUserModal({ teams, roles, parties = [], onClose, onCreated }: CreateProps) {
  const [username, setUsername] = useState("");
  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [teamId, setTeamId] = useState("");
  const [role, setRole] = useState(roles.find((r) => r.name === "analyst")?.name ?? "");
  const [password, setPassword] = useState("");
  const [partyId, setPartyId] = useState("");
  const [vence, setVence] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const problema = passwordProblem(password);
  const listo = username.trim().length >= 3 && !!role && !problema;

  async function crear() {
    if (!listo || saving) return;
    setSaving(true);
    setError(null);
    try {
      const creado = await api.post<AnalystUser>("/users", {
        username: username.trim().toLowerCase(),
        password,
        full_name: fullName.trim() || null,
        email: email.trim() || null,
        team_id: teamId ? Number(teamId) : null,
        roles: [role],
        party_id: partyId ? Number(partyId) : null,
        access_expires_at: vence ? new Date(`${vence}T23:59:59`).toISOString() : null,
      });
      onCreated(creado);
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : "no se pudo crear el usuario");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal title="Crear usuario" onClose={onClose}>
      <div className="flex flex-col gap-3.5">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field
            label="USUARIO"
            value={username}
            onChange={setUsername}
            autoFocus
            placeholder="jperez"
          />
          <Field
            label="NOMBRE VISIBLE"
            value={fullName}
            onChange={setFullName}
            placeholder="J. Pérez"
          />
          <Field
            label="CORREO"
            value={email}
            onChange={setEmail}
            type="email"
            placeholder="j.perez@corp.local"
          />
          <label className="flex flex-col gap-1">
            <span className="font-mono text-[10px] tracking-mono text-muted">EQUIPO</span>
            <select
              value={teamId}
              onChange={(e) => setTeamId(e.target.value)}
              className="ctl h-[34px] w-full bg-panel text-[13px]"
            >
              <option value="">— sin equipo —</option>
              {teams.map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </label>
        </div>

        <div className="flex flex-col gap-1.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">ROL</span>
          <div className="flex flex-wrap gap-1.5">
            {roles.map((r) => (
              <button
                key={r.name}
                onClick={() => setRole(r.name)}
                title={r.permissions.join(" · ")}
                className={`px-3 py-1 font-mono text-[11px] transition-colors ${
                  role === r.name
                    ? "border border-border bg-nav-active font-bold text-on-accent"
                    : "border border-border-soft text-muted hover:border-border"
                }`}
              >
                {r.name}
              </button>
            ))}
          </div>
          <span className="font-mono text-[10px] leading-relaxed text-muted-3">
            {roles.find((r) => r.name === role)?.permissions.join(" · ") ||
              "elegí un rol"}
          </span>
        </div>

        {parties.length > 0 && (
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="flex flex-col gap-1">
              <span className="font-mono text-[10px] tracking-mono text-muted">TERCERO</span>
              <select
                value={partyId}
                onChange={(e) => setPartyId(e.target.value)}
                className="ctl h-[34px] w-full bg-panel text-[13px]"
              >
                <option value="">— personal interno —</option>
                {parties.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex flex-col gap-1">
              <span className="font-mono text-[10px] tracking-mono text-muted">VENCE</span>
              <input
                type="date"
                value={vence}
                onChange={(e) => setVence(e.target.value)}
                className="ctl h-[34px] w-full bg-panel text-[13px]"
              />
            </label>
            {partyId && (
              <span className="text-[11.5px] leading-snug text-muted sm:col-span-2">
                La cuenta de un tercero no entra hasta que le enroles el MFA (Editar → Enrolar)
                ni ve alertas hasta que le asignes un alcance (ADR-27).
              </span>
            )}
          </div>
        )}

        <div className="border-t border-dashed border-border-soft pt-3">
          <Field
            label="CONTRASEÑA TEMPORAL"
            value={password}
            onChange={setPassword}
            type="password"
            autoComplete="new-password"
            hint={`mínimo ${MIN_PASSWORD_LENGTH} caracteres`}
          />
        </div>

        {error && <Aviso>{error}</Aviso>}

        <div className="flex items-center justify-end gap-2 border-t border-border-dim pt-3">
          <button onClick={onClose} disabled={saving} className="btn-ghost px-3.5">
            Cancelar
          </button>
          <button
            onClick={crear}
            disabled={!listo || saving}
            title={problema ?? undefined}
            className="btn px-3.5"
          >
            {saving ? "Creando…" : "Crear usuario"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// Reseteo de la contraseña de otro usuario
interface ResetProps {
  user: AnalystUser;
  onClose: () => void;
  onDone: () => void;
}

/** Lo hace un administrador, así que no pide la contraseña anterior. */
export function ResetPasswordModal({ user, onClose, onDone }: ResetProps) {
  const [password, setPassword] = useState("");
  const [repeat, setRepeat] = useState("");
  const [requireChange, setRequireChange] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const problema = passwordProblem(password, repeat);

  async function guardar() {
    if (problema || saving) return;
    setSaving(true);
    setError(null);
    try {
      await api.put(`/users/${user.id}/password`, {
        password,
        require_change: requireChange,
      });
      onDone();
      onClose();
    } catch (e) {
      setError(e instanceof Error ? e.message : "no se pudo cambiar la contraseña");
    } finally {
      setSaving(false);
    }
  }

  return (
    <Modal
      title="Cambiar contraseña"
      subtitle={`${user.full_name ?? user.username} · ${user.username}`}
      onClose={onClose}
      width="max-w-[460px]"
    >
      <div className="flex flex-col gap-3.5">
        <Field
          label="CONTRASEÑA NUEVA"
          value={password}
          onChange={setPassword}
          type="password"
          autoComplete="new-password"
          autoFocus
          hint={`mínimo ${MIN_PASSWORD_LENGTH} caracteres`}
        />
        <Field
          label="REPETIR"
          value={repeat}
          onChange={setRepeat}
          type="password"
          autoComplete="new-password"
        />

        <label className="flex cursor-pointer select-none items-start gap-2">
          <input
            type="checkbox"
            checked={requireChange}
            onChange={(e) => setRequireChange(e.target.checked)}
            className="mt-0.5 h-[14px] w-[14px]"
          />
          <span className="text-[12.5px] leading-relaxed text-muted">
            Pedirle que la cambie en su próximo ingreso
          </span>
        </label>

        {problema && repeat && <Aviso>{problema}</Aviso>}
        {error && <Aviso>{error}</Aviso>}

        <div className="flex items-center justify-end gap-2 border-t border-border-dim pt-3">
          <button onClick={onClose} disabled={saving} className="btn-ghost px-3.5">
            Cancelar
          </button>
          <button onClick={guardar} disabled={!!problema || saving} className="btn px-3.5">
            {saving ? "Guardando…" : "Cambiar contraseña"}
          </button>
        </div>
      </div>
    </Modal>
  );
}
