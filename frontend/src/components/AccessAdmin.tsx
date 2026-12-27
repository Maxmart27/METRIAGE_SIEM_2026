// Administración de cuentas (ADR-27): estado, roles, alcances y bajas, el segundo
// factor de otra cuenta y el MFA propio. Las reglas las aplica la API: una baja, un
// cambio de roles o de tercero y un reseteo de MFA cierran las sesiones abiertas de
// esa cuenta (`token_version`).

import { useState } from "react";
import { api, ApiError } from "@/api/client";
import type {
  AccessScope,
  AnalystUser,
  ExternalParty,
  MfaEnrollment,
  RoleInfo,
  Team,
  TokenRefresh,
  UserPatch,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { Modal } from "./Modal";

function errorDe(e: unknown): string {
  return e instanceof ApiError ? e.message : e instanceof Error ? e.message : String(e);
}

/**
 * `YYYY-MM-DD` local de un ISO, para un `<input type="date">`: la inversa de `finDelDia`.
 * Los 10 primeros caracteres del ISO son el día UTC, que puede ser el siguiente.
 */
export function soloFecha(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const mes = String(d.getMonth() + 1).padStart(2, "0");
  return `${d.getFullYear()}-${mes}-${String(d.getDate()).padStart(2, "0")}`;
}

/** Fin del día local de un `YYYY-MM-DD`, en ISO con zona (lo que pide la API). */
export function finDelDia(fecha: string): string | null {
  return fecha ? new Date(`${fecha}T23:59:59`).toISOString() : null;
}

/**
 * El secreto TOTP, para cargarlo a mano en la app autenticadora o con la URI
 * `otpauth://`. Se muestra una sola vez: la API no lo vuelve a devolver.
 */
export function MfaSecret({ enrollment }: { enrollment: MfaEnrollment }) {
  const [copiado, setCopiado] = useState<string | null>(null);
  const bloques = enrollment.secret.match(/.{1,4}/g)?.join(" ") ?? enrollment.secret;

  async function copiar(texto: string, que: string) {
    try {
      await navigator.clipboard.writeText(texto);
      setCopiado(que);
    } catch {
      setCopiado(null);
    }
  }

  return (
    <div className="flex flex-col gap-2 border border-dashed border-accent/60 p-3">
      <span className="font-mono text-[10px] tracking-mono text-muted">
        CLAVE PARA LA APP AUTENTICADORA · SE MUESTRA UNA SOLA VEZ
      </span>
      <code className="select-all break-all font-mono text-[15px] tracking-[.12em] text-accent">
        {bloques}
      </code>
      <span className="text-[11.5px] leading-snug text-muted">
        En la app: «agregar cuenta» → «ingresar clave» → tipo «basada en el tiempo». Entregala
        en mano, nunca por correo ni chat.
      </span>
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => copiar(enrollment.secret, "clave")}
          className="btn-ghost px-2.5 text-[11.5px]"
        >
          {copiado === "clave" ? "Clave copiada" : "Copiar clave"}
        </button>
        <button
          type="button"
          onClick={() => copiar(enrollment.uri, "uri")}
          title={enrollment.uri}
          className="btn-ghost px-2.5 text-[11.5px]"
        >
          {copiado === "uri" ? "URI copiada" : "Copiar URI otpauth://"}
        </button>
      </div>
    </div>
  );
}

// Edición de una cuenta
interface EditProps {
  user: AnalystUser;
  teams: Team[];
  roles: RoleInfo[];
  parties: ExternalParty[];
  scopes: AccessScope[];
  onClose: () => void;
  onSaved: (msg: string) => void;
}

/**
 * Movimientos y bajas de una cuenta: estado, roles, equipo, tercero, vencimiento,
 * alcances y segundo factor.
 */
export function EditUserModal({
  user,
  teams,
  roles,
  parties,
  scopes,
  onClose,
  onSaved,
}: EditProps) {
  const { can } = useAuth();
  const puedeAlcances = can("parties:admin");

  const [activo, setActivo] = useState(user.is_active ?? true);
  const [rolesSel, setRolesSel] = useState<string[]>(user.roles);
  const [teamId, setTeamId] = useState(
    String(teams.find((t) => t.name === user.team)?.id ?? ""),
  );
  const [partyId, setPartyId] = useState(user.party_id ? String(user.party_id) : "");
  const [vence, setVence] = useState(soloFecha(user.access_expires_at));
  const [scopeIds, setScopeIds] = useState<number[]>(user.scope_ids ?? []);
  const [enrolado, setEnrolado] = useState<MfaEnrollment | null>(null);
  const [mfaActivo, setMfaActivo] = useState(!!user.mfa_enabled);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const toggleRol = (r: string) =>
    setRolesSel((cur) => (cur.includes(r) ? cur.filter((x) => x !== r) : [...cur, r]));
  const toggleScope = (id: number) =>
    setScopeIds((cur) => (cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]));

  const tercero = partyId !== "";

  async function guardar() {
    if (saving) return;
    if (rolesSel.length === 0) {
      setError("Hay que asignar al menos un rol.");
      return;
    }
    setSaving(true);
    setError(null);
    try {
      const patch: UserPatch = {};
      if (activo !== (user.is_active ?? true)) patch.is_active = activo;
      if ([...rolesSel].sort().join() !== [...user.roles].sort().join()) patch.roles = rolesSel;
      const teamActual = String(teams.find((t) => t.name === user.team)?.id ?? "");
      if (teamId !== teamActual) patch.team_id = teamId ? Number(teamId) : null;
      if (partyId !== (user.party_id ? String(user.party_id) : ""))
        patch.party_id = partyId ? Number(partyId) : null;
      if (vence !== soloFecha(user.access_expires_at)) patch.access_expires_at = finDelDia(vence);

      let revocadas = false;
      if (Object.keys(patch).length > 0) {
        const r = await api.patch<{ sesiones_revocadas?: boolean }>(`/users/${user.id}`, patch);
        revocadas = !!r.sesiones_revocadas;
      }
      const alcancesAntes = [...(user.scope_ids ?? [])].sort().join();
      // Cambiar de tercero retira los alcances en el servidor: se vuelven a poner los
      // elegidos acá.
      if (
        puedeAlcances &&
        ([...scopeIds].sort().join() !== alcancesAntes || "party_id" in patch)
      ) {
        await api.put(`/users/${user.id}/scopes`, { scope_ids: scopeIds });
      }
      onSaved(
        `Cuenta ${user.username} actualizada` +
          (revocadas ? ": sus sesiones abiertas se cerraron." : "."),
      );
      onClose();
    } catch (e) {
      setError(errorDe(e));
    } finally {
      setSaving(false);
    }
  }

  async function enrolar() {
    setError(null);
    try {
      const r = await api.post<MfaEnrollment>(`/users/${user.id}/mfa`);
      setEnrolado(r);
      setMfaActivo(true);
    } catch (e) {
      setError(errorDe(e));
    }
  }

  async function restablecer() {
    setError(null);
    try {
      await api.del(`/users/${user.id}/mfa`);
      setEnrolado(null);
      setMfaActivo(false);
    } catch (e) {
      setError(errorDe(e));
    }
  }

  return (
    <Modal
      title="Editar cuenta"
      subtitle={`${user.full_name ?? user.username} · ${user.username}`}
      onClose={onClose}
      width="max-w-[640px]"
    >
      <div className="flex flex-col gap-3.5">
        <label className="flex cursor-pointer select-none items-center gap-2">
          <input
            type="checkbox"
            checked={activo}
            onChange={(e) => setActivo(e.target.checked)}
            className="h-[14px] w-[14px]"
          />
          <span className="text-[13px]">
            Cuenta activa
            {!activo && (
              <span className="ml-2 text-[11.5px] text-high">
                baja lógica: sigue firmando su auditoría, pero no entra
              </span>
            )}
          </span>
        </label>

        <div className="flex flex-col gap-1.5">
          <span className="font-mono text-[10px] tracking-mono text-muted">ROLES</span>
          <div className="flex flex-wrap gap-1.5">
            {roles.map((r) => (
              <button
                key={r.name}
                type="button"
                onClick={() => toggleRol(r.name)}
                title={r.permissions.join(" · ")}
                className={`px-3 py-1 font-mono text-[11px] transition-colors ${
                  rolesSel.includes(r.name)
                    ? "border border-border bg-nav-active font-bold text-on-accent"
                    : "border border-border-soft text-muted hover:border-border"
                }`}
              >
                {r.name}
              </button>
            ))}
          </div>
          {tercero && (
            <span className="text-[11px] leading-snug text-muted">
              Una cuenta de un tercero queda recortada a lo que el ADR-27 le permite (sin
              exportar, sin revelar, sin veredicto directo), tenga el rol que tenga.
            </span>
          )}
        </div>

        <div className="grid gap-3 sm:grid-cols-3">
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
                  {p.vigente ? "" : " (DPA no vigente)"}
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
        </div>

        {puedeAlcances && (
          <div className="flex flex-col gap-1.5">
            <span className="font-mono text-[10px] tracking-mono text-muted">ALCANCES</span>
            {scopes.length === 0 ? (
              <span className="text-[12px] text-muted">
                No hay alcances definidos (Configuración → Terceros).
              </span>
            ) : (
              <div className="flex flex-wrap gap-1.5">
                {scopes.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    onClick={() => toggleScope(s.id)}
                    title={s.description ?? undefined}
                    className={`px-3 py-1 font-mono text-[11px] transition-colors ${
                      scopeIds.includes(s.id)
                        ? "border border-border bg-nav-active font-bold text-on-accent"
                        : "border border-border-soft text-muted hover:border-border"
                    }`}
                  >
                    {s.name}
                  </button>
                ))}
              </div>
            )}
            <span className="text-[11px] leading-snug text-muted">
              {tercero
                ? "Sin alcance, la cuenta de un tercero no ve ninguna alerta."
                : scopeIds.length
                  ? "Con alcance, ve sólo esas alertas y sus activos."
                  : "Personal interno sin alcance: ve todas las alertas."}
            </span>
          </div>
        )}

        <div className="flex flex-col gap-2 border-t border-dashed border-border-soft pt-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[13px]">
              Segundo factor:{" "}
              <span className={mfaActivo ? "text-low" : "text-muted"}>
                {mfaActivo ? "activo" : "sin activar"}
              </span>
            </span>
            <div className="flex gap-2">
              <button type="button" onClick={enrolar} className="btn-ghost px-2.5 text-[12px]">
                {mfaActivo ? "Re-enrolar" : "Enrolar"}
              </button>
              {mfaActivo && (
                <button
                  type="button"
                  onClick={restablecer}
                  className="btn-ghost px-2.5 text-[12px]"
                >
                  Restablecer
                </button>
              )}
            </div>
          </div>
          {tercero && !mfaActivo && (
            <span className="text-[11.5px] text-high">
              Una cuenta de un tercero no entra sin MFA (ADR-27).
            </span>
          )}
          {enrolado && <MfaSecret enrollment={enrolado} />}
        </div>

        {error && (
          <div
            role="alert"
            className="border border-dashed border-high/70 px-2.5 py-1.5 font-mono text-[10.5px] text-high"
          >
            {error}
          </div>
        )}

        <div className="flex items-center justify-end gap-2 border-t border-border-dim pt-3">
          <button onClick={onClose} disabled={saving} className="btn-ghost px-3.5">
            Cerrar
          </button>
          <button onClick={guardar} disabled={saving} className="btn px-3.5">
            {saving ? "Guardando…" : "Guardar cambios"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

/**
 * Activa el segundo factor de la cuenta propia. Con MFA activo no se puede volver a
 * enrolar desde la sesión, porque una sesión robada lo desactivaría: lo restablece un
 * administrador.
 */
export function MfaCard() {
  const { me, adoptToken } = useAuth();
  const [enrolado, setEnrolado] = useState<MfaEnrollment | null>(null);
  const [codigo, setCodigo] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function empezar() {
    setBusy(true);
    setError(null);
    setMsg(null);
    try {
      setEnrolado(await api.post<MfaEnrollment>("/auth/mfa/enroll"));
    } catch (e) {
      setError(errorDe(e));
    } finally {
      setBusy(false);
    }
  }

  async function confirmar() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.post<TokenRefresh>("/auth/mfa/confirm", { otp: codigo.trim() });
      await adoptToken(r);
      setEnrolado(null);
      setCodigo("");
      setMsg("MFA activado: desde ahora el ingreso pide el código. Tus otras sesiones se cerraron.");
    } catch (e) {
      setError(errorDe(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="mt-3 flex flex-col gap-2.5 border border-border p-3.5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-[13.5px]">Segundo factor (MFA)</span>
        <span className={`font-mono text-[10px] ${me?.mfa_enabled ? "text-low" : "text-muted-2"}`}>
          {me?.mfa_enabled ? "activo" : "sin activar"}
        </span>
      </div>

      {me?.mfa_enabled ? (
        <p className="text-[12px] text-muted">
          El ingreso pide un código de tu app autenticadora. Si perdés el dispositivo, lo
          restablece un administrador.
        </p>
      ) : enrolado ? (
        <>
          <MfaSecret enrollment={enrolado} />
          <div className="flex items-end gap-3">
            <label className="flex flex-col gap-1">
              <span className="font-mono text-[10px] tracking-mono text-muted">
                CÓDIGO DE LA APP
              </span>
              <input
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={8}
                value={codigo}
                onChange={(e) => setCodigo(e.target.value)}
                className="ctl h-[34px] w-[140px] text-center font-mono tracking-[.3em]"
                placeholder="000000"
              />
            </label>
            <button
              onClick={confirmar}
              disabled={busy || codigo.trim().length < 6}
              className="btn px-4"
            >
              {busy ? "Verificando…" : "Confirmar y activar"}
            </button>
          </div>
        </>
      ) : (
        <div className="flex items-center gap-3">
          <button onClick={empezar} disabled={busy} className="btn px-4">
            Activar MFA
          </button>
          <span className="text-[12px] text-muted">
            Un código de seis dígitos que cambia cada 30 s, además de la contraseña.
          </span>
        </div>
      )}

      {error && <span className="text-[12px] text-high">{error}</span>}
      {msg && <span className="text-[12px] text-low">{msg}</span>}
    </section>
  );
}
