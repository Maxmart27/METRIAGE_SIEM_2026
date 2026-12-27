import { useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { ApiError } from "@/api/client";
import { useAuth } from "@/auth/AuthContext";
import { IconShield } from "@/components/icons";

/** Lo que responde la API cuando la contraseña es correcta y falta el código. */
const MFA_REQUERIDO = "mfa_requerido";

/**
 * Ingreso contra `POST /auth/login`. El destino depende de los permisos (`homeRoute`), no
 * del nombre del rol. Con MFA activo la API responde `mfa_requerido` y el formulario pide
 * el código sin volver a pedir la contraseña.
 */
export function Login() {
  const { login, token, homeRoute, loading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [remember, setRemember] = useState(false);
  /** `null`: todavía no se pidió; string: paso del código de un solo uso. */
  const [otp, setOtp] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  // Con sesión no se muestra el login.
  if (token && !loading) {
    const from = (location.state as { from?: string } | null)?.from;
    return <Navigate to={from ?? homeRoute} replace />;
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting) return; // un doble envío dejaría dos entradas en `audit_log`
    setSubmitting(true);
    setError(null);
    try {
      await login(username.trim(), password, remember, otp?.trim() || undefined);
      const from = (location.state as { from?: string } | null)?.from;
      navigate(from ?? "/", { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && err.message === MFA_REQUERIDO) {
        setOtp(""); // contraseña correcta: falta el segundo factor
      } else {
        setError(err instanceof Error ? err.message : "no se pudo iniciar sesión");
        if (otp !== null) setOtp("");
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-full flex items-center justify-center bg-bg p-6">
      <div className="w-[520px] max-w-full border border-border bg-panel">
        <form
          onSubmit={onSubmit}
          className="flex flex-col items-center gap-5 px-10 pb-8 pt-9"
        >
          {/* Marca */}
          <div className="flex items-center gap-2.5">
            <span className="grid h-[30px] w-[30px] place-items-center border border-border text-border">
              <IconShield width={17} height={17} />
            </span>
            <span className="text-[19px] tracking-[.06em] text-border">METRIAGE</span>
          </div>

          <div className="flex w-[300px] max-w-full flex-col gap-3">
            <label className="flex flex-col gap-1">
              <span className="font-mono text-[10px] tracking-mono text-muted">USUARIO</span>
              <input
                autoFocus
                autoComplete="username"
                value={username}
                readOnly={otp !== null}
                onChange={(e) => setUsername(e.target.value)}
                className="h-[34px] border border-border bg-transparent px-2.5
                           text-[13px] text-txt outline-none placeholder:text-muted-3
                           focus:border-accent"
                placeholder="usuario"
              />
            </label>

            <label className="flex flex-col gap-1">
              <span className="font-mono text-[10px] tracking-mono text-muted">CONTRASEÑA</span>
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                readOnly={otp !== null}
                onChange={(e) => setPassword(e.target.value)}
                className="h-[34px] border border-border bg-transparent px-2.5
                           font-mono text-[13px] text-txt outline-none placeholder:text-muted-3
                           focus:border-accent"
                placeholder="••••••••••"
              />
            </label>

            {otp !== null && (
              <label className="flex flex-col gap-1">
                <span className="font-mono text-[10px] tracking-mono text-muted">
                  CÓDIGO DE UN SOLO USO
                </span>
                <input
                  autoFocus
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  pattern="[0-9 ]*"
                  maxLength={8}
                  value={otp}
                  onChange={(e) => setOtp(e.target.value)}
                  className="h-[34px] border border-accent bg-transparent px-2.5 text-center
                             font-mono text-[16px] tracking-[.3em] text-txt outline-none"
                  placeholder="000000"
                />
                <span className="text-[11px] text-muted">
                  El de tu app autenticadora. Cada código vale una sola vez.
                </span>
              </label>
            )}

            <div className="flex items-center justify-between text-[12px] text-muted">
              <label className="flex cursor-pointer select-none items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={remember}
                  onChange={(e) => setRemember(e.target.checked)}
                  className="h-[13px] w-[13px]"
                />
                Recordarme
              </label>
              <button
                type="button"
                disabled
                title="Recuperación de contraseña: no disponible"
                className="underline decoration-dotted disabled:cursor-not-allowed disabled:opacity-50"
              >
                ¿Olvidaste tu clave?
              </button>
            </div>

            <button
              type="submit"
              disabled={
                submitting || !username || !password || (otp !== null && otp.trim().length < 6)
              }
              className="btn h-[38px] text-[15px]"
            >
              {submitting ? "Verificando…" : otp !== null ? "Verificar código" : "Ingresar"}
            </button>
            {otp !== null && (
              <button
                type="button"
                onClick={() => {
                  setOtp(null);
                  setPassword("");
                  setError(null);
                }}
                className="text-[12px] text-muted underline decoration-dotted"
              >
                Usar otra cuenta
              </button>
            )}

            {/* Error en línea */}
            {error && (
              <div
                role="alert"
                className="border border-dashed border-high/70 px-2.5 py-1.5
                           text-center font-mono text-[10.5px] text-high"
              >
                {error}
              </div>
            )}
          </div>
        </form>

        <div className="border-t border-dashed border-border-soft px-10 py-4">
          <p className="font-mono text-[10px] leading-relaxed tracking-mono text-muted-3">
            <span className="font-bold text-txt">ME TRIAGE</span> es un producto de {"Fraga, Eugenia"} y {"Martin, Maximo"}
          </p>
        </div>
      </div>
    </div>
  );
}
