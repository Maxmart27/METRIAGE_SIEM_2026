import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/auth/AuthContext";
import { IconShield } from "@/components/icons";
import { MIN_PASSWORD_LENGTH, passwordProblem } from "@/lib/password";

/**
 * Cambio obligatorio de contraseña en el primer ingreso. Mientras rige
 * `must_change_password`, la API responde 403 en todo lo que no sea `/auth/me`,
 * `/auth/change-password` y `/auth/logout`.
 */
export function ChangePassword() {
  const { me, changePassword, logout, homeRoute } = useAuth();
  const navigate = useNavigate();

  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const problema = passwordProblem(next, repeat, current);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (submitting || problema) return;
    setSubmitting(true);
    setError(null);
    try {
      await changePassword(current, next);
      navigate(homeRoute, { replace: true });
    } catch (err) {
      setError(err instanceof Error ? err.message : "no se pudo cambiar la contraseña");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-full flex items-center justify-center bg-bg p-6">
      <div className="w-[520px] max-w-full border border-border bg-panel">
        <form onSubmit={onSubmit} className="flex flex-col items-center gap-5 px-10 pb-8 pt-9">
          <div className="flex items-center gap-2.5">
            <span className="grid h-[30px] w-[30px] place-items-center border border-border text-border">
              <IconShield width={17} height={17} />
            </span>
            <span className="flex flex-col">
              <span className="text-[19px] tracking-[.06em] text-border">METRIAGE</span>
              <span className="font-mono text-[9px] leading-none tracking-label text-muted-2">
                PRIMER INGRESO
              </span>
            </span>
          </div>

          <p className="max-w-[330px] text-center text-[12.5px] leading-relaxed text-muted">
            Entraste como {me?.username} con una contraseña temporal que puso el administrador.
            Elegí una propia para poder usar el sistema.
          </p>

          <div className="flex w-[300px] max-w-full flex-col gap-3">
            <Campo
              label="CONTRASEÑA TEMPORAL"
              value={current}
              onChange={setCurrent}
              autoComplete="current-password"
              autoFocus
            />
            <Campo
              label="CONTRASEÑA NUEVA"
              value={next}
              onChange={setNext}
              autoComplete="new-password"
              hint={`mínimo ${MIN_PASSWORD_LENGTH} caracteres`}
            />
            <Campo
              label="REPETIR CONTRASEÑA"
              value={repeat}
              onChange={setRepeat}
              autoComplete="new-password"
            />

            <button
              type="submit"
              disabled={submitting || !current || !!problema}
              className="btn h-[38px] text-[15px]"
            >
              {submitting ? "Guardando…" : "Cambiar y entrar"}
            </button>

            {(error || (problema && repeat)) && (
              <div
                role="alert"
                className="border border-dashed border-high/70 px-2.5 py-1.5
                           text-center font-mono text-[10.5px] text-high"
              >
                {error ?? problema}
              </div>
            )}

            <button
              type="button"
              onClick={() => {
                logout();
                navigate("/login", { replace: true });
              }}
              className="text-[11.5px] text-muted-2 underline decoration-dotted hover:text-muted"
            >
              Salir e iniciar sesión con otra cuenta
            </button>
          </div>
        </form>

      </div>
    </div>
  );
}

function Campo({
  label,
  value,
  onChange,
  autoComplete,
  autoFocus,
  hint,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  autoComplete: string;
  autoFocus?: boolean;
  hint?: string;
}) {
  return (
    <label className="flex flex-col gap-1">
      <span className="flex items-baseline justify-between gap-2">
        <span className="font-mono text-[10px] tracking-mono text-muted">{label}</span>
        {hint && <span className="font-mono text-[9px] text-muted-3">{hint}</span>}
      </span>
      <input
        type="password"
        autoComplete={autoComplete}
        autoFocus={autoFocus}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className="h-[34px] border border-border bg-transparent px-2.5
                   font-mono text-[13px] text-txt outline-none placeholder:text-muted-3
                   focus:border-accent"
        placeholder="••••••••••"
      />
    </label>
  );
}
