import { useEffect, useState } from "react";
import { useAuth } from "@/auth/AuthContext";
import { useTheme } from "@/hooks/useTheme";
import type { Theme } from "@/lib/theme";

const OPTIONS: Array<{ value: Theme; label: string }> = [
  { value: "dark", label: "Oscuro" },
  { value: "light", label: "Claro" },
];

/**
 * «Tema de la interfaz». Elegir una tarjeta lo aplica como vista previa; «Guardar
 * preferencia» lo persiste en este navegador y para este usuario. Restablecer o salir de
 * la sección sin guardar descarta la vista previa.
 */
export function ThemePicker() {
  const { me } = useAuth();
  const { theme, dirty, preview, save, revert } = useTheme();
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => revert, [revert]);

  function onSave() {
    save();
    setMsg(`Preferencia guardada para ${me?.username ?? "este usuario"}.`);
  }

  return (
    <section className="flex flex-col gap-3 border border-border p-3.5">
      <span className="font-mono text-[10px] tracking-mono text-muted">TEMA DE LA INTERFAZ</span>

      <div role="radiogroup" aria-label="Tema de la interfaz" className="flex flex-wrap gap-3">
        {OPTIONS.map((o) => (
          <ThemeCard
            key={o.value}
            value={o.value}
            label={o.label}
            active={theme === o.value}
            onSelect={() => {
              setMsg(null);
              preview(o.value);
            }}
          />
        ))}
      </div>

      <div className="flex items-center justify-end gap-2">
        {msg && <span className="mr-auto font-mono text-[11px] text-low">{msg}</span>}
        <button
          type="button"
          onClick={() => {
            setMsg(null);
            revert();
          }}
          disabled={!dirty}
          className="btn-ghost"
        >
          Restablecer
        </button>
        <button type="button" onClick={onSave} disabled={!dirty} className="btn px-4">
          Guardar preferencia
        </button>
      </div>
    </section>
  );
}

function ThemeCard({
  value,
  label,
  active,
  onSelect,
}: {
  value: Theme;
  label: string;
  active: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      role="radio"
      aria-checked={active}
      onClick={onSelect}
      className={`flex w-[260px] max-w-full flex-col gap-2 border p-2 text-left transition-colors ${
        active ? "border-accent bg-panel-alt" : "border-border-soft hover:border-border"
      }`}
    >
      <Thumbnail theme={value} />
      <span className="flex items-center gap-2 text-[13px]">
        {/* Radio cuadrado, como el resto de los controles */}
        <span
          aria-hidden="true"
          className={`grid h-[15px] w-[15px] shrink-0 place-items-center border ${
            active ? "border-border bg-nav-active" : "border-muted-2"
          }`}
        >
          {active && <span className="h-[7px] w-[7px] bg-on-accent" />}
        </span>
        {label}
        {active && (
          <span className="ml-auto font-mono text-[9.5px] tracking-mono text-accent">ACTIVO</span>
        )}
      </span>
    </button>
  );
}

/**
 * Miniatura de la interfaz en el tema que representa. `data-theme` redefine las
 * variables de color en su subárbol, así que usa las mismas clases que el resto.
 */
function Thumbnail({ theme }: { theme: Theme }) {
  return (
    <div
      data-theme={theme}
      aria-hidden="true"
      className="h-[118px] overflow-hidden border border-border-soft bg-bg"
    >
      <div className="flex h-[18px] items-center gap-1.5 border-b border-border-hair bg-bar px-2">
        <span className="h-2 w-2 border border-border" />
        <span className="h-[3px] w-7 bg-accent" />
        <span className="h-[3px] w-5 bg-border-soft" />
        <span className="h-[3px] w-5 bg-border-soft" />
      </div>
      <div className="flex flex-col gap-2 p-2.5">
        <span className="block h-[5px] w-1/2 bg-nav-active" />
        <div className="grid grid-cols-3 gap-1.5">
          {[0, 1, 2].map((i) => (
            <span key={i} className="h-7 border border-border bg-panel" />
          ))}
        </div>
        <span className="block h-[3px] w-4/5 bg-border-soft" />
        <span className="block h-[3px] w-1/2 bg-border-hair" />
      </div>
    </div>
  );
}
