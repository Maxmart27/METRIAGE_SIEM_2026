import { useCallback, useEffect, useId, useRef, useState } from "react";
import { NavLink, useLocation } from "react-router-dom";
import { useAuth } from "@/auth/AuthContext";
import { useDismiss, type DismissReason } from "@/hooks/useDismiss";
import { IconShield } from "./icons";

interface Item {
  to: string;
  label: string;
  perm?: string;
}

// La navegación se arma con los permisos efectivos (`GET /auth/me`), no con el
// nombre del rol.
const OPERATIONS: Item[] = [
  { to: "/dashboard", label: "Dashboard", perm: "dashboard:read" },
  { to: "/incidents", label: "Incidentes", perm: "alerts:read" },
  { to: "/graph", label: "Grafo", perm: "graph:read" },
  { to: "/search", label: "Búsqueda", perm: "logs:search" },
  { to: "/analysis", label: "IA Análisis", perm: "alerts:read" },
];

// Menú «Sistema». Reportes reusa las métricas del Dashboard y exige su mismo permiso.
const SYSTEM: Item[] = [
  { to: "/reports", label: "Reportes", perm: "dashboard:read" },
  { to: "/settings", label: "Configuración", perm: "dashboard:read" },
  // El auditor externo sólo ve este ítem.
  { to: "/audit", label: "Auditoría", perm: "audit:read" },
];

const TAB =
  "flex h-full items-center border-x px-3.5 text-[13px] whitespace-nowrap transition-colors";
const TAB_ACTIVE = "border-border bg-nav-active text-on-accent";
const TAB_IDLE = "border-transparent text-muted hover:text-txt";

/** Barra superior: marca, operaciones y «Sistema». */
export function AppBar() {
  const { can } = useAuth();
  const operations = OPERATIONS.filter((i) => !i.perm || can(i.perm));

  return (
    <header className="relative z-30 flex h-[45px] shrink-0 items-stretch border-b border-border bg-bar">
      <div className="flex shrink-0 items-center gap-2 border-r border-border-hair px-4">
        <span className="grid h-[22px] w-[22px] shrink-0 place-items-center border border-border text-border">
          <IconShield width={13} height={13} />
        </span>
        <span className="text-[14px] tracking-[.05em]">METRIAGE</span>
      </div>

      {/* El scroll horizontal va sólo acá: si abarcara «Sistema», recortaría su popup. */}
      <nav aria-label="Operaciones" className="flex min-w-0 items-stretch overflow-x-auto">
        {operations.map(({ to, label }) => (
          <NavLink
            key={to}
            to={to}
            className={({ isActive }) => `${TAB} ${isActive ? TAB_ACTIVE : TAB_IDLE}`}
          >
            {label}
          </NavLink>
        ))}
      </nav>

      <div className="ml-auto flex shrink-0 items-stretch">
        <SystemMenu />
      </div>
    </header>
  );
}

/**
 * Popup «Sistema ▾». Es un disclosure (botón con `aria-expanded` y enlaces) y no un
 * ARIA `menu`, porque es navegación y no una lista de acciones.
 */
function SystemMenu() {
  const { can } = useAuth();
  const { pathname } = useLocation();
  const [open, setOpen] = useState(false);
  const wrapRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const panelId = useId();

  const items = SYSTEM.filter((i) => !i.perm || can(i.perm));

  const close = useCallback((reason: DismissReason) => {
    setOpen(false);
    if (reason === "escape") buttonRef.current?.focus();
  }, []);
  useDismiss(wrapRef, open, close);

  // Navegar lo cierra.
  useEffect(() => setOpen(false), [pathname]);

  if (!items.length) return null;

  // Dentro de una de sus pantallas, el botón se muestra activo y con su nombre.
  const current = items.find((i) => pathname === i.to || pathname.startsWith(`${i.to}/`));

  return (
    <div ref={wrapRef} className="relative flex items-stretch border-l border-border-hair">
      <button
        ref={buttonRef}
        type="button"
        aria-expanded={open}
        aria-controls={panelId}
        onClick={() => setOpen((v) => !v)}
        className={`${TAB} gap-2 ${
          current ? TAB_ACTIVE : open ? "border-border bg-panel-alt text-txt" : TAB_IDLE
        }`}
      >
        {current ? current.label : "Sistema"}
        <span aria-hidden="true" className="text-[11px]">
          {open ? "▴" : "▾"}
        </span>
      </button>

      {open && (
        <div
          id={panelId}
          className="absolute right-0 top-full z-40 w-[226px] border border-border bg-panel shadow-xl"
        >
          {items.map(({ to, label }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) =>
                `block px-3 py-2 text-[13px] transition-colors hover:bg-panel-alt hover:text-txt-strong ${
                  isActive ? "bg-panel-alt text-txt-strong" : "text-muted"
                }`
              }
            >
              {label}
            </NavLink>
          ))}
        </div>
      )}
    </div>
  );
}
