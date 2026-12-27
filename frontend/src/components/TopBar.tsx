import { useCallback, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/auth/AuthContext";
import { useDismiss } from "@/hooks/useDismiss";
import { analystName } from "@/lib/format";
import { IconSearch } from "./icons";
import { NotificationBell } from "./NotificationBell";

interface Props {
  title: string;
}

const MENU_ITEM =
  "w-full px-2 py-1.5 text-left text-[12.5px] text-muted transition-colors hover:bg-panel-alt hover:text-txt";

/** Fila del título de página: título, buscador global, notificaciones y menú de usuario. */
export function TopBar({ title }: Props) {
  const { me, logout } = useAuth();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  const closeMenu = useCallback(() => setMenuOpen(false), []);
  useDismiss(menuRef, menuOpen, closeMenu);

  const label = me ? analystName(me.full_name, me.username) : "—";
  const roleLabel = me?.roles?.[0] ?? (me?.is_superuser ? "admin" : "");

  return (
    <header className="flex h-[52px] shrink-0 items-center justify-between gap-4 border-b border-border px-4">
      <h1 className="min-w-0 truncate text-[17px] leading-tight">{title}</h1>

      <div className="flex items-center gap-2.5">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (q.trim()) navigate(`/graph?q=${encodeURIComponent(q.trim())}`);
          }}
          className="relative hidden md:block"
        >
          <span className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-muted-3">
            <IconSearch width={13} height={13} />
          </span>
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Buscar activo: IP, host, usuario…"
            className="h-[30px] w-[250px] border border-border bg-transparent
                       pl-7 pr-2.5 text-[12px] outline-none placeholder:text-muted-3
                       focus:border-accent"
          />
        </form>

        <NotificationBell />

        <div className="relative" ref={menuRef}>
          <button
            onClick={() => setMenuOpen((v) => !v)}
            aria-expanded={menuOpen}
            className="flex h-[30px] items-center gap-1.5 border border-border
                       px-2.5 text-[12px] transition-colors hover:border-accent"
          >
            {label}
            {roleLabel && (
              <span className="font-mono text-[9.5px] text-muted-2">· {roleLabel}</span>
            )}
            <span className="text-muted-2">▾</span>
          </button>

          {menuOpen && (
            <div className="absolute right-0 z-20 mt-1 w-56 border border-border bg-panel p-2 shadow-xl">
              <div className="border-b border-border-dim px-1 pb-2 font-mono text-[10px] leading-relaxed text-muted-2">
                <div className="text-txt-strong">{me?.username}</div>
                {me?.team && <div>equipo {me.team}</div>}
              </div>
              <button
                onClick={() => {
                  setMenuOpen(false);
                  navigate("/settings?section=accessibility");
                }}
                className={`mt-2 ${MENU_ITEM}`}
              >
                Accesibilidad
              </button>
              <button
                onClick={() => {
                  setMenuOpen(false);
                  navigate("/settings?section=users#mi-cuenta");
                }}
                className={MENU_ITEM}
              >
                Cambiar mi contraseña
              </button>
              <button
                onClick={() => {
                  setMenuOpen(false);
                  logout();
                  navigate("/login", { replace: true });
                }}
                className={MENU_ITEM}
              >
                Cerrar sesión
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
}
