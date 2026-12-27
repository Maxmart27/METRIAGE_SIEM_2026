import {
  useCallback,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
} from "react";
import { createPortal } from "react-dom";
import { IconKebab } from "./icons";

export interface RowAction {
  label: string;
  icon?: ReactNode;
  onSelect: () => void;
}

const GAP = 4; // separación entre el botón y el menú

/**
 * Botón ⋮ con las acciones de una fila (patrón ARIA menu button).
 *
 * El menú va en un portal con posición fija porque la tabla recorta lo que se le sale.
 * Se abre debajo del botón, o arriba si no entra. La posición se calcula una vez, así
 * que cualquier scroll o cambio de tamaño lo cierra.
 */
export function RowActionsMenu({ label, actions }: { label: string; actions: RowAction[] }) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; right: number } | null>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const menuId = useId();

  const close = useCallback((refocus: boolean) => {
    setOpen(false);
    setPos(null);
    if (refocus) buttonRef.current?.focus();
  }, []);

  // El menú se monta oculto, se mide y se ubica antes del primer pintado.
  useLayoutEffect(() => {
    if (!open || !buttonRef.current || !menuRef.current) return;
    const r = buttonRef.current.getBoundingClientRect();
    const h = menuRef.current.offsetHeight;
    const fitsBelow = r.bottom + GAP + h <= window.innerHeight;
    setPos({
      top: fitsBelow ? r.bottom + GAP : Math.max(GAP, r.top - GAP - h),
      right: window.innerWidth - r.right,
    });
  }, [open]);

  // Ya ubicado, el foco pasa al primer ítem.
  useEffect(() => {
    if (open && pos) menuRef.current?.querySelector<HTMLElement>('[role="menuitem"]')?.focus();
  }, [open, pos]);

  useEffect(() => {
    if (!open) return;
    const inside = (t: EventTarget | null) =>
      !!t && (menuRef.current?.contains(t as Node) || buttonRef.current?.contains(t as Node));
    const onMouseDown = (e: MouseEvent) => {
      if (!inside(e.target)) close(false);
    };
    const onScroll = (e: Event) => {
      if (!inside(e.target)) close(false);
    };
    const onResize = () => close(false);
    document.addEventListener("mousedown", onMouseDown);
    // En captura: el que se desplaza es el <main> del Layout, no la ventana.
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onResize);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onResize);
    };
  }, [open, close]);

  const onMenuKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const items = Array.from(
      menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [],
    );
    const i = items.indexOf(document.activeElement as HTMLElement);
    const go = (j: number) => items[(j + items.length) % items.length]?.focus();
    switch (e.key) {
      case "ArrowDown":
        e.preventDefault();
        go(i + 1);
        break;
      case "ArrowUp":
        e.preventDefault();
        go(i - 1);
        break;
      case "Home":
        e.preventDefault();
        go(0);
        break;
      case "End":
        e.preventDefault();
        go(items.length - 1);
        break;
      case "Escape":
      case "Tab": // el portal está al final del <body>: Tab saldría de la página
        e.preventDefault();
        close(true);
        break;
    }
  };

  return (
    <>
      <button
        ref={buttonRef}
        type="button"
        aria-label={label}
        title="Acciones"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={() => (open ? close(false) : setOpen(true))}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            setOpen(true);
          }
        }}
        className={`grid h-6 w-5 place-items-center transition-colors hover:text-accent ${
          open ? "text-accent" : "text-muted-2"
        }`}
      >
        <IconKebab width={14} height={14} />
      </button>

      {open &&
        createPortal(
          <div
            ref={menuRef}
            id={menuId}
            role="menu"
            aria-label={label}
            onKeyDown={onMenuKeyDown}
            style={pos ?? { top: 0, right: 0, visibility: "hidden" }}
            className="fixed z-40 min-w-[210px] border border-border bg-panel py-1 shadow-xl"
          >
            {actions.map((a) => (
              <button
                key={a.label}
                type="button"
                role="menuitem"
                tabIndex={-1}
                onClick={() => {
                  close(false);
                  a.onSelect();
                }}
                className="flex w-full items-center gap-2.5 px-3 py-2 text-left text-[12.5px]
                           text-muted outline-none transition-colors hover:bg-panel-alt
                           hover:text-txt-strong focus:bg-panel-alt focus:text-txt-strong"
              >
                {a.icon && <span className="shrink-0 text-muted-2">{a.icon}</span>}
                {a.label}
              </button>
            ))}
          </div>,
          document.body,
        )}
    </>
  );
}
