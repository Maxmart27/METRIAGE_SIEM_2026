import { useEffect, type ReactNode } from "react";

interface Props {
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: ReactNode;
  /** Clase de ancho máximo del panel. */
  width?: string;
}

/** Ventana emergente. Se cierra con clic afuera o Escape. */
export function Modal({ title, subtitle, onClose, children, width = "max-w-[560px]" }: Props) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="fixed inset-0 z-50 grid place-items-center bg-black/65 p-4"
      onClick={onClose}
    >
      <div
        className={`w-full ${width} border border-border bg-panel shadow-2xl`}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 border-b border-border px-4 py-3">
          <div className="flex flex-col gap-0.5">
            <h3 className="text-[16px] leading-tight">{title}</h3>
            {subtitle && (
              <p className="font-mono text-[10.5px] text-muted-2">{subtitle}</p>
            )}
          </div>
          <button
            onClick={onClose}
            aria-label="Cerrar"
            className="text-[15px] leading-none text-muted transition-colors hover:text-txt"
          >
            ✕
          </button>
        </div>
        <div className="p-4">{children}</div>
      </div>
    </div>
  );
}
