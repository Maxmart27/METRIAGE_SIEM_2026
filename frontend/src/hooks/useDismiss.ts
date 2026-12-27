import { useEffect, type RefObject } from "react";

export type DismissReason = "outside" | "escape";

/**
 * Cierra un popup con clic afuera o Escape. `onClose` recibe el motivo, para
 * devolver el foco al botón sólo si se cerró con el teclado.
 */
export function useDismiss(
  ref: RefObject<HTMLElement>,
  open: boolean,
  onClose: (reason: DismissReason) => void,
): void {
  useEffect(() => {
    if (!open) return;
    const onMouseDown = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) onClose("outside");
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose("escape");
    };
    document.addEventListener("mousedown", onMouseDown);
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("mousedown", onMouseDown);
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [ref, open, onClose]);
}
