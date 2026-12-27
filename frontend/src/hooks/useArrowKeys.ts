import { useEffect } from "react";

/**
 * Navegación con `←` / `→` en la cola de investigación. Ignora el evento si el foco
 * está en un campo de texto.
 */
export function useArrowKeys(
  onPrev: () => void,
  onNext: () => void,
  enabled = true,
): void {
  useEffect(() => {
    if (!enabled) return;

    const isTyping = (el: EventTarget | null): boolean => {
      const node = el as HTMLElement | null;
      if (!node) return false;
      const tag = node.tagName;
      return (
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        node.isContentEditable === true
      );
    };

    const onKey = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (isTyping(e.target)) return;
      if (e.key === "ArrowLeft") {
        e.preventDefault();
        onPrev();
      } else if (e.key === "ArrowRight") {
        e.preventDefault();
        onNext();
      }
    };

    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onPrev, onNext, enabled]);
}
