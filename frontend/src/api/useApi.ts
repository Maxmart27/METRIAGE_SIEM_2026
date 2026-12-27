import { useCallback, useEffect, useRef, useState } from "react";

export interface UseApiOptions {
  /** Milisegundos entre refrescos automáticos. 0 / undefined = sin polling. */
  pollMs?: number;
  /** Si es `false`, no dispara ninguna petición (dependencias todavía nulas). */
  enabled?: boolean;
}

export interface UseApiResult<T> {
  data: T | null;
  /** Sólo la primera carga; los refrescos no lo activan. */
  loading: boolean;
  /** Hay un refresco en vuelo con datos viejos en pantalla. */
  refreshing: boolean;
  error: string | null;
  reload: () => void;
  /** Momento de la última respuesta correcta. */
  lastUpdated: Date | null;
}

/**
 * Un tick de polling (`poll`) se saltea si hay una petición en curso; un cambio de
 * dependencias o un `reload()` (`force`), nunca.
 */
type RunMode = "force" | "poll";

/**
 * Hook de fetching con auto-refresco opcional.
 *
 * - `loading` sólo se activa en la primera carga; los refrescos conservan los
 *   datos en pantalla y marcan `refreshing`.
 * - El polling se pausa con la pestaña en segundo plano y refresca al volver.
 * - Un cambio de dependencias siempre vuelve a pedir, y la respuesta tardía de una
 *   petición superada se descarta por número de generación. Sin eso, una pantalla
 *   sin `pollMs` quedaría con los datos del incidente anterior.
 */
export function useApi<T>(
  fetcher: () => Promise<T>,
  deps: unknown[] = [],
  opts: UseApiOptions = {},
): UseApiResult<T> {
  const { pollMs = 0, enabled = true } = opts;

  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(enabled);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);

  // Distingue la primera carga de un refresco. Es una ref para no renderizar de más.
  const loaded = useRef(false);
  const inFlight = useRef(false);
  // Generación de la petición vigente: las anteriores no tocan el estado.
  const seq = useRef(0);
  // El `fetcher` se recrea en cada render: se invoca siempre el último.
  const fetcherRef = useRef(fetcher);
  fetcherRef.current = fetcher;

  const run = useCallback((mode: RunMode = "force") => {
    if (!enabled) {
      setLoading(false);
      return;
    }
    // No encima peticiones si el backend responde más lento que el intervalo.
    if (mode === "poll" && inFlight.current) return;

    const id = ++seq.current;
    inFlight.current = true;

    if (loaded.current) setRefreshing(true);
    else setLoading(true);

    fetcherRef.current()
      .then((d) => {
        if (id !== seq.current) return; // petición superada
        setData(d);
        setError(null);
        setLastUpdated(new Date());
        loaded.current = true;
      })
      .catch((e) => {
        if (id !== seq.current) return;
        // Falló la primera carga de estas dependencias: lo que hay es de las anteriores.
        if (!loaded.current) setData(null);
        setError(e?.message ?? "error");
      })
      .finally(() => {
        // Si esta petición fue superada, la nueva sigue en vuelo: los flags son suyos.
        if (id !== seq.current) return;
        inFlight.current = false;
        setLoading(false);
        setRefreshing(false);
      });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, ...deps]);

  // Carga inicial y recarga al cambiar las dependencias.
  useEffect(() => {
    loaded.current = false;
    run("force");
  }, [run]);

  // Auto-refresco.
  useEffect(() => {
    if (!pollMs || !enabled) return;

    const tick = () => {
      if (!document.hidden) run("poll");
    };
    const id = window.setInterval(tick, pollMs);

    const onVisible = () => {
      if (!document.hidden) run("poll"); // al volver a la pestaña, refresca ya
    };
    document.addEventListener("visibilitychange", onVisible);

    return () => {
      window.clearInterval(id);
      document.removeEventListener("visibilitychange", onVisible);
    };
  }, [pollMs, enabled, run]);

  // Sin argumentos: pasado directo a un `onClick`, el evento no puede llegar como modo.
  const reload = useCallback(() => run("force"), [run]);

  return { data, loading, refreshing, error, reload, lastUpdated };
}
