import { useCallback, useRef, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { NotificationItem, NotificationsResponse } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { useDismiss } from "@/hooks/useDismiss";
import { incidentCode, timeAgo } from "@/lib/format";
import { IconBell } from "./icons";

/** Cada cuánto se consultan los avisos. */
const POLL_MS = 30_000;

function queDice(n: NotificationItem): string {
  return n.kind === "sla_breach"
    ? "SLA vencido sin respuesta"
    : `${n.actor ?? "Un analista"} te escaló un caso`;
}

/**
 * Campana de avisos: escalaciones al líder y SLA vencidos, con el texto enmascarado
 * según el rol. Abrir uno lo marca como leído y lleva al análisis.
 */
export function NotificationBell() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  useDismiss(ref, open, close);

  const habilitada = can("alerts:read");
  const avisos = useApi<NotificationsResponse>(
    () => api.get("/notifications?limit=15"),
    [],
    { pollMs: POLL_MS, enabled: habilitada },
  );

  if (!habilitada) return null;

  const items = avisos.data?.items ?? [];
  const sinLeer = avisos.data?.unread ?? 0;

  const abrir = async (n: NotificationItem) => {
    setOpen(false);
    if (!n.read_at) {
      try {
        await api.post(`/notifications/${n.id}/read`);
      } catch {
        /* marcarlo no es condición para abrir el caso */
      }
      avisos.reload();
    }
    navigate(`/analysis?incident=${n.alert_id}`);
  };

  const leerTodo = async () => {
    setError(null);
    try {
      await api.post("/notifications/read-all");
    } catch {
      setError("No se pudieron marcar como leídos.");
    }
    avisos.reload();
  };

  return (
    <div className="relative" ref={ref}>
      <button
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-label={sinLeer ? `Notificaciones: ${sinLeer} sin leer` : "Notificaciones"}
        title="Notificaciones"
        className="relative flex h-[30px] w-[34px] items-center justify-center border
                   border-border transition-colors hover:border-accent"
      >
        <IconBell width={15} height={15} />
        {sinLeer > 0 && (
          <span
            className="absolute -right-1.5 -top-1.5 min-w-[16px] bg-critical px-1
                       font-mono text-[9.5px] leading-[16px] text-white"
          >
            {sinLeer > 99 ? "99+" : sinLeer}
          </span>
        )}
      </button>

      {open && (
        <div className="absolute right-0 z-20 mt-1 w-80 border border-border bg-panel shadow-xl">
          <div className="flex items-center justify-between border-b border-border-dim px-3 py-2">
            <span className="font-mono text-[10px] tracking-mono text-muted">
              NOTIFICACIONES {sinLeer > 0 ? `· ${sinLeer} SIN LEER` : ""}
            </span>
            {sinLeer > 0 && (
              <button
                onClick={leerTodo}
                className="text-[11.5px] text-muted transition-colors hover:text-accent"
              >
                Marcar todo leído
              </button>
            )}
          </div>

          {error && <p className="px-3 pt-2 text-[12px] text-high">{error}</p>}
          {items.length === 0 ? (
            <p className="px-3 py-4 text-center text-[12px] text-muted">Sin avisos.</p>
          ) : (
            <ul className="max-h-[360px] overflow-y-auto">
              {items.map((n) => (
                <li key={n.id} className="border-b border-border-dim last:border-b-0">
                  <button
                    onClick={() => abrir(n)}
                    className="flex w-full flex-col gap-0.5 px-3 py-2 text-left
                               transition-colors hover:bg-panel-alt"
                  >
                    <span className="flex items-center gap-1.5 text-[12.5px]">
                      {!n.read_at && <span className="text-accent">●</span>}
                      <span className={n.kind === "sla_breach" ? "text-critical" : "text-high"}>
                        {queDice(n)}
                      </span>
                    </span>
                    <span className="truncate text-[12px] text-txt-strong" title={n.title ?? ""}>
                      {incidentCode(n.alert_id)} · {n.title ?? "Incidente"}
                    </span>
                    <span className="font-mono text-[10px] text-muted-2">
                      {n.severity} · {timeAgo(n.created_at)}
                    </span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
