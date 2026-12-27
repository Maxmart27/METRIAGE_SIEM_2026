import { useState } from "react";
import { ApiError, api } from "@/api/client";
import type { AlertListItem, EscalateResult } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { timeAgo } from "@/lib/format";

// Escalación al líder y plazo de atención. El analista asignado sigue a cargo y un
// líder queda como corresponsable. El SLA es el tiempo hasta la primera acción
// humana: asignar, cambiar el estado, dar un veredicto o escalar.

/** ¿Alguien ya actuó sobre la alerta? El criterio de `services/maintenance/sla.py`. */
function atendida(a: AlertListItem): boolean {
  return a.status !== "open" || a.assigned_to !== null || a.escalated_at !== null;
}

type EstadoSla =
  | { kind: "sin_plazo" }
  | { kind: "atendida" }
  | { kind: "corriendo"; minutos: number }
  | { kind: "vencido" };

export function estadoSla(a: AlertListItem, ahora: number = Date.now()): EstadoSla {
  if (!a.sla_deadline) return { kind: "sin_plazo" };
  if (a.sla_breached) return { kind: "vencido" };
  if (atendida(a)) return { kind: "atendida" };
  const restan = (new Date(a.sla_deadline).getTime() - ahora) / 60_000;
  // Puede estar vencida y todavía sin marcar: la pasada de SLA corre cada minuto.
  return restan <= 0 ? { kind: "vencido" } : { kind: "corriendo", minutos: Math.ceil(restan) };
}

function minutosTexto(m: number): string {
  if (m < 60) return `${m} min`;
  const h = Math.floor(m / 60);
  const r = m % 60;
  return r ? `${h} h ${r} min` : `${h} h`;
}

/**
 * Una línea para la bandeja y el análisis: escalada, SLA vencido o el tiempo que
 * queda. Una alerta atendida a tiempo no muestra nada.
 */
export function SlaBadge({ alert: a }: { alert: AlertListItem }) {
  const sla = estadoSla(a);
  if (a.escalated_at) {
    return (
      <span
        className="text-high"
        title={a.escalation_reason ?? (a.escalated_auto ? "SLA vencido sin respuesta" : "")}
      >
        ▲ escalada a {a.escalated_to_name ?? "un líder"}
        {a.escalated_auto ? " (SLA vencido)" : ""}
      </span>
    );
  }
  if (sla.kind === "vencido") {
    return <span className="text-critical">● SLA vencido sin respuesta</span>;
  }
  if (sla.kind === "corriendo") {
    return (
      <span
        className={sla.minutos <= 5 ? "text-medium" : "text-muted-2"}
        title={`Plazo de atención: ${new Date(a.sla_deadline as string).toLocaleString()}`}
      >
        SLA {minutosTexto(sla.minutos)}
      </span>
    );
  }
  return null;
}

/**
 * «Escalar al líder» con un clic, sin motivo obligatorio. Deshabilitado sin
 * `alerts:write` o si ya se escaló; los demás rechazos (cerrada, sin líder activo) los
 * responde la API con un 409.
 */
export function EscalateButton({
  alert: a,
  onEscalated,
  className = "btn-ghost",
}: {
  alert: AlertListItem;
  onEscalated: () => void;
  className?: string;
}) {
  const { can } = useAuth();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const permitido = can("alerts:write");
  const escalada = a.escalated_at !== null;

  const escalar = async () => {
    setBusy(true);
    setMsg(null);
    try {
      const r = await api.post<EscalateResult>(`/alerts/${a.id}/escalate`);
      setMsg(r.autoasignada ? "Escalada · quedó asignada a vos" : "Escalada al líder");
      onEscalated();
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : "No se pudo escalar.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <span className="inline-flex flex-col gap-1">
      <button
        onClick={escalar}
        disabled={busy || !permitido || escalada}
        title={
          !permitido
            ? "Tu rol no puede escalar incidentes"
            : escalada
              ? `Ya escalada a ${a.escalated_to_name ?? "un líder"}`
              : "Suma a un líder como corresponsable y le avisa; vos seguís a cargo"
        }
        className={className}
      >
        {busy ? "Escalando…" : escalada ? "Escalada al líder" : "Escalar al líder"}
      </button>
      {msg && <span className="font-mono text-[10.5px] text-muted">{msg}</span>}
    </span>
  );
}

/** Bloque del análisis: a quién se escaló, cuándo, quién y por qué. */
export function EscalationNotice({ alert: a }: { alert: AlertListItem }) {
  // Vencida y sin escalar: la escalación automática está apagada o no había líder.
  if (!a.escalated_at && !a.sla_breached) return null;
  const hace = a.escalated_at ? timeAgo(a.escalated_at) : null;
  return (
    <section className="border border-high/50 bg-panel-alt p-3">
      <div className="font-mono text-[10px] tracking-mono text-high">
        {a.escalated_at ? "ESCALADA AL LÍDER" : "SLA VENCIDO SIN RESPUESTA"}
      </div>
      {a.escalated_at ? (
        <>
          <p className="mt-1 text-[13px]">
            {a.escalated_to_name ?? "Un líder"} quedó como corresponsable
            {a.escalated_auto
              ? " porque el SLA venció sin respuesta."
              : ` a pedido de ${a.escalated_by_name ?? "un analista"}.`}
          </p>
          {a.escalation_reason && (
            <p className="mt-1 text-[12.5px] text-muted">{a.escalation_reason}</p>
          )}
          <p className="mt-1 font-mono text-[11px] text-muted-2">
            {hace === "ahora" ? "recién" : `hace ${hace}`}
          </p>
        </>
      ) : (
        <p className="mt-1 text-[13px]">
          Nadie la atendió dentro de su plazo y no se escaló sola: la escalación automática
          está apagada o no había un líder disponible.
        </p>
      )}
    </section>
  );
}
