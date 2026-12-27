import { useState } from "react";
import { ApiError, api } from "@/api/client";
import { useAuth } from "@/auth/AuthContext";
import { incidentCode } from "@/lib/format";

/**
 * Informe técnico del incidente en PDF. Lo arma la API enmascarado según el rol y
 * exige `alerts:export`, porque el archivo sale de la consola. Con el incidente
 * abierto sale rotulado «preliminar».
 */
export function downloadIncidentReport(id: number): Promise<void> {
  return api.download(`/alerts/${id}/report.pdf`, `${incidentCode(id)}-informe-tecnico.pdf`);
}

export function IncidentReportButton({
  alertId,
  className = "btn-ghost",
}: {
  alertId: number;
  className?: string;
}) {
  const { can } = useAuth();
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  if (!can("alerts:export")) return null;

  const descargar = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await downloadIncidentReport(alertId);
    } catch (e) {
      setMsg(e instanceof ApiError ? e.message : "No se pudo generar el informe.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <span className="inline-flex flex-col gap-1">
      <button
        onClick={descargar}
        disabled={busy}
        title="Detalle, explicación, veredicto, playbook y huella de auditoría"
        className={className}
      >
        {busy ? "Generando…" : "Informe técnico (PDF)"}
      </button>
      {msg && <span className="font-mono text-[10.5px] text-critical">{msg}</span>}
    </span>
  );
}
