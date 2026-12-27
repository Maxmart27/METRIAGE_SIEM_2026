// Aviso global de que el backbone está vacío. Lo ve quien puede actuar
// (`backbone:read` sin alcance), y sólo si no hay un período de observación abierto o
// en revisión, porque entonces el vacío es lo esperado.

import { Link } from "react-router-dom";
import { api } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { BackboneStatus } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";

export function BackboneBanner() {
  const { me, can } = useAuth();
  const visible = Boolean(me) && can("backbone:read") && !me?.restricted;
  const estado = useApi(() => api.get<BackboneStatus>("/backbone/status"), [visible], {
    enabled: visible,
    pollMs: 120_000,
  });

  const d = estado.data;
  if (!visible || !d || !d.live_backbone_empty) return null;
  const enCurso = d.periods.some((p) => p.status === "open" || p.status === "in_review");
  if (enCurso) return null;

  return (
    <div
      role="status"
      className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-dashed border-high/70
                 bg-bg px-4 py-1.5 font-mono text-[11.5px] text-high"
    >
      <span>
        El backbone vivo está vacío: todo el tráfico de la red se ve como «nunca visto» y la
        bandeja se llena de alertas de novedad.
      </span>
      <Link to="/settings?section=backbone" className="underline hover:text-txt">
        Abrir un período de observación
      </Link>
    </div>
  );
}
