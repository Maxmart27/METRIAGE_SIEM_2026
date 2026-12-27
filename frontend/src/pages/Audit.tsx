import { useState } from "react";
import { api, ApiError } from "@/api/client";
import { useApi } from "@/api/useApi";
import type { AuditPage, AuditRow, ChainVerification } from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { Empty, ErrorMsg, Loading } from "@/components/States";
import { utcStamp } from "@/lib/format";

const PAGE = 100;

const OUTCOME_CLS: Record<string, string> = {
  success: "text-muted",
  failure: "text-high",
  denied: "text-critical",
};

/** Prefijos de acción frecuentes, para filtrar de un clic. */
const PREFIJOS = ["", "auth.", "authz.", "user.", "alert.", "feedback.", "pii.", "party.", "audit."];

/**
 * Registro de auditoría: quién hizo qué, desde dónde y con qué resultado, cada fila con su
 * eslabón de la cadena de hashes. Leerlo también queda auditado (PCI DSS 10.2.1.3). Quien
 * no ve al personal en claro recibe seudónimos estables: lo decide la API.
 */
export function AuditView() {
  const { can } = useAuth();
  const [prefijo, setPrefijo] = useState("");
  const [outcome, setOutcome] = useState("");
  const [actor, setActor] = useState("");
  // Se aplica al confirmar: cada consulta deja una fila `audit.read` en la auditoría.
  const [actorDraft, setActorDraft] = useState("");
  const [offset, setOffset] = useState(0);
  const [abierta, setAbierta] = useState<number | null>(null);
  const [verif, setVerif] = useState<ChainVerification | null>(null);
  const [verificando, setVerificando] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const params = new URLSearchParams({ limit: String(PAGE), offset: String(offset) });
  if (prefijo) params.set("action", prefijo);
  if (outcome) params.set("outcome", outcome);
  if (actor.trim()) params.set("actor", actor.trim());
  const qs = params.toString();

  const page = useApi(() => api.get<AuditPage>(`/audit?${qs}`), [qs], {
    enabled: can("audit:read"),
  });

  if (!can("audit:read")) {
    return (
      <p className="text-[13px] text-muted">
        Leer la auditoría pide el permiso <span className="font-mono">audit:read</span>.
      </p>
    );
  }

  async function verificar() {
    setVerificando(true);
    setError(null);
    try {
      setVerif(await api.get<ChainVerification>("/audit/verify"));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : String(e));
    } finally {
      setVerificando(false);
    }
  }

  const items = page.data?.items ?? [];
  const total = page.data?.total ?? 0;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-[15px]">Auditoría</h2>
        <button onClick={verificar} disabled={verificando} className="btn">
          {verificando ? "Verificando…" : "Verificar la cadena"}
        </button>
      </div>

      {verif && <Verificacion v={verif} />}
      {error && <span className="text-[12px] text-high">{error}</span>}

      <div className="flex flex-wrap items-end gap-2.5">
        <label className="flex flex-col gap-1">
          <span className="font-mono text-[10px] tracking-mono text-muted">ACCIÓN</span>
          <select
            value={prefijo}
            onChange={(e) => {
              setPrefijo(e.target.value);
              setOffset(0);
            }}
            className="ctl h-[30px] bg-panel text-[12px]"
          >
            {PREFIJOS.map((p) => (
              <option key={p} value={p}>
                {p || "todas"}
              </option>
            ))}
          </select>
        </label>
        <label className="flex flex-col gap-1">
          <span className="font-mono text-[10px] tracking-mono text-muted">RESULTADO</span>
          <select
            value={outcome}
            onChange={(e) => {
              setOutcome(e.target.value);
              setOffset(0);
            }}
            className="ctl h-[30px] bg-panel text-[12px]"
          >
            <option value="">todos</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
            <option value="denied">denied</option>
          </select>
        </label>
        <label className="flex flex-col gap-1">
          <span className="font-mono text-[10px] tracking-mono text-muted">CUENTA</span>
          <input
            value={actorDraft}
            onChange={(e) => setActorDraft(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                setActor(actorDraft);
                setOffset(0);
              }
            }}
            onBlur={() => {
              if (actorDraft !== actor) {
                setActor(actorDraft);
                setOffset(0);
              }
            }}
            placeholder="exacta + Enter"
            className="ctl h-[30px] w-[150px] text-[12px]"
          />
        </label>
        <span className="ml-auto font-mono text-[10.5px] text-muted-2">
          {total} fila{total === 1 ? "" : "s"} · las fechas, en UTC
        </span>
      </div>

      {page.loading ? (
        <Loading />
      ) : page.error ? (
        <ErrorMsg error={page.error} />
      ) : items.length === 0 ? (
        <Empty label="Ninguna fila con esos filtros." />
      ) : (
        <div className="overflow-x-auto border border-border">
          <table className="w-full min-w-[760px] text-left text-[12px]">
            <thead className="bg-table-head font-mono text-[9.5px] tracking-mono text-muted">
              <tr>
                <th className="px-2.5 py-2">CUÁNDO</th>
                <th className="px-2.5 py-2">QUIÉN</th>
                <th className="px-2.5 py-2">ACCIÓN</th>
                <th className="px-2.5 py-2">SOBRE</th>
                <th className="px-2.5 py-2">RESULTADO</th>
                <th className="px-2.5 py-2 text-right">ESLABÓN</th>
              </tr>
            </thead>
            <tbody>
              {items.map((r) => (
                <Fila
                  key={r.id}
                  r={r}
                  abierta={abierta === r.id}
                  onToggle={() => setAbierta(abierta === r.id ? null : r.id)}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {total > PAGE && (
        <div className="flex items-center justify-end gap-2 text-[12px]">
          <button
            className="btn-ghost px-2.5"
            disabled={offset === 0}
            onClick={() => setOffset(Math.max(0, offset - PAGE))}
          >
            ← Más nuevas
          </button>
          <span className="font-mono text-[11px] text-muted">
            {offset + 1}–{Math.min(offset + PAGE, total)} de {total}
          </span>
          <button
            className="btn-ghost px-2.5"
            disabled={offset + PAGE >= total}
            onClick={() => setOffset(offset + PAGE)}
          >
            Más viejas →
          </button>
        </div>
      )}
    </div>
  );
}

function Fila({ r, abierta, onToggle }: { r: AuditRow; abierta: boolean; onToggle: () => void }) {
  return (
    <>
      <tr
        onClick={onToggle}
        className="cursor-pointer border-t border-border-dim hover:bg-panel-alt"
      >
        <td className="whitespace-nowrap px-2.5 py-1.5 font-mono text-[11px] text-muted">
          {utcStamp(r.ts)}
        </td>
        <td className="px-2.5 py-1.5 font-mono text-[11.5px]">{r.actor ?? "—"}</td>
        <td className="px-2.5 py-1.5 font-mono text-[11.5px]">{r.action}</td>
        <td className="max-w-[220px] truncate px-2.5 py-1.5 font-mono text-[11px] text-muted" title={r.target ?? undefined}>
          {r.target ?? "—"}
        </td>
        <td className={`px-2.5 py-1.5 font-mono text-[11px] ${OUTCOME_CLS[r.outcome ?? ""] ?? "text-muted"}`}>
          {r.outcome ?? "—"}
        </td>
        <td
          className="px-2.5 py-1.5 text-right font-mono text-[10.5px] text-muted-2"
          title={r.row_hash ?? "anterior a la cadena (génesis)"}
        >
          {r.chain_seq != null ? `#${r.chain_seq} · ${(r.row_hash ?? "").slice(0, 10)}` : "génesis"}
        </td>
      </tr>
      {abierta && (
        <tr className="border-t border-dashed border-border-dim bg-panel-alt/50">
          <td colSpan={6} className="px-3 py-2">
            <div className="grid gap-1 font-mono text-[10.5px] text-muted">
              {(r.source_ip || r.user_agent) && (
                <div>
                  origen: {r.source_ip ?? "—"}
                  {r.forwarded_for ? ` (reenviado por ${r.forwarded_for})` : ""} ·{" "}
                  {r.user_agent ?? "—"}
                </div>
              )}
              {r.prev_hash && <div>eslabón anterior: {r.prev_hash}</div>}
              {r.row_hash && <div>este eslabón: {r.row_hash}</div>}
              <pre className="mt-1 whitespace-pre-wrap break-all text-[10.5px] text-txt">
                {JSON.stringify(r.payload, null, 2)}
              </pre>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function Verificacion({ v }: { v: ChainVerification }) {
  return (
    <div
      className={`border border-dashed px-3 py-2 text-[12px] ${
        v.integra ? "border-low/60 text-low" : "border-critical/60 text-critical"
      }`}
    >
      <div>
        {v.integra
          ? `Cadena íntegra: ${v.eslabones} eslabones y ${v.filas_genesis} filas de génesis verificados` +
            (v.decisiones
              ? `, y ${Object.values(v.decisiones).reduce((a, b) => a + b, 0)} decisiones en su versión asentada.`
              : ".")
          : `La cadena NO cierra: ${v.problemas.length} problema(s).`}
      </div>
      {v.ultimo_hash && (
        <div className="mt-1 break-all font-mono text-[10.5px] text-muted">
          último hash: {v.ultimo_hash} — anotalo: si la próxima verificación no lo contiene, se
          reescribió la historia.
        </div>
      )}
      {!v.integra && (
        <ul className="mt-1 list-disc pl-5 font-mono text-[10.5px]">
          {v.problemas.map((p) => (
            <li key={p}>{p}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
