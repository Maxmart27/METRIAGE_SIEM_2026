// Configuración → Playbooks: las guías de respuesta por técnica MITRE. Las edita quien
// tiene `playbooks:manage`; el resto las ve en sólo lectura. Editar sube la versión, y
// las alertas que ya marcaron pasos conservan su copia. Uno ya usado no se borra: se
// desactiva.

import { useState } from "react";
import { api, ApiError } from "@/api/client";
import { useApi } from "@/api/useApi";
import type {
  PlaybookIn,
  PlaybookPhase,
  PlaybookTemplate,
  PlaybooksResponse,
} from "@/api/types";
import { useAuth } from "@/auth/AuthContext";
import { timeAgo } from "@/lib/format";
import { PHASES } from "@/lib/playbooks";
import { Field } from "./UserModals";
import { Modal } from "./Modal";
import { Empty, ErrorMsg, Loading } from "./States";

const GRID = "grid grid-cols-[1fr_150px_56px_80px_56px_44px] gap-2.5 px-3 items-center";

export function PlaybooksSection() {
  const { can } = useAuth();
  const puede = can("playbooks:manage");
  const playbooks = useApi(() => api.get<PlaybooksResponse>("/playbooks"));
  const [editar, setEditar] = useState<PlaybookTemplate | "nuevo" | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const items = playbooks.data?.items ?? [];

  return (
    <>
      <div className="mb-3 flex items-center justify-between gap-3">
        <h2 className="text-[15px]">Playbooks</h2>
        {puede && (
          <button className="btn" onClick={() => setEditar("nuevo")}>
            + Nuevo playbook
          </button>
        )}
      </div>
      <p className="mb-3 text-[12px] leading-snug text-muted">
        Guías paso a paso que el analista sigue en el análisis de cada incidente. A una alerta le
        tocan los playbooks que nombran alguna de sus técnicas MITRE (T1021 cubre T1021.002); si
        ninguno coincide, el genérico. Editar uno no cambia lo que ya se marcó en un incidente.
        {!puede && " Sólo lectura: editarlos pide el permiso playbooks:manage (rol lead)."}
      </p>

      {msg && (
        <div className="mb-3 border border-dashed border-low/60 px-3 py-1.5 font-mono text-[11px] text-low">
          {msg}
        </div>
      )}

      {playbooks.loading ? (
        <Loading />
      ) : playbooks.error ? (
        <ErrorMsg error={playbooks.error} />
      ) : !items.length ? (
        <Empty label="Todavía no hay playbooks." />
      ) : (
        <div className="overflow-hidden border border-border">
          <div
            className={`${GRID} border-b border-border bg-table-head py-2 font-mono text-[9.5px] tracking-mono text-muted`}
          >
            <div>NOMBRE</div>
            <div>TÉCNICAS</div>
            <div>PASOS</div>
            <div>ESTADO</div>
            <div title="Incidentes que ya lo siguen">USOS</div>
            <div />
          </div>
          {items.map((p) => (
            <div key={p.id} className={`${GRID} border-b border-border-dim py-2.5 text-[13px]`}>
              <div className="min-w-0 truncate" title={`v${p.version} · ${p.updated_by ?? ""}`}>
                {p.name}
                <span className="ml-1.5 font-mono text-[10px] text-muted-2">
                  v{p.version} · {timeAgo(p.updated_at)}
                </span>
              </div>
              <div className="truncate font-mono text-[11px] text-muted">
                {p.is_generic ? "(por defecto)" : p.techniques.join(", ")}
              </div>
              <div className="font-mono text-[12px]">{p.steps.length}</div>
              <div className={`font-mono text-[11px] ${p.active ? "text-low" : "text-muted-2"}`}>
                {p.active ? "activo" : "inactivo"}
              </div>
              <div className="font-mono text-[12px]">{p.uses}</div>
              <button
                onClick={() => setEditar(p)}
                aria-label={puede ? `Editar ${p.name}` : `Ver ${p.name}`}
                className="text-accent hover:text-txt"
              >
                {puede ? "✎" : "ver"}
              </button>
            </div>
          ))}
        </div>
      )}

      {editar && (
        <PlaybookModal
          playbook={editar === "nuevo" ? null : editar}
          editable={puede}
          onClose={() => setEditar(null)}
          onSaved={(texto) => {
            setEditar(null);
            setMsg(texto);
            playbooks.reload();
          }}
        />
      )}
    </>
  );
}

interface Paso {
  key?: string | null;
  phase: PlaybookPhase;
  text: string;
}

function PlaybookModal({
  playbook,
  editable,
  onClose,
  onSaved,
}: {
  playbook: PlaybookTemplate | null;
  editable: boolean;
  onClose: () => void;
  onSaved: (msg: string) => void;
}) {
  const [name, setName] = useState(playbook?.name ?? "");
  const [tecnicas, setTecnicas] = useState<string[]>(playbook?.techniques ?? []);
  const [nueva, setNueva] = useState("");
  const [generico, setGenerico] = useState(playbook?.is_generic ?? false);
  const [activo, setActivo] = useState(playbook?.active ?? true);
  const [pasos, setPasos] = useState<Paso[]>(
    playbook?.steps.map((s) => ({ ...s })) ?? [{ phase: "contencion", text: "" }],
  );
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmarBorrado, setConfirmarBorrado] = useState(false);

  const agregarTecnica = () => {
    const t = nueva.trim().toUpperCase();
    if (t && !tecnicas.includes(t)) setTecnicas([...tecnicas, t]);
    setNueva("");
  };

  /** Mueve el paso `i` un lugar dentro de su fase (`delta` = ±1). */
  const mover = (i: number, delta: number) => {
    const fase = pasos[i].phase;
    const mismos = pasos.map((p, n) => (p.phase === fase ? n : -1)).filter((n) => n >= 0);
    const j = mismos[mismos.indexOf(i) + delta];
    if (j === undefined) return;
    const copia = [...pasos];
    [copia[i], copia[j]] = [copia[j], copia[i]];
    setPasos(copia);
  };

  const cambiar = (i: number, text: string) =>
    setPasos(pasos.map((p, n) => (n === i ? { ...p, text } : p)));

  const listo =
    name.trim() !== "" &&
    (generico || tecnicas.length > 0) &&
    pasos.length > 0 &&
    pasos.every((p) => p.text.trim() !== "");

  const guardar = async () => {
    setBusy(true);
    setError(null);
    const cuerpo: PlaybookIn = {
      name: name.trim(),
      techniques: tecnicas,
      is_generic: generico,
      active: activo,
      steps: pasos.map((p) => ({ key: p.key ?? null, phase: p.phase, text: p.text.trim() })),
    };
    try {
      if (playbook) {
        const r = await api.put<{ version: number }>(`/playbooks/${playbook.id}`, cuerpo);
        onSaved(`«${cuerpo.name}» guardado (versión ${r.version}).`);
      } else {
        await api.post("/playbooks", cuerpo);
        onSaved(`«${cuerpo.name}» creado.`);
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "No se pudo guardar.");
    } finally {
      setBusy(false);
    }
  };

  const borrar = async () => {
    if (!playbook) return;
    setBusy(true);
    setError(null);
    try {
      await api.del(`/playbooks/${playbook.id}`);
      onSaved(`«${playbook.name}» borrado.`);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "No se pudo borrar.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title={playbook ? (editable ? `Editar «${playbook.name}»` : playbook.name) : "Nuevo playbook"}
      subtitle={playbook ? `versión ${playbook.version} · usado en ${playbook.uses} incidente(s)` : undefined}
      onClose={onClose}
      width="max-w-[640px]"
    >
      <fieldset disabled={!editable || busy} className="flex flex-col gap-3">
        <Field label="NOMBRE" value={name} onChange={setName} autoFocus={editable} />

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[12.5px]">
          <label className="flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={generico}
              onChange={(e) => setGenerico(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            Genérico (para alertas sin técnica con playbook)
          </label>
          <label className="flex cursor-pointer items-center gap-1.5">
            <input
              type="checkbox"
              checked={activo}
              onChange={(e) => setActivo(e.target.checked)}
              className="h-3.5 w-3.5"
            />
            Activo
          </label>
        </div>

        <div className="flex flex-col gap-1">
          <span className="font-mono text-[10px] tracking-mono text-muted">TÉCNICAS MITRE</span>
          <div className="flex flex-wrap items-center gap-1.5">
            {tecnicas.map((t) => (
              <span key={t} className="flex items-center gap-1 border border-border px-2 py-0.5 font-mono text-[11px]">
                {t}
                {editable && (
                  <button
                    type="button"
                    onClick={() => setTecnicas(tecnicas.filter((x) => x !== t))}
                    aria-label={`Quitar ${t}`}
                    className="text-muted-2 hover:text-high"
                  >
                    ✕
                  </button>
                )}
              </span>
            ))}
            {editable && (
              <input
                value={nueva}
                onChange={(e) => setNueva(e.target.value)}
                onKeyDown={(e) => {
                  if (e.key === "Enter") {
                    e.preventDefault();
                    agregarTecnica();
                  }
                }}
                onBlur={agregarTecnica}
                placeholder="T1021 + Enter"
                aria-label="Agregar técnica MITRE"
                className="ctl h-[26px] w-[130px] font-mono text-[11px]"
              />
            )}
          </div>
        </div>

        <div className="flex max-h-[46vh] flex-col gap-2.5 overflow-y-auto pr-1">
          {PHASES.map(({ key, label }) => (
            <div key={key} className="flex flex-col gap-1">
              <span className="font-mono text-[10px] tracking-mono text-muted">{label}</span>
              {pasos.map((p, i) =>
                p.phase !== key ? null : (
                  <div key={i} className="flex items-center gap-1.5">
                    <input
                      value={p.text}
                      onChange={(e) => cambiar(i, e.target.value)}
                      maxLength={300}
                      aria-label={`Paso de ${label.toLowerCase()}`}
                      className="ctl min-w-0 flex-1 text-[12.5px]"
                    />
                    {editable && (
                      <>
                        <button type="button" onClick={() => mover(i, -1)} aria-label="Subir" className="text-muted hover:text-txt">↑</button>
                        <button type="button" onClick={() => mover(i, 1)} aria-label="Bajar" className="text-muted hover:text-txt">↓</button>
                        <button
                          type="button"
                          onClick={() => setPasos(pasos.filter((_, n) => n !== i))}
                          aria-label="Quitar paso"
                          className="text-muted-2 hover:text-high"
                        >
                          ✕
                        </button>
                      </>
                    )}
                  </div>
                ),
              )}
              {editable && (
                <button
                  type="button"
                  onClick={() => setPasos([...pasos, { phase: key, text: "" }])}
                  className="self-start font-mono text-[11px] text-accent hover:text-txt"
                >
                  + paso
                </button>
              )}
            </div>
          ))}
        </div>
      </fieldset>

      {error && <p className="mt-3 text-[12px] text-critical">{error}</p>}

      {editable && (
        <div className="mt-4 flex items-center gap-2">
          {playbook && playbook.uses === 0 && (
            <button
              onClick={confirmarBorrado ? borrar : () => setConfirmarBorrado(true)}
              disabled={busy}
              className="font-mono text-[11px] text-high hover:underline"
            >
              {confirmarBorrado ? "¿Seguro? Confirmar borrado" : "Borrar"}
            </button>
          )}
          <span className="ml-auto" />
          <button onClick={onClose} className="btn-ghost">
            Cancelar
          </button>
          <button onClick={guardar} disabled={busy || !listo} className="btn">
            {busy ? "Guardando…" : "Guardar"}
          </button>
        </div>
      )}
    </Modal>
  );
}
