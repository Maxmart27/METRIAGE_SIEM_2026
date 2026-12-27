import { useId, useState, type ReactNode } from "react";
import { GRAPH, withAlpha } from "@tokens";
import type { EdgeEstado } from "@/api/types";
import { ICON_BODY, ICON_SVG_ATTRS, OPACIDAD_SIN_ELEGIR, type IconKey } from "@/lib/graphIcons";
import { CLASES_ACTIVO, etiquetaEstado, iconKeyOf } from "@/lib/graphView";

/**
 * Riesgo: color y grosor del aro, del nivel más alto al más bajo. El ancho va a
 * escala de lo que dibuja `CytoscapeGraph`.
 */
const RIESGO = [
  { c: GRAPH.incident, w: 3, t: "crítico / incidente" },
  { c: GRAPH.high, w: 2.4, t: "alto riesgo" },
  { c: GRAPH.medium, w: 2, t: "medio" },
  { c: GRAPH.low, w: 1.6, t: "bajo" },
];

/**
 * Conexiones, un renglón por `estado` en orden de prioridad (`ESTADO_RANK`). El
 * texto sale de `etiquetaEstado`, igual que en la ficha. Los trazos repiten los del
 * canvas: la confirmada y el motivo comparten el rojo y se distinguen por línea,
 * flecha y halo. La «nueva» sólo existe con una alerta.
 */
const EDGE_LEGEND: Array<{
  e: EdgeEstado;
  c: string;
  dashed?: boolean;
  dim?: boolean;
  thin?: boolean;
  halo?: boolean;
  soloConAlerta?: boolean;
}> = [
  { e: "confirmada", c: GRAPH.edgeConfirmed, halo: true },
  { e: "graduada", c: GRAPH.edgeGraduated },
  { e: "motivo", c: GRAPH.edgeSuspicious, dashed: true },
  { e: "nueva", c: GRAPH.edgeSuspicious, dashed: true, dim: true, thin: true, soloConAlerta: true },
  { e: "autorizada", c: GRAPH.edgeActive },
  { e: "backbone", c: GRAPH.edgeValidated, dim: true },
];

/**
 * Los pictogramas, agrupados por la forma de su aro: sujetos (redondo) y objetos
 * (cuadrado). El cilindro aparece en los dos: el servidor de BD es un sujeto y la
 * tabla, un objeto. Las clases usan las etiquetas de `CLASES_ACTIVO`.
 */
const SUJETOS: Array<{ k: IconKey; t: string; ancho?: boolean }> = [
  ...CLASES_ACTIVO.filter((c) => c.clase !== "otro").map((c) => ({
    k: iconKeyOf("host", c.clase),
    t: c.etiqueta,
  })),
  // Ocupa las dos columnas para que el texto entre en un renglón.
  { k: "equipo", t: "otro / sin clase", ancho: true },
  { k: "usuario", t: "usuario / cuenta", ancho: true },
];
const OBJETOS: Array<{ k: IconKey; t: string }> = [
  { k: "proceso", t: "binario" },
  { k: "archivo", t: "archivo" },
  { k: "url", t: "URL / endpoint" },
  { k: "basedatos", t: "tabla de BD" },
];

/** El pictograma en línea: hereda el color del contenedor por `currentColor`. */
function Glifo({ k, className, tenue = false }: { k: IconKey; className: string; tenue?: boolean }) {
  return (
    <svg
      {...ICON_SVG_ATTRS}
      className={className}
      style={tenue ? { opacity: OPACIDAD_SIN_ELEGIR } : undefined}
      aria-hidden="true"
      dangerouslySetInnerHTML={{ __html: ICON_BODY[k] }}
    />
  );
}

/** Un nodo en miniatura: aro neutro, porque no indica riesgo, y dibujo con el color de acento. */
function Muestra({ k, sujeto, tenue = false }: { k: IconKey; sujeto: boolean; tenue?: boolean }) {
  return (
    <span
      className={`grid h-5 w-5 shrink-0 place-items-center ${sujeto ? "rounded-full" : ""}`}
      style={{ borderColor: GRAPH.nodeBorder, borderWidth: 1.5, color: GRAPH.nodeIcon }}
    >
      <Glifo k={k} className="h-[13px] w-[13px]" tenue={tenue} />
    </span>
  );
}

const Fila = ({ children }: { children: ReactNode }) => (
  <span className="flex items-center gap-1.5">{children}</span>
);

const Titulo = ({ children }: { children: ReactNode }) => (
  <span className="mt-1 tracking-mono text-muted-2 first:mt-0">{children}</span>
);

/**
 * Referencia del lienzo, en un panel plegable. Arranca siempre cerrada porque abierta
 * tapa una esquina del grafo. El contenedor no recibe eventos del puntero, salvo el
 * botón y el panel, para no trabar el arrastre del grafo.
 */
export function GraphLegend({ inInvestigation }: { inInvestigation: boolean }) {
  const [abierta, setAbierta] = useState(false);
  const panelId = useId();

  return (
    <div className="pointer-events-none absolute bottom-9 left-2.5 top-2.5 z-10 flex w-[252px] flex-col items-start gap-1">
      <button
        type="button"
        onClick={() => setAbierta((v) => !v)}
        aria-expanded={abierta}
        aria-controls={panelId}
        title={abierta ? "Cerrar la leyenda" : "Qué significa cada dibujo, aro y línea"}
        className="pointer-events-auto flex items-center gap-1.5 border border-border-soft bg-panel/95
                   px-2.5 py-1.5 font-mono text-[10px] tracking-mono text-muted-2
                   transition-colors hover:border-border hover:text-txt"
      >
        <span aria-hidden="true">{abierta ? "▾" : "▸"}</span>
        LEYENDA
      </button>

      {abierta && (
        <div
          id={panelId}
          className="pointer-events-auto flex min-h-0 w-full flex-col gap-1 overflow-y-auto
                     border border-border-soft bg-panel/95 px-2.5 py-2
                     font-mono text-[10px] text-txt-strong"
        >
          <Titulo>RIESGO · color del aro</Titulo>
          {RIESGO.map((l) => (
            <Fila key={l.t}>
              <span
                className="h-3.5 w-3.5 shrink-0 rounded-full"
                style={{ borderColor: l.c, borderWidth: l.w }}
              />
              {l.t}
            </Fila>
          ))}
          {/* Aro doble: activo conservado (no se poda) */}
          <Fila>
            <span
              className="h-3.5 w-3.5 shrink-0 rounded-full"
              style={{ borderColor: GRAPH.nodeBorder, borderWidth: 4, borderStyle: "double" }}
            />
            conservado (no se poda)
          </Fila>

          <Titulo>CONEXIONES</Titulo>
          {EDGE_LEGEND.filter((l) => inInvestigation || !l.soloConAlerta).map((l) => (
            <Fila key={l.e}>
              {/* El halo ámbar y la flecha la separan del motivo: comparten el rojo */}
              <span
                className="relative flex h-2 w-4 shrink-0 items-center"
                style={{ opacity: l.dim ? 0.45 : 1 }}
              >
                <span
                  className="w-full"
                  style={{
                    borderTop: `${l.halo ? 2.5 : l.thin ? 1 : 2}px ${l.dashed ? "dashed" : "solid"} ${l.c}`,
                    boxShadow: l.halo ? `0 0 0 1.5px ${withAlpha("node-incident", 0.33)}` : undefined,
                  }}
                />
                {l.halo && (
                  <span
                    className="absolute -right-0.5 h-0 w-0"
                    style={{
                      borderTop: "3px solid transparent",
                      borderBottom: "3px solid transparent",
                      borderLeft: `4px solid ${l.c}`,
                    }}
                  />
                )}
              </span>
              {etiquetaEstado(l.e, inInvestigation)}
            </Fila>
          ))}
          {/* Grupo plegado: el chip punteado del canvas */}
          <Fila>
            <span
              className="h-2.5 w-4 shrink-0 border-dashed"
              style={{ background: GRAPH.meta, borderColor: GRAPH.metaBorder, borderWidth: 1.5 }}
            />
            grupo plegado (click = abre)
          </Fila>

          <Titulo>TIPO · dibujo</Titulo>
          <span className="text-muted-3">sujeto — aro redondo</span>
          <span className="grid grid-cols-2 gap-x-2 gap-y-1">
            {SUJETOS.map((s) => (
              <span key={s.t} className={s.ancho ? "col-span-2" : undefined}>
                <Fila>
                  <Muestra k={s.k} sujeto />
                  {s.t}
                </Fila>
              </span>
            ))}
          </span>
          <span className="mt-0.5 text-muted-3">objeto — aro cuadrado</span>
          <span className="grid grid-cols-2 gap-x-2 gap-y-1">
            {OBJETOS.map((s) => (
              <Fila key={s.t}>
                <Muestra k={s.k} sujeto={false} />
                {s.t}
              </Fila>
            ))}
          </span>
          {/* Clase sin elegir: el dibujo de la sugerida, tenue */}
          <Fila>
            <Muestra k="servidor" sujeto tenue />
            tenue: clase sugerida, sin elegir
          </Fila>
          <span className="mt-0.5 leading-snug text-muted-3">
            la clase de un host o una IP se elige en su ficha
          </span>
        </div>
      )}
    </div>
  );
}
