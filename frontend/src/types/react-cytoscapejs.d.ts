// Tipos mínimos para react-cytoscapejs, que no publica los suyos. No importa
// nada de @types/cytoscape para no depender de sus nombres entre versiones.
declare module "react-cytoscapejs" {
  import type { ComponentType, CSSProperties } from "react";

  interface CytoscapeComponentProps {
    elements: unknown[];
    stylesheet?: unknown[];
    layout?: unknown;
    style?: CSSProperties;
    className?: string;
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    cy?: (cy: any) => void;
    minZoom?: number;
    maxZoom?: number;
    wheelSensitivity?: number;
  }

  const CytoscapeComponent: ComponentType<CytoscapeComponentProps> & {
    normalizeElements: (data: unknown) => unknown[];
  };
  export default CytoscapeComponent;
}
