import { Component, type ErrorInfo, type ReactNode } from "react";

interface Props {
  children: ReactNode;
  /** Cambiar este valor (por ejemplo, la ruta) limpia el error. */
  resetKey?: string;
}

interface State {
  error: Error | null;
}

/**
 * Contiene los errores de render dentro del contenido de la ruta: la navegación sigue
 * viva y se puede reintentar sin perder la sesión de investigación.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null };

  static getDerivedStateFromError(error: Error): State {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    // Sin telemetría externa: sólo la consola local.
    console.error("[metriage] error de render:", error, info.componentStack);
  }

  componentDidUpdate(prev: Props): void {
    if (this.state.error && prev.resetKey !== this.props.resetKey) {
      this.setState({ error: null });
    }
  }

  private retry = () => this.setState({ error: null });

  render(): ReactNode {
    const { error } = this.state;
    if (!error) return this.props.children;

    return (
      <div className="panel flex flex-col items-start gap-3 border-high/40 p-4">
        <div className="text-[13px] text-high">
          Esta pantalla falló y se detuvo para no arrastrar al resto de la
          aplicación. La sesión sigue abierta.
        </div>
        <pre
          className="max-h-40 w-full overflow-auto
                     bg-panel-alt p-2 font-mono text-[11px] text-muted"
        >
          {error.message}
        </pre>
        <button onClick={this.retry} className="btn h-auto py-1.5">
          Reintentar
        </button>
      </div>
    );
  }
}
