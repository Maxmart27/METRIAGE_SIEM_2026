export function Loading({ label = "Cargando…" }: { label?: string }) {
  return (
    <div className="flex items-center gap-3 text-muted text-sm py-10 justify-center">
      <span className="h-4 w-4 rounded-full border-2 border-accent border-t-transparent animate-spin" />
      {label}
    </div>
  );
}

export function ErrorMsg({ error }: { error: string }) {
  return (
    <div className="panel p-4 border-high/40 text-high text-sm">
      No se pudo cargar: {error}.
    </div>
  );
}

export function Empty({ label }: { label: string }) {
  return <div className="text-muted text-sm py-10 text-center">{label}</div>;
}
