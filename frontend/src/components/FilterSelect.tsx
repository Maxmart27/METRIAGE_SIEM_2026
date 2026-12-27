/** Select de la barra de filtros. Vacío = sin filtrar; `allLabel` nombra esa opción. */
export function FilterSelect({
  label,
  value,
  onChange,
  options,
  allLabel = "todas",
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  options: Array<{ value: string; label: string }>;
  allLabel?: string;
}) {
  return (
    <select
      value={value}
      onChange={(e) => onChange(e.target.value)}
      aria-label={label}
      className={`ctl bg-panel ${value ? "text-txt" : "text-muted"}`}
    >
      <option value="">
        {label}: {allLabel}
      </option>
      {options.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  );
}
