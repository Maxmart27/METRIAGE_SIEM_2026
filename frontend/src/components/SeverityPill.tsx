import { severityMeta } from "@/lib/format";

export function SeverityPill({ severity }: { severity: string | null | undefined }) {
  const m = severityMeta(severity);
  return <span className={`pill ${m.cls}`}>{m.label}</span>;
}
