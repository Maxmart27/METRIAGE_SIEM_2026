import { statusClass } from "@/lib/format";

export function StatusPill({ status, display }: { status: string; display?: string }) {
  return (
    <span className={`pill font-normal ${statusClass(status)}`}>
      {(display ?? status).replace(/_/g, " ").toUpperCase()}
    </span>
  );
}
