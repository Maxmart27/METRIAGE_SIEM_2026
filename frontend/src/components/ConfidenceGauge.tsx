import { COLORS } from "@tokens";
import { severityMeta } from "@/lib/format";

/** Medidor circular de la confianza del modelo (score × 100). */
export function ConfidenceGauge({
  value,
  severity,
}: {
  value: number;
  severity: string;
}) {
  const r = 52;
  const circumference = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, value));
  const dash = (pct / 100) * circumference;
  const meta = severityMeta(severity);

  return (
    <div className="flex flex-col items-center gap-2">
      <svg width={132} height={132} viewBox="0 0 140 140">
        <circle cx="70" cy="70" r={r} fill="none" stroke={COLORS.border.hair} strokeWidth="10" />
        <circle
          cx="70"
          cy="70"
          r={r}
          fill="none"
          stroke={meta.hex}
          strokeWidth="10"
          strokeLinecap="butt"
          strokeDasharray={`${dash} ${circumference}`}
          transform="rotate(-90 70 70)"
        />
        <text
          x="70"
          y="68"
          textAnchor="middle"
          fill={COLORS.txt}
          fontSize="26"
          fontWeight="700"
          fontFamily="JetBrains Mono, monospace"
        >
          {pct.toFixed(1)}
        </text>
        <text
          x="70"
          y="88"
          textAnchor="middle"
          fill={COLORS.muted[2]}
          fontSize="10"
          fontFamily="JetBrains Mono, monospace"
        >
          %
        </text>
      </svg>
      <div className="text-[13px]">
        Clasificación:{" "}
        <b style={{ color: meta.hex }}>{meta.label}</b>
      </div>
    </div>
  );
}
