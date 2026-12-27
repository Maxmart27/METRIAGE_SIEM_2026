import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { CHART } from "@tokens";
import type { TrendPoint } from "@/api/types";

const SERIES = [
  { key: "critical", label: "crítico", color: CHART.critical },
  { key: "high", label: "alto", color: CHART.high },
  { key: "medium", label: "medio", color: CHART.medium },
  { key: "low", label: "bajo", color: CHART.low },
] as const;

/** Tendencia de incidentes por severidad, con sus cuatro series. */
export function TrendChart({ data, height = 150 }: { data: TrendPoint[]; height?: number }) {
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={data} margin={{ top: 6, right: 8, left: -22, bottom: 0 }}>
        <CartesianGrid stroke={CHART.grid} strokeDasharray="3 3" vertical={false} />
        <XAxis
          dataKey="day"
          tick={{ fill: CHART.axis, fontSize: 10 }}
          stroke={CHART.grid}
          tickFormatter={(d: string) => d.slice(5)}
        />
        <YAxis
          tick={{ fill: CHART.axis, fontSize: 10 }}
          stroke={CHART.grid}
          allowDecimals={false}
        />
        <Tooltip
          // Recharts trae colores fijos para el cursor y el punto activo: van por token para
          // que sigan el tema.
          cursor={{ stroke: CHART.grid }}
          contentStyle={{
            background: CHART.tooltipBg,
            border: `1px solid ${CHART.tooltipBorder}`,
            borderRadius: 0,
            fontSize: 11,
          }}
          labelStyle={{ color: CHART.axis }}
        />
        <Legend
          wrapperStyle={{ fontSize: 10, fontFamily: "JetBrains Mono, monospace" }}
          iconSize={8}
        />
        {SERIES.map((s) => (
          <Line
            key={s.key}
            type="monotone"
            dataKey={s.key}
            name={s.label}
            stroke={s.color}
            strokeWidth={1.8}
            dot={false}
            activeDot={{ r: 4, stroke: CHART.tooltipBg, strokeWidth: 2 }}
          />
        ))}
      </LineChart>
    </ResponsiveContainer>
  );
}
