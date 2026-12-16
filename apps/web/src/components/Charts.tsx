import { useId, useMemo, useState } from 'react';
import type { AccountUsageReport, InstanceMetricPoint } from '@dktx/shared';
import {
  formatBytesPerSec,
  formatCurrency,
  formatShortTimestamp,
} from '../utils/dashboardFilters.js';

export interface ChartPoint {
  label: string;
  value: number | null;
}

export interface ChartSeries {
  id: string;
  label: string;
  color: string;
  points: ChartPoint[];
}

export interface SparklineProps {
  values: ReadonlyArray<number | null>;
  color?: string;
  width?: number;
  height?: number;
  min?: number;
  max?: number;
  threshold?: number;
  label?: string;
  showArea?: boolean;
}

function buildSegmentedPaths(
  coords: Array<{ x: number; y: number } | null>,
  baselineY: number,
): { linePaths: string[]; areaPaths: string[] } {
  const linePaths: string[] = [];
  const areaPaths: string[] = [];
  let current: Array<{ x: number; y: number }> = [];

  const flush = () => {
    if (current.length === 0) return;
    if (current.length === 1) {
      // Single isolated point: render tiny horizontal dash so it remains visible
      const pt = current[0];
      linePaths.push(`M ${pt.x - 1.5} ${pt.y} L ${pt.x + 1.5} ${pt.y}`);
      current = [];
      return;
    }
    const line = current
      .map((pt, idx) => `${idx === 0 ? 'M' : 'L'} ${pt.x.toFixed(2)} ${pt.y.toFixed(2)}`)
      .join(' ');
    linePaths.push(line);

    const first = current[0];
    const last = current[current.length - 1];
    areaPaths.push(
      `${line} L ${last.x.toFixed(2)} ${baselineY.toFixed(2)} L ${first.x.toFixed(2)} ${baselineY.toFixed(2)} Z`,
    );
    current = [];
  };

  for (const pt of coords) {
    if (pt === null) {
      flush();
    } else {
      current.push(pt);
    }
  }
  flush();

  return { linePaths, areaPaths };
}

/**
 * Compact responsive SVG sparkline with optional threshold line and soft area gradient.
 */
export function Sparkline({
  values,
  color = '#38bdf8',
  width = 140,
  height = 36,
  min,
  max,
  threshold,
  label = 'Telemetry sparkline',
  showArea = true,
}: SparklineProps) {
  const rawId = useId();
  const gradId = `spark-${rawId.replace(/[^a-zA-Z0-9_-]/g, '')}`;

  const numericValues = values.filter((v): v is number => v !== null && Number.isFinite(v));
  const padX = 3;
  const padY = 4;
  const plotW = Math.max(10, width - padX * 2);
  const plotH = Math.max(10, height - padY * 2);

  if (numericValues.length === 0) {
    return (
      <svg
        viewBox={`0 0 ${width} ${height}`}
        width="100%"
        height={height}
        role="img"
        aria-label={label}
        style={{ display: 'block', overflow: 'visible' }}
      >
        <line
          x1={padX}
          y1={height / 2}
          x2={width - padX}
          y2={height / 2}
          stroke="rgba(148, 163, 184, 0.28)"
          strokeDasharray="3 3"
          strokeWidth={1.2}
        />
      </svg>
    );
  }

  let lo = min ?? Math.min(...numericValues);
  let hi = max ?? Math.max(...numericValues);
  if (threshold !== undefined) {
    lo = Math.min(lo, threshold);
    hi = Math.max(hi, threshold);
  }
  if (hi <= lo) {
    lo = lo - 1;
    hi = hi + 1;
  }

  const toY = (val: number) => padY + plotH - ((val - lo) / (hi - lo)) * plotH;
  const count = values.length;
  const coords = values.map((val, idx) => {
    if (val === null || !Number.isFinite(val)) return null;
    const x = count <= 1 ? padX + plotW / 2 : padX + (idx / (count - 1)) * plotW;
    return { x, y: toY(val) };
  });

  const { linePaths, areaPaths } = buildSegmentedPaths(coords, padY + plotH);
  const lastCoord = [...coords].reverse().find((c) => c !== null) ?? null;

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      width="100%"
      height={height}
      role="img"
      aria-label={label}
      style={{ display: 'block', overflow: 'visible' }}
    >
      <title>{label}</title>
      <defs>
        <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.34" />
          <stop offset="100%" stopColor={color} stopOpacity="0.02" />
        </linearGradient>
      </defs>

      {threshold !== undefined && (
        <line
          x1={padX}
          y1={toY(threshold)}
          x2={width - padX}
          y2={toY(threshold)}
          stroke="#f59e0b"
          strokeOpacity={0.55}
          strokeDasharray="3 3"
          strokeWidth={1}
        />
      )}

      {showArea &&
        areaPaths.map((d, idx) => <path key={`area-${idx}`} d={d} fill={`url(#${gradId})`} />)}

      {linePaths.map((d, idx) => (
        <path
          key={`line-${idx}`}
          d={d}
          fill="none"
          stroke={color}
          strokeWidth={1.8}
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      ))}

      {lastCoord && (
        <circle
          cx={lastCoord.x}
          cy={lastCoord.y}
          r={2.6}
          fill={color}
          stroke="#0f172a"
          strokeWidth={1}
        />
      )}
    </svg>
  );
}

export interface TelemetryAreaChartProps {
  title?: string;
  subtitle?: string;
  series: ChartSeries[];
  height?: number;
  yMin?: number;
  yMax?: number;
  unit?: string;
  warningThreshold?: number;
  warningLabel?: string;
  formatValue?: (val: number) => string;
  emptyMessage?: string;
}

/**
 * Dependency-free responsive SVG multi-series area chart with hover crosshair and live readout.
 */
export function TelemetryAreaChart({
  title,
  subtitle,
  series,
  height = 210,
  yMin,
  yMax,
  unit = '',
  warningThreshold,
  warningLabel,
  formatValue,
  emptyMessage = 'No telemetry samples recorded for this window yet.',
}: TelemetryAreaChartProps) {
  const rawId = useId();
  const baseId = rawId.replace(/[^a-zA-Z0-9_-]/g, '');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const viewWidth = 680;
  const viewHeight = Math.max(150, height);
  const pad = { top: 16, right: 16, bottom: 28, left: 50 };
  const plotW = viewWidth - pad.left - pad.right;
  const plotH = viewHeight - pad.top - pad.bottom;

  const maxPoints = useMemo(
    () => Math.max(0, ...series.map((s) => s.points.length)),
    [series],
  );

  const allValues = useMemo(() => {
    const vals: number[] = [];
    for (const s of series) {
      for (const p of s.points) {
        if (p.value !== null && Number.isFinite(p.value)) {
          vals.push(p.value);
        }
      }
    }
    return vals;
  }, [series]);

  const fmt = (val: number) => {
    if (formatValue) return formatValue(val);
    const rounded = Math.abs(val) >= 100 ? val.toFixed(0) : val.toFixed(1);
    return `${rounded}${unit}`;
  };

  if (maxPoints === 0 || allValues.length === 0) {
    return (
      <div
        style={{
          background: 'rgba(15, 23, 42, 0.72)',
          border: '1px solid rgba(148, 163, 184, 0.18)',
          borderRadius: 12,
          padding: 16,
        }}
      >
        {(title || subtitle) && (
          <div style={{ marginBottom: 8 }}>
            {title && <div style={{ fontWeight: 600, fontSize: 14, color: '#f8fafc' }}>{title}</div>}
            {subtitle && <div style={{ fontSize: 12, color: '#94a3b8' }}>{subtitle}</div>}
          </div>
        )}
        <div
          style={{
            height: Math.max(100, height - 48),
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: '#94a3b8',
            fontSize: 13,
            border: '1px dashed rgba(148, 163, 184, 0.25)',
            borderRadius: 8,
          }}
        >
          {emptyMessage}
        </div>
      </div>
    );
  }

  let lo = yMin ?? Math.min(...allValues);
  let hi = yMax ?? Math.max(...allValues);
  if (warningThreshold !== undefined && yMax === undefined) {
    hi = Math.max(hi, warningThreshold);
  }
  if (hi <= lo) {
    lo = Math.max(0, lo - 1);
    hi = hi + 1;
  }

  const toX = (idx: number) =>
    maxPoints <= 1 ? pad.left + plotW / 2 : pad.left + (idx / (maxPoints - 1)) * plotW;
  const toY = (val: number) => pad.top + plotH - ((val - lo) / (hi - lo)) * plotH;

  const yTicks = [0, 0.333, 0.666, 1].map((t) => lo + (hi - lo) * t);
  const labels = series[0]?.points.map((p) => p.label) ?? [];
  const xTickIndices =
    maxPoints <= 1
      ? [0]
      : maxPoints === 2
        ? [0, 1]
        : [0, Math.floor((maxPoints - 1) / 2), maxPoints - 1];

  const activeIndex = hoverIdx !== null ? Math.min(maxPoints - 1, Math.max(0, hoverIdx)) : null;

  const handlePointer = (clientX: number, target: SVGSVGElement) => {
    const rect = target.getBoundingClientRect();
    if (rect.width <= 0 || maxPoints <= 0) return;
    const svgX = ((clientX - rect.left) / rect.width) * viewWidth;
    const ratio = (svgX - pad.left) / plotW;
    const idx = Math.round(Math.min(1, Math.max(0, ratio)) * Math.max(0, maxPoints - 1));
    setHoverIdx(idx);
  };

  return (
    <div
      style={{
        background: 'rgba(15, 23, 42, 0.72)',
        border: '1px solid rgba(148, 163, 184, 0.18)',
        borderRadius: 12,
        padding: 14,
      }}
    >
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 8,
          marginBottom: 8,
        }}
      >
        <div>
          {title && <div style={{ fontWeight: 600, fontSize: 14, color: '#f8fafc' }}>{title}</div>}
          {subtitle && <div style={{ fontSize: 12, color: '#94a3b8' }}>{subtitle}</div>}
        </div>
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 10, alignItems: 'center' }}>
          {series.map((s) => {
            const pointIdx = activeIndex ?? s.points.length - 1;
            const sample = s.points[pointIdx]?.value ?? null;
            return (
              <div
                key={s.id}
                style={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 6,
                  fontSize: 12,
                  color: '#cbd5e1',
                  background: 'rgba(30, 41, 59, 0.7)',
                  padding: '2px 8px',
                  borderRadius: 999,
                }}
              >
                <span
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: '50%',
                    backgroundColor: s.color,
                    display: 'inline-block',
                  }}
                />
                <span>{s.label}:</span>
                <strong style={{ color: '#f8fafc' }}>
                  {sample !== null && Number.isFinite(sample) ? fmt(sample) : '—'}
                </strong>
              </div>
            );
          })}
        </div>
      </div>

      {activeIndex !== null && labels[activeIndex] && (
        <div style={{ fontSize: 11, color: '#38bdf8', marginBottom: 4 }}>
          Sample @ {labels[activeIndex]}
        </div>
      )}

      <svg
        viewBox={`0 0 ${viewWidth} ${viewHeight}`}
        width="100%"
        height={viewHeight}
        role="img"
        aria-label={title ?? 'Telemetry area chart'}
        style={{ display: 'block', userSelect: 'none', touchAction: 'pan-y' }}
        onMouseMove={(e) => handlePointer(e.clientX, e.currentTarget)}
        onMouseLeave={() => setHoverIdx(null)}
        onTouchMove={(e) => {
          if (e.touches[0]) {
            handlePointer(e.touches[0].clientX, e.currentTarget);
          }
        }}
        onTouchEnd={() => setHoverIdx(null)}
      >
        <defs>
          {series.map((s) => (
            <linearGradient key={s.id} id={`${baseId}-${s.id}`} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={s.color} stopOpacity="0.28" />
              <stop offset="100%" stopColor={s.color} stopOpacity="0.02" />
            </linearGradient>
          ))}
        </defs>

        {yTicks.map((tick, idx) => {
          const y = toY(tick);
          return (
            <g key={`ytick-${idx}`}>
              <line
                x1={pad.left}
                y1={y}
                x2={viewWidth - pad.right}
                y2={y}
                stroke="rgba(148, 163, 184, 0.14)"
                strokeWidth={1}
              />
              <text
                x={pad.left - 8}
                y={y + 4}
                textAnchor="end"
                fontSize={10.5}
                fill="#94a3b8"
              >
                {fmt(tick)}
              </text>
            </g>
          );
        })}

        {warningThreshold !== undefined &&
          warningThreshold >= lo &&
          warningThreshold <= hi && (
            <g>
              <line
                x1={pad.left}
                y1={toY(warningThreshold)}
                x2={viewWidth - pad.right}
                y2={toY(warningThreshold)}
                stroke="#f59e0b"
                strokeDasharray="4 4"
                strokeWidth={1.2}
                strokeOpacity={0.8}
              />
              {warningLabel && (
                <text
                  x={viewWidth - pad.right - 4}
                  y={toY(warningThreshold) - 4}
                  textAnchor="end"
                  fontSize={10}
                  fill="#fbbf24"
                >
                  {warningLabel}
                </text>
              )}
            </g>
          )}

        {series.map((s) => {
          const coords = s.points.map((pt, idx) => {
            if (pt.value === null || !Number.isFinite(pt.value)) return null;
            return { x: toX(idx), y: toY(pt.value) };
          });
          const { linePaths, areaPaths } = buildSegmentedPaths(coords, pad.top + plotH);

          return (
            <g key={s.id}>
              {areaPaths.map((d, idx) => (
                <path key={`a-${idx}`} d={d} fill={`url(#${baseId}-${s.id})`} />
              ))}
              {linePaths.map((d, idx) => (
                <path
                  key={`l-${idx}`}
                  d={d}
                  fill="none"
                  stroke={s.color}
                  strokeWidth={2}
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              ))}
              {coords.map((c, idx) =>
                c && (coords.length <= 2 || activeIndex === idx) ? (
                  <circle
                    key={`dot-${idx}`}
                    cx={c.x}
                    cy={c.y}
                    r={activeIndex === idx ? 4.2 : 3}
                    fill={s.color}
                    stroke="#0f172a"
                    strokeWidth={1.4}
                  />
                ) : null,
              )}
            </g>
          );
        })}

        {activeIndex !== null && (
          <line
            x1={toX(activeIndex)}
            y1={pad.top}
            x2={toX(activeIndex)}
            y2={pad.top + plotH}
            stroke="rgba(56, 189, 248, 0.55)"
            strokeDasharray="3 3"
            strokeWidth={1.2}
          />
        )}

        {xTickIndices.map((idx) => {
          const lbl = labels[idx];
          if (!lbl) return null;
          const anchor =
            idx === 0 ? 'start' : idx === maxPoints - 1 && maxPoints > 1 ? 'end' : 'middle';
          return (
            <text
              key={`xtick-${idx}`}
              x={toX(idx)}
              y={viewHeight - 8}
              textAnchor={anchor}
              fontSize={10.5}
              fill="#94a3b8"
            >
              {lbl}
            </text>
          );
        })}
      </svg>
    </div>
  );
}

/**
 * Multi-series CPU %, Memory %, and Disk % chart for instance or fleet telemetry.
 */
export function ResourceUtilizationChart({
  points,
  height = 210,
  title = 'CPU, Memory & Disk Utilization (%)',
}: {
  points: readonly InstanceMetricPoint[];
  height?: number;
  title?: string;
}) {
  const series: ChartSeries[] = useMemo(
    () => [
      {
        id: 'cpu',
        label: 'CPU %',
        color: '#38bdf8',
        points: points.map((p) => ({
          label: formatShortTimestamp(p.timestampUtc),
          value: p.cpuPercent,
        })),
      },
      {
        id: 'memory',
        label: 'Memory %',
        color: '#a78bfa',
        points: points.map((p) => ({
          label: formatShortTimestamp(p.timestampUtc),
          value: p.memoryPercent,
        })),
      },
      {
        id: 'disk',
        label: 'Disk %',
        color: '#f59e0b',
        points: points.map((p) => ({
          label: formatShortTimestamp(p.timestampUtc),
          value: p.diskUsedPercent,
        })),
      },
    ],
    [points],
  );

  return (
    <TelemetryAreaChart
      title={title}
      subtitle="Sourced from OCI Monitoring & private host probes"
      series={series}
      height={height}
      yMin={0}
      yMax={100}
      unit="%"
      warningThreshold={85}
      warningLabel="85% threshold"
    />
  );
}

/**
 * Multi-series Network In / Network Out throughput chart.
 */
export function NetworkThroughputChart({
  points,
  height = 210,
  title = 'Network Throughput (In / Out)',
}: {
  points: readonly InstanceMetricPoint[];
  height?: number;
  title?: string;
}) {
  const series: ChartSeries[] = useMemo(
    () => [
      {
        id: 'net-in',
        label: 'Net In',
        color: '#34d399',
        points: points.map((p) => ({
          label: formatShortTimestamp(p.timestampUtc),
          value: p.netInBytesPerSec,
        })),
      },
      {
        id: 'net-out',
        label: 'Net Out',
        color: '#f472b6',
        points: points.map((p) => ({
          label: formatShortTimestamp(p.timestampUtc),
          value: p.netOutBytesPerSec,
        })),
      },
    ],
    [points],
  );

  return (
    <TelemetryAreaChart
      title={title}
      subtitle="Bytes/sec across virtual network interface"
      series={series}
      height={height}
      yMin={0}
      formatValue={(v) => formatBytesPerSec(v)}
    />
  );
}

/**
 * Multi-series area chart for historical spend and forecast trendlines.
 */
export function CostTrendAreaChart({
  points,
  currency = 'USD',
  height = 200,
  title = 'Monthly Cost Trend & Forecast',
}: {
  points: ReadonlyArray<{ label: string; costUsd: number | null; forecastUsd?: number | null }>;
  currency?: string;
  height?: number;
  title?: string;
}) {
  const series: ChartSeries[] = useMemo(
    () => [
      {
        id: 'actual-cost',
        label: 'Actual Spend',
        color: '#22c55e',
        points: points.map((p) => ({ label: p.label, value: p.costUsd })),
      },
      {
        id: 'forecast-cost',
        label: 'Forecast',
        color: '#f59e0b',
        points: points.map((p) => ({ label: p.label, value: p.forecastUsd ?? null })),
      },
    ],
    [points],
  );

  return (
    <TelemetryAreaChart
      title={title}
      series={series}
      height={height}
      yMin={0}
      formatValue={(v) => formatCurrency(v, currency)}
      emptyMessage="No billing cost history available yet."
    />
  );
}

/**
 * Responsive SVG grouped bar comparison chart comparing Current Spend vs Forecast per Oracle Account.
 */
export function AccountCostBarChart({
  usages,
  title = 'Multi-Account Monthly Spend vs Month-End Forecast',
}: {
  usages: readonly AccountUsageReport[];
  title?: string;
}) {
  if (usages.length === 0) {
    return (
      <div
        style={{
          background: 'rgba(15, 23, 42, 0.72)',
          border: '1px solid rgba(148, 163, 184, 0.18)',
          borderRadius: 12,
          padding: 16,
          color: '#94a3b8',
          fontSize: 13,
        }}
      >
        No Oracle accounts connected yet for cost comparison.
      </div>
    );
  }

  const maxSpend = Math.max(
    1,
    ...usages.map((u) => Math.max(u.totalCostUsd, u.forecastMonthEndUsd ?? 0)),
  );
  const rowHeight = 46;
  const viewWidth = 680;
  const padLeft = 150;
  const padRight = 110;
  const padTop = 10;
  const barAreaW = viewWidth - padLeft - padRight;
  const viewHeight = padTop + usages.length * rowHeight + 14;

  return (
    <div
      style={{
        background: 'rgba(15, 23, 42, 0.72)',
        border: '1px solid rgba(148, 163, 184, 0.18)',
        borderRadius: 12,
        padding: 14,
      }}
    >
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          justifyContent: 'space-between',
          alignItems: 'center',
          gap: 8,
          marginBottom: 8,
        }}
      >
        <div style={{ fontWeight: 600, fontSize: 14, color: '#f8fafc' }}>{title}</div>
        <div style={{ display: 'flex', gap: 12, fontSize: 12, color: '#cbd5e1' }}>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span
              style={{
                width: 10,
                height: 10,
                borderRadius: 2,
                background: '#38bdf8',
                display: 'inline-block',
              }}
            />
            Current Spend
          </span>
          <span style={{ display: 'inline-flex', alignItems: 'center', gap: 5 }}>
            <span
              style={{
                width: 10,
                height: 10,
                borderRadius: 2,
                background: '#f59e0b',
                display: 'inline-block',
              }}
            />
            Forecast
          </span>
        </div>
      </div>

      <svg
        viewBox={`0 0 ${viewWidth} ${viewHeight}`}
        width="100%"
        height={viewHeight}
        role="img"
        aria-label={title}
        style={{ display: 'block' }}
      >
        {usages.map((u, idx) => {
          const y = padTop + idx * rowHeight;
          const actualW = Math.max(3, (u.totalCostUsd / maxSpend) * barAreaW);
          const forecastVal = u.forecastMonthEndUsd ?? u.totalCostUsd;
          const forecastW = Math.max(3, (forecastVal / maxSpend) * barAreaW);
          const truncatedLabel =
            u.accountLabel.length > 20 ? `${u.accountLabel.slice(0, 18)}…` : u.accountLabel;

          return (
            <g key={u.accountId}>
              <text x={8} y={y + 20} fontSize={12} fill="#e2e8f0" fontWeight={500}>
                {truncatedLabel}
              </text>
              <rect
                x={padLeft}
                y={y + 6}
                width={barAreaW}
                height={11}
                rx={3}
                fill="rgba(51, 65, 85, 0.45)"
              />
              <rect
                x={padLeft}
                y={y + 6}
                width={actualW}
                height={11}
                rx={3}
                fill="#38bdf8"
              />
              <rect
                x={padLeft}
                y={y + 21}
                width={barAreaW}
                height={9}
                rx={3}
                fill="rgba(51, 65, 85, 0.35)"
              />
              <rect
                x={padLeft}
                y={y + 21}
                width={forecastW}
                height={9}
                rx={3}
                fill="#f59e0b"
                fillOpacity={0.85}
              />
              <text
                x={viewWidth - 8}
                y={y + 15}
                textAnchor="end"
                fontSize={11}
                fill="#e2e8f0"
                fontWeight={600}
              >
                {formatCurrency(u.totalCostUsd, u.currency)}
              </text>
              <text
                x={viewWidth - 8}
                y={y + 29}
                textAnchor="end"
                fontSize={10}
                fill="#fbbf24"
              >
                est {formatCurrency(forecastVal, u.currency)}
              </text>
            </g>
          );
        })}
      </svg>
    </div>
  );
}
