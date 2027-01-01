import { useId, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent } from 'react';
import type { TrafficPoint } from '../../shared/types';
import { cx, formatMbps, formatTime } from '../lib/format';

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value));
}

function niceMax(raw: number): number {
  const safe = Math.max(raw, 1);
  const magnitude = 10 ** Math.floor(Math.log10(safe));
  const normalized = safe / magnitude;
  const nice = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 2.5 ? 2.5 : normalized <= 5 ? 5 : 10;
  return nice * magnitude;
}

function buildSmoothPath(points: { x: number; y: number }[]): string {
  if (points.length === 0) return '';
  if (points.length === 1) return `M ${points[0].x} ${points[0].y}`;
  let d = `M ${points[0].x} ${points[0].y}`;
  for (let i = 0; i < points.length - 1; i += 1) {
    const p0 = points[i - 1] ?? points[i];
    const p1 = points[i];
    const p2 = points[i + 1];
    const p3 = points[i + 2] ?? p2;
    const c1x = p1.x + (p2.x - p0.x) / 6;
    const c1y = p1.y + (p2.y - p0.y) / 6;
    const c2x = p2.x - (p3.x - p1.x) / 6;
    const c2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C ${c1x.toFixed(2)} ${c1y.toFixed(2)}, ${c2x.toFixed(2)} ${c2y.toFixed(2)}, ${p2.x.toFixed(2)} ${p2.y.toFixed(2)}`;
  }
  return d;
}

export function TrafficChart({ data, emptyLabel = '等待时间序列数据' }: { data: TrafficPoint[]; emptyLabel?: string }) {
  const gradId = useId().replace(/:/g, '');
  const svgRef = useRef<SVGSVGElement>(null);
  const [hover, setHover] = useState<number | null>(null);
  const width = 760;
  const height = 268;
  const margin = { top: 22, right: 16, bottom: 30, left: 48 };
  const plotWidth = width - margin.left - margin.right;
  const plotHeight = height - margin.top - margin.bottom;
  const baseline = margin.top + plotHeight;

  if (data.length < 2) {
    return (
      <div className="chart-empty">
        <span>{emptyLabel}</span>
      </div>
    );
  }

  const rawMax = Math.max(...data.map((point) => Math.max(point.down, point.up)), 0);
  const max = rawMax <= 0 ? 1 : niceMax(rawMax * 1.08);
  const xAt = (index: number) => margin.left + (index / (data.length - 1)) * plotWidth;
  const yAt = (value: number) => margin.top + plotHeight - (clamp(value, 0, max) / max) * plotHeight;
  const downPoints = data.map((point, index) => ({ x: xAt(index), y: yAt(point.down) }));
  const upPoints = data.map((point, index) => ({ x: xAt(index), y: yAt(point.up) }));
  const downPath = buildSmoothPath(downPoints);
  const upPath = buildSmoothPath(upPoints);
  const areaPath = `${downPath} L ${downPoints[downPoints.length - 1].x.toFixed(2)} ${baseline} L ${downPoints[0].x.toFixed(2)} ${baseline} Z`;
  const upAreaPath = `${upPath} L ${upPoints[upPoints.length - 1].x.toFixed(2)} ${baseline} L ${upPoints[0].x.toFixed(2)} ${baseline} Z`;
  const ticks = [0, 0.25, 0.5, 0.75, 1];
  const step = max / 4;
  const tickLabel = (value: number) => (step < 1 ? value.toFixed(2) : step < 10 ? value.toFixed(1) : Math.round(value).toLocaleString('en-US'));
  const xTickIndexes = Array.from(new Set([0, Math.round((data.length - 1) * 0.25), Math.round((data.length - 1) * 0.5), Math.round((data.length - 1) * 0.75), data.length - 1]));

  const handleMove = (event: ReactPointerEvent<SVGSVGElement>) => {
    const svg = svgRef.current;
    if (!svg) return;
    const matrix = svg.getScreenCTM();
    if (!matrix) return;
    const point = svg.createSVGPoint();
    point.x = event.clientX;
    point.y = event.clientY;
    const local = point.matrixTransform(matrix.inverse());
    const ratio = clamp((local.x - margin.left) / plotWidth, 0, 1);
    setHover(Math.round(ratio * (data.length - 1)));
  };

  const active = hover !== null ? data[hover] : null;
  const tooltipWidth = 156;
  const tooltipX = hover !== null ? clamp(xAt(hover) - tooltipWidth / 2, margin.left + 2, width - margin.right - tooltipWidth) : 0;

  return (
    <div className="traffic-chart">
      <svg
        ref={svgRef}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="上下行实时吞吐量趋势图"
        onPointerMove={handleMove}
        onPointerLeave={() => setHover(null)}
      >
        <defs>
          <linearGradient id={`down-${gradId}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.22" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.01" />
          </linearGradient>
          <linearGradient id={`up-${gradId}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--blue)" stopOpacity="0.15" />
            <stop offset="100%" stopColor="var(--blue)" stopOpacity="0.01" />
          </linearGradient>
        </defs>
        {ticks.map((ratio) => {
          const y = margin.top + plotHeight * (1 - ratio);
          return (
            <g key={ratio}>
              <line x1={margin.left} x2={width - margin.right} y1={y} y2={y} className="chart-grid-line" strokeDasharray={ratio === 0 ? undefined : '2 4'} />
              <text x={margin.left - 10} y={y + 4} textAnchor="end" className="chart-axis-text">
                {tickLabel(max * ratio)}
              </text>
            </g>
          );
        })}
        {xTickIndexes.map((index, position) => (
          <text
            key={`${index}-${position}`}
            x={xAt(index)}
            y={height - 8}
            textAnchor={position === 0 ? 'start' : position === xTickIndexes.length - 1 ? 'end' : 'middle'}
            className="chart-axis-text"
          >
            {formatTime(data[index].t)}
          </text>
        ))}
        <path d={upAreaPath} fill={`url(#up-${gradId})`} />
        <path d={areaPath} fill={`url(#down-${gradId})`} />
        <path d={downPath} fill="none" stroke="var(--accent)" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
        <path d={upPath} fill="none" stroke="var(--blue)" strokeWidth="1.9" strokeLinecap="round" strokeLinejoin="round" />
        <circle cx={downPoints[downPoints.length - 1].x} cy={downPoints[downPoints.length - 1].y} r="3.8" fill="var(--surface)" stroke="var(--accent)" strokeWidth="2.2" />
        <circle cx={upPoints[upPoints.length - 1].x} cy={upPoints[upPoints.length - 1].y} r="3.2" fill="var(--surface)" stroke="var(--blue)" strokeWidth="1.9" />
        {hover !== null && active && (
          <g pointerEvents="none">
            <line x1={xAt(hover)} x2={xAt(hover)} y1={margin.top} y2={baseline} className="chart-cursor" />
            <circle cx={xAt(hover)} cy={yAt(active.down)} r="4.3" fill="var(--accent)" stroke="var(--surface)" strokeWidth="2" />
            <circle cx={xAt(hover)} cy={yAt(active.up)} r="3.8" fill="var(--blue)" stroke="var(--surface)" strokeWidth="2" />
            <g transform={`translate(${tooltipX}, ${margin.top - 4})`}>
              <rect width={tooltipWidth} height="68" rx="6" className="chart-tooltip-bg" />
              <text x="12" y="19" className="chart-tooltip-title">{formatTime(active.t)} 采样点</text>
              <circle cx="15" cy="35" r="3.2" fill="var(--accent)" />
              <text x="24" y="39" className="chart-tooltip-label">下行</text>
              <text x={tooltipWidth - 12} y="39" textAnchor="end" className="chart-tooltip-value">{formatMbps(active.down, 2)}</text>
              <circle cx="15" cy="53" r="3" fill="var(--blue)" />
              <text x="24" y="57" className="chart-tooltip-label">上行</text>
              <text x={tooltipWidth - 12} y="57" textAnchor="end" className="chart-tooltip-value">{formatMbps(active.up, 2)}</text>
            </g>
          </g>
        )}
      </svg>
    </div>
  );
}

export function Sparkline({
  values,
  color = 'var(--accent)',
  width = 88,
  height = 30,
  fill = true,
}: {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
  fill?: boolean;
}) {
  const gradId = useId().replace(/:/g, '');
  if (values.length < 2) return null;
  const min = Math.min(...values, 0);
  const max = Math.max(...values);
  const span = max - min;
  const points = values.map((value, index) => ({
    x: 2 + (index / (values.length - 1)) * (width - 4),
    y: span <= 0 ? height - 5 : 3 + (1 - (value - min) / span) * (height - 7),
  }));
  const line = buildSmoothPath(points);
  const area = `${line} L ${points[points.length - 1].x.toFixed(2)} ${height} L ${points[0].x.toFixed(2)} ${height} Z`;
  const last = points[points.length - 1];
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true" className="sparkline">
      {fill && (
        <defs>
          <linearGradient id={`sp-${gradId}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor={color} stopOpacity="0.2" />
            <stop offset="100%" stopColor={color} stopOpacity="0" />
          </linearGradient>
        </defs>
      )}
      {fill && <path d={area} fill={`url(#sp-${gradId})`} />}
      <path d={line} fill="none" stroke={color} strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />
      <circle cx={last.x} cy={last.y} r="2.2" fill={color} />
    </svg>
  );
}

export interface DonutSegment {
  name: string;
  value: number;
  color: string;
}

export function DonutChart({
  segments,
  size = 186,
  thickness = 22,
  centerValue,
  centerLabel,
}: {
  segments: DonutSegment[];
  size?: number;
  thickness?: number;
  centerValue?: string;
  centerLabel?: string;
}) {
  const total = segments.reduce((sum, item) => sum + item.value, 0);
  const radius = (size - thickness) / 2;
  const circumference = 2 * Math.PI * radius;
  const visible = segments.filter((item) => item.value > 0);
  const gap = visible.length > 1 ? circumference * 0.012 : 0;
  let accumulated = 0;
  return (
    <div className="donut-chart" style={{ width: size, height: size }}>
      <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="img" aria-label="流量分布环形图">
        <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="var(--surface-tint)" strokeWidth={thickness} />
        <g transform={`rotate(-90 ${size / 2} ${size / 2})`}>
          {total > 0 &&
            visible.map((segment) => {
              const fraction = segment.value / total;
              const length = Math.max(0, fraction * circumference - gap);
              const circle = (
                <circle
                  key={segment.name}
                  cx={size / 2}
                  cy={size / 2}
                  r={radius}
                  fill="none"
                  stroke={segment.color}
                  strokeWidth={thickness}
                  strokeDasharray={`${length} ${circumference - length}`}
                  strokeDashoffset={-accumulated * circumference}
                  strokeLinecap="round"
                />
              );
              accumulated += fraction;
              return circle;
            })}
        </g>
      </svg>
      <div className="donut-center">
        <strong>{centerValue ?? (total > 0 ? `${Math.round(total / 1_000_000_000)} GB` : '0 GB')}</strong>
        <span>{centerLabel ?? '总流量'}</span>
      </div>
    </div>
  );
}

export function RadialGauge({
  value,
  color = 'var(--accent)',
  unit = '%',
  size = 84,
  thickness = 7,
  sublabel,
}: {
  value: number | null;
  color?: string;
  unit?: string;
  size?: number;
  thickness?: number;
  sublabel?: string;
}) {
  const pad = size >= 110 ? 7 : 4;
  const radius = (size - thickness) / 2 - pad;
  const center = size / 2;
  const circumference = 2 * Math.PI * radius;
  const percent = value === null ? 0 : clamp(value, 0, 100);
  const effectiveColor =
    value !== null && percent >= 88
      ? 'var(--red)'
      : value !== null && percent >= 76 && color === 'var(--accent)'
        ? 'var(--amber)'
        : color;
  const tickCount = size >= 110 ? 20 : 12;
  const outerR = center - 1;
  const innerMajor = outerR - (size >= 110 ? 4.2 : 2.8);
  const innerMinor = outerR - (size >= 110 ? 2.4 : 1.8);

  return (
    <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} className="radial-gauge" role="img" aria-label={value === null ? '未知' : `${value}${unit}`}>
      <g className="gauge-ticks" aria-hidden="true">
        {Array.from({ length: tickCount }).map((_, idx) => {
          const angle = (idx / tickCount) * Math.PI * 2 - Math.PI / 2;
          const major = idx % (tickCount / 4) === 0;
          const r1 = major ? innerMajor : innerMinor;
          return (
            <line
              key={idx}
              x1={center + Math.cos(angle) * r1}
              y1={center + Math.sin(angle) * r1}
              x2={center + Math.cos(angle) * outerR}
              y2={center + Math.sin(angle) * outerR}
              stroke="var(--line-strong)"
              strokeWidth={major ? 1.25 : 0.9}
              strokeOpacity={major ? 0.9 : 0.55}
            />
          );
        })}
      </g>
      <circle cx={center} cy={center} r={radius} fill="none" stroke="var(--surface-tint)" strokeWidth={thickness} />
      <circle
        cx={center}
        cy={center}
        r={radius}
        fill="none"
        stroke={effectiveColor}
        strokeWidth={thickness}
        strokeLinecap="round"
        strokeDasharray={`${(percent / 100) * circumference} ${circumference}`}
        transform={`rotate(-90 ${center} ${center})`}
        style={{ transition: 'stroke-dasharray 0.35s ease, stroke 0.25s ease' }}
      />
      <text x="50%" y={sublabel ? '45%' : '50%'} textAnchor="middle" dominantBaseline="central" className="gauge-value">
        {value === null ? '—' : Math.round(value)}
        {value !== null && <tspan className="gauge-unit" dx="1">{unit}</tspan>}
      </text>
      {sublabel && (
        <text x="50%" y="65%" textAnchor="middle" dominantBaseline="central" className="gauge-sublabel">
          {sublabel}
        </text>
      )}
    </svg>
  );
}

/**
 * Hardware-instrument segmented bar meter (default 20 discrete micro-cells).
 * Null/unknown values render all cells unlit without fabricating zero.
 */
export function SegmentedMeter({
  percent,
  segments = 20,
  tone = 'green',
  compact = false,
}: {
  percent: number | null | undefined;
  segments?: number;
  tone?: 'green' | 'blue' | 'amber' | 'orange' | 'red';
  compact?: boolean;
}) {
  const valid = typeof percent === 'number' && Number.isFinite(percent);
  const clamped = valid ? clamp(percent, 0, 100) : 0;
  const filled = valid ? (clamped > 0 ? Math.max(1, Math.round((clamped / 100) * segments)) : 0) : 0;
  const resolvedTone =
    valid && clamped >= 90 ? 'red' : valid && clamped >= 78 && tone !== 'red' ? 'amber' : tone;

  return (
    <div
      className={cx('seg-meter', compact && 'seg-meter-compact', `seg-tone-${resolvedTone}`, !valid && 'is-unknown')}
      style={{ gridTemplateColumns: `repeat(${segments}, minmax(0, 1fr))` }}
      aria-hidden="true"
    >
      {Array.from({ length: segments }).map((_, idx) => (
        <span key={idx} className={cx('seg-cell', idx < filled && 'is-lit')} />
      ))}
    </div>
  );
}

/**
 * 1 / 5 / 15-minute load average micro-bar triplet scaled against CPU core count.
 */
export function LoadTripletMeter({
  load,
  cores,
}: {
  load: number[] | null | undefined;
  cores?: number | null;
}) {
  const valid = Array.isArray(load) && load.length >= 3 && load.slice(0, 3).every((v) => typeof v === 'number' && Number.isFinite(v));
  const values = valid && load ? load.slice(0, 3) : [null, null, null];
  const scale = typeof cores === 'number' && cores > 0 ? cores : Math.max(1, ...(valid && load ? load.slice(0, 3) : [1]));
  const labels = ['1m', '5m', '15m'] as const;

  return (
    <div className="load-triplet" role="group" aria-label="1 / 5 / 15 分钟系统负载">
      {labels.map((label, idx) => {
        const val = values[idx];
        const ratio = val === null ? 0 : clamp((val / scale) * 100, 0, 100);
        const hot = val !== null && typeof cores === 'number' && cores > 0 && val > cores;
        const warm = val !== null && typeof cores === 'number' && cores > 0 && val > cores * 0.75;
        return (
          <div key={label} className="load-col">
            <div className="load-col-top">
              <span>{label}</span>
              <strong className="mono">{val === null ? '—' : val.toFixed(2)}</strong>
            </div>
            <div className="load-col-track" aria-hidden="true">
              <span
                className={cx('load-col-fill', hot ? 'is-hot' : warm ? 'is-warm' : undefined)}
                style={{ width: `${val === null ? 0 : val > 0 ? Math.max(5, ratio) : 2}%` }}
              />
            </div>
          </div>
        );
      })}
    </div>
  );
}

/**
 * Calibrated 0–100°C thermal sensor bar with 60°C / 80°C tick markers.
 */
export function ThermalScale({
  label,
  celsius,
}: {
  label: string;
  celsius: number | null | undefined;
}) {
  const valid = typeof celsius === 'number' && Number.isFinite(celsius);
  const pct = valid && celsius !== null && celsius !== undefined ? clamp(celsius, 0, 100) : 0;
  const tone = !valid ? 'unknown' : pct >= 80 ? 'hot' : pct >= 62 ? 'warm' : 'cool';

  return (
    <div className="thermal-row">
      <div className="thermal-head">
        <span>{label}</span>
        <strong className="mono">{valid && celsius !== null && celsius !== undefined ? `${celsius.toFixed(1)} °C` : '未知'}</strong>
      </div>
      <div className="thermal-track" aria-hidden="true">
        <span className={cx('thermal-fill', `thermal-${tone}`)} style={{ width: `${valid ? Math.max(4, pct) : 0}%` }} />
        <i className="thermal-tick" style={{ left: '60%' }} title="60 °C" />
        <i className="thermal-tick is-high" style={{ left: '80%' }} title="80 °C" />
      </div>
    </div>
  );
}

/**
 * Minimal geometric RJ45 / SFP optical / virtual / tunnel port jack technical SVG.
 */
export function PortJackSvg({ kind = 'rj45', active = false }: { kind?: 'rj45' | 'sfp' | 'tunnel' | 'virtual'; active?: boolean }) {
  if (kind === 'sfp') {
    // Optical SFP / SFP+ transceiver cage with dual LC fiber ports
    return (
      <svg viewBox="0 0 28 22" width="26" height="20" className={cx('port-jack-svg', active && 'is-active')} aria-hidden="true">
        <rect x="1.5" y="2" width="25" height="18" rx="2.5" fill="currentColor" fillOpacity={active ? '0.13' : '0.05'} stroke="currentColor" strokeWidth="1.35" />
        <rect x="4.5" y="5.5" width="8.5" height="11" rx="1.2" fill="currentColor" fillOpacity={active ? '0.18' : '0.07'} stroke="currentColor" strokeWidth="1.1" />
        <rect x="15" y="5.5" width="8.5" height="11" rx="1.2" fill="currentColor" fillOpacity={active ? '0.18' : '0.07'} stroke="currentColor" strokeWidth="1.1" />
        <circle cx="8.75" cy="11" r="1.7" fill="currentColor" fillOpacity={active ? '0.95' : '0.45'} />
        <circle cx="19.25" cy="11" r="1.7" fill="currentColor" fillOpacity={active ? '0.95' : '0.45'} />
      </svg>
    );
  }
  if (kind === 'virtual') {
    // Logical / virtual / loopback interface badge
    return (
      <svg viewBox="0 0 28 22" width="26" height="20" className={cx('port-jack-svg', active && 'is-active')} aria-hidden="true">
        <rect x="2" y="2" width="24" height="18" rx="3" fill="currentColor" fillOpacity={active ? '0.1' : '0.04'} stroke="currentColor" strokeWidth="1.3" strokeDasharray="3 2" />
        <rect x="9.5" y="6.5" width="9" height="9" rx="2" fill="none" stroke="currentColor" strokeWidth="1.35" />
        <circle cx="14" cy="11" r="1.8" fill="currentColor" />
      </svg>
    );
  }
  if (kind === 'tunnel') {
    return (
      <svg viewBox="0 0 28 22" width="26" height="20" className={cx('port-jack-svg', active && 'is-active')} aria-hidden="true">
        <rect x="1.5" y="1.5" width="25" height="19" rx="3" fill="currentColor" fillOpacity={active ? '0.13' : '0.05'} stroke="currentColor" strokeWidth="1.4" strokeDasharray={active ? undefined : '2.5 2'} />
        <circle cx="14" cy="11" r="4.2" fill="none" stroke="currentColor" strokeWidth="1.4" />
        <path d="M7 11h2.8M18.2 11H21" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
      </svg>
    );
  }
  return (
    <svg viewBox="0 0 28 22" width="26" height="20" className={cx('port-jack-svg', active && 'is-active')} aria-hidden="true">
      <rect x="1.5" y="1.5" width="25" height="19" rx="2.5" fill="currentColor" fillOpacity={active ? '0.12' : '0.04'} stroke="currentColor" strokeWidth="1.35" />
      <path d="M5.5 5.5h17v9.5h-4v2.5h-9V15h-4z" fill="currentColor" fillOpacity={active ? '0.16' : '0.07'} stroke="currentColor" strokeWidth="1.1" strokeLinejoin="round" />
      <path d="M9 6.5v3.2M12.3 6.5v3.2M15.7 6.5v3.2M19 6.5v3.2" stroke="currentColor" strokeWidth="1.15" strokeLinecap="round" strokeOpacity={active ? '0.95' : '0.45'} />
    </svg>
  );
}
