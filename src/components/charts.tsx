import { useId, useRef, useState } from 'react';
import type { PointerEvent as ReactPointerEvent } from 'react';
import type { TrafficPoint } from '../../shared/types';
import { formatMbps, formatTime } from '../lib/format';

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

export function TrafficChart({ data }: { data: TrafficPoint[] }) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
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
        <span>等待时间序列数据</span>
      </div>
    );
  }

  const rawMax = Math.max(...data.map((point) => Math.max(point.down, point.up)), 0);
  const max = niceMax(rawMax * 1.08);
  const xAt = (index: number) => margin.left + (index / (data.length - 1)) * plotWidth;
  const yAt = (value: number) => margin.top + plotHeight - (clamp(value, 0, max) / max) * plotHeight;
  const downPoints = data.map((point, index) => ({ x: xAt(index), y: yAt(point.down) }));
  const upPoints = data.map((point, index) => ({ x: xAt(index), y: yAt(point.up) }));
  const downPath = buildSmoothPath(downPoints);
  const upPath = buildSmoothPath(upPoints);
  const areaPath = `${downPath} L ${downPoints[downPoints.length - 1].x.toFixed(2)} ${baseline} L ${downPoints[0].x.toFixed(2)} ${baseline} Z`;
  const ticks = [0, 0.25, 0.5, 0.75, 1];
  const step = max / 4;
  const tickLabel = (value: number) => (step < 1 ? value.toFixed(2) : step < 10 ? value.toFixed(1) : Math.round(value).toLocaleString('en-US'));
  const xTickIndexes = [0, Math.round((data.length - 1) * 0.25), Math.round((data.length - 1) * 0.5), Math.round((data.length - 1) * 0.75), data.length - 1];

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
  const tooltipWidth = 152;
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
          <linearGradient id={`downFill-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.27" />
            <stop offset="70%" stopColor="var(--accent)" stopOpacity="0.06" />
            <stop offset="100%" stopColor="var(--accent)" stopOpacity="0" />
          </linearGradient>
          <linearGradient id={`upFill-${uid}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="var(--blue)" stopOpacity="0.12" />
            <stop offset="100%" stopColor="var(--blue)" stopOpacity="0" />
          </linearGradient>
        </defs>
        {ticks.map((ratio) => {
          const y = margin.top + plotHeight * (1 - ratio);
          return (
            <g key={ratio}>
              <line x1={margin.left} x2={width - margin.right} y1={y} y2={y} className="chart-grid-line" strokeDasharray={ratio === 0 ? undefined : '3 5'} />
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
        <path d={`${upPath} L ${upPoints[upPoints.length - 1].x.toFixed(2)} ${baseline} L ${upPoints[0].x.toFixed(2)} ${baseline} Z`} fill={`url(#upFill-${uid})`} />
        <path d={areaPath} fill={`url(#downFill-${uid})`} />
        <path d={downPath} fill="none" stroke="var(--accent)" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" />
        <path d={upPath} fill="none" stroke="var(--blue)" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" strokeDasharray="1 0" />
        <circle cx={downPoints[downPoints.length - 1].x} cy={downPoints[downPoints.length - 1].y} r="4.2" fill="var(--surface)" stroke="var(--accent)" strokeWidth="2.4" />
        <circle cx={upPoints[upPoints.length - 1].x} cy={upPoints[upPoints.length - 1].y} r="3.4" fill="var(--surface)" stroke="var(--blue)" strokeWidth="2.1" />
        {hover !== null && active && (
          <g pointerEvents="none">
            <line x1={xAt(hover)} x2={xAt(hover)} y1={margin.top} y2={baseline} className="chart-cursor" />
            <circle cx={xAt(hover)} cy={yAt(active.down)} r="4.5" fill="var(--accent)" stroke="var(--surface)" strokeWidth="2" />
            <circle cx={xAt(hover)} cy={yAt(active.up)} r="4" fill="var(--blue)" stroke="var(--surface)" strokeWidth="2" />
            <g transform={`translate(${tooltipX}, ${margin.top - 4})`}>
              <rect width={tooltipWidth} height="68" rx="12" className="chart-tooltip-bg" />
              <text x="12" y="19" className="chart-tooltip-title">{formatTime(active.t)} 采样点</text>
              <circle cx="15" cy="35" r="3.2" fill="var(--accent)" />
              <text x="24" y="39" className="chart-tooltip-label">下行</text>
              <text x={tooltipWidth - 12} y="39" textAnchor="end" className="chart-tooltip-value">{formatMbps(active.down, 1)}</text>
              <circle cx="15" cy="53" r="3" fill="var(--blue)" />
              <text x="24" y="57" className="chart-tooltip-label">上行</text>
              <text x={tooltipWidth - 12} y="57" textAnchor="end" className="chart-tooltip-value">{formatMbps(active.up, 1)}</text>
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
  width = 92,
  height = 34,
  fill = true,
}: {
  values: number[];
  color?: string;
  width?: number;
  height?: number;
  fill?: boolean;
}) {
  const uid = useId().replace(/[^a-zA-Z0-9]/g, '');
  if (values.length < 2) return null;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const points = values.map((value, index) => ({
    x: 2 + (index / (values.length - 1)) * (width - 4),
    y: 3 + (1 - (value - min) / span) * (height - 6),
  }));
  const line = buildSmoothPath(points);
  const area = `${line} L ${points[points.length - 1].x.toFixed(2)} ${height} L ${points[0].x.toFixed(2)} ${height} Z`;
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden="true" className="sparkline">
      <defs>
        <linearGradient id={`spark-${uid}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor={color} stopOpacity="0.25" />
          <stop offset="100%" stopColor={color} stopOpacity="0" />
        </linearGradient>
      </defs>
      {fill && <path d={area} fill={`url(#spark-${uid})`} />}
      <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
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
      <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} role="img" aria-label="流量类别分布环形图">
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
}: {
  value: number | null;
  color?: string;
  unit?: string;
  size?: number;
  thickness?: number;
}) {
  const radius = (size - thickness) / 2;
  const circumference = 2 * Math.PI * radius;
  const percent = value === null ? 0 : clamp(value, 0, 100);
  return (
    <svg viewBox={`0 0 ${size} ${size}`} width={size} height={size} className="radial-gauge" role="img" aria-label={value === null ? '未采集' : `${value}${unit}`}>
      <circle cx={size / 2} cy={size / 2} r={radius} fill="none" stroke="var(--surface-tint)" strokeWidth={thickness} />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={radius}
        fill="none"
        stroke={color}
        strokeWidth={thickness}
        strokeLinecap="round"
        strokeDasharray={`${(percent / 100) * circumference} ${circumference}`}
        transform={`rotate(-90 ${size / 2} ${size / 2})`}
      />
      <text x="50%" y="50%" textAnchor="middle" dominantBaseline="central" className="gauge-value">
        {value === null ? '—' : Math.round(value)}
        {value !== null && <tspan className="gauge-unit" dx="1">{unit}</tspan>}
      </text>
    </svg>
  );
}
