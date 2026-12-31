import { useMemo, type ReactNode } from 'react';
import { Activity, Cpu, MemoryStick, Network, RefreshCw } from 'lucide-react';
import { Badge, Spinner } from './ui';
import { useApi } from '../hooks/useApi';
import { cx, formatBytes, formatClock, formatCount, formatDateTime, formatTime } from '../lib/format';
import type { ContainerInsightPoint, ContainerInsightsData } from '../../shared/types';
import './container-insights.css';

type ChartTone = 'cpu' | 'memory' | 'rx' | 'tx';

interface ChartSeries {
  tone: ChartTone;
  values: (number | null)[];
}

interface MiniAreaChartProps {
  title: string;
  icon: ReactNode;
  tone: ChartTone;
  value: string;
  timestamps: number[];
  series: ChartSeries[];
  emptyLabel: string;
  ariaLabel: string;
  compactValue?: boolean;
}

const CHART_WIDTH = 320;
const CHART_HEIGHT = 96;
const PAD_X = 8;
const PAD_TOP = 10;
const PAD_BOTTOM = 12;
const PLOT_WIDTH = CHART_WIDTH - PAD_X * 2;
const PLOT_HEIGHT = CHART_HEIGHT - PAD_TOP - PAD_BOTTOM;
const BASELINE_Y = PAD_TOP + PLOT_HEIGHT;

function buildPaths(values: (number | null)[], xAt: (index: number) => number, yAt: (value: number) => number): { lines: string[]; areas: string[] } {
  const lines: string[] = [];
  const areas: string[] = [];
  let segment: { x: number; y: number }[] = [];
  const flush = () => {
    if (segment.length === 0) return;
    const line = segment.map((point, index) => `${index === 0 ? 'M' : 'L'}${point.x.toFixed(2)} ${point.y.toFixed(2)}`).join(' ');
    lines.push(line);
    if (segment.length > 1) {
      const first = segment[0];
      const last = segment[segment.length - 1];
      areas.push(`${line} L${last.x.toFixed(2)} ${BASELINE_Y.toFixed(2)} L${first.x.toFixed(2)} ${BASELINE_Y.toFixed(2)} Z`);
    }
    segment = [];
  };
  values.forEach((value, index) => {
    if (value === null || !Number.isFinite(value)) {
      flush();
      return;
    }
    segment.push({ x: xAt(index), y: yAt(Math.max(0, value)) });
  });
  flush();
  return { lines, areas };
}

function MiniAreaChart({ title, icon, tone, value, timestamps, series, emptyLabel, ariaLabel, compactValue }: MiniAreaChartProps) {
  const geometry = useMemo(() => {
    const length = timestamps.length;
    const known: number[] = [];
    for (const item of series) {
      for (const raw of item.values) {
        if (raw !== null && Number.isFinite(raw) && raw >= 0) known.push(raw);
      }
    }
    const hasData = known.length > 0 && length > 0;
    const rawMax = hasData ? Math.max(...known) : 0;
    const scaleMax = rawMax > 0 ? rawMax * 1.08 : 1;
    const xAt = (index: number) => (length <= 1 ? CHART_WIDTH / 2 : PAD_X + (index / (length - 1)) * PLOT_WIDTH);
    const yAt = (raw: number) => PAD_TOP + (1 - raw / scaleMax) * PLOT_HEIGHT;
    return {
      hasData,
      length,
      series: series.map((item) => {
        const { lines, areas } = buildPaths(item.values, xAt, yAt);
        const points = item.values
          .map((raw, index) => (raw === null || !Number.isFinite(raw) ? null : { x: xAt(index), y: yAt(Math.max(0, raw)) }))
          .filter((point): point is { x: number; y: number } => point !== null);
        return { tone: item.tone, lines, areas, lastPoint: points.length > 0 ? points[points.length - 1] : null, pointCount: points.length };
      }),
    };
  }, [series, timestamps.length]);

  const firstTimestamp = timestamps[0];
  const lastTimestamp = timestamps[timestamps.length - 1];

  return (
    <div className={cx('ci-chart', `ci-chart-${tone}`)}>
      <div className="ci-chart-head">
        <span className="ci-chart-title">{icon}{title}</span>
        <strong className={cx('ci-chart-value', compactValue && 'is-compact')} title={value}>{value}</strong>
      </div>
      <div className="ci-chart-plot">
        {geometry.hasData ? (
          <svg
            className="ci-chart-svg"
            viewBox={`0 0 ${CHART_WIDTH} ${CHART_HEIGHT}`}
            preserveAspectRatio="none"
            role="img"
            aria-label={ariaLabel}
            focusable="false"
          >
            <line x1={PAD_X} x2={CHART_WIDTH - PAD_X} y1={PAD_TOP} y2={PAD_TOP} className="ci-chart-grid" />
            <line x1={PAD_X} x2={CHART_WIDTH - PAD_X} y1={PAD_TOP + PLOT_HEIGHT / 2} y2={PAD_TOP + PLOT_HEIGHT / 2} className="ci-chart-grid" />
            <line x1={PAD_X} x2={CHART_WIDTH - PAD_X} y1={BASELINE_Y} y2={BASELINE_Y} className="ci-chart-grid is-baseline" />
            {geometry.series.map((item) => (
              <g key={item.tone} className={cx('ci-series', `is-${item.tone}`)}>
                {item.areas.map((path, index) => <path key={`area-${index}`} d={path} className="ci-chart-area" />)}
                {item.lines.map((path, index) => (
                  <path key={`line-${index}`} d={path} className="ci-chart-line" vectorEffect="non-scaling-stroke" />
                ))}
                {item.pointCount === 1 && item.lastPoint && (
                  <circle cx={item.lastPoint.x} cy={item.lastPoint.y} r="2.6" className="ci-chart-dot" />
                )}
              </g>
            ))}
          </svg>
        ) : (
          <div className="ci-chart-empty">{emptyLabel}</div>
        )}
      </div>
      <div className="ci-chart-range">
        <span title={formatDateTime(firstTimestamp, true)}>{formatTime(firstTimestamp)}</span>
        <span title={formatDateTime(lastTimestamp, true)}>{formatTime(lastTimestamp)}</span>
      </div>
    </div>
  );
}

function formatCpu(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '—';
  return `${value.toFixed(value >= 100 ? 1 : 2)}%`;
}

function ReportMetric({
  label,
  value,
  tone,
  title,
}: {
  label: string;
  value: number;
  tone?: 'ok' | 'danger' | 'accent';
  title?: string;
}) {
  const visualTone = tone === 'danger' && value === 0 ? undefined : tone;
  return (
    <div className={cx('ci-metric', visualTone && `is-${visualTone}`)} title={title}>
      <span>{label}</span>
      <strong>{formatCount(value)}</strong>
    </div>
  );
}

export function ContainerInsights() {
  const { data, error, loading, refetch } = useApi<ContainerInsightsData>('/containers/insights', { refreshMs: 10000 });

  const chartData = useMemo(() => {
    if (!data) return null;
    const { series } = data;
    const timestamps = series.map((point) => point.timestamp);
    const latest: ContainerInsightPoint | undefined = series[series.length - 1];
    const cpuValue = latest?.cpuPercent ?? null;
    const memoryValue = latest?.memoryBytes ?? null;
    const rxValue = latest?.networkRxBytes ?? null;
    const txValue = latest?.networkTxBytes ?? null;
    return {
      timestamps,
      cpuValues: series.map((point) => point.cpuPercent),
      memoryValues: series.map((point) => point.memoryBytes),
      rxValues: series.map((point) => point.networkRxBytes),
      txValues: series.map((point) => point.networkTxBytes),
      cpuText: formatCpu(cpuValue),
      memoryText: memoryValue === null ? '—' : formatBytes(memoryValue),
      networkText: rxValue === null && txValue === null
        ? '—'
        : `收 ${rxValue === null ? '—' : formatBytes(rxValue)} · 发 ${txValue === null ? '—' : formatBytes(txValue)}`,
      networkAria: rxValue === null && txValue === null
        ? '网络流量：暂无累计数据'
        : `网络流量：累计接收 ${rxValue === null ? '未知' : formatBytes(rxValue)}，累计发送 ${txValue === null ? '未知' : formatBytes(txValue)}`,
    };
  }, [data]);

  if (!data) {
    if (error) {
      return (
        <section className="card ci-panel ci-compact-state" aria-label="资源与运行概览">
          <span>资源洞察暂不可用</span>
          <button type="button" className="btn btn-secondary btn-xs" onClick={refetch}>
            <RefreshCw size={12} /> 重试
          </button>
        </section>
      );
    }
    if (loading) {
      return (
        <section className="card ci-panel ci-compact-state" role="status" aria-label="资源与运行概览">
          <Spinner size={14} /> 正在采集资源数据
        </section>
      );
    }
    return null;
  }
  if (!data.engine.available) return null;

  const { containers, images, compose } = data.report;
  const series = data.series;
  const cpuAria = `CPU 使用率：当前 ${chartData?.cpuText ?? '—'}，共 ${series.length} 个采样点`;

  return (
    <section className="card ci-panel" aria-labelledby="ci-title">
      <header className="ci-head">
        <div className="ci-title-wrap">
          <span className="ci-title-icon"><Activity size={15} aria-hidden="true" /></span>
          <h2 id="ci-title">资源与运行概览</h2>
          {data.simulated && <span title="演示环境模拟采样"><Badge tone="info">模拟采样</Badge></span>}
        </div>
        <span className="ci-updated" title={`最近采样 ${formatDateTime(data.generatedAt, true)}`}>
          {formatClock(data.generatedAt, false)} 更新
        </span>
      </header>

      <div className="ci-report">
        <div className="ci-group ci-group-containers" aria-label="容器汇总">
          <div className="ci-group-head">
            <span>容器</span>
            <strong className="ci-group-total">{formatCount(containers.total)}<small> 个</small></strong>
          </div>
          <div className="ci-metrics ci-metrics-4">
            <ReportMetric label="运行中" value={containers.running} tone="ok" />
            <ReportMetric label="已停止" value={containers.stopped} title="已退出、已停止或已暂停" />
            <ReportMetric label="异常" value={containers.error} tone="danger" title="包括健康检查异常，以及已终止、重启中、移除中或未知状态的容器" />
            <ReportMetric label="未启动" value={containers.unused} title="已创建但尚未启动" />
          </div>
        </div>
        <div className="ci-group ci-group-images" aria-label="镜像汇总">
          <div className="ci-group-head">
            <span>镜像</span>
            <strong className="ci-group-total">{formatCount(images.total)}<small> 个</small></strong>
          </div>
          <div className="ci-metrics ci-metrics-2">
            <ReportMetric label="使用中" value={images.used} tone="accent" />
            <ReportMetric label="未占用" value={images.unused} />
          </div>
        </div>
        <div className="ci-group ci-group-compose" aria-label="Compose 汇总">
          <div className="ci-group-head">
            <span>Compose 栈</span>
            {compose.available && (
              <strong className="ci-group-total">{formatCount(compose.running + compose.abnormal)}<small> 栈</small></strong>
            )}
          </div>
          {compose.available ? (
            <div className="ci-metrics ci-metrics-2">
              <ReportMetric label="运行中" value={compose.running} tone="ok" />
              <ReportMetric label="异常" value={compose.abnormal} tone="danger" />
            </div>
          ) : (
            <div className="ci-unavailable">数据不可用</div>
          )}
        </div>
      </div>

      <div className="ci-charts">
        <MiniAreaChart
          title="CPU 使用率"
          icon={<Cpu size={14} aria-hidden="true" />}
          tone="cpu"
          value={chartData?.cpuText ?? '—'}
          timestamps={chartData?.timestamps ?? []}
          series={[{ tone: 'cpu', values: chartData?.cpuValues ?? [] }]}
          emptyLabel="暂无采样"
          ariaLabel={cpuAria}
        />
        <MiniAreaChart
          title="内存占用"
          icon={<MemoryStick size={14} aria-hidden="true" />}
          tone="memory"
          value={chartData?.memoryText ?? '—'}
          timestamps={chartData?.timestamps ?? []}
          series={[{ tone: 'memory', values: chartData?.memoryValues ?? [] }]}
          emptyLabel="暂无采样"
          ariaLabel={`内存占用：当前 ${chartData?.memoryText ?? '—'}，共 ${series.length} 个采样点`}
        />
        <MiniAreaChart
          title="网络流量"
          icon={<Network size={14} aria-hidden="true" />}
          tone="rx"
          value={chartData?.networkText ?? '—'}
          timestamps={chartData?.timestamps ?? []}
          series={[
            { tone: 'rx', values: chartData?.rxValues ?? [] },
            { tone: 'tx', values: chartData?.txValues ?? [] },
          ]}
          emptyLabel="暂无网络数据"
          ariaLabel={chartData?.networkAria ?? '网络流量'}
          compactValue
        />
      </div>
    </section>
  );
}
