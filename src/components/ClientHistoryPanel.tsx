import { Fragment, useEffect, useId, useMemo, useState, type KeyboardEvent } from 'react';
import { Activity, ChevronDown, Clock3, History, RefreshCw, Tag, Users, X } from 'lucide-react';
import { Badge, EmptyState, ErrorState, LoadingState, Notice, Segmented } from './ui';
import { useApi } from '../hooks/useApi';
import { cx, formatDateTime, pad2 } from '../lib/format';
import type {
  ClientHistoryClient,
  ClientHistoryDetail,
  ClientHistoryRange,
  ClientHistoryReport,
  ClientMetadataList,
} from '../../shared/types';
import '../styles/client-history.css';

const RANGE_META: Record<ClientHistoryRange, { label: string; bucketLabel: string }> = {
  '24h': { label: '24小时', bucketLabel: '30 分钟' },
  '7d': { label: '7天', bucketLabel: '2 小时' },
  '30d': { label: '30天', bucketLabel: '6 小时' },
};

const RANGE_VALUES: ClientHistoryRange[] = ['24h', '7d', '30d'];

function clampPercent(value: number): number {
  if (!Number.isFinite(value)) return 0;
  return Math.min(100, Math.max(0, value));
}

function displayName(client: ClientHistoryClient): string {
  return client.name.trim() || client.ip.trim() || client.mac.trim() || client.clientId;
}

function formatSeconds(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return '未知';
  if (seconds <= 0) return '0 分钟';
  if (seconds < 60) return `${Math.max(1, Math.round(seconds))} 秒`;
  const totalMinutes = Math.round(seconds / 60);
  if (totalMinutes < 60) return `${totalMinutes} 分钟`;
  const totalHours = Math.floor(totalMinutes / 60);
  const minutes = totalMinutes % 60;
  if (totalHours < 24) return minutes > 0 ? `${totalHours} 小时 ${minutes} 分` : `${totalHours} 小时`;
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  return hours > 0 ? `${days} 天 ${hours} 小时` : `${days} 天`;
}

function formatPercent(percent: number | null): string {
  if (percent === null || !Number.isFinite(percent)) return '未知';
  return `${percent.toFixed(percent % 1 === 0 ? 0 : 1)}%`;
}

function formatMoment(ts: number | null | undefined): string {
  return ts ? formatDateTime(ts) : '未知';
}

function formatAxisTime(ts: number, range: ClientHistoryRange): string {
  const date = new Date(ts);
  if (range === '24h') return `${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  if (range === '7d') {
    return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())} ${pad2(date.getHours())}:${pad2(date.getMinutes())}`;
  }
  return `${pad2(date.getMonth() + 1)}-${pad2(date.getDate())}`;
}

function sortClients(list: ClientHistoryClient[]): ClientHistoryClient[] {
  return [...list].sort((a, b) => {
    if (a.online !== b.online) return a.online ? -1 : 1;
    const aPercent = a.onlinePercent ?? -1;
    const bPercent = b.onlinePercent ?? -1;
    if (aPercent !== bPercent) return bPercent - aPercent;
    return displayName(a).localeCompare(displayName(b), 'zh-CN', { numeric: true });
  });
}

function HistoryChart({ report }: { report: ClientHistoryReport }) {
  const { buckets, range } = report;
  if (buckets.length === 0) return null;
  const maxOnline = Math.max(1, ...buckets.map((bucket) => bucket.online));
  const labels = Array.from({ length: 5 }, (_, index) => report.from + ((report.to - report.from) * index) / 4);
  return (
    <div className="ch-chart">
      <div className="ch-chart-y" aria-hidden="true">
        <span>{maxOnline}</span>
        <span>0</span>
      </div>
      <div className="ch-chart-main">
        <div
          className="ch-chart-plot"
          role="img"
          aria-label={`在线终端数量趋势：共 ${buckets.length} 个时段，最高 ${maxOnline} 台`}
        >
          <span className="ch-chart-gridline is-top" aria-hidden="true" />
          <span className="ch-chart-gridline is-mid" aria-hidden="true" />
          <span className="ch-chart-gridline is-bottom" aria-hidden="true" />
          <div className="ch-chart-bars">
            {buckets.map((bucket) => (
              <div
                key={bucket.start}
                className={cx('ch-chart-col', bucket.online === 0 && 'is-empty')}
                title={`${formatAxisTime(bucket.start, range)} 至 ${formatAxisTime(bucket.end, range)}：在线 ${bucket.online} 台`}
              >
                <span className="ch-chart-bar" style={{ height: `${(bucket.online / maxOnline) * 100}%` }} />
              </div>
            ))}
          </div>
        </div>
        <div className="ch-chart-x" aria-hidden="true">
          {labels.map((ts, index) => (
            <span key={index}>{formatAxisTime(ts, range)}</span>
          ))}
        </div>
      </div>
    </div>
  );
}

function ClientDetailView({
  client,
  detail,
  error,
  loading,
  range,
  onRetry,
  onClose,
  onOpenClient,
}: {
  client: ClientHistoryClient;
  detail: ClientHistoryDetail | null;
  error: string | null;
  loading: boolean;
  range: ClientHistoryRange;
  onRetry: () => void;
  onClose: () => void;
  onOpenClient?: (clientId: string) => void;
}) {
  const label = displayName(client);
  const span = detail ? Math.max(1, detail.to - detail.from) : 1;
  const segments = detail
    ? detail.intervals
        .map((interval, index) => {
          const start = Math.max(interval.start, detail.from);
          const end = Math.min(interval.end, detail.to);
          if (interval.start > detail.to || interval.end < detail.from || end < start) return null;
          const left = Math.min(100, Math.max(0, ((start - detail.from) / span) * 100));
          const width = Math.min(100 - left, Math.max(0, ((end - start) / span) * 100));
          return { key: `${interval.start}-${index}`, left, width, ongoing: interval.ongoing };
        })
        .filter((segment): segment is { key: string; left: number; width: number; ongoing: boolean } => segment !== null)
    : [];
  return (
    <div className="ch-detail">
      <div className="ch-detail-head">
        <div className="ch-detail-title">
          <strong>{label}</strong>
          <span>
            {RANGE_META[range].label}在线时段 · 共 {detail ? detail.intervals.length : 0} 段
          </span>
        </div>
        <div className="ch-detail-actions">
          {onOpenClient && (
            <button type="button" className="ch-detail-link" onClick={() => onOpenClient(client.clientId)}>
              在终端页查看
            </button>
          )}
          <button type="button" className="ch-icon-btn" onClick={onClose} aria-label="收起在线时段">
            <X size={14} aria-hidden="true" />
          </button>
        </div>
      </div>
      {loading && !detail && (
        <div className="ch-detail-loading" aria-busy="true" aria-live="polite">
          <RefreshCw size={14} className="spin" aria-hidden="true" />
          <span>正在加载在线时段…</span>
        </div>
      )}
      {error && !detail && (
        <div className="ch-inline-error" role="alert">
          <span>{error}</span>
          <button type="button" onClick={onRetry}>
            重试
          </button>
        </div>
      )}
      {error && detail && (
        <div className="ch-inline-error" role="status">
          <span>{error}</span>
          <button type="button" onClick={onRetry}>
            重试
          </button>
        </div>
      )}
      {detail && detail.intervals.length === 0 && <div className="ch-detail-empty">该时段暂无在线记录</div>}
      {detail && detail.intervals.length > 0 && (
        <>
          <div className="ch-timeline-block">
            <div className="ch-timeline" role="img" aria-label={`${label} 的在线时段，共 ${detail.intervals.length} 段`}>
              {segments.map((segment) => (
                <span
                  key={segment.key}
                  className={cx('ch-timeline-seg', segment.ongoing && 'is-ongoing')}
                  style={{ left: `${segment.left}%`, width: `max(2px, ${segment.width}%)` }}
                />
              ))}
            </div>
            <div className="ch-timeline-axis" aria-hidden="true">
              <span>{formatAxisTime(detail.from, range)}</span>
              <span>{formatAxisTime(detail.to, range)}</span>
            </div>
          </div>
          <ul className="ch-intervals" aria-label="在线区间列表">
            {detail.intervals.map((interval, index) => (
              <li key={`${interval.start}-${index}`}>
                <span className="ch-interval-dot" aria-hidden="true" />
                <span className="ch-interval-time">
                  {formatDateTime(interval.start)} –{' '}
                  {interval.ongoing ? `最近观测 ${formatDateTime(interval.lastSeen)}` : formatDateTime(interval.end)}
                </span>
                {interval.ongoing && <span className="ch-interval-tag">未结束</span>}
                <span className="ch-interval-duration">持续 {formatSeconds((interval.end - interval.start) / 1000)}</span>
              </li>
            ))}
          </ul>
        </>
      )}
    </div>
  );
}

export interface ClientHistoryPanelProps {
  onOpenClient?: (clientId: string) => void;
  /** Optional preloaded metadata list; when omitted the panel reads GET /api/clients/metadata. */
  metadata?: ClientMetadataList;
}

export function ClientHistoryPanel({ onOpenClient, metadata: metadataOverride }: ClientHistoryPanelProps) {
  const headingId = useId();
  const [range, setRange] = useState<ClientHistoryRange>('24h');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const reportQuery = useApi<ClientHistoryReport>(`/clients/history?range=${range}`, { refreshMs: 30000 });
  const metadataQuery = useApi<ClientMetadataList>(metadataOverride ? null : '/clients/metadata', { refreshMs: 60000 });
  const detailPath = selectedId ? `/clients/history/${encodeURIComponent(selectedId)}?range=${range}` : null;
  const detailQuery = useApi<ClientHistoryDetail>(detailPath, { refreshMs: selectedId ? 30000 : undefined });

  const report = reportQuery.data;
  const metadataItems = metadataOverride ? metadataOverride.items : metadataQuery.data?.items ?? [];
  const groupById = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of metadataItems) {
      if (item.group) map.set(item.clientId, item.group);
    }
    return map;
  }, [metadataItems]);
  const clients = useMemo(() => sortClients(report?.clients ?? []), [report]);

  useEffect(() => {
    if (selectedId && report && !report.clients.some((client) => client.clientId === selectedId)) {
      setSelectedId(null);
    }
  }, [report, selectedId]);

  const handleRefresh = () => {
    reportQuery.refetch();
    if (selectedId) detailQuery.refetch();
  };
  const toggleClient = (clientId: string) => {
    setSelectedId((current) => (current === clientId ? null : clientId));
  };
  const handleRowKeyDown = (event: KeyboardEvent<HTMLTableRowElement>, clientId: string) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      toggleClient(clientId);
    }
  };

  const rangeOptions = RANGE_VALUES.map((value) => ({ value, label: RANGE_META[value].label }));

  return (
    <section className="client-history card" aria-labelledby={headingId}>
      <header className="ch-head">
        <div className="ch-head-title">
          <h2 id={headingId}>
            <History size={16} aria-hidden="true" />
            终端在线历史
          </h2>
          <p>按采样统计终端出现时段。</p>
        </div>
        <div className="ch-head-actions">
          <Segmented
            options={rangeOptions}
            value={range}
            onChange={(next) => setRange(next as ClientHistoryRange)}
            ariaLabel="在线历史时间范围"
            className="ch-range"
          />
          <button
            type="button"
            className="ch-refresh"
            onClick={handleRefresh}
            disabled={reportQuery.refreshing}
            aria-label="刷新在线历史"
            title="刷新"
          >
            <RefreshCw size={14} className={cx(reportQuery.refreshing && 'spin')} aria-hidden="true" />
          </button>
        </div>
      </header>

      {reportQuery.loading && !report && (
        <div className="ch-body">
          <LoadingState label="正在加载在线历史…" rows={2} />
        </div>
      )}
      {!reportQuery.loading && !report && reportQuery.error && (
        <div className="ch-body">
          <ErrorState message={reportQuery.error} onRetry={reportQuery.refetch} />
        </div>
      )}

      {report && (
        <div className="ch-body">
          {reportQuery.error && (
            <div className="ch-inline-error" role="alert">
              <span>{reportQuery.error}</span>
              <button type="button" onClick={handleRefresh}>
                重试
              </button>
            </div>
          )}

          {report.sampleCount === 0 ? (
            <EmptyState
              compact
              icon={History}
              title="尚无采样记录"
              description={
                report.observationAvailable
                  ? '后台完成采样后会显示终端在线时段。'
                  : '当前无法读取邻居表或租约，待采样恢复后显示。'
              }
            />
          ) : (
            <>
              {!report.observationAvailable && (
                <Notice tone="warning" compact title="当前观测不可用">
                  显示的是最近一次成功采样前的记录。
                </Notice>
              )}

              <div className="ch-metrics" aria-label="在线历史摘要">
                <div className="ch-metric">
                  <span className="ch-metric-label">
                    <Activity size={12} aria-hidden="true" />
                    在线终端
                  </span>
                  <strong className="ch-metric-value">
                    {report.observationAvailable ? report.summary.online : '未知'}
                  </strong>
                  <span className="ch-metric-hint">
                    {report.observationAvailable ? '最近一次采样中在线' : '观测源暂不可用'}
                  </span>
                </div>
                <div className="ch-metric">
                  <span className="ch-metric-label">
                    <Users size={12} aria-hidden="true" />
                    追踪终端
                  </span>
                  <strong className="ch-metric-value">{report.summary.clients}</strong>
                  <span className="ch-metric-hint">所选范围内出现</span>
                </div>
                <div className="ch-metric">
                  <span className="ch-metric-label">
                    <Clock3 size={12} aria-hidden="true" />
                    最近采样
                  </span>
                  <strong className="ch-metric-value is-text">{formatMoment(report.lastSampledAt)}</strong>
                  <span className="ch-metric-hint">共 {report.sampleCount} 次成功采样</span>
                </div>
              </div>

              <div className="ch-chart-card">
                <div className="ch-section-head">
                  <h3>
                    <Activity size={13} aria-hidden="true" />
                    在线终端数量
                  </h3>
                  <span className="ch-section-meta">
                    每 {RANGE_META[report.range].bucketLabel}统计 · 观测自 {formatMoment(report.observedSince)}
                  </span>
                </div>
                <HistoryChart report={report} />
              </div>

              <div className="ch-table-card">
                <div className="ch-section-head ch-table-head">
                  <h3>终端明细</h3>
                  <span className="ch-section-meta">{clients.length} 台</span>
                </div>
                {clients.length === 0 ? (
                  <div className="ch-no-clients">暂无终端记录</div>
                ) : (
                  <div className="ch-table-wrap">
                    <table className="ch-table" aria-label="终端在线历史明细">
                      <thead>
                        <tr>
                          <th scope="col">终端</th>
                          <th scope="col">分组</th>
                          <th scope="col">当前状态</th>
                          <th scope="col">观测在线时长</th>
                          <th scope="col">在线率</th>
                          <th scope="col">会话</th>
                          <th scope="col">最近出现</th>
                          <th scope="col" className="ch-chevron-cell">
                            <span className="ch-sr">展开详情</span>
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {clients.map((client, index) => {
                          const selected = selectedId === client.clientId;
                          const label = displayName(client);
                          const group = groupById.get(client.clientId);
                          const identity = [client.ip, client.mac].filter(Boolean).join(' · ') || '未知';
                          const detailRowId = `${headingId}-detail-${index}`;
                          const detail =
                            detailQuery.data && detailQuery.data.clientId === client.clientId ? detailQuery.data : null;
                          return (
                            <Fragment key={client.clientId}>
                              <tr
                                className={cx('ch-row', selected && 'is-selected')}
                                tabIndex={0}
                                aria-expanded={selected}
                                aria-controls={selected ? detailRowId : undefined}
                                onClick={() => toggleClient(client.clientId)}
                                onKeyDown={(event) => handleRowKeyDown(event, client.clientId)}
                              >
                                <td>
                                  <div className="ch-terminal">
                                    <strong title={label}>{label}</strong>
                                    <span title={identity}>{identity}</span>
                                  </div>
                                </td>
                                <td>
                                  {group ? (
                                    <span className="ch-group" title={group}>
                                      <Tag size={11} aria-hidden="true" />
                                      <span>{group}</span>
                                    </span>
                                  ) : (
                                    <span className="ch-unknown">未分组</span>
                                  )}
                                </td>
                                <td>
                                  {!report.observationAvailable ? (
                                    <Badge tone="neutral" dot>
                                      未知
                                    </Badge>
                                  ) : client.online ? (
                                    <Badge tone="success" dot>
                                      在线
                                    </Badge>
                                  ) : (
                                    <Badge tone="neutral" dot>
                                      离线
                                    </Badge>
                                  )}
                                </td>
                                <td>
                                  <div className="ch-duration">
                                    <strong>{formatSeconds(client.onlineSeconds)}</strong>
                                    <span>观测 {formatSeconds(client.observedSeconds)}</span>
                                  </div>
                                </td>
                                <td>
                                  {client.onlinePercent === null ? (
                                    <span className="ch-unknown">未知</span>
                                  ) : (
                                    <div
                                      className="ch-rate"
                                      role="img"
                                      aria-label={`在线率 ${formatPercent(client.onlinePercent)}`}
                                    >
                                      <div className="ch-rate-track" aria-hidden="true">
                                        <span
                                          className="ch-rate-fill"
                                          style={{ width: `${clampPercent(client.onlinePercent)}%` }}
                                        />
                                      </div>
                                      <span className="ch-rate-value" aria-hidden="true">
                                        {formatPercent(client.onlinePercent)}
                                      </span>
                                    </div>
                                  )}
                                </td>
                                <td className="ch-num">{client.sessions}</td>
                                <td>
                                  <span className="ch-lastseen">{formatMoment(client.lastSeen)}</span>
                                </td>
                                <td className="ch-chevron-cell">
                                  <ChevronDown
                                    size={14}
                                    className={cx('ch-chevron', selected && 'is-open')}
                                    aria-hidden="true"
                                  />
                                </td>
                              </tr>
                              {selected && (
                                <tr className="ch-detail-row" id={detailRowId}>
                                  <td colSpan={8}>
                                    <ClientDetailView
                                      client={client}
                                      detail={detail}
                                      error={detailQuery.error}
                                      loading={detailQuery.loading}
                                      range={range}
                                      onRetry={detailQuery.refetch}
                                      onClose={() => setSelectedId(null)}
                                      onOpenClient={onOpenClient}
                                    />
                                  </td>
                                </tr>
                              )}
                            </Fragment>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </>
          )}
        </div>
      )}
    </section>
  );
}

export default ClientHistoryPanel;
