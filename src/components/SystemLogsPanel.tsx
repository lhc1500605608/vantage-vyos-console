import { useCallback, useEffect, useState } from 'react';
import { Download, RefreshCw, Search } from 'lucide-react';
import { api, errorMessage } from '../api';
import { Badge, EmptyState, ErrorState, LoadingState, Notice } from './ui';
import { formatDateTime } from '../lib/format';

interface SystemLogEntry {
  ts: number;
  unit: string;
  level: 'error' | 'warning' | 'info' | 'debug' | string;
  pid?: string;
  message: string;
}

interface SystemLogResult {
  available: boolean;
  source: string;
  collectedAt: number;
  items: SystemLogEntry[];
  error?: string;
}

const SOURCE_OPTIONS = [
  { value: 'all', label: '全部服务' },
  { value: 'vantage-api', label: '控制台 API' },
  { value: 'vantage-guardd', label: '守卫服务' },
  { value: 'vyos', label: 'VyOS 系统' },
  { value: 'kernel', label: '内核与防火墙' },
  { value: 'dhcp', label: 'DHCP 服务' },
];

const LEVEL_OPTIONS = [
  { value: 'all', label: '全部级别' },
  { value: 'error', label: '仅错误' },
  { value: 'warning', label: '警告及以上' },
  { value: 'info', label: '信息及以上' },
];

function levelTone(level: string): 'danger' | 'warning' | 'info' | 'neutral' {
  if (level === 'error') return 'danger';
  if (level === 'warning') return 'warning';
  if (level === 'info') return 'info';
  return 'neutral';
}

function levelLabel(level: string): string {
  if (level === 'error') return 'ERR';
  if (level === 'warning') return 'WARN';
  if (level === 'info') return 'INFO';
  return level.toUpperCase();
}

export function SystemLogsPanel({ refreshToken }: { refreshToken: number }) {
  const [source, setSource] = useState('all');
  const [level, setLevel] = useState('all');
  const [limit, setLimit] = useState(150);
  const [query, setQuery] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(false);
  const [data, setData] = useState<SystemLogResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (silent = false) => {
    if (silent) setRefreshing(true);
    else setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({
        source,
        level,
        limit: String(limit),
      });
      if (query.trim()) params.set('q', query.trim());
      const res = await api<SystemLogResult>(`/system/logs?${params.toString()}`);
      setData(res);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [source, level, limit, query]);

  useEffect(() => {
    const timer = window.setTimeout(() => void load(Boolean(data)), query ? 240 : 0);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [source, level, limit, query, refreshToken]);

  useEffect(() => {
    if (!autoRefresh) return;
    const id = window.setInterval(() => void load(true), 5000);
    return () => window.clearInterval(id);
  }, [autoRefresh, load]);

  const downloadLog = () => {
    if (!data || data.items.length === 0) return;
    const text = data.items
      .map((item) => `${item.ts ? formatDateTime(item.ts, true) : ''} [${levelLabel(item.level)}] ${item.unit}${item.pid ? `[${item.pid}]` : ''}: ${item.message}`)
      .join('\n');
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `vantage-${source}-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, '-')}.log`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12, padding: '14px 20px 18px' }}>
      <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 8 }}>
        <select className="select select-filter" value={source} onChange={(e) => setSource(e.target.value)} aria-label="日志服务来源">
          {SOURCE_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <select className="select select-filter" value={level} onChange={(e) => setLevel(e.target.value)} aria-label="日志级别">
          {LEVEL_OPTIONS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <select className="select select-filter" value={limit} onChange={(e) => setLimit(Number(e.target.value))} aria-label="显示条数">
          <option value={100}>最近 100 条</option>
          <option value={150}>最近 150 条</option>
          <option value={300}>最近 300 条</option>
          <option value={500}>最近 500 条</option>
        </select>
        <div className="search-field" style={{ flex: '1 1 200px', minWidth: 180 }}>
          <Search size={14} aria-hidden="true" />
          <input
            className="input"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索日志内容或服务名…"
            aria-label="搜索系统日志"
          />
        </div>
        <button
          type="button"
          className={`btn btn-sm ${autoRefresh ? 'btn-primary' : 'btn-secondary'}`}
          onClick={() => setAutoRefresh((v) => !v)}
        >
          {autoRefresh ? '自动刷新中 (5s)' : '自动刷新'}
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={() => void load(true)} disabled={refreshing}>
          <RefreshCw size={14} className={refreshing ? 'spin' : undefined} />
          刷新
        </button>
        <button type="button" className="btn btn-secondary btn-sm" onClick={downloadLog} disabled={!data || data.items.length === 0}>
          <Download size={14} />
          导出 .log
        </button>
      </div>

      {loading && !data && <LoadingState label="正在读取系统日志…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={() => void load(false)} />}
      {data && !data.available && (
        <Notice tone="warning" compact>{data.error || '当前运行环境不支持 journalctl 系统日志采集。'}</Notice>
      )}
      {data && data.available && data.items.length === 0 && (
        <EmptyState icon={Search} title="暂无匹配日志" description="请切换服务来源、放宽日志级别或清空关键字。" />
      )}
      {data && data.available && data.items.length > 0 && (
        <div
          className="table-wrap"
          style={{ width: 'auto', margin: 0, maxHeight: 520, overflowY: 'auto', overflowX: 'auto' }}
        >
          <table className="data-table">
            <thead>
              <tr>
                <th style={{ width: 152 }}>时间</th>
                <th style={{ width: 136 }}>服务</th>
                <th style={{ width: 70 }}>级别</th>
                <th>日志内容</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((entry, idx) => (
                <tr key={`${entry.ts}-${idx}`}>
                  <td className="mono cell-muted" style={{ whiteSpace: 'nowrap', fontSize: 11 }}>
                    {entry.ts ? formatDateTime(entry.ts, true) : '—'}
                  </td>
                  <td>
                    <code className="mono" style={{ fontSize: 11, fontWeight: 600 }}>{entry.unit}</code>
                  </td>
                  <td>
                    <Badge tone={levelTone(entry.level)}>{levelLabel(entry.level)}</Badge>
                  </td>
                  <td className="mono" style={{ fontSize: 11.5, lineHeight: 1.5, wordBreak: 'break-word' }}>
                    {entry.message}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
