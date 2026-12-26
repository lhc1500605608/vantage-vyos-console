import { useEffect, useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Ban,
  ChartNoAxesColumnIncreasing,
  ChevronRight,
  Database,
  Download,
  Globe2,
  ListFilter,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldBan,
  SlidersHorizontal,
  Users,
  X,
} from 'lucide-react';
import {
  Badge,
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
  Notice,
  PageHeader,
  Pagination,
  SearchInput,
  Segmented,
  Spinner,
  Switch,
} from '../components/ui';
import { DonutChart } from '../components/charts';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { api, buildQuery, downloadFromApi, errorMessage } from '../api';
import {
  CATEGORY_COLORS,
  FLOW_ACTION_META,
  RANGE_LABELS,
  RISK_META,
  categoryColor,
  cx,
  formatBytes,
  formatCount,
  formatDateTime,
  formatDuration,
  formatTime,
  timeAgo,
} from '../lib/format';
import { categoryIcon } from '../lib/visual';
import type {
  AuditSettings,
  Flow,
  FlowInsights,
  FlowPage,
  FlowRange,
} from '../../shared/types';

type TrafficTab = 'flows' | 'insights' | 'policy';

function isBlockableIp(ip: string): boolean {
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
  return !/^(10\.|127\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|224\.|239\.|255\.)/.test(ip);
}

function FlowDrawerContent({
  flow,
  loading,
  error,
  onOpenClient,
}: {
  flow: Flow | null;
  loading: boolean;
  error: string | null;
  onOpenClient?: (clientId: string) => void;
}) {
  if (loading && !flow) return <div className="inline-loading"><Spinner size={17} /> 正在读取会话详情…</div>;
  if (error && !flow) return <Notice tone="danger" title="无法打开会话">{error}</Notice>;
  if (!flow) return null;
  const Icon = categoryIcon(flow.category);
  const risk = RISK_META[flow.risk];
  const action = FLOW_ACTION_META[flow.action] ?? FLOW_ACTION_META.allow;
  const color = categoryColor(flow.category);
  const total = flow.uploadBytes + flow.downloadBytes;
  const upPct = total > 0 ? (flow.uploadBytes / total) * 100 : 0;
  return (
    <div className="flow-drawer">
      {flow.riskReason ? (
        <Notice tone={flow.risk === 'critical' || flow.risk === 'high' ? 'danger' : 'warning'} title="风险判定说明" compact>
          {flow.riskReason}
        </Notice>
      ) : (
        <Notice tone="success" title="未命中风险规则" compact>
          该会话由防火墙正常放行，未发现明显异常特征。审计记录保留用于事后追溯。
        </Notice>
      )}

      <div className="flow-detail-hero">
        <div className="flow-detail-endpoint">
          <span className="flow-detail-from">{flow.clientName}</span>
          <code className="mono">{flow.srcIp}:{flow.srcPort}</code>
        </div>
        <span className="flow-detail-arrow"><ChevronRight size={18} /></span>
        <div className="flow-detail-endpoint to">
          <span className="flow-detail-from">{flow.domain ?? flow.dstIp}</span>
          <code className="mono">{flow.dstIp}:{flow.dstPort} · {flow.protocol}</code>
        </div>
      </div>

      <div className="flow-detail-badges">
        <Badge tone={risk.tone}>{risk.label}</Badge>
        <Badge tone={action.tone}>{action.label}</Badge>
        <span className="flow-category-pill" style={{ color, backgroundColor: `${color}16` }}>
          <Icon size={13} /> {flow.app} · {flow.category}
        </span>
      </div>

      <section className="detail-section">
        <h4>流量统计</h4>
        <div className="flow-volume-grid">
          <div>
            <span><ArrowDown size={13} /> 下行流量</span>
            <strong>{formatBytes(flow.downloadBytes, 2)}</strong>
          </div>
          <div>
            <span><ArrowUp size={13} /> 上行流量</span>
            <strong>{formatBytes(flow.uploadBytes, 2)}</strong>
          </div>
        </div>
        <div className="flow-volume-bar" aria-hidden="true">
          <span className="down" style={{ width: `${100 - upPct}%` }} />
          <span className="up" style={{ width: `${upPct}%` }} />
        </div>
        <div className="flow-volume-legend">
          <span><i className="legend-dot legend-down" />下行 {formatBytes(flow.downloadBytes)}</span>
          <span><i className="legend-dot legend-up" />上行 {formatBytes(flow.uploadBytes)}</span>
          <span>合计 {formatBytes(total)}</span>
        </div>
      </section>

      <section className="detail-section">
        <h4>会话元数据</h4>
        <dl className="detail-list">
          <div><dt>开始时间</dt><dd>{formatDateTime(flow.ts, true)}</dd></div>
          <div><dt>持续时间</dt><dd>{formatDuration(flow.durationMs)}</dd></div>
          <div><dt>数据包</dt><dd>{formatCount(flow.packets)} 个</dd></div>
          <div><dt>传输协议</dt><dd>{flow.protocol}</dd></div>
          <div><dt>应用识别</dt><dd>{flow.app}</dd></div>
          <div><dt>流量类别</dt><dd>{flow.category}</dd></div>
          <div><dt>域名 / SNI</dt><dd className="mono">{flow.domain ?? '未解析'}</dd></div>
          <div><dt>目的地域</dt><dd>{flow.country ?? '未识别'}{flow.asn ? ` · ${flow.asn}` : ''}</dd></div>
          <div><dt>命中规则</dt><dd>{flow.rule ?? '—'}</dd></div>
          <div><dt>会话编号</dt><dd className="mono">#{flow.id}</dd></div>
        </dl>
      </section>

      <section className="detail-section">
        <h4>关联终端</h4>
        {flow.clientId && onOpenClient ? (
          <button type="button" className="flow-client-link" onClick={() => onOpenClient(flow.clientId!)}>
            <span className="flow-client-icon"><Users size={16} /></span>
            <span>
              <strong>{flow.clientName}</strong>
              <em className="mono">{flow.srcIp}</em>
            </span>
            <span className="flow-client-link-action">查看终端 <ChevronRight size={14} /></span>
          </button>
        ) : (
          <p className="detail-readonly">仅观测到源地址 <span className="mono">{flow.srcIp}</span>，未关联到已识别的终端设备。</p>
        )}
      </section>
    </div>
  );
}

export function TrafficPage() {
  useDocumentTitle('流量审计');
  const { user, mode } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const rawTab = searchParams.get('tab');
  const tab: TrafficTab = rawTab === 'insights' || rawTab === 'policy' ? rawTab : 'flows';
  const flowIdParam = searchParams.get('flow');
  const flowId = flowIdParam && /^\d+$/.test(flowIdParam) ? Number(flowIdParam) : null;
  const editable = canWrite(user?.role);

  const [range, setRange] = useState<FlowRange>('3h');
  const [q, setQ] = useState('');
  const [debouncedQ, setDebouncedQ] = useState('');
  const [category, setCategory] = useState('');
  const [risk, setRisk] = useState('');
  const [action, setAction] = useState('');
  const [page, setPage] = useState(1);
  const [exporting, setExporting] = useState(false);
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [settingsDraft, setSettingsDraft] = useState<{ retentionDays: number; captureDomains: boolean } | null>(null);
  const [savingSettings, setSavingSettings] = useState(false);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedQ(q.trim());
      setPage(1);
    }, 280);
    return () => window.clearTimeout(timer);
  }, [q]);

  const filterQuery = buildQuery({ range, q: debouncedQ, category, risk, action });
  const flows = useApi<FlowPage>(`/audit/flows${filterQuery}${filterQuery ? '&' : '?'}page=${page}&pageSize=12`, { refreshMs: tab === 'flows' ? 12000 : undefined });
  const insights = useApi<FlowInsights>(`/audit/insights?range=${range}`, { refreshMs: 15000 });
  const settings = useApi<AuditSettings>('/audit/settings');
  const flowDetail = useApi<Flow>(flowId ? `/audit/flows/${flowId}` : null);

  useEffect(() => {
    if (settings.data) setSettingsDraft({ retentionDays: settings.data.retentionDays, captureDomains: settings.data.captureDomains });
  }, [settings.data?.retentionDays, settings.data?.captureDomains]);

  const selectedFlow = flowId ? flowDetail.data ?? flows.data?.items.find((item) => item.id === flowId) ?? null : null;
  const totals = insights.data?.totals;
  const rangeOptions = (Object.keys(RANGE_LABELS) as FlowRange[]).map((value) => ({
    value,
    label: value === '1h' ? '1 小时' : value === '3h' ? '3 小时' : '24 小时',
  }));

  const setTab = (next: TrafficTab) => {
    const params = new URLSearchParams(searchParams);
    if (next === 'flows') params.delete('tab');
    else params.set('tab', next);
    params.delete('flow');
    setSearchParams(params, { replace: true });
  };

  const openFlow = (id: number) => {
    const params = new URLSearchParams(searchParams);
    params.set('flow', String(id));
    setSearchParams(params);
  };

  const closeFlow = () => {
    const params = new URLSearchParams(searchParams);
    params.delete('flow');
    setSearchParams(params, { replace: true });
  };

  const resetFilters = () => {
    setQ('');
    setDebouncedQ('');
    setCategory('');
    setRisk('');
    setAction('');
    setPage(1);
  };

  const activeFilterCount = [debouncedQ, category, risk, action].filter(Boolean).length;

  const handleExport = async () => {
    setExporting(true);
    try {
      const result = await downloadFromApi(`/audit/flows/export${filterQuery}`);
      if (result.count === 0) toast.info('当前筛选条件下没有会话记录，导出文件仅包含表头。', '导出完成');
      else toast.success(`已导出 ${formatCount(result.count)} 条会话记录${result.truncated ? '（达到单次导出上限）' : ''}。`, 'CSV 已下载');
    } catch (err) {
      toast.error(errorMessage(err), '导出失败');
    } finally {
      setExporting(false);
    }
  };

  const stageFlowAction = async (kind: 'block-ip' | 'isolate') => {
    if (!selectedFlow) return;
    setActionBusy(kind);
    try {
      if (kind === 'block-ip') {
        const reason = `高风险会话 · ${selectedFlow.app}`.slice(0, 40);
        const change = await changes.stage({ type: 'security.block_source', payload: { ip: selectedFlow.dstIp, reason } });
        toast.info(`“${change.title}”已暂存。应用并确认后，转发链与管理面入站链会同时丢弃该来源。`, '已加入变更队列');
      } else if (selectedFlow.clientId) {
        const change = await changes.stage({ type: 'client.block', payload: { clientId: selectedFlow.clientId } });
        toast.info(`“${change.title}”已暂存。应用并确认后，转发链会丢弃该终端的全部流量。`, '已加入变更队列');
      }
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存处置动作');
    } finally {
      setActionBusy(null);
    }
  };

  const saveSettings = async () => {
    if (!settingsDraft) return;
    setSavingSettings(true);
    try {
      const updated = await api<AuditSettings>('/audit/settings', { method: 'PUT', body: settingsDraft });
      settings.setData(updated);
      setSettingsDraft({ retentionDays: updated.retentionDays, captureDomains: updated.captureDomains });
      toast.success('审计数据策略已更新并立即生效。', '策略已保存');
      insights.refetch();
      flows.refetch();
    } catch (err) {
      toast.error(errorMessage(err), '保存失败');
    } finally {
      setSavingSettings(false);
    }
  };

  const settingsDirty = Boolean(
    settingsDraft &&
      settings.data &&
      (settingsDraft.retentionDays !== settings.data.retentionDays || settingsDraft.captureDomains !== settings.data.captureDomains),
  );

  const categoryOptions = useMemo(() => {
    const names = new Set<string>(Object.keys(CATEGORY_COLORS));
    for (const item of insights.data?.categories ?? []) names.add(item.name);
    return [...names];
  }, [insights.data]);

  const donutSegments = useMemo(
    () => (insights.data?.categories ?? []).map((item, index) => ({ name: item.name, value: item.bytes, color: categoryColor(item.name, index) })),
    [insights.data],
  );
  const insightTotalBytes = (totals?.bytesUp ?? 0) + (totals?.bytesDown ?? 0);
  const insightTotal = totals?.sessions ?? 0;
  const maxAppBytes = Math.max(...(insights.data?.apps ?? []).map((item) => item.bytes), 1);

  const handleOpenClientFromFlow = (clientId: string) => {
    closeFlow();
    navigate(`/clients?client=${encodeURIComponent(clientId)}`);
  };

  return (
    <div className="page traffic-page">
      <PageHeader
        eyebrow={<><Activity size={13} /> INSIGHT · TRAFFIC AUDIT</>}
        title="流量审计"
        description="从会话、应用与域名三个维度还原网络行为。按终端、目标或风险特征检索，导出可追溯的证据记录，并处置高风险会话。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => { flows.refetch(); insights.refetch(); settings.refetch(); }} disabled={flows.refreshing || insights.refreshing}>
              <RefreshCw size={15} className={flows.refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button type="button" className="btn btn-secondary" onClick={handleExport} disabled={exporting}>
              {exporting ? <Spinner size={15} /> : <Download size={15} />}
              导出 CSV
            </button>
          </>
        }
      />

      <div className="traffic-tab-row">
        <Segmented
          ariaLabel="流量审计视图"
          value={tab}
          onChange={setTab}
          options={[
            { value: 'flows', label: '会话审计', icon: ListFilter },
            { value: 'insights', label: '应用洞察', icon: ChartNoAxesColumnIncreasing },
            { value: 'policy', label: '审计策略', icon: SlidersHorizontal },
          ]}
        />
        {tab !== 'policy' && (
          <div className="traffic-range-control">
            <span>统计范围</span>
            <Segmented ariaLabel="统计时间范围" value={range} onChange={(next) => { setRange(next); setPage(1); }} options={rangeOptions} className="segmented-sm" />
          </div>
        )}
      </div>

      {tab !== 'policy' && (
        <section className="metric-strip" aria-label="流量审计汇总">
          <div className="metric-tile">
            <span className="metric-icon tone-green"><Activity size={17} /></span>
            <div>
              <span>审计会话</span>
              <strong>{totals ? formatCount(totals.sessions) : '—'}<small>条</small></strong>
              <em>{RANGE_LABELS[range]}内采集到的会话</em>
            </div>
          </div>
          <div className="metric-tile">
            <span className="metric-icon tone-blue"><ArrowDown size={17} /></span>
            <div>
              <span>累计流量</span>
              <strong>{totals ? formatBytes(insightTotalBytes) : '—'}</strong>
              <em>{totals ? `下行 ${formatBytes(totals.bytesDown)} · 上行 ${formatBytes(totals.bytesUp)}` : '等待流记录'}</em>
            </div>
          </div>
          <div className="metric-tile">
            <span className="metric-icon tone-amber"><ShieldAlert size={17} /></span>
            <div>
              <span>高风险会话</span>
              <strong>{totals ? formatCount(totals.highRisk) : '—'}<small>条</small></strong>
              <em>命中高危或严重风险标签</em>
            </div>
          </div>
          <div className="metric-tile">
            <span className="metric-icon tone-violet"><Ban size={17} /></span>
            <div>
              <span>阻断处置</span>
              <strong>{totals ? formatCount(totals.blocked) : '—'}<small>条</small></strong>
              <em>{mode === 'live' ? '流记录中 action != allow 的计数' : '由防火墙或威胁情报拦截'}</em>
            </div>
          </div>
        </section>
      )}

      {tab === 'flows' && (
        <>
          <section className="card table-card flow-table-card">
            <div className="flow-filter-bar">
              <SearchInput value={q} onChange={(value) => setQ(value)} placeholder="搜索终端、IP、域名、应用或风险说明…" className="flow-search" />
              <select className="select select-filter" value={category} onChange={(event) => { setCategory(event.target.value); setPage(1); }} aria-label="按流量类别筛选">
                <option value="">全部类别</option>
                {categoryOptions.map((name) => <option key={name} value={name}>{name}</option>)}
              </select>
              <select className="select select-filter" value={risk} onChange={(event) => { setRisk(event.target.value); setPage(1); }} aria-label="按风险等级筛选">
                <option value="">全部风险</option>
                <option value="high">高风险（含严重）</option>
                <option value="medium">中风险</option>
                <option value="low">低风险</option>
              </select>
              <select className="select select-filter" value={action} onChange={(event) => { setAction(event.target.value); setPage(1); }} aria-label="按处置动作筛选">
                <option value="">全部处置</option>
                <option value="allow">放行</option>
                <option value="block">阻断</option>
                <option value="reject">拒绝</option>
              </select>
              {activeFilterCount > 0 && (
                <button type="button" className="btn btn-ghost btn-sm filter-clear" onClick={resetFilters}>
                  <X size={14} /> 清除筛选（{activeFilterCount}）
                </button>
              )}
            </div>

            {flows.loading && !flows.data && <LoadingState label="正在检索会话记录…" rows={5} />}
            {flows.error && !flows.data && <div className="card-pad"><ErrorState message={flows.error} onRetry={flows.refetch} /></div>}
            {flows.data && flows.data.total === 0 && (
              <EmptyState
                icon={activeFilterCount > 0 ? ListFilter : Activity}
                title={activeFilterCount > 0 ? '没有符合条件的会话' : mode === 'live' ? '尚未收到流记录' : '该时间范围内没有会话'}
                description={
                  activeFilterCount > 0
                    ? '尝试放宽风险、处置或类别筛选，或者缩短搜索关键字。'
                    : mode === 'live'
                      ? '实时模式不会伪造会话。请配置 VyOS 导出 NetFlow v5 到本控制台，或通过带 Bearer Token 的 /api/ingest/flows 接口推送归一化流记录。'
                      : '所选时间范围内尚未采集到流量，请尝试扩大统计范围。'
                }
                action={activeFilterCount > 0 ? <button type="button" className="btn btn-secondary" onClick={resetFilters}>清除全部筛选</button> : undefined}
              />
            )}
            {flows.data && flows.data.total > 0 && (
              <>
                <div className={cx('table-wrap', flows.refreshing && 'is-refreshing')}>
                  <table className="data-table flow-table">
                    <thead>
                      <tr>
                        <th>时间</th>
                        <th>终端 / 源地址</th>
                        <th>目标 / 域名</th>
                        <th>应用</th>
                        <th>流量</th>
                        <th>风险</th>
                        <th>处置</th>
                        <th style={{ width: 36 }}><span className="sr-only">详情</span></th>
                      </tr>
                    </thead>
                    <tbody>
                      {flows.data.items.map((flow) => {
                        const Icon = categoryIcon(flow.category);
                        const color = categoryColor(flow.category);
                        const riskMeta = RISK_META[flow.risk];
                        const actionMeta = FLOW_ACTION_META[flow.action] ?? FLOW_ACTION_META.allow;
                        return (
                          <tr
                            key={flow.id}
                            className={cx('clickable-row', flow.risk === 'critical' && 'row-risk-critical', flowId === flow.id && 'row-selected')}
                            tabIndex={0}
                            role="button"
                            onClick={() => openFlow(flow.id)}
                            onKeyDown={(event) => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); openFlow(flow.id); } }}
                          >
                            <td><span className="flow-time">{formatTime(flow.ts, true)}</span></td>
                            <td>
                              <div className="flow-who">
                                <strong>{flow.clientName}</strong>
                                <span className="mono">{flow.srcIp}</span>
                              </div>
                            </td>
                            <td>
                              <div className="flow-target">
                                <strong className="mono">{flow.domain ?? flow.dstIp}</strong>
                                <span><span className="mono">{flow.dstIp}:{flow.dstPort}</span> · {flow.protocol}</span>
                              </div>
                            </td>
                            <td>
                              <div className="flow-app">
                                <span className="flow-app-icon" style={{ color, backgroundColor: `${color}18` }}><Icon size={15} /></span>
                                <div>
                                  <strong>{flow.app}</strong>
                                  <span>{flow.category}</span>
                                </div>
                              </div>
                            </td>
                            <td>
                              <div className="flow-bytes">
                                <span><ArrowDown size={11} /> {formatBytes(flow.downloadBytes)}</span>
                                <span><ArrowUp size={11} /> {formatBytes(flow.uploadBytes)}</span>
                              </div>
                            </td>
                            <td><Badge tone={riskMeta.tone}>{riskMeta.label}</Badge></td>
                            <td><Badge tone={actionMeta.tone} dot>{actionMeta.label}</Badge></td>
                            <td><ChevronRight size={15} className="flow-row-arrow" /></td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                <Pagination page={flows.data.page} pageSize={flows.data.pageSize} total={flows.data.total} totalPages={flows.data.totalPages} onPage={setPage} />
              </>
            )}
          </section>
          <p className="page-footnote">
            <ShieldAlert size={13} />
            审计数据仅保存在本机 SQLite 数据库。点击任意会话查看五元组、应用识别、风险依据与关联终端。
          </p>
        </>
      )}

      {tab === 'insights' && (
        <>
          {insights.loading && !insights.data && <LoadingState label="正在聚合流量洞察…" rows={5} />}
          {insights.error && !insights.data && <ErrorState message={insights.error} onRetry={insights.refetch} />}
          {insights.data && insightTotal === 0 && (
            <div className="card">
              <EmptyState
                icon={ChartNoAxesColumnIncreasing}
                title="暂无可聚合的流量"
                description={mode === 'live' ? '尚未收到流记录，接入遥测后这里会自动生成类别、应用、域名与终端排行。' : '当前时间范围内没有流量，请切换统计范围。'}
              />
            </div>
          )}
          {insights.data && insightTotal > 0 && (
            <div className="insights-layout">
              <div className="insights-grid-top">
                <section className="card insight-card category-card">
                  <div className="card-head">
                    <div>
                      <div className="card-title"><Activity size={16} />流量类别分布</div>
                      <div className="card-sub">{RANGE_LABELS[range]} · 按上下行总字节数占比</div>
                    </div>
                  </div>
                  <div className="card-body category-body">
                    <DonutChart segments={donutSegments} size={196} thickness={24} centerValue={formatBytes(insightTotalBytes, 0)} centerLabel="区间总流量" />
                    <div className="category-legend">
                      {donutSegments.map((segment) => (
                        <div key={segment.name} className="category-legend-row">
                          <span className="legend-dot" style={{ backgroundColor: segment.color }} />
                          <span className="category-legend-name">{segment.name}</span>
                          <span className="category-legend-share">{insightTotalBytes > 0 ? ((segment.value / insightTotalBytes) * 100).toFixed(1) : '0.0'}%</span>
                          <strong>{formatBytes(segment.value)}</strong>
                        </div>
                      ))}
                    </div>
                  </div>
                </section>

                <section className="card insight-card apps-insight-card">
                  <div className="card-head">
                    <div>
                      <div className="card-title"><Globe2 size={16} />应用流量排行</div>
                      <div className="card-sub">按应用聚合 · 识别 {insights.data.apps.length} 个应用类别</div>
                    </div>
                  </div>
                  <div className="card-body apps-insight-body">
                    {insights.data.apps.map((item, index) => {
                      const Icon = categoryIcon(item.category);
                      const color = categoryColor(item.category);
                      return (
                        <div key={`${item.name}-${item.category}`} className="insight-app-row">
                          <span className="insight-app-rank">{String(index + 1).padStart(2, '0')}</span>
                          <span className="flow-app-icon" style={{ color, backgroundColor: `${color}18` }}><Icon size={15} /></span>
                          <div className="insight-app-copy">
                            <div>
                              <strong>{item.name}</strong>
                              <span>{item.category} · {formatCount(item.sessions)} 次会话</span>
                            </div>
                            <div className="insight-app-track"><span style={{ width: `${Math.max(4, (item.bytes / maxAppBytes) * 100)}%`, backgroundColor: color }} /></div>
                          </div>
                          <strong className="insight-app-bytes">{formatBytes(item.bytes)}</strong>
                        </div>
                      );
                    })}
                  </div>
                </section>
              </div>

              <div className="insights-grid-bottom">
                <section className="card insight-card domains-card">
                  <div className="card-head">
                    <div>
                      <div className="card-title"><Globe2 size={16} />热门域名与目标</div>
                      <div className="card-sub">{mode === 'live' ? '仅 HTTP 接入或支持域名字段的流记录会显示域名' : '按已识别的域名或 TLS SNI 聚合'}</div>
                    </div>
                  </div>
                  <div className="card-body insight-list-body">
                    {insights.data.topDomains.length === 0 ? (
                      <EmptyState compact icon={Globe2} title="暂无可识别的域名" description="NetFlow v5 只包含 L3/L4 头信息；可通过 HTTP 流记录接入上报 domain / SNI 字段。" />
                    ) : (
                      <table className="mini-insight-table">
                        <thead><tr><th>#</th><th>域名</th><th>类别</th><th>会话</th><th>流量</th></tr></thead>
                        <tbody>
                          {insights.data.topDomains.map((item, index) => (
                            <tr key={item.domain}>
                              <td className="rank-cell">{index + 1}</td>
                              <td><span className="mono domain-cell">{item.domain}</span></td>
                              <td><Badge tone="neutral">{item.category}</Badge></td>
                              <td>{formatCount(item.sessions)}</td>
                              <td><strong>{formatBytes(item.bytes)}</strong></td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    )}
                  </div>
                </section>

                <section className="card insight-card topclients-card">
                  <div className="card-head">
                    <div>
                      <div className="card-title"><Users size={16} />终端流量 Top</div>
                      <div className="card-sub">按上下行总流量排序</div>
                    </div>
                  </div>
                  <div className="card-body insight-list-body">
                    {insights.data.topClients.map((client, index) => {
                      const total = client.bytesUp + client.bytesDown;
                      const max = Math.max(...insights.data!.topClients.map((item) => item.bytesUp + item.bytesDown), 1);
                      const content = (
                        <>
                          <span className="rank-cell">{index + 1}</span>
                          <div className="topclient-copy">
                            <div><strong>{client.name}</strong><span className="mono">{client.ip}</span></div>
                            <div className="topclient-track"><span style={{ width: `${Math.max(4, (total / max) * 100)}%` }} /></div>
                          </div>
                          <div className="topclient-bytes">
                            <strong>{formatBytes(total)}</strong>
                            <span>{formatCount(client.sessions)} 次会话</span>
                          </div>
                        </>
                      );
                      return client.clientId ? (
                        <button key={`${client.clientId}-${client.ip}`} type="button" className="topclient-row" onClick={() => navigate(`/clients?client=${encodeURIComponent(client.clientId!)}`)}>
                          {content}
                        </button>
                      ) : (
                        <div key={`${client.name}-${client.ip}`} className="topclient-row is-static">{content}</div>
                      );
                    })}
                  </div>
                </section>
              </div>
            </div>
          )}
        </>
      )}

      {tab === 'policy' && (
        <div className="policy-layout">
          <section className="card policy-card">
            <div className="card-head">
              <div>
                <div className="card-title"><Database size={16} />审计数据策略</div>
                <div className="card-sub">控制本地流记录的保存周期与域名可见性</div>
              </div>
              <Badge tone={editable ? 'success' : 'neutral'} dot>{editable ? '可编辑' : '只读'}</Badge>
            </div>
            <div className="card-body policy-body">
              {settings.loading && !settings.data && <div className="inline-loading"><Spinner size={16} /> 正在读取策略…</div>}
              {settings.error && !settings.data && <ErrorState message={settings.error} onRetry={settings.refetch} />}
              {settings.data && settingsDraft && (
                <>
                  <div className="policy-field">
                    <div className="policy-field-copy">
                      <strong>流记录保留周期</strong>
                      <p>超过保留周期的流记录会被自动清理；缩短周期后会立即执行一次清理，历史记录无法恢复。</p>
                    </div>
                    <select
                      className="select policy-select"
                      value={settingsDraft.retentionDays}
                      onChange={(event) => setSettingsDraft({ ...settingsDraft, retentionDays: Number(event.target.value) })}
                      disabled={!editable || savingSettings}
                      aria-label="流记录保留周期"
                    >
                      <option value={7}>7 天</option>
                      <option value={30}>30 天</option>
                      <option value={90}>90 天</option>
                    </select>
                  </div>
                  <div className="policy-divider" />
                  <div className="policy-field">
                    <div className="policy-field-copy">
                      <strong>域名与 SNI 记录</strong>
                      <p>关闭后，新采集的流记录不再保存域名与查询域名，风险说明中的域名也会被隐藏。历史已采集的数据不会追溯修改。</p>
                    </div>
                    <Switch
                      checked={settingsDraft.captureDomains}
                      onChange={(next) => setSettingsDraft({ ...settingsDraft, captureDomains: next })}
                      disabled={!editable || savingSettings}
                      label="记录域名与 SNI"
                    />
                  </div>
                  <div className="policy-divider" />
                  <div className="policy-readonly-grid">
                    <div><span>写入位置</span><strong>本机 SQLite</strong></div>
                    <div><span>外部上传</span><strong>不会上传</strong></div>
                    <div><span>生效方式</span><strong>保存后立即生效</strong></div>
                  </div>
                  {settingsDirty && editable && (
                    <Notice tone="warning" compact>策略有尚未保存的修改。保存后立即生效{settingsDraft.retentionDays < settings.data.retentionDays ? '，并会清理超出新周期的历史记录' : ''}。</Notice>
                  )}
                  <div className="policy-actions">
                    <button
                      type="button"
                      className="btn btn-secondary"
                      onClick={() => setSettingsDraft({ retentionDays: settings.data!.retentionDays, captureDomains: settings.data!.captureDomains })}
                      disabled={!settingsDirty || savingSettings}
                    >
                      还原
                    </button>
                    <button type="button" className="btn btn-primary" onClick={saveSettings} disabled={!editable || !settingsDirty || savingSettings}>
                      {savingSettings ? <Spinner size={15} /> : <SlidersHorizontal size={15} />}
                      保存策略
                    </button>
                  </div>
                </>
              )}
            </div>
          </section>

          <section className="card collector-card">
            <div className="card-head">
              <div>
                <div className="card-title"><Server size={16} />流记录采集通道</div>
                <div className="card-sub">支持真实路由器遥测与演示生成器，所有来源统一写入本地审计库</div>
              </div>
            </div>
            <div className="card-body collector-body">
              <div className="collector-item">
                <span className="collector-icon netflow"><Server size={17} /></span>
                <div className="collector-copy">
                  <div className="collector-title"><strong>NetFlow v5 · UDP 监听</strong><Badge tone={settings.data?.collector.netflow.enabled ? 'success' : 'neutral'} dot>{settings.data?.collector.netflow.enabled ? `运行中 · :${settings.data.collector.netflow.port}` : '未启用'}</Badge></div>
                  <p>服务端解析 RFC 风格的 NetFlow v5 数据报（24 字节头 + 48 字节记录），按目标端口推断应用类别。单向字节计数写入下行流量列，不推断上下行方向。</p>
                </div>
              </div>
              <div className="collector-item">
                <span className="collector-icon http"><Globe2 size={17} /></span>
                <div className="collector-copy">
                  <div className="collector-title"><strong>HTTP 流记录接入</strong><Badge tone={settings.data?.collector.httpIngestEnabled ? 'success' : 'neutral'} dot>{settings.data?.collector.httpIngestEnabled ? '已启用' : '未启用'}</Badge></div>
                  <p>外部采集器（如 nfdump / Zeek / 自研探针）可调用 <code>POST /api/ingest/flows</code>，携带 <code>Authorization: Bearer &lt;INGEST_TOKEN&gt;</code> 上报归一化记录，单次最多 500 条，可携带域名、应用、风险标签等增强字段。</p>
                  <pre className="collector-code">{`curl -X POST https://<console>/api/ingest/flows \\
  -H "Authorization: Bearer $INGEST_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"flows":[{
    "srcIp":"10.10.10.36","dstIp":"203.0.113.10",
    "srcPort":51822,"dstPort":443,"protocol":"TCP",
    "domain":"git.example.org","app":"Git",
    "downloadBytes":48210,"uploadBytes":3120,
    "action":"allow","risk":"low"
  }]}'`}</pre>
                </div>
              </div>
              <div className="collector-item">
                <span className="collector-icon demo"><Activity size={17} /></span>
                <div className="collector-copy">
                  <div className="collector-title"><strong>演示流生成器</strong><Badge tone={mode === 'demo' ? 'success' : 'neutral'} dot>{mode === 'demo' ? '运行中 · 每 3.5 秒写入' : '实时模式下关闭'}</Badge></div>
                  <p>{mode === 'demo' ? '用确定性的合成流量覆盖多类应用与风险场景，并持续追加新样本，用于体验实时审计、筛选、导出与处置流程。这些数据不代表任何真实网络。' : '实时模式不会生成或写入任何演示记录。'}</p>
                </div>
              </div>
            </div>
          </section>
        </div>
      )}

      <Drawer
        open={Boolean(flowId)}
        onClose={closeFlow}
        title={selectedFlow ? (selectedFlow.domain ?? `${selectedFlow.dstIp}:${selectedFlow.dstPort}`) : '会话详情'}
        subtitle={selectedFlow ? `${selectedFlow.app} · ${selectedFlow.category} · ${timeAgo(selectedFlow.ts)}` : '正在读取会话记录'}
        icon={selectedFlow ? (() => { const Icon = categoryIcon(selectedFlow.category); return <Icon size={20} />; })() : <Activity size={20} />}
        width={524}
        footer={
          selectedFlow ? (
            editable ? (
              <>
                <button type="button" className="btn btn-secondary" onClick={closeFlow}>关闭</button>
                {selectedFlow.clientId && (
                  <button type="button" className="btn btn-secondary" onClick={() => void stageFlowAction('isolate')} disabled={actionBusy !== null}>
                    {actionBusy === 'isolate' ? <Spinner size={15} /> : <Users size={15} />}
                    隔离终端
                  </button>
                )}
                {isBlockableIp(selectedFlow.dstIp) && (
                  <button type="button" className="btn btn-danger" onClick={() => void stageFlowAction('block-ip')} disabled={actionBusy !== null}>
                    {actionBusy === 'block-ip' ? <Spinner size={15} /> : <ShieldBan size={15} />}
                    封禁目标 IP
                  </button>
                )}
              </>
            ) : (
              <>
                <span className="drawer-footnote">只读访客无法执行会话处置</span>
                <button type="button" className="btn btn-secondary" onClick={closeFlow}>关闭</button>
              </>
            )
          ) : undefined
        }
      >
        <FlowDrawerContent
          flow={selectedFlow}
          loading={flowDetail.loading}
          error={flowDetail.error}
          onOpenClient={handleOpenClientFromFlow}
        />
      </Drawer>
    </div>
  );
}
