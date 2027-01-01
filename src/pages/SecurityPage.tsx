import { useEffect, useMemo, useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  Ban,
  CheckCircle2,
  ChevronRight,
  FileText,
  Fingerprint,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  ShieldOff,
  Users,
} from 'lucide-react';
import {
  Badge,
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  SearchInput,
  Segmented,
  Spinner,
} from '../components/ui';
import { RadialGauge } from '../components/charts';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { api, errorMessage } from '../api';
import {
  SEVERITY_META,
  cx,
  formatCount,
  formatDateTime,
  timeAgo,
} from '../lib/format';
import type { SecurityControl, SecurityData, SecurityEvent, SecuritySeverity } from '../../shared/types';

const CATEGORY_LABELS: Record<string, string> = {
  command_and_control: '命令与控制',
  bruteforce: '暴力破解',
  recon: '侦察扫描',
  malware: '恶意软件',
  dns_tunnel: 'DNS 隧道',
  policy: '策略命中',
  data_exfil: '数据外发',
};

const CONTROL_ICONS: Record<string, typeof ShieldCheck> = {
  boundary: ShieldCheck,
  logging: FileText,
  intel: Fingerprint,
  ips: ShieldAlert,
  baseline: Activity,
  isolation: ShieldOff,
};

const CONTROL_STATUS: Record<SecurityControl['status'], { label: string; tone: string }> = {
  active: { label: '已启用', tone: 'active' },
  monitoring: { label: '监测中', tone: 'monitoring' },
  inactive: { label: '未启用', tone: 'inactive' },
  unknown: { label: '待接入', tone: 'unknown' },
};

const CONTROL_ORDER = ['boundary', 'logging', 'intel', 'ips', 'baseline', 'isolation'];
const CONTROL_LABELS: Record<string, string> = {
  boundary: '边界访问控制',
  logging: '规则命中日志',
  intel: '威胁情报匹配',
  ips: '入侵防御签名',
  baseline: '异常流量基线',
  isolation: '终端隔离',
};

function withExpectedControls(reported: SecurityControl[]): SecurityControl[] {
  const byId = new Map(reported.map((control) => [control.id, control]));
  const ordered: SecurityControl[] = CONTROL_ORDER.map((id): SecurityControl => byId.get(id) ?? {
    id,
    label: CONTROL_LABELS[id] ?? id,
    detail: '数据源未上报状态',
    status: 'unknown',
  });
  for (const control of reported) {
    if (!CONTROL_ORDER.includes(control.id)) ordered.push(control);
  }
  return ordered;
}

const ADVICE: Record<string, string[]> = {
  command_and_control: ['隔离受影响终端，阻断其转发流量。', '封禁已确认的 C2 地址，轮换可能泄露的凭据。', '回查近 24 小时会话与 DNS 查询。'],
  bruteforce: ['保持对攻击来源的封禁，限制管理面 SSH 来源网段。', '检查认证日志，确认没有账号被突破。', '管理账号建议改用密钥登录。'],
  recon: ['确认发起扫描的设备是否为授权资产；访客设备建议隔离。', '检查被扫描网段是否存在暴露的管理端口。', '观察同一来源是否继续尝试连接。'],
  malware: ['封禁相关恶意域名与地址，并在终端上运行安全扫描。', '检查 IoT 设备固件与默认口令，必要时划入独立网段。', '排查同网段设备是否解析过同一域名。'],
  dns_tunnel: ['核查发起设备是否存在异常 DNS 查询，必要时临时隔离。', '在 DNS 转发层限制高熵或未知域名的外发查询。', '结合会话流量确认是否有数据经 DNS 外传。'],
  policy: ['确认该访问是否符合业务预期；正常业务可调整策略。', '如为攻击尝试，保留日志并封禁来源地址。'],
  data_exfil: ['与数据所有者确认上传是否经授权、目标存储是否合规。', '必要时隔离终端，保留会话与日志用于取证。', '评估外发数据量、时段与目标地域，判断是否启动应急预案。'],
};

function isValidIpv4ForBlock(ip: string | null): ip is string {
  if (!ip || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return false;
  return !/^(127\.|0\.|224\.|239\.|255\.)/.test(ip);
}

function isExternalIp(ip: string | null): ip is string {
  if (!isValidIpv4ForBlock(ip)) return false;
  return !/^(10\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
}

function severityTone(severity: SecuritySeverity): string {
  return SEVERITY_META[severity].tone;
}

export function SecurityPage() {
  useDocumentTitle('安全中心');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const { data, error, loading, refreshing, refetch, setData } = useApi<SecurityData>('/security', { refreshMs: 20000 });
  const editable = canWrite(user?.role);
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<'all' | SecuritySeverity>('all');
  const [status, setStatus] = useState<'all' | 'open' | 'resolved'>('all');
  const [actionBusy, setActionBusy] = useState<string | null>(null);
  const [resolving, setResolving] = useState(false);
  const [blockModalOpen, setBlockModalOpen] = useState(false);
  const [blockIp, setBlockIp] = useState('');
  const [blockReason, setBlockReason] = useState('');
  const [blockError, setBlockError] = useState<string | null>(null);
  const [blockSaving, setBlockSaving] = useState(false);

  const events = data?.events ?? [];
  const activeBlocks = data?.activeBlocks ?? [];
  const blockedIps = useMemo(() => new Set(activeBlocks.map((block) => block.ip)), [activeBlocks]);
  const eventId = searchParams.get('event');
  const selectedEvent = events.find((event) => event.id === eventId) ?? null;

  const openEvent = (id: string) => setSearchParams({ event: id }, { replace: true });
  const closeEvent = () => setSearchParams({}, { replace: true });

  const unresolved = events.filter((event) => !event.resolved).length;
  const filteredEvents = useMemo(() => {
    const term = query.trim().toLowerCase();
    return events.filter((event) => {
      if (severity !== 'all' && event.severity !== severity) return false;
      if (status === 'open' && event.resolved) return false;
      if (status === 'resolved' && !event.resolved) return false;
      if (!term) return true;
      return [event.title, event.description, event.sourceIp ?? '', event.targetIp ?? '', event.clientName ?? '', event.domain ?? '', event.signature ?? '']
        .some((value) => value.toLowerCase().includes(term));
    });
  }, [events, query, severity, status]);

  const severityCounts = useMemo(() => {
    return {
      critical: events.filter((event) => event.severity === 'critical').length,
      high: events.filter((event) => event.severity === 'high').length,
      medium: events.filter((event) => event.severity === 'medium').length,
      low: events.filter((event) => event.severity === 'low').length,
    };
  }, [events]);

  useEffect(() => {
    if (!blockModalOpen) return;
    setBlockIp('');
    setBlockReason('');
    setBlockError(null);
  }, [blockModalOpen]);

  const handleQuickBlock = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    if (!blockIp.trim() || !blockReason.trim()) {
      setBlockError('请填写要封禁的 IPv4 地址与原因。');
      return;
    }
    setBlockSaving(true);
    setBlockError(null);
    try {
      const change = await changes.stage({ type: 'security.block_source', payload: { ip: blockIp.trim(), reason: blockReason.trim() } });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      setBlockModalOpen(false);
    } catch (err) {
      setBlockError(errorMessage(err));
    } finally {
      setBlockSaving(false);
    }
  };

  const handleUnblock = async (groupId: string) => {
    if (!editable) return;
    setActionBusy(groupId);
    try {
      const change = await changes.stage({ type: 'security.unblock_source', payload: { groupId } });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存解除封禁');
    } finally {
      setActionBusy(null);
    }
  };

  const handleResolve = async (event: SecurityEvent) => {
    if (!editable) return;
    setResolving(true);
    try {
      await api(`/security/events/${encodeURIComponent(event.id)}/resolve`, { method: 'POST', body: { resolved: !event.resolved } });
      setData((prev) => {
        if (!prev) return prev;
        const nextEvents = prev.events.map((item) => (item.id === event.id ? { ...item, resolved: !item.resolved } : item));
        return { ...prev, events: nextEvents, stats: { ...prev.stats, unresolved: nextEvents.filter((item) => !item.resolved).length } };
      });
      toast.success(event.resolved ? '事件已重新打开。' : '事件已标记为已处理。', event.resolved ? '状态已更新' : '处置已记录');
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '更新事件状态失败');
    } finally {
      setResolving(false);
    }
  };

  const stageEventAction = async (event: SecurityEvent, kind: 'source' | 'target' | 'isolate') => {
    setActionBusy(`${event.id}-${kind}`);
    try {
      if (kind === 'isolate' && event.clientId) {
        const change = await changes.stage({ type: 'client.block', payload: { clientId: event.clientId } });
        toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      } else {
        const ip = kind === 'source' ? event.sourceIp! : event.targetIp!;
        const reason = `${kind === 'source' ? '封禁攻击源' : '封禁外联目标'} · ${CATEGORY_LABELS[event.category] ?? event.category}`.slice(0, 40);
        const change = await changes.stage({ type: 'security.block_source', payload: { ip, reason, eventId: event.id } });
        toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      }
      closeEvent();
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存处置动作');
    } finally {
      setActionBusy(null);
    }
  };

  const score = data?.score ?? null;
  const grade = score === null ? '待评估' : score >= 85 ? '防护良好' : score >= 65 ? '需要关注' : '风险较高';
  const gradeTone = score === null ? 'unknown' : score >= 85 ? 'good' : score >= 65 ? 'warning' : 'danger';
  const eventsUnavailable = events.length === 0 && data?.mode === 'live';
  const controls = data ? withExpectedControls(data.controls) : [];
  const unresolvedKnown = !eventsUnavailable && data?.stats.unresolved !== null && data?.stats.unresolved !== undefined;
  const blockedKnown = !eventsUnavailable && data?.stats.blocked !== null && data?.stats.blocked !== undefined;
  const sourcesKnown = data?.stats.blockedSources !== null && data?.stats.blockedSources !== undefined;
  const unresolvedDisplay = !unresolvedKnown ? (eventsUnavailable ? '待接入' : '—') : formatCount(data?.stats.unresolved);
  const blockedDisplay = !blockedKnown ? (eventsUnavailable ? '待接入' : '—') : formatCount(data?.stats.blocked);
  const blockedSourcesDisplay = sourcesKnown ? formatCount(data?.stats.blockedSources) : '—';

  return (
    <div className="page security-page">
      <PageHeader
        title="安全中心"
        description="威胁告警与封禁处置"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button type="button" className="btn btn-primary" onClick={() => setBlockModalOpen(true)} disabled={!editable || loading} title={!editable ? '只读访客无法封禁来源' : undefined}>
              <ShieldBan size={16} />
              快速封禁
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在汇总安全态势…" rows={5} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="card posture-card" aria-label="安全态势">
            <div className="posture-summary">
              <div className="posture-hero">
                <RadialGauge
                  value={score}
                  size={88}
                  thickness={7}
                  unit=""
                  sublabel={score === null ? '待评估' : '安全分'}
                  color={
                    gradeTone === 'good'
                      ? 'var(--tone-success-dot)'
                      : gradeTone === 'warning'
                        ? 'var(--amber)'
                        : gradeTone === 'danger'
                          ? 'var(--red)'
                          : 'var(--accent)'
                  }
                />
                <div className="posture-hero-copy">
                  <div className="posture-hero-title">
                    <span className="posture-label">安全态势评分</span>
                    <span className={cx('posture-indicator', `is-${gradeTone}`)}>{grade}</span>
                  </div>
                  <p className="posture-hero-sub">
                    {controls.filter((c) => c.status === 'active' || c.status === 'monitoring').length} 项防护已启用 · {controls.filter((c) => c.status === 'inactive').length} 项未启用 · {controls.filter((c) => c.status === 'unknown').length} 项待接入
                  </p>
                </div>
              </div>
              <dl className="posture-stats">
                <div className="posture-stat-box">
                  <dt>待处理告警</dt>
                  <dd className={cx(!unresolvedKnown && 'is-unavailable', unresolvedKnown && (data.stats.unresolved ?? 0) > 0 && 'is-warn')}>{unresolvedDisplay}</dd>
                </div>
                <div className="posture-stat-box">
                  <dt>已阻断攻击</dt>
                  <dd className={cx(!blockedKnown && 'is-unavailable')}>{blockedDisplay}</dd>
                </div>
                <div className="posture-stat-box">
                  <dt>活动封禁源</dt>
                  <dd className={cx(!sourcesKnown && 'is-unavailable')}>{blockedSourcesDisplay}</dd>
                </div>
              </dl>
            </div>
            <div className="posture-controls">
              {controls.map((control) => {
                const Icon = CONTROL_ICONS[control.id] ?? ShieldCheck;
                const statusMeta = CONTROL_STATUS[control.status];
                return (
                  <div key={control.id} className={cx('posture-control', `is-${control.status}`)}>
                    <div className="posture-control-head">
                      <span className="posture-control-name">
                        <span className="posture-control-icon" aria-hidden="true"><Icon size={14} /></span>
                        <strong>{control.label}</strong>
                      </span>
                      <span className={cx('posture-indicator', `is-${statusMeta.tone}`)}>{statusMeta.label}</span>
                    </div>
                    <p className="posture-control-detail">{control.detail}</p>
                  </div>
                );
              })}
            </div>
          </section>

          {events.length === 0 && (
            <div className="events-unavailable" role="status">
              <ShieldAlert size={15} aria-hidden="true" />
              <strong>{eventsUnavailable ? '威胁事件未接入' : '暂无威胁事件'}</strong>
              <span>{eventsUnavailable ? '尚未接入 IDS / IPS 事件源。' : '未检测到告警。'}</span>
              <button type="button" className="btn btn-secondary btn-xs" onClick={() => void refetch()} disabled={refreshing}>
                <RefreshCw size={13} className={refreshing ? 'spin' : undefined} />
                重新检查
              </button>
            </div>
          )}

          <div className={cx('security-bottom-grid', events.length === 0 && 'is-blocks-primary')}>
            {events.length > 0 && (
              <section className="card table-card events-panel">
                <div className="card-head">
                  <div>
                    <div className="card-title"><ShieldAlert size={16} />威胁事件</div>
                    <div className="card-sub">{events.length} 条事件 · {unresolved} 条待处理</div>
                  </div>
                  <span className="table-count">{filteredEvents.length} 条结果</span>
                </div>
                <div className="event-filter-bar">
                  <SearchInput value={query} onChange={setQuery} placeholder="搜索事件、来源、终端或签名…" className="event-search" />
                  <Segmented
                    ariaLabel="事件处理状态"
                    value={status}
                    onChange={setStatus}
                    className="segmented-sm"
                    options={[
                      { value: 'all', label: '全部', count: events.length },
                      { value: 'open', label: '待处理', count: unresolved },
                      { value: 'resolved', label: '已处理', count: events.length - unresolved },
                    ]}
                  />
                  <select className="select select-filter" value={severity} onChange={(event) => setSeverity(event.target.value as 'all' | SecuritySeverity)} aria-label="按严重级别筛选">
                    <option value="all">全部级别</option>
                    <option value="critical">严重 · {severityCounts.critical}</option>
                    <option value="high">高危 · {severityCounts.high}</option>
                    <option value="medium">中危 · {severityCounts.medium}</option>
                    <option value="low">低危 · {severityCounts.low}</option>
                  </select>
                </div>
                {filteredEvents.length === 0 ? (
                  <EmptyState icon={Search} title="没有匹配的事件" description="请调整筛选条件或搜索关键字。" action={<button type="button" className="btn btn-secondary btn-sm" onClick={() => { setQuery(''); setSeverity('all'); setStatus('all'); }}>清除筛选</button>} />
                ) : (
                  <div className="table-wrap">
                    <table className="data-table events-table">
                      <thead>
                        <tr>
                          <th>时间</th>
                          <th>事件</th>
                          <th>来源 / 关联终端</th>
                          <th>处置</th>
                          <th>状态</th>
                          <th style={{ width: 30 }}><span className="sr-only">详情</span></th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredEvents.map((event) => {
                          const meta = SEVERITY_META[event.severity];
                          return (
                            <tr
                              key={event.id}
                              className={cx('clickable-row event-table-row', !event.resolved && 'event-open', eventId === event.id && 'row-selected')}
                              tabIndex={0}
                              role="button"
                              onClick={() => openEvent(event.id)}
                              onKeyDown={(ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); openEvent(event.id); } }}
                            >
                              <td>
                                <div className="event-time-cell">
                                  <strong>{timeAgo(event.ts)}</strong>
                                  <span>{formatDateTime(event.ts)}</span>
                                </div>
                              </td>
                              <td>
                                <div className="event-table-title">
                                  <span className={`event-severity severity-${event.severity}`}><ShieldAlert size={15} /></span>
                                  <div>
                                    <strong>{event.title}</strong>
                                    <div className="event-table-tags">
                                      <span className={`severity-text-${event.severity}`}>{meta.label}</span>
                                      <span>·</span>
                                      <span>{CATEGORY_LABELS[event.category] ?? event.category}</span>
                                      {event.domain && <><span>·</span><code>{event.domain}</code></>}
                                    </div>
                                  </div>
                                </div>
                              </td>
                              <td>
                                <div className="event-source-cell">
                                  <code className="mono">{event.sourceIp ?? '—'}</code>
                                  <span>{event.clientName ?? '外部来源'}</span>
                                  {isExternalIp(event.sourceIp) && blockedIps.has(event.sourceIp) && <em><ShieldBan size={11} /> 已封禁</em>}
                                </div>
                              </td>
                              <td>
                                <Badge tone={event.action === 'blocked' ? 'success' : 'warning'} dot>{event.action === 'blocked' ? '已阻断' : '已告警'}</Badge>
                              </td>
                              <td>
                                <Badge tone={event.resolved ? 'neutral' : 'orange'} dot>{event.resolved ? '已处理' : '待处理'}</Badge>
                              </td>
                              <td><ChevronRight size={15} className="flow-row-arrow" /></td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            )}

            <section className={cx('card active-blocks-card', events.length === 0 && 'is-primary')}>
              <div className="card-head">
                <div>
                  <div className="card-title"><ShieldBan size={16} />活动封禁来源</div>
                  <div className="card-sub">本控制台管理的封禁规则</div>
                </div>
                <span className="table-count">{activeBlocks.length} 个来源</span>
              </div>
              <div className="active-blocks-body">
                {activeBlocks.length === 0 ? (
                  <div className="blocks-empty">
                    <ShieldCheck size={16} aria-hidden="true" />
                    <strong>暂无封禁来源</strong>
                    <span>可在事件中封禁，或手动指定 IP。</span>
                    {editable && (
                      <button type="button" className="btn btn-secondary btn-xs" onClick={() => setBlockModalOpen(true)}>
                        <ShieldBan size={13} />
                        手动封禁
                      </button>
                    )}
                  </div>
                ) : activeBlocks.map((block) => (
                  <div key={block.groupId} className="active-block-item">
                    <div className="active-block-top">
                      <span className="block-ip-icon" aria-hidden="true"><Ban size={15} /></span>
                      <div className="active-block-copy">
                        <strong className="mono">{block.ip}</strong>
                        <span>{block.reason || '安全封禁'}</span>
                      </div>
                      <div className="active-block-meta">
                        {block.rules.map((rule) => (
                          <Badge key={`${rule.chain}-${rule.id}`} tone="neutral">{rule.chain === 'forward' ? '转发链' : rule.chain === 'input' ? '入站链' : '出站链'} #{rule.id}</Badge>
                        ))}
                        <span>{block.createdAt ? timeAgo(block.createdAt) : '来自运行配置'}</span>
                      </div>
                      <button
                        type="button"
                        className="btn btn-secondary btn-xs"
                        onClick={() => void handleUnblock(block.groupId)}
                        disabled={!editable || actionBusy === block.groupId}
                        title={!editable ? '只读访客无法解除封禁' : '暂存解除封禁'}
                      >
                        {actionBusy === block.groupId ? <Spinner size={13} /> : <ShieldCheck size={13} />}
                        解除
                      </button>
                    </div>
                    {block.degraded && block.warning && (
                      <p className="active-block-warning"><ShieldAlert size={13} aria-hidden="true" />{block.warning}</p>
                    )}
                  </div>
                ))}
              </div>
            </section>
          </div>
        </>
      )}

      <Drawer
        open={Boolean(selectedEvent)}
        onClose={closeEvent}
        title={selectedEvent?.title ?? '事件详情'}
        subtitle={selectedEvent ? `${CATEGORY_LABELS[selectedEvent.category] ?? selectedEvent.category} · ${formatDateTime(selectedEvent.ts)}` : undefined}
        icon={<ShieldAlert size={20} />}
        width={528}
        footer={
          selectedEvent ? (
            editable ? (
              <div className="event-drawer-actions">
                <button type="button" className="btn btn-secondary" onClick={() => void handleResolve(selectedEvent)} disabled={resolving}>
                  {resolving ? <Spinner size={15} /> : <CheckCircle2 size={15} />}
                  {selectedEvent.resolved ? '重新打开' : '标记已处理'}
                </button>
                {selectedEvent.clientId && (
                  <button type="button" className="btn btn-secondary" onClick={() => void stageEventAction(selectedEvent, 'isolate')} disabled={actionBusy !== null}>
                    {actionBusy === `${selectedEvent.id}-isolate` ? <Spinner size={15} /> : <Users size={15} />}
                    隔离关联终端
                  </button>
                )}
                {isValidIpv4ForBlock(selectedEvent.sourceIp) ? (
                  <button
                    type="button"
                    className="btn btn-danger"
                    onClick={() => void stageEventAction(selectedEvent, 'source')}
                    disabled={blockedIps.has(selectedEvent.sourceIp) || actionBusy !== null}
                    title={blockedIps.has(selectedEvent.sourceIp) ? '该来源已在封禁列表中' : undefined}
                  >
                    {actionBusy === `${selectedEvent.id}-source` ? <Spinner size={15} /> : blockedIps.has(selectedEvent.sourceIp) ? <ShieldCheck size={15} /> : <ShieldBan size={15} />}
                    {blockedIps.has(selectedEvent.sourceIp) ? '来源已封禁' : '快速封禁来源'}
                  </button>
                ) : (
                  <button
                    type="button"
                    className="btn btn-secondary"
                    onClick={() => {
                      const targetUrl = selectedEvent.sourceIp?.includes(':') ? '/firewall?family=ipv6' : '/firewall';
                      closeEvent();
                      navigate(targetUrl);
                    }}
                  >
                    <ShieldAlert size={15} />
                    查看防火墙策略
                  </button>
                )}
                {isExternalIp(selectedEvent.targetIp) && !blockedIps.has(selectedEvent.targetIp) && (
                  <button type="button" className="btn btn-danger" onClick={() => void stageEventAction(selectedEvent, 'target')} disabled={actionBusy !== null}>
                    {actionBusy === `${selectedEvent.id}-target` ? <Spinner size={15} /> : <ShieldBan size={15} />}
                    封禁外联目标
                  </button>
                )}
              </div>
            ) : (
              <>
                <span className="drawer-footnote">只读访客无法处置安全事件</span>
                <button type="button" className="btn btn-secondary" onClick={closeEvent}>关闭</button>
              </>
            )
          ) : undefined
        }
      >
        {selectedEvent && (
          <div className="event-drawer">
            <Notice tone={selectedEvent.severity === 'critical' || selectedEvent.severity === 'high' ? 'danger' : 'warning'} title={`${SEVERITY_META[selectedEvent.severity].label}事件 · ${selectedEvent.action === 'blocked' ? '已由防火墙阻断' : '仅告警，未阻断'}`} compact>
              {selectedEvent.description}
            </Notice>
            <div className="flow-detail-badges">
              <Badge tone={severityTone(selectedEvent.severity)} dot>{SEVERITY_META[selectedEvent.severity].label}</Badge>
              <Badge tone={selectedEvent.action === 'blocked' ? 'success' : 'warning'}>{selectedEvent.action === 'blocked' ? '已阻断' : '已告警'}</Badge>
              <Badge tone={selectedEvent.resolved ? 'neutral' : 'orange'} dot>{selectedEvent.resolved ? '已处理' : '待处理'}</Badge>
              <Badge tone="neutral">{CATEGORY_LABELS[selectedEvent.category] ?? selectedEvent.category}</Badge>
            </div>

            <section className="detail-section">
              <h4>攻击链上下文</h4>
              <dl className="detail-list">
                <div><dt>攻击 / 异常来源</dt><dd className="mono">{selectedEvent.sourceIp ?? '—'}{selectedEvent.sourcePort ? `:${selectedEvent.sourcePort}` : ''}</dd></div>
                <div><dt>目的地址</dt><dd className="mono">{selectedEvent.targetIp ?? '—'}{selectedEvent.targetPort ? `:${selectedEvent.targetPort}` : ''}</dd></div>
                <div><dt>关联终端</dt><dd>{selectedEvent.clientName ?? '未关联到已登记终端'}</dd></div>
                <div><dt>协议</dt><dd>{selectedEvent.protocol ?? '—'}</dd></div>
                <div><dt>关联域名</dt><dd className="mono">{selectedEvent.domain ?? '—'}</dd></div>
                <div><dt>命中次数</dt><dd>{selectedEvent.count === null ? '—' : `${formatCount(selectedEvent.count)} 次`}</dd></div>
                <div><dt>命中规则</dt><dd>{selectedEvent.rule ?? '—'}</dd></div>
                <div><dt>检测签名</dt><dd className="mono signature-cell">{selectedEvent.signature ?? '行为基线模型'}</dd></div>
                <div><dt>首次发生时间</dt><dd>{formatDateTime(selectedEvent.ts, true)}</dd></div>
              </dl>
            </section>

            {isExternalIp(selectedEvent.sourceIp) && blockedIps.has(selectedEvent.sourceIp) && (
              <Notice tone="success" compact title="攻击来源已被封禁">该 IP 在封禁列表中，转发链和入站链都会丢弃其流量。</Notice>
            )}
            {isExternalIp(selectedEvent.targetIp) && blockedIps.has(selectedEvent.targetIp) && (
              <Notice tone="success" compact title="外联目标已被封禁">目标地址 <span className="mono">{selectedEvent.targetIp}</span> 在封禁列表中，转发到该地址的流量会被丢弃。</Notice>
            )}

            <section className="detail-section">
              <h4>处置建议</h4>
              <ol className="advice-list">
                {(ADVICE[selectedEvent.category] ?? ['核实事件上下文，确认是否存在真实风险。', '视业务影响决定是否隔离终端或封禁相关地址。', '保留日志并记录处置结论。']).map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ol>
            </section>

            {selectedEvent.clientId && (
              <button type="button" className="flow-client-link" onClick={() => { closeEvent(); navigate(`/clients?client=${encodeURIComponent(selectedEvent.clientId!)}`); }}>
                <span className="flow-client-icon"><Users size={16} /></span>
                <span><strong>{selectedEvent.clientName}</strong><em className="mono">{selectedEvent.sourceIp}</em></span>
                <span className="flow-client-link-action">查看终端画像 <ChevronRight size={14} /></span>
              </button>
            )}
          </div>
        )}
      </Drawer>

      <Modal
        open={blockModalOpen}
        onClose={() => { if (!blockSaving) setBlockModalOpen(false); }}
        title="快速封禁威胁来源"
        subtitle="将生成转发链与入站链的丢弃规则。"
        icon={<ShieldBan size={20} />}
        closeDisabled={blockSaving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setBlockModalOpen(false)} disabled={blockSaving}>取消</button>
            <button type="submit" form="quick-block-form" className="btn btn-danger" disabled={blockSaving}>
              {blockSaving ? <Spinner size={15} /> : <ShieldBan size={15} />}
              暂存封禁
            </button>
          </>
        }
      >
        <form id="quick-block-form" className="form-stack" onSubmit={handleQuickBlock}>
          <label className="field">
            <span className="field-label">要封禁的 IPv4 地址 <em>*</em></span>
            <input className="input mono" value={blockIp} onChange={(event) => setBlockIp(event.target.value)} placeholder="例如 203.0.113.77" data-autofocus spellCheck={false} disabled={blockSaving} />
          </label>
          <label className="field">
            <span className="field-label">封禁原因 <em>*</em></span>
            <input className="input" value={blockReason} onChange={(event) => setBlockReason(event.target.value)} placeholder="例如：持续扫描 SSH 端口" maxLength={40} disabled={blockSaving} />
          </label>
          {blockError && <Notice tone="danger" compact>{blockError}</Notice>}
        </form>
      </Modal>
    </div>
  );
}
