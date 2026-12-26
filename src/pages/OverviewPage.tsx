import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Cable,
  ChevronRight,
  Cpu,
  FlaskConical,
  Gauge,
  MemoryStick,
  Network,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldBan,
  ShieldCheck,
  Thermometer,
  Users,
} from 'lucide-react';
import { PageHeader, Badge, EmptyState, ErrorState, Notice, Segmented } from '../components/ui';
import { RadialGauge, Sparkline, TrafficChart } from '../components/charts';
import { useApi } from '../hooks/useApi';
import { useAuth } from '../context/AuthContext';
import { useDocumentTitle } from '../components/AppShell';
import {
  SEVERITY_META,
  categoryColor,
  cx,
  formatBits,
  formatBytes,
  formatCount,
  formatDateHeading,
  formatMbps,
  formatTime,
  formatUptime,
  greetingForHour,
  timeAgo,
} from '../lib/format';
import { categoryIcon } from '../lib/visual';
import type { InterfaceInfo, OverviewData } from '../../shared/types';

function average(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function deltaPct(values: number[]): number {
  if (values.length < 4) return 0;
  const quarter = Math.max(1, Math.floor(values.length / 4));
  const start = average(values.slice(0, quarter));
  const end = average(values.slice(-quarter));
  if (start <= 0) return 0;
  return ((end - start) / start) * 100;
}

function interfaceStatus(iface: InterfaceInfo) {
  if (iface.operStatus === 'up') return { label: '在线', tone: 'success', dot: true };
  if (iface.operStatus === 'down') return { label: '离线', tone: 'neutral', dot: true };
  return { label: '已配置', tone: 'info', dot: true };
}

function interfaceTypeLabel(type: string): string {
  const labels: Record<string, string> = {
    ethernet: '以太网',
    wireguard: 'WireGuard',
    loopback: 'Loopback',
    bridge: '网桥',
    bonding: '链路聚合',
    vlan: 'VLAN',
    pppoe: 'PPPoE',
    tunnel: '隧道',
    dummy: 'Dummy',
  };
  return labels[type] ?? type;
}

function OverviewSkeleton() {
  return (
    <div className="overview-skeleton" aria-hidden="true">
      <div className="skeleton-row kpis">
        {Array.from({ length: 4 }).map((_, index) => <div key={index} className="skeleton-block" />)}
      </div>
      <div className="skeleton-row main">
        <div className="skeleton-block" />
        <div className="skeleton-block" />
      </div>
      <div className="skeleton-row bottom">
        <div className="skeleton-block" />
        <div className="skeleton-block" />
        <div className="skeleton-block" />
      </div>
    </div>
  );
}

export function OverviewPage() {
  useDocumentTitle('概览');
  const { user } = useAuth();
  const navigate = useNavigate();
  const [range, setRange] = useState<'1h' | '24h'>('24h');
  const { data, error, loading, refreshing, refetch } = useApi<OverviewData>(`/overview?range=${range}`, { refreshMs: 5000 });

  const now = new Date();
  const greeting = greetingForHour(now.getHours());
  const series = data?.traffic.series ?? [];
  const downValues = useMemo(() => series.map((point) => point.down), [series]);
  const upValues = useMemo(() => series.map((point) => point.up), [series]);
  const downDelta = deltaPct(downValues);
  const upDelta = deltaPct(upValues);
  const dataLive = data?.mode === 'live';

  const header = (
    <PageHeader
      eyebrow={
        <>
          <span className="live-indicator" />
          {formatDateHeading(now)}
          {data && <><span className="eyebrow-sep">·</span>{data.router.site}</>}
        </>
      }
      title={`${greeting}，${user?.displayName ?? '管理员'}`}
      description={
        data
          ? dataLive
            ? `${data.router.hostname} 已通过 VyOS HTTPS API 连接。概览中的流量与终端数据来自已接入的流记录。`
            : `${data.router.hostname} 运行平稳，当前 ${data.stats.onlineClients ?? 0} 台终端在线，所有关键策略均处于受保护状态。`
          : '正在读取 edge-gw-01 的实时运行状态…'
      }
      actions={
        <>
          {data && <span className="overview-updated">最后更新 {formatTime(data.generatedAt, true)}</span>}
          <button type="button" className="btn btn-secondary" onClick={refetch} disabled={loading || refreshing}>
            <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
            {refreshing ? '同步中' : '刷新数据'}
          </button>
        </>
      }
    />
  );

  if (loading && !data) {
    return (
      <div className="page overview-page">
        {header}
        <OverviewSkeleton />
      </div>
    );
  }
  if (error && !data) {
    return (
      <div className="page overview-page">
        {header}
        <ErrorState message={error} onRetry={refetch} />
      </div>
    );
  }
  if (!data) return null;

  const { traffic, stats, health, interfaces, topApps, recentEvents, router } = data;
  const maxAppBytes = Math.max(...topApps.map((app) => app.bytes), 1);
  const upCount = interfaces.filter((iface) => iface.operStatus === 'up').length;
  const downCount = interfaces.filter((iface) => iface.operStatus === 'down').length;
  const unknownCount = interfaces.filter((iface) => iface.operStatus === 'unknown').length;
  const interfaceSub = unknownCount === interfaces.length
    ? `${interfaces.length} 个接口来自运行配置`
    : downCount > 0
      ? `${upCount} 个在线 · ${downCount} 个离线`
      : `${upCount} 个在线`;
  const hasTelemetry = health.cpu !== null || health.memory !== null;
  const sparkSliceDown = downValues.slice(-17);
  const sparkSliceUp = upValues.slice(-17);

  return (
    <div className="page overview-page">
      {header}

      {dataLive && topApps.length === 0 && (
        <Notice tone="info" title="实时模式已连接，正在等待流量遥测">
          启用 NetFlow 或 HTTP 流记录接入后，吞吐趋势、应用排行与会话审计会自动出现。当前不会使用任何模拟数据填充。
        </Notice>
      )}

      <section className="kpi-grid" aria-label="关键指标">
        <article className="stat-card tone-green">
          <div className="stat-top">
            <span className="stat-icon"><ArrowDown size={18} /></span>
            <span className="stat-label">实时下行</span>
            <span className="stat-tag"><span className="live-indicator" />LIVE</span>
          </div>
          <div className="stat-main">
            <div>
              <div className="stat-value">{traffic.down.toFixed(1)}<small>Mbps</small></div>
              <div className="stat-foot">
                <span className={cx('stat-delta', downDelta < 0 && 'is-down')}>
                  {downDelta >= 0 ? <ArrowUp size={12} /> : <ArrowDown size={12} />}
                  {Math.abs(downDelta).toFixed(1)}%
                </span>
                <span>较区间初期</span>
              </div>
            </div>
            <Sparkline values={sparkSliceDown} color="var(--accent)" width={108} height={44} />
          </div>
        </article>

        <article className="stat-card tone-blue">
          <div className="stat-top">
            <span className="stat-icon"><ArrowUp size={18} /></span>
            <span className="stat-label">实时上行</span>
            <span className="stat-tag"><span className="live-indicator" />LIVE</span>
          </div>
          <div className="stat-main">
            <div>
              <div className="stat-value">{traffic.up.toFixed(1)}<small>Mbps</small></div>
              <div className="stat-foot">
                <span className={cx('stat-delta', upDelta < 0 && 'is-down')}>
                  {upDelta >= 0 ? <ArrowUp size={12} /> : <ArrowDown size={12} />}
                  {Math.abs(upDelta).toFixed(1)}%
                </span>
                <span>较区间初期</span>
              </div>
            </div>
            <Sparkline values={sparkSliceUp} color="var(--blue)" width={108} height={44} />
          </div>
        </article>

        <article className="stat-card tone-violet">
          <div className="stat-top">
            <span className="stat-icon"><Users size={18} /></span>
            <span className="stat-label">在线终端</span>
            <span className="stat-tag stat-tag-muted">{stats.totalClients !== null ? `共 ${stats.totalClients} 台` : '流记录观测'}</span>
          </div>
          <div className="stat-main">
            <div>
              <div className="stat-value">{stats.onlineClients === null ? '—' : stats.onlineClients}<small>台</small></div>
              <div className="stat-foot">
                {stats.totalClients !== null ? (
                  <><span className="stat-accent-text">{stats.totalClients - (stats.onlineClients ?? 0)} 台离线</span><span>含访客与 IoT</span></>
                ) : (
                  <span>{stats.onlineClients === null ? '尚未接入终端识别源' : '最近 15 分钟活跃源地址'}</span>
                )}
              </div>
            </div>
            <div className="device-stack" aria-hidden="true">
              {interfaces.slice(0, 3).map((iface) => (
                <span key={iface.name} className="device-stack-dot">{iface.name.slice(-1)}</span>
              ))}
            </div>
          </div>
        </article>

        <article className="stat-card tone-amber">
          <div className="stat-top">
            <span className="stat-icon"><ShieldBan size={18} /></span>
            <span className="stat-label">今日威胁拦截</span>
            <span className="stat-tag stat-tag-muted">{dataLive ? '流记录处置' : '实时计数'}</span>
          </div>
          <div className="stat-main">
            <div>
              <div className="stat-value">{stats.blockedToday === null ? '—' : formatCount(stats.blockedToday)}<small>次</small></div>
              <div className="stat-foot">
                <span className="stat-accent-text">{(dataLive ? '流记录中的阻断处置' : `${recentEvents.filter((event) => event.action === 'blocked').length} 类威胁已命中`)}</span>
                <span>{dataLive ? '' : '策略持续生效中'}</span>
              </div>
            </div>
            <div className="stat-shield-art" aria-hidden="true">
              <ShieldCheck size={34} strokeWidth={1.5} />
            </div>
          </div>
        </article>
      </section>

      <section className="dash-main-grid">
        <article className="card traffic-card">
          <div className="card-head">
            <div>
              <div className="card-title"><Activity size={16} />吞吐趋势</div>
              <div className="card-sub">{range === '24h' ? '最近 24 小时' : '最近 1 小时'} · 上下行实时吞吐 · 每 5 秒自动刷新</div>
            </div>
            <div className="traffic-controls">
              <div className="chart-legend">
                <span><i className="legend-dot legend-down" />下行</span>
                <span><i className="legend-dot legend-up" />上行</span>
              </div>
              <Segmented
                ariaLabel="吞吐趋势时间范围"
                value={range}
                onChange={setRange}
                options={[
                  { value: '1h', label: '1 小时' },
                  { value: '24h', label: '24 小时' },
                ]}
                className="segmented-sm"
              />
            </div>
          </div>
          <div className="card-body traffic-card-body">
            <TrafficChart data={series} />
            <div className="traffic-summary">
              <div className="traffic-summary-item">
                <span className="legend-dot legend-down" />
                <div>
                  <span>当前下行</span>
                  <strong>{formatMbps(traffic.down)}</strong>
                </div>
              </div>
              <div className="traffic-summary-item">
                <span className="legend-dot legend-up" />
                <div>
                  <span>当前上行</span>
                  <strong>{formatMbps(traffic.up)}</strong>
                </div>
              </div>
              <div className="traffic-summary-item">
                <span className="summary-peak-icon"><Gauge size={15} /></span>
                <div>
                  <span>区间下行峰值</span>
                  <strong>{traffic.peakDown > 0 ? formatMbps(traffic.peakDown) : '暂无流量'}</strong>
                </div>
              </div>
              <div className="traffic-summary-note">
                <span className={cx('live-indicator', dataLive && traffic.peakDown === 0 && 'is-idle')} />
                {dataLive ? '来源：已接入的流记录' : '来源：演示流量模型'}
              </div>
            </div>
          </div>
        </article>

        <article className="card health-card">
          <div className="card-head">
            <div>
              <div className="card-title"><Cpu size={16} />系统健康</div>
              <div className="card-sub">{router.model}</div>
            </div>
            <Badge tone={hasTelemetry ? 'success' : 'info'} dot>{hasTelemetry ? '运行良好' : '部分未采集'}</Badge>
          </div>
          <div className="card-body health-body">
            <div className="health-top">
              <div className="health-main-gauge">
                <RadialGauge value={health.cpu} color="var(--accent)" size={134} thickness={10} />
                <span className="gauge-caption">CPU 负载</span>
              </div>
              <div className="health-facts">
                <div className="health-fact">
                  <span>运行时长</span>
                  <strong>{formatUptime(router.uptimeSeconds)}</strong>
                </div>
                <div className="health-fact">
                  <span>1 / 5 / 15 分钟负载</span>
                  <strong className="mono">{health.load ? health.load.map((value) => value.toFixed(2)).join('  /  ') : '未采集'}</strong>
                </div>
                {!hasTelemetry && (
                  <p className="health-note">实时模式尚未接入系统遥测，界面不会用演示数值填充。</p>
                )}
              </div>
            </div>
            <div className="health-mini-grid">
              <div className="health-mini">
                <RadialGauge value={health.memory} color="var(--blue)" size={72} thickness={6} />
                <span><MemoryStick size={13} />内存</span>
              </div>
              <div className="health-mini">
                <RadialGauge value={health.disk} color="var(--amber)" size={72} thickness={6} />
                <span><Gauge size={13} />存储</span>
              </div>
              <div className="health-mini">
                <RadialGauge value={health.temperature} color="var(--orange)" size={72} thickness={6} unit="°" />
                <span><Thermometer size={13} />核心温度</span>
              </div>
            </div>
          </div>
        </article>
      </section>

      <section className="dash-bottom-grid">
        <article className="card interfaces-card">
          <div className="card-head">
            <div>
              <div className="card-title"><Cable size={16} />接口状态</div>
              <div className="card-sub">{interfaceSub}</div>
            </div>
            <button type="button" className="card-link" onClick={() => navigate('/interfaces')}>
              全部接口 <ArrowRight size={14} />
            </button>
          </div>
          <div className="card-body interfaces-compact">
            {interfaces.length === 0 && (
              <EmptyState compact icon={Cable} title="未发现接口配置" description="VyOS 运行配置中没有可展示的接口。" />
            )}
            {interfaces.map((iface) => {
              const status = interfaceStatus(iface);
              const Icon = iface.type === 'wireguard' ? Radio : iface.type === 'ethernet' ? Cable : Network;
              const active = iface.adminUp && iface.operStatus === 'up';
              const maxRate = iface.speedMbps ? iface.speedMbps * 1_000_000 : null;
              const utilization = active && maxRate && iface.rxBps !== null ? Math.min(100, (iface.rxBps / maxRate) * 100) : null;
              return (
                <button key={iface.name} type="button" className="iface-compact-row" onClick={() => navigate(`/interfaces?iface=${encodeURIComponent(iface.name)}`)}>
                  <span className={cx('iface-icon', !active && 'is-muted')}><Icon size={17} /></span>
                  <div className="iface-compact-main">
                    <div className="iface-compact-line">
                      <strong>{iface.name}</strong>
                      <span className="iface-desc">{iface.description || interfaceTypeLabel(iface.type)}</span>
                      <Badge tone={status.tone} dot>{status.label}</Badge>
                    </div>
                    <div className="iface-compact-line secondary">
                      <span className="mono iface-ip">{iface.addresses[0] ?? '未配置地址'}</span>
                      <span className="iface-rates">
                        {iface.rxBps === null || iface.txBps === null
                          ? '速率未采集'
                          : <>↓ {formatBits(iface.rxBps)} <i>·</i> ↑ {formatBits(iface.txBps)}</>}
                      </span>
                    </div>
                    <div className="iface-util-track" aria-hidden="true">
                      <span style={{ width: `${utilization === null ? 0 : Math.max(3, utilization)}%` }} />
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </article>

        <article className="card apps-card">
          <div className="card-head">
            <div>
              <div className="card-title"><Activity size={16} />应用流量排行</div>
              <div className="card-sub">最近 24 小时 · 按总流量排序</div>
            </div>
            <button type="button" className="card-link" onClick={() => navigate('/traffic?tab=insights')}>
              流量洞察 <ArrowRight size={14} />
            </button>
          </div>
          <div className="card-body apps-compact">
            {topApps.length === 0 ? (
              <EmptyState compact icon={Activity} title="暂无应用流量" description="接入流记录后，这里会按应用汇总流量与连接数。" />
            ) : (
              topApps.map((app, index) => {
                const Icon = categoryIcon(app.category);
                const color = categoryColor(app.category);
                return (
                  <div key={app.app} className="app-row">
                    <div className="app-row-head">
                      <span className="app-icon" style={{ color, backgroundColor: `${color}18` }}><Icon size={15} /></span>
                      <div className="app-name">
                        <strong>{app.app}</strong>
                        <span>{app.category}</span>
                      </div>
                      <div className="app-bytes">
                        <strong>{formatBytes(app.bytes)}</strong>
                        <span>{app.sessions} 次会话</span>
                      </div>
                    </div>
                    <div className="app-track">
                      <span style={{ width: `${Math.max(4, (app.bytes / maxAppBytes) * 100)}%`, backgroundColor: color }} />
                    </div>
                    <span className="app-rank">{String(index + 1).padStart(2, '0')}</span>
                  </div>
                );
              })
            )}
          </div>
        </article>

        <article className="card events-card">
          <div className="card-head">
            <div>
              <div className="card-title"><ShieldAlert size={16} />最近安全事件</div>
              <div className="card-sub">{recentEvents.length > 0 ? `${recentEvents.filter((event) => !event.resolved).length} 条待关注` : '实时告警动态'}</div>
            </div>
            <button type="button" className="card-link" onClick={() => navigate('/security')}>
              安全中心 <ArrowRight size={14} />
            </button>
          </div>
          <div className="card-body events-compact">
            {recentEvents.length === 0 ? (
              <EmptyState compact icon={ShieldCheck} title="暂无告警事件" description={dataLive ? '实时模式尚未接入 IDS / IPS 事件源，当前不会展示模拟告警。' : '当前没有需要关注的安全事件。'} />
            ) : (
              recentEvents.map((event) => {
                const severity = SEVERITY_META[event.severity];
                return (
                  <button key={event.id} type="button" className="event-row" onClick={() => navigate(`/security?event=${encodeURIComponent(event.id)}`)}>
                    <span className={`event-severity severity-${event.severity}`}>
                      <ShieldAlert size={16} />
                    </span>
                    <div className="event-copy">
                      <div className="event-title-line">
                        <strong>{event.title}</strong>
                        {!event.resolved && <span className="unread-dot" title="待处理" />}
                      </div>
                      <p>{event.clientName ?? event.sourceIp}{event.domain ? ` → ${event.domain}` : ''}</p>
                      <div className="event-meta">
                        <span className={`severity-text-${event.severity}`}>{severity.label}</span>
                        <span>·</span>
                        <span>{timeAgo(event.ts)}</span>
                        <span>·</span>
                        <span className={event.action === 'blocked' ? 'event-blocked' : 'event-alerted'}>
                          {event.action === 'blocked' ? '已阻断' : '已告警'}
                        </span>
                      </div>
                    </div>
                    <ChevronRight size={15} className="event-arrow" />
                  </button>
                );
              })
            )}
          </div>
          <div className="events-footnote">
            <FlaskConical size={13} />
            {dataLive ? '安全事件源尚未接入' : '演示事件用于展示审计与处置流程'}
          </div>
        </article>
      </section>
    </div>
  );
}
