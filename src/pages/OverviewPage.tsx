import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import {
  Activity,
  ArrowDown,
  ArrowRight,
  ArrowUp,
  Cable,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  Cpu,
  FileClock,
  Gauge,
  HardDrive,
  Layers,
  MemoryStick,
  Network,
  Radio,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { PageHeader, Badge, EmptyState, ErrorState, Segmented } from '../components/ui';
import {
  DonutChart,
  LoadTripletMeter,
  PortJackSvg,
  RadialGauge,
  SegmentedMeter,
  Sparkline,
  TrafficChart,
  type DonutSegment,
} from '../components/charts';
import { HostHealthDetails, UNKNOWN_TEXT, formatBytePair } from '../components/hostHealth';
import { useApi } from '../hooks/useApi';
import { useChanges } from '../context/ChangesContext';
import { useDocumentTitle } from '../components/AppShell';
import {
  CHANGE_STATUS_META,
  SEVERITY_META,
  categoryColor,
  cx,
  formatBits,
  formatBytes,
  formatCount,
  formatMbps,
  formatTime,
  formatUptime,
  timeAgo,
} from '../lib/format';
import { categoryIcon } from '../lib/visual';
import type { FirewallData, InterfaceInfo, NatData, OverviewData, RouteData, TrafficPoint } from '../../shared/types';

const LIVE_SAMPLE_STORAGE_KEY = 'vantage-live-iface-series-v1';
const MAX_LIVE_SAMPLES = 60;
const IFACE_PALETTE = ['var(--accent)', 'var(--blue)', 'var(--amber)', 'var(--lime)', 'var(--orange)', 'var(--violet)'];

function portJackKind(iface: InterfaceInfo): 'rj45' | 'sfp' | 'tunnel' | 'virtual' {
  const n = iface.name.toLowerCase();
  const d = (iface.description || '').toLowerCase();
  if (iface.type === 'wireguard' || iface.type === 'tunnel' || iface.type === 'pppoe') return 'tunnel';
  if (iface.type === 'loopback' || iface.type === 'bridge' || iface.type === 'vlan' || n === 'lo' || n.startsWith('dum') || n.startsWith('pim')) return 'virtual';
  if ((typeof iface.speedMbps === 'number' && iface.speedMbps >= 10000) || /sfp|fiber|optical|qsfp|光口/.test(n) || /sfp|fiber|optical|qsfp|光口/.test(d)) return 'sfp';
  return 'rj45';
}

function portSpeedTag(iface: InterfaceInfo): string {
  const n = iface.name.toLowerCase();
  if (iface.type === 'wireguard') return 'WG';
  if (iface.type === 'pppoe') return 'PPPoE';
  if (iface.type === 'bridge') return 'BR';
  if (iface.type === 'vlan') return 'VLAN';
  if (iface.type === 'loopback' || n === 'lo') return 'LO';
  if (n.startsWith('dum')) return 'DUM';
  if (iface.type === 'tunnel' || n.startsWith('pim')) return 'TUN';
  const kind = portJackKind(iface);
  const speed = iface.speedMbps;
  if (typeof speed === 'number' && Number.isFinite(speed) && speed > 0) {
    const label = speed >= 10000 ? `${Math.round(speed / 1000)}G`
      : speed >= 1000 ? (speed % 1000 === 0 ? `${speed / 1000}G` : `${(speed / 1000).toFixed(1)}G`)
      : `${speed}M`;
    return kind === 'sfp' ? `SFP ${label}` : label;
  }
  return kind === 'sfp' ? 'SFP' : 'ETH';
}

function readStoredLiveSeries(): TrafficPoint[] {
  try {
    const raw = sessionStorage.getItem(LIVE_SAMPLE_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (p): p is TrafficPoint =>
        Boolean(p) && typeof p.t === 'number' && typeof p.down === 'number' && typeof p.up === 'number',
    ).slice(-MAX_LIVE_SAMPLES);
  } catch {
    return [];
  }
}

const FIREWALL_CHAINS = [
  ['forward', '转发'],
  ['input', '入站'],
  ['output', '出站'],
] as const;

function average(values: number[]): number {
  if (values.length === 0) return 0;
  return values.reduce((sum, value) => sum + value, 0) / values.length;
}

function deltaPct(values: number[]): number | null {
  if (values.length < 4) return null;
  const quarter = Math.max(1, Math.floor(values.length / 4));
  const start = average(values.slice(0, quarter));
  const end = average(values.slice(-quarter));
  if (start <= 0) return null;
  return ((end - start) / start) * 100;
}

function isFiniteNumber(value: number | null | undefined): value is number {
  return value !== null && value !== undefined && Number.isFinite(value);
}

function loadIsIdle(load: number[] | null | undefined): boolean {
  if (!Array.isArray(load) || load.length < 3) return false;
  return load.slice(0, 3).every((value) => isFiniteNumber(value) && value < 0.05);
}

function interfaceStatus(iface: InterfaceInfo) {
  if (iface.operStatus === 'up') return { label: '在线', tone: 'success', dot: true };
  if (iface.operStatus === 'down') return { label: '离线', tone: 'neutral', dot: true };
  // Unknown runtime state stays explicitly unknown; it is never relabelled as configured/online.
  return { label: '未知', tone: 'info', dot: true };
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

function interfaceIcon(iface: InterfaceInfo) {
  return iface.type === 'wireguard' ? Radio : iface.type === 'ethernet' ? Cable : Network;
}

function defaultActionLabel(action: string): string {
  if (action === 'drop') return '默认丢弃';
  if (action === 'reject') return '默认拒绝';
  if (action === 'accept') return '默认允许';
  return action;
}

function BriefStatus({
  loadingText,
  errorText,
  error,
  onRetry,
}: {
  loadingText: string;
  errorText: string;
  error?: string | null;
  onRetry?: () => void;
}) {
  if (!error) {
    return <div className="brief-state" role="status">{loadingText}</div>;
  }
  return (
    <div className="brief-state" role="status">
      <span title={error}>{errorText}</span>
      {onRetry && (
        <button type="button" className="brief-retry" onClick={onRetry}>
          重试
        </button>
      )}
    </div>
  );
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
  const navigate = useNavigate();
  const changes = useChanges();
  const [range, setRange] = useState<'1h' | '24h'>('24h');
  const [guideOpen, setGuideOpen] = useState(false);
  const [liveSamples, setLiveSamples] = useState<TrafficPoint[]>(() => readStoredLiveSeries());
  const { data, error, loading, refreshing, refetch } = useApi<OverviewData>(`/overview?range=${range}`, { refreshMs: 5000 });

  useEffect(() => {
    if (!data || data.mode !== 'live') return;
    const rxList = data.interfaces.map((i) => i.rxBps).filter(isFiniteNumber);
    const txList = data.interfaces.map((i) => i.txBps).filter(isFiniteNumber);
    if (rxList.length === 0 && txList.length === 0) return;
    const downMbps = rxList.reduce((sum, v) => sum + v, 0) / 1_000_000;
    const upMbps = txList.reduce((sum, v) => sum + v, 0) / 1_000_000;
    const ts = data.generatedAt || Date.now();
    setLiveSamples((prev) => {
      if (prev.length > 0 && Math.abs(ts - prev[prev.length - 1].t) < 1500) return prev;
      const next = [...prev, { t: ts, down: downMbps, up: upMbps }].slice(-MAX_LIVE_SAMPLES);
      try {
        sessionStorage.setItem(LIVE_SAMPLE_STORAGE_KEY, JSON.stringify(next));
      } catch {
        // Session storage is optional.
      }
      return next;
    });
  }, [data]);

  const liveEmpty = Boolean(
    data
    && data.mode === 'live'
    && data.health.cpu === null
    && data.health.memory === null
    && data.topApps.length === 0,
  );
  const firewallApi = useApi<FirewallData>(liveEmpty ? '/firewall' : null, { refreshMs: liveEmpty ? 30000 : undefined });
  const natApi = useApi<NatData>(liveEmpty ? '/nat' : null, { refreshMs: liveEmpty ? 30000 : undefined });
  const routesApi = useApi<RouteData>(liveEmpty ? '/routes' : null, { refreshMs: liveEmpty ? 30000 : undefined });

  const rawSeries = data?.traffic.series ?? [];
  const dataLive = data?.mode === 'live';
  const hasFlowSeries = useMemo(() => rawSeries.some((p) => p.down > 0 || p.up > 0), [rawSeries]);
  const usingLiveIfaceSeries = Boolean(dataLive && !hasFlowSeries && liveSamples.length > 0);
  const series = useMemo(() => {
    if (!usingLiveIfaceSeries) return rawSeries;
    if (liveSamples.length >= 2) return liveSamples;
    const only = liveSamples[0];
    return [{ t: only.t - 5000, down: only.down, up: only.up }, only];
  }, [usingLiveIfaceSeries, rawSeries, liveSamples]);
  const downValues = useMemo(() => series.map((point) => point.down), [series]);
  const upValues = useMemo(() => series.map((point) => point.up), [series]);
  const downDelta = deltaPct(downValues);
  const upDelta = deltaPct(upValues);
  const policyRefreshing = liveEmpty && (firewallApi.refreshing || natApi.refreshing || routesApi.refreshing);

  const handleRefresh = () => {
    refetch();
    if (!liveEmpty) return;
    void changes.refresh();
    firewallApi.refetch();
    natApi.refetch();
    routesApi.refetch();
  };

  const header = (
    <PageHeader
      title={data?.router.hostname ?? '概览'}
      description={
        data
          ? `${data.router.version} · ${data.router.site} · 运行 ${formatUptime(data.router.uptimeSeconds)}`
          : error
            ? undefined
            : '正在读取设备状态…'
      }
      actions={
        <>
          {data && <span className="overview-updated">最后更新 {formatTime(data.generatedAt, true)}</span>}
          <button type="button" className="btn btn-secondary" onClick={handleRefresh} disabled={loading || refreshing || policyRefreshing}>
            <RefreshCw size={15} className={refreshing || policyRefreshing ? 'spin' : undefined} />
            {refreshing || policyRefreshing ? '同步中' : '刷新数据'}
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
  const interfaceSub = interfaces.length > 0 && unknownCount === interfaces.length
    ? `${interfaces.length} 个接口运行态未知`
    : downCount > 0 || unknownCount > 0
      ? `${upCount} 个在线${downCount > 0 ? ` · ${downCount} 个离线` : ''}${unknownCount > 0 ? ` · ${unknownCount} 个未知` : ''}`
      : `${upCount} 个在线`;
  const cpuPercent = isFiniteNumber(health.cpu) ? health.cpu : null;
  const memoryPercent = isFiniteNumber(health.memory) ? health.memory : null;
  const diskPercent = isFiniteNumber(health.disk) ? health.disk : null;
  const cpuCores = isFiniteNumber(health.cpuCores) && health.cpuCores > 0 ? health.cpuCores : null;
  const loadValues = Array.isArray(health.load) ? health.load.slice(0, 3) : null;
  const loadKnown = loadValues !== null
    && loadValues.length === 3
    && loadValues.every((value) => Number.isFinite(value));
  const loadText = loadKnown && loadValues ? loadValues.map((value) => value.toFixed(2)).join(' / ') : UNKNOWN_TEXT;
  const loadPerCore = loadKnown && loadValues && cpuCores !== null ? (loadValues[0] / cpuCores).toFixed(2) : null;
  const loadIdle = loadIsIdle(health.load);
  const memoryPairKnown = isFiniteNumber(health.memoryUsedBytes) && isFiniteNumber(health.memoryTotalBytes);
  const memoryFact = memoryPairKnown
    ? `${formatBytePair(health.memoryUsedBytes, health.memoryTotalBytes)}${memoryPercent !== null ? `（${memoryPercent.toFixed(0)}%）` : ''}`
    : UNKNOWN_TEXT;
  const disks = Array.isArray(health.disks) ? health.disks : [];
  const rootDisk = disks.find((disk) => disk.path === '/') ?? disks[0];
  const memoryAvailable = isFiniteNumber(health.memoryAvailableBytes)
    ? `可用 ${formatBytes(health.memoryAvailableBytes, 1)}`
    : '可用量未知';
  const rootDiskAvailable = rootDisk && isFiniteNumber(rootDisk.availableBytes)
    ? `可用 ${formatBytes(rootDisk.availableBytes, 1)}`
    : '可用量未知';
  const rxRates = interfaces.map((iface) => iface.rxBps).filter(isFiniteNumber);
  const txRates = interfaces.map((iface) => iface.txBps).filter(isFiniteNumber);
  const totalRxBps = rxRates.reduce((sum, value) => sum + value, 0);
  const totalTxBps = txRates.reduce((sum, value) => sum + value, 0);
  const ratesComplete = interfaces.length > 0
    && interfaces.every((iface) => isFiniteNumber(iface.rxBps) && isFiniteNumber(iface.txBps));
  const hasTelemetry = cpuPercent !== null
    || memoryPercent !== null
    || diskPercent !== null
    || health.collectedAt !== null && health.collectedAt !== undefined;
  const coreHealthKnown = cpuPercent !== null
    && memoryPercent !== null
    && diskPercent !== null;
  const healthBadge = coreHealthKnown
    ? { label: '运行良好', tone: 'success' }
    : hasTelemetry
      ? { label: '部分未知', tone: 'info' }
      : { label: '未知', tone: 'info' };
  const blockedEventTypes = recentEvents.filter((event) => event.action === 'blocked').length;

  if (liveEmpty) {
    const stagedChanges = changes.state?.staged ?? [];
    const pendingChange = changes.state?.pendingConfirm ?? null;
    const historyChanges = changes.state?.history ?? [];
    const recentChanges = [
      ...(pendingChange ? [pendingChange] : []),
      ...stagedChanges,
      ...historyChanges,
    ].slice(0, 3);

    const firewall = firewallApi.data;
    const firewallChains = firewall
      ? FIREWALL_CHAINS.map(([key, label]) => {
        const chain = firewall.chains[key];
        return {
          key,
          label,
          defaultAction: chain.defaultAction,
          enabled: chain.rules.filter((rule) => rule.enabled).length,
          total: chain.rules.length,
        };
      })
      : [];
    const nat = natApi.data;
    const natRules = nat?.rules ?? [];
    const natEnabled = natRules.filter((rule) => rule.enabled).length;
    const routes = routesApi.data?.routes ?? [];
    const enabledRoutes = routes.filter((route) => route.enabled);
    const defaultRoute = enabledRoutes.find((route) => route.destination === '0.0.0.0/0');

    return (
      <div className="page overview-page">
        {header}

        <section className={cx('overview-guide', guideOpen && 'is-open')} aria-label="流接入引导">
          <div className="overview-guide-row">
            <p className="overview-guide-text">实时模式已连接 · 配置 NetFlow v5 或 HTTP 流接入后显示吞吐趋势与会话审计</p>
            <button
              type="button"
              className="overview-guide-toggle"
              aria-expanded={guideOpen}
              aria-controls="overview-guide-detail"
              onClick={() => setGuideOpen((open) => !open)}
            >
              {guideOpen ? '收起' : '接入指引'}
              {guideOpen ? <ChevronUp size={14} aria-hidden="true" /> : <ChevronDown size={14} aria-hidden="true" />}
            </button>
          </div>
          {guideOpen && (
            <div id="overview-guide-detail" className="overview-guide-detail">
              <p><strong>NetFlow v5</strong> · 在 VyOS 配置 flow-accounting，导出到本控制台 UDP 端口。</p>
              <p><strong>HTTP 流接入</strong> · 向 <code>POST /api/ingest/flows</code> 推送记录，使用 <code>INGEST_TOKEN</code> 鉴权。</p>
              <div className="overview-guide-foot">
                <span>当前：NetFlow v5 {data.collector.netflow ? '已启用' : '未启用'} · HTTP 流接入 {data.collector.httpIngest ? '已启用' : '未启用'}</span>
                <button type="button" className="card-link" onClick={() => navigate('/traffic?tab=policy')}>
                  采集通道设置 <ArrowRight size={13} />
                </button>
              </div>
            </div>
          )}
        </section>

        <section className="live-brief-grid" aria-label="实时运行摘要">
          <div className="live-brief-main">
            <article className="card live-ifaces-card">
            <div className="card-head">
              <div>
                <div className="card-title"><Cable size={16} />接口状态</div>
                <div className="card-sub">{interfaceSub}</div>
              </div>
              <button type="button" className="card-link" onClick={() => navigate('/interfaces')}>
                全部接口 <ArrowRight size={14} />
              </button>
            </div>
            <div className="card-body iface-detail-list">
              {interfaces.length === 0 && (
                <EmptyState compact icon={Cable} title="未发现接口配置" description="运行配置中没有接口。" />
              )}
              {interfaces.map((iface) => {
                const status = iface.adminUp ? interfaceStatus(iface) : { label: '已禁用', tone: 'neutral', dot: true };
                const Icon = interfaceIcon(iface);
                return (
                  <button
                    key={iface.name}
                    type="button"
                    className="iface-detail-row"
                    onClick={() => navigate(`/interfaces?iface=${encodeURIComponent(iface.name)}`)}
                  >
                    <span className={cx('iface-icon', !iface.adminUp && 'is-muted')}><Icon size={17} /></span>
                    <div className="iface-detail-main">
                      <div className="iface-detail-line">
                        <strong>{iface.name}</strong>
                        <span className="iface-detail-desc">{iface.description || interfaceTypeLabel(iface.type)}</span>
                        <Badge tone={status.tone} dot>{status.label}</Badge>
                      </div>
                      <div className="iface-detail-fields">
                        <span className="iface-detail-field">
                          <em>地址</em>
                          <span className="mono">{iface.addresses.length > 0 ? iface.addresses.join(' · ') : '未配置地址'}</span>
                        </span>
                        <span className="iface-detail-field">
                          <em>MTU</em>
                          <span className="mono">{iface.mtu}</span>
                        </span>
                        <span className="iface-detail-field">
                          <em>类型</em>
                          <span>{interfaceTypeLabel(iface.type)}</span>
                        </span>
                      </div>
                    </div>
                    <ChevronRight size={15} className="iface-detail-arrow" />
                  </button>
                );
              })}
            </div>
          </article>

            <article className="card live-quick-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Activity size={16} />设备摘要与快捷运维</div>
                  <div className="card-sub">常用网络配置、排障与系统管理入口</div>
                </div>
              </div>
              <div className="card-body">
                <div className="live-meta-strip">
                  <div className="live-meta-item">
                    <span>设备版本</span>
                    <strong className="mono">{router.version}</strong>
                  </div>
                  <div className="live-meta-item">
                    <span>站点标识</span>
                    <strong>{router.site}</strong>
                  </div>
                  <div className="live-meta-item">
                    <span>已识别接口</span>
                    <strong>{interfaces.length} 个（{upCount} 在线）</strong>
                  </div>
                  <div className="live-meta-item">
                    <span>流采集通道</span>
                    <strong>{data.collector.netflow || data.collector.httpIngest ? '已启用' : '待配置'}</strong>
                  </div>
                </div>
                <div className="live-quick-grid">
                  <button type="button" className="live-quick-item" onClick={() => navigate('/firewall')}>
                    <strong>防火墙规则</strong>
                    <span>查看与编辑入站/转发/出站策略</span>
                  </button>
                  <button type="button" className="live-quick-item" onClick={() => navigate('/clients')}>
                    <strong>终端设备</strong>
                    <span>分组管理、限速策略与在线历史</span>
                  </button>
                  <button type="button" className="live-quick-item" onClick={() => navigate('/diagnostics')}>
                    <strong>网络诊断</strong>
                    <span>Ping、路由追踪、DNS 与端口探测</span>
                  </button>
                  <button type="button" className="live-quick-item" onClick={() => navigate('/containers')}>
                    <strong>Podman 管理</strong>
                    <span>容器状态、镜像仓库与 Compose 栈</span>
                  </button>
                  <button type="button" className="live-quick-item" onClick={() => navigate('/system')}>
                    <strong>系统与备份</strong>
                    <span>加密备份、WebDAV 与变更审计</span>
                  </button>
                  <button type="button" className="live-quick-item" onClick={() => navigate('/settings')}>
                    <strong>系统设置</strong>
                    <span>外观主题、告警渠道与镜像加速</span>
                  </button>
                </div>
              </div>
            </article>
          </div>

          <aside className="live-brief-side">
            <article className="card brief-card changes-brief-card">
              <div className="card-head">
                <div className="card-title"><FileClock size={16} />最近配置变更</div>
                <button type="button" className="card-link" onClick={() => changes.setDrawerOpen(true)}>
                  变更中心 <ArrowRight size={14} />
                </button>
              </div>
              <div className="card-body">
                {changes.state ? (
                  <>
                    <div className="change-brief-counts">
                      <span><strong>{stagedChanges.length}</strong>待应用</span>
                      <span><strong>{pendingChange ? 1 : 0}</strong>待确认</span>
                      <span><strong>{historyChanges.length}</strong>历史记录</span>
                    </div>
                    {recentChanges.length === 0 ? (
                      <p className="brief-empty">暂无配置变更记录</p>
                    ) : (
                      <div className="change-brief-list">
                        {recentChanges.map((change) => {
                          const meta = CHANGE_STATUS_META[change.status];
                          const ts = change.resolvedAt ?? change.appliedAt ?? change.createdAt;
                          return (
                            <button
                              key={change.id}
                              type="button"
                              className="change-brief-row"
                              onClick={() => changes.setDrawerOpen(true)}
                              title={change.summary || change.title}
                            >
                              <span className="change-brief-copy">
                                <strong>{change.title}</strong>
                                <span>{change.actorName} · {timeAgo(ts)}</span>
                              </span>
                              <Badge tone={meta.tone}>{meta.label}</Badge>
                            </button>
                          );
                        })}
                      </div>
                    )}
                  </>
                ) : (
                  <BriefStatus
                    loadingText="正在读取变更记录…"
                    errorText="变更摘要暂不可用"
                    error={changes.error}
                    onRetry={() => void changes.refresh()}
                  />
                )}
              </div>
            </article>

            <article className="card brief-card policy-brief-card">
              <div className="card-head">
                <div className="card-title"><ShieldCheck size={16} />策略概览</div>
              </div>
              <div className="card-body policy-brief-body">
                <section className="policy-section">
                  <div className="policy-section-head">
                    <span className="policy-section-title">防火墙</span>
                    <button type="button" className="card-link" onClick={() => navigate('/firewall')}>
                      查看 <ArrowRight size={13} />
                    </button>
                  </div>
                  {firewall ? (
                    <div className="policy-chain-grid">
                      {firewallChains.map((chain) => (
                        <div key={chain.key} className="policy-chain">
                          <span className="policy-chain-name">{chain.label}</span>
                          <strong className="policy-chain-action">{defaultActionLabel(chain.defaultAction)}</strong>
                          <em>{chain.total === 0 ? '未配置规则' : `${chain.enabled}/${chain.total} 条启用`}</em>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <BriefStatus
                      loadingText="正在读取防火墙规则…"
                      errorText="防火墙摘要暂不可用"
                      error={firewallApi.error}
                      onRetry={firewallApi.refetch}
                    />
                  )}
                </section>

                <section className="policy-section">
                  <div className="policy-section-head">
                    <span className="policy-section-title">NAT</span>
                    <button type="button" className="card-link" onClick={() => navigate('/nat')}>
                      查看 <ArrowRight size={13} />
                    </button>
                  </div>
                  {nat ? (
                    <div className="policy-facts">
                      <span className="policy-fact">
                        端口转发
                        <strong>{natRules.length === 0 ? '未配置' : `${natEnabled}/${natRules.length} 条启用`}</strong>
                      </span>
                      <span className="policy-fact">
                        源 NAT
                        <strong>
                          {nat.masquerade.enabled
                            ? `MASQUERADE${nat.masquerade.interfaceName ? ` · ${nat.masquerade.interfaceName}` : ''}`
                            : '未启用'}
                        </strong>
                      </span>
                    </div>
                  ) : (
                    <BriefStatus
                      loadingText="正在读取 NAT 规则…"
                      errorText="NAT 摘要暂不可用"
                      error={natApi.error}
                      onRetry={natApi.refetch}
                    />
                  )}
                </section>

                <section className="policy-section">
                  <div className="policy-section-head">
                    <span className="policy-section-title">静态路由</span>
                    <button type="button" className="card-link" onClick={() => navigate('/routing')}>
                      查看 <ArrowRight size={13} />
                    </button>
                  </div>
                  {routesApi.data ? (
                    <div className="policy-facts">
                      <span className="policy-fact">
                        静态路由
                        <strong>{routes.length === 0 ? '未配置' : `${enabledRoutes.length}/${routes.length} 条启用`}</strong>
                      </span>
                      {routes.length > 0 && (
                        <span className="policy-fact">
                          默认路由
                          <strong className={defaultRoute ? 'mono' : undefined}>{defaultRoute ? defaultRoute.nextHop : '未配置'}</strong>
                        </span>
                      )}
                    </div>
                  ) : (
                    <BriefStatus
                      loadingText="正在读取静态路由…"
                      errorText="路由摘要暂不可用"
                      error={routesApi.error}
                      onRetry={routesApi.refetch}
                    />
                  )}
                </section>
              </div>
            </article>
          </aside>
        </section>
      </div>
    );
  }

  const effectiveDownMbps = !hasFlowSeries && dataLive && rxRates.length > 0 ? totalRxBps / 1_000_000 : traffic.down;
  const effectiveUpMbps = !hasFlowSeries && dataLive && txRates.length > 0 ? totalTxBps / 1_000_000 : traffic.up;
  const effectivePeakDown = usingLiveIfaceSeries
    ? Math.max(traffic.peakDown, effectiveDownMbps, ...liveSamples.map((p) => p.down))
    : traffic.peakDown;
  const fmtRateCard = (mbps: number) => (mbps > 0 && mbps < 0.1 ? mbps.toFixed(2) : mbps.toFixed(1));

  // Ordered hardware port bay: physical/tunnel interfaces first, loopback last.
  const bayInterfaces = [...interfaces].sort((a, b) => {
    const aLo = a.type === 'loopback' ? 1 : 0;
    const bLo = b.type === 'loopback' ? 1 : 0;
    return aLo - bLo;
  });
  const totalCumulativeRx = interfaces.reduce((sum, i) => sum + (isFiniteNumber(i.rxBytes) && i.type !== 'loopback' ? i.rxBytes : 0), 0);
  const totalCumulativeTx = interfaces.reduce((sum, i) => sum + (isFiniteNumber(i.txBytes) && i.type !== 'loopback' ? i.txBytes : 0), 0);
  const ifaceVolumeItems = bayInterfaces
    .filter((i) => i.type !== 'loopback' || bayInterfaces.length === 1)
    .map((i, idx) => ({
      name: i.name,
      desc: i.description || interfaceTypeLabel(i.type),
      rx: isFiniteNumber(i.rxBytes) ? i.rxBytes : 0,
      tx: isFiniteNumber(i.txBytes) ? i.txBytes : 0,
      total: (isFiniteNumber(i.rxBytes) ? i.rxBytes : 0) + (isFiniteNumber(i.txBytes) ? i.txBytes : 0),
      color: IFACE_PALETTE[idx % IFACE_PALETTE.length],
    }))
    .sort((a, b) => b.total - a.total);
  const maxIfaceVol = Math.max(...ifaceVolumeItems.map((item) => item.total), 1);
  const ifaceDonutSegments: DonutSegment[] = ifaceVolumeItems.map((item) => ({
    name: item.name,
    value: item.total,
    color: item.color,
  }));
  const sumIfaceVolume = ifaceVolumeItems.reduce((sum, item) => sum + item.total, 0);

  const clientOnlinePct =
    stats.totalClients && stats.totalClients > 0 && stats.onlineClients !== null
      ? (stats.onlineClients / stats.totalClients) * 100
      : stats.onlineClients !== null && interfaces.length > 0
        ? (upCount / Math.max(interfaces.length, 1)) * 100
        : null;
  const ifaceOnlinePct = interfaces.length > 0 ? (upCount / interfaces.length) * 100 : null;

  const stagedChanges = changes.state?.staged ?? [];
  const pendingChange = changes.state?.pendingConfirm ?? null;
  const historyChanges = changes.state?.history ?? [];
  const recentGuardChanges = [
    ...(pendingChange ? [pendingChange] : []),
    ...stagedChanges,
    ...historyChanges,
  ].slice(0, 4);

  return (
    <div className="page overview-page">
      {header}

      <section className="kpi-grid" aria-label="关键指标">
        <article
          className="stat-card"
          title={downDelta !== null ? `实时下行速率，较区间初期 ${downDelta >= 0 ? '+' : ''}${downDelta.toFixed(1)}%` : '实时下行速率'}
        >
          <div className="stat-top">
            <span className="stat-label">下行吞吐</span>
            {usingLiveIfaceSeries && <span className="stat-tag">网卡采样</span>}
          </div>
          <div className="stat-body-row">
            <div className="stat-main">
              <div className="stat-value">{fmtRateCard(effectiveDownMbps)}<small>Mbps</small></div>
            </div>
            <div className="stat-spark">
              <Sparkline values={downValues} color="var(--accent)" width={84} height={28} />
            </div>
          </div>
          <div className="stat-foot">
            {downDelta !== null ? (
              <>
                <span className="stat-delta">
                  {downDelta >= 0 ? <ArrowUp size={11} aria-hidden="true" /> : <ArrowDown size={11} aria-hidden="true" />}
                  {Math.abs(downDelta).toFixed(1)}%
                </span>
                <span>较区间初期</span>
              </>
            ) : (
              <span>{usingLiveIfaceSeries ? `累计 ↓ ${formatBytes(totalCumulativeRx, 1)}` : '当前实时速率'}</span>
            )}
          </div>
        </article>

        <article
          className="stat-card"
          title={upDelta !== null ? `实时上行速率，较区间初期 ${upDelta >= 0 ? '+' : ''}${upDelta.toFixed(1)}%` : '实时上行速率'}
        >
          <div className="stat-top">
            <span className="stat-label">上行吞吐</span>
            {usingLiveIfaceSeries && <span className="stat-tag">网卡采样</span>}
          </div>
          <div className="stat-body-row">
            <div className="stat-main">
              <div className="stat-value">{fmtRateCard(effectiveUpMbps)}<small>Mbps</small></div>
            </div>
            <div className="stat-spark">
              <Sparkline values={upValues} color="var(--blue)" width={84} height={28} />
            </div>
          </div>
          <div className="stat-foot">
            {upDelta !== null ? (
              <>
                <span className="stat-delta">
                  {upDelta >= 0 ? <ArrowUp size={11} aria-hidden="true" /> : <ArrowDown size={11} aria-hidden="true" />}
                  {Math.abs(upDelta).toFixed(1)}%
                </span>
                <span>较区间初期</span>
              </>
            ) : (
              <span>{usingLiveIfaceSeries ? `累计 ↑ ${formatBytes(totalCumulativeTx, 1)}` : '当前实时速率'}</span>
            )}
          </div>
        </article>

        <article
          className="stat-card"
          title={
            stats.totalClients !== null
              ? `共 ${stats.totalClients} 台终端，${stats.totalClients - (stats.onlineClients ?? 0)} 台离线`
              : stats.onlineClients === null
                ? '尚未接入终端识别源'
                : '当前活跃邻居与租约终端'
          }
        >
          <div className="stat-top">
            <span className="stat-label">在线终端</span>
            {stats.totalClients !== null && <span className="stat-tag mono">{stats.onlineClients ?? 0}/{stats.totalClients}</span>}
          </div>
          <div className="stat-body-row">
            <div className="stat-main">
              <div className="stat-value">{stats.onlineClients === null ? '—' : stats.onlineClients}<small>台</small></div>
            </div>
            <div className="stat-mini-meter">
              <SegmentedMeter percent={clientOnlinePct} segments={10} tone="green" compact />
            </div>
          </div>
          <div className="stat-foot">
            {stats.totalClients !== null ? (
              <>
                <span className="stat-accent-text">共 {stats.totalClients} 台</span>
                <span>{stats.totalClients - (stats.onlineClients ?? 0)} 台离线</span>
              </>
            ) : stats.onlineClients === null ? (
              <span>尚未接入终端识别源</span>
            ) : (
              <span>ARP/NDP 邻居与活跃租约</span>
            )}
          </div>
        </article>

        <article
          className="stat-card"
          title={
            dataLive && stats.blockedToday === null
              ? `链路在线 ${upCount}/${interfaces.length} · 变更守护已启用`
              : `今日拦截 ${stats.blockedToday === null ? '—' : formatCount(stats.blockedToday)} 次`
          }
        >
          <div className="stat-top">
            <span className="stat-label">{dataLive && stats.blockedToday === null ? '链路与守护' : '今日拦截'}</span>
            <span className="stat-tag">{dataLive && stats.blockedToday === null ? 'Commit-Confirm' : '防护中'}</span>
          </div>
          <div className="stat-body-row">
            <div className="stat-main">
              {dataLive && stats.blockedToday === null ? (
                <div className="stat-value">{upCount}<small>/ {interfaces.length} 端口</small></div>
              ) : (
                <div className="stat-value">{stats.blockedToday === null ? '—' : formatCount(stats.blockedToday)}<small>次</small></div>
              )}
            </div>
            <div className="stat-mini-meter">
              <SegmentedMeter percent={dataLive && stats.blockedToday === null ? ifaceOnlinePct : 82} segments={10} tone="green" compact />
            </div>
          </div>
          <div className="stat-foot">
            {dataLive && stats.blockedToday === null ? (
              <>
                <span className="stat-accent-text">{pendingChange ? '1 项待确认提交' : '配置回滚保护就绪'}</span>
              </>
            ) : dataLive ? (
              <span className="stat-accent-text">流记录中的阻断处置</span>
            ) : (
              <>
                <span className="stat-accent-text">命中 {blockedEventTypes} 类威胁</span>
                <span>策略生效中</span>
              </>
            )}
          </div>
        </article>
      </section>

      {bayInterfaces.length > 0 && (
        <section className="card port-bay-card" aria-label="硬件与逻辑端口面板">
          <div className="port-bay-bar">
            <div className="port-bay-ident">
              <span className="port-bay-led" aria-hidden="true" />
              <strong>端口面板</strong>
              <span className="port-bay-sub">{router.model} · {upCount}/{interfaces.length} 链路激活</span>
            </div>
            <div className="port-bay-telemetry">
              {cpuCores !== null && <span>CPU <strong className="mono">{cpuCores}C</strong></span>}
              {isFiniteNumber(health.memoryTotalBytes) && <span>RAM <strong className="mono">{formatBytes(health.memoryTotalBytes, 1)}</strong></span>}
              {(totalCumulativeRx > 0 || totalCumulativeTx > 0) && (
                <span>总收发 <strong className="mono">↓ {formatBytes(totalCumulativeRx, 1)} / ↑ {formatBytes(totalCumulativeTx, 1)}</strong></span>
              )}
            </div>
          </div>
          <div className="port-bay-strip">
            {bayInterfaces.map((iface) => {
              const isUp = iface.adminUp && iface.operStatus === 'up';
              const isDown = !iface.adminUp || iface.operStatus === 'down';
              const jackKind = portJackKind(iface);
              const rateVal = (isFiniteNumber(iface.rxBps) ? iface.rxBps : 0) + (isFiniteNumber(iface.txBps) ? iface.txBps : 0);
              return (
                <button
                  key={iface.name}
                  type="button"
                  className={cx('port-slot', isUp && 'is-up', isDown && 'is-down', iface.type === 'loopback' && 'is-loopback')}
                  onClick={() => navigate(`/interfaces?iface=${encodeURIComponent(iface.name)}`)}
                  title={`${iface.name} (${iface.description || interfaceTypeLabel(iface.type)}) · ${iface.addresses[0] ?? '无地址'}`}
                >
                  <div className="port-slot-leds">
                    <i className={cx('port-led', isUp ? 'led-up' : isDown ? 'led-down' : 'led-unknown')} />
                    <span className="port-speed mono">{portSpeedTag(iface)}</span>
                  </div>
                  <div className="port-slot-cavity">
                    <PortJackSvg kind={jackKind} active={isUp} />
                  </div>
                  <strong className="port-slot-name mono">{iface.name}</strong>
                  <span className="port-slot-meta mono">
                    {rateVal > 0 ? formatBits(rateVal) : (iface.addresses[0]?.split('/')[0] ?? (isUp ? 'UP' : 'DOWN'))}
                  </span>
                </button>
              );
            })}
          </div>
        </section>
      )}

      <section className="dash-main-grid">
        <article className="card traffic-card">
          <div className="card-head">
            <div>
              <div className="card-title"><Activity size={16} />吞吐趋势</div>
              <div className="card-sub">
                {usingLiveIfaceSeries
                  ? `网卡计数器实时采样 · 已记录 ${liveSamples.length} 个采样点（每 5 秒刷新）`
                  : `${range === '24h' ? '最近 24 小时' : '最近 1 小时'} · 每 5 秒自动刷新`}
              </div>
            </div>
            <div className="traffic-controls">
              <div className="chart-legend">
                <span><i className="legend-dot legend-down" />下行</span>
                <span><i className="legend-dot legend-up" />上行</span>
              </div>
              {!usingLiveIfaceSeries ? (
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
              ) : (
                <button type="button" className="card-link" onClick={() => navigate('/traffic?tab=policy')}>
                  开启 24h NetFlow <ArrowRight size={13} />
                </button>
              )}
            </div>
          </div>
          <div className="card-body traffic-card-body">
            <TrafficChart data={series} emptyLabel="正在采集接口实时吞吐…" />
            <div className="traffic-summary">
              <div className="traffic-summary-item">
                <span className="legend-dot legend-down" />
                <div>
                  <span>当前下行</span>
                  <strong>{formatMbps(effectiveDownMbps)}</strong>
                </div>
              </div>
              <div className="traffic-summary-item">
                <span className="legend-dot legend-up" />
                <div>
                  <span>当前上行</span>
                  <strong>{formatMbps(effectiveUpMbps)}</strong>
                </div>
              </div>
              <div className="traffic-summary-item">
                <span className="summary-peak-icon"><Gauge size={15} /></span>
                <div>
                  <span>{usingLiveIfaceSeries ? '会话下行峰值' : '区间下行峰值'}</span>
                  <strong>{effectivePeakDown > 0 ? formatMbps(effectivePeakDown) : '0.0 Mbps'}</strong>
                </div>
              </div>
            </div>
          </div>
        </article>

        <article className="card health-card">
          <div className="card-head">
            <div>
              <div className="card-title"><Cpu size={16} />系统健康</div>
              <div className="card-sub">{router.model} · 运行 {formatUptime(router.uptimeSeconds)}</div>
            </div>
            <Badge tone={healthBadge.tone} dot>{healthBadge.label}</Badge>
          </div>
          <div className="card-body health-body">
            <div className="health-top">
              <div className="health-main-gauge">
                <RadialGauge
                  value={cpuPercent}
                  color="var(--accent)"
                  size={122}
                  thickness={8}
                  sublabel={cpuCores !== null ? `${cpuCores} CORES` : 'CPU'}
                />
                <span className="gauge-caption">CPU 负载{cpuPercent === null ? '（采样中）' : ''}</span>
              </div>
              <div className="health-load-box">
                <div className="health-load-head">
                  <span>平均负载（1 / 5 / 15m）</span>
                  {loadIdle ? (
                    <em className="health-note">空闲</em>
                  ) : loadPerCore !== null ? (
                    <em className="health-fact-note mono">{loadPerCore}/核</em>
                  ) : null}
                </div>
                {loadKnown ? (
                  <LoadTripletMeter load={loadValues} cores={cpuCores} />
                ) : (
                  <div className="health-load-unknown mono">{loadText}</div>
                )}
              </div>
            </div>

            <div className="health-meters">
              <div className="health-meter-row">
                <div className="health-meter-head">
                  <span className="health-meter-label"><MemoryStick size={13} />物理内存</span>
                  <strong className="mono">{memoryPercent !== null ? `${memoryPercent.toFixed(0)}%` : UNKNOWN_TEXT}</strong>
                </div>
                <SegmentedMeter percent={memoryPercent} segments={22} tone="blue" />
                <div className="health-meter-foot mono">
                  <span>{memoryFact}</span>
                  <span>{memoryAvailable}</span>
                </div>
              </div>

              {isFiniteNumber(health.swapTotalBytes) && health.swapTotalBytes > 0 && (
                <div className="health-meter-row">
                  <div className="health-meter-head">
                    <span className="health-meter-label"><Layers size={13} />交换分区</span>
                    <strong className="mono">{isFiniteNumber(health.swapPercent) ? `${health.swapPercent.toFixed(0)}%` : UNKNOWN_TEXT}</strong>
                  </div>
                  <SegmentedMeter percent={health.swapPercent ?? null} segments={22} tone="blue" />
                  <div className="health-meter-foot mono">
                    <span>{formatBytePair(health.swapUsedBytes, health.swapTotalBytes)}</span>
                  </div>
                </div>
              )}

              {disks.length > 0 ? (
                disks.slice(0, 2).map((disk) => {
                  const pct = isFiniteNumber(disk.usedPercent) ? disk.usedPercent : null;
                  const avail = isFiniteNumber(disk.availableBytes) ? `可用 ${formatBytes(disk.availableBytes, 1)}` : '';
                  return (
                    <div key={disk.path || 'disk'} className="health-meter-row">
                      <div className="health-meter-head">
                        <span className="health-meter-label"><HardDrive size={13} />存储 <code className="mono">{disk.path || '/'}</code></span>
                        <strong className="mono">{pct !== null ? `${pct.toFixed(0)}%` : UNKNOWN_TEXT}</strong>
                      </div>
                      <SegmentedMeter percent={pct} segments={22} tone="amber" />
                      <div className="health-meter-foot mono">
                        <span>{formatBytePair(disk.usedBytes, disk.totalBytes)}</span>
                        {avail && <span>{avail}</span>}
                      </div>
                    </div>
                  );
                })
              ) : (
                <div className="health-meter-row">
                  <div className="health-meter-head">
                    <span className="health-meter-label"><HardDrive size={13} />根分区存储</span>
                    <strong className="mono">{diskPercent !== null ? `${diskPercent.toFixed(0)}%` : UNKNOWN_TEXT}</strong>
                  </div>
                  <SegmentedMeter percent={diskPercent} segments={22} tone="amber" />
                  <div className="health-meter-foot mono">
                    <span>{rootDiskAvailable}</span>
                  </div>
                </div>
              )}
            </div>

            <HostHealthDetails health={health} compact />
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
            {interfaces.length > 0 && (
              <div className="iface-traffic">
                <div className="iface-traffic-item">
                  <em>实时下行</em>
                  <strong className="mono">{rxRates.length > 0 ? formatBits(totalRxBps) : UNKNOWN_TEXT}</strong>
                </div>
                <div className="iface-traffic-item">
                  <em>实时上行</em>
                  <strong className="mono">{txRates.length > 0 ? formatBits(totalTxBps) : UNKNOWN_TEXT}</strong>
                </div>
                <span className="iface-traffic-note">
                  {rxRates.length === 0 && txRates.length === 0
                    ? '速率未知'
                    : ratesComplete
                      ? `${interfaces.length} 个接口`
                      : '部分速率未知'}
                </span>
              </div>
            )}
            {interfaces.length === 0 && (
              <EmptyState compact icon={Cable} title="未发现接口配置" description="运行配置中没有接口。" />
            )}
            {interfaces.map((iface) => {
              const status = interfaceStatus(iface);
              const Icon = interfaceIcon(iface);
              const active = iface.adminUp && iface.operStatus === 'up';
              const maxRate = iface.speedMbps ? iface.speedMbps * 1_000_000 : 100_000_000;
              const rxRatio = active && isFiniteNumber(iface.rxBps) ? Math.min(100, (iface.rxBps / maxRate) * 100) : 0;
              const txRatio = active && isFiniteNumber(iface.txBps) ? Math.min(100, (iface.txBps / maxRate) * 100) : 0;
              const hasCumBytes = isFiniteNumber(iface.rxBytes) || isFiniteNumber(iface.txBytes);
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
                      <span className="iface-rates mono">
                        {isFiniteNumber(iface.rxBps) || isFiniteNumber(iface.txBps)
                          ? (
                            <>
                              ↓ {formatBits(isFiniteNumber(iface.rxBps) ? iface.rxBps : null)}
                              <i>·</i>
                              ↑ {formatBits(isFiniteNumber(iface.txBps) ? iface.txBps : null)}
                            </>
                          )
                          : hasCumBytes
                            ? `Σ ${formatBytes((iface.rxBytes ?? 0) + (iface.txBytes ?? 0), 1)}`
                            : '速率未知'}
                      </span>
                    </div>
                    <div className="iface-dual-track" aria-hidden="true">
                      <span className="track-rx" style={{ width: `${active ? Math.max(rxRatio, iface.rxBps && iface.rxBps > 0 ? 4 : 0) : 0}%` }} />
                      <span className="track-tx" style={{ width: `${active ? Math.max(txRatio, iface.txBps && iface.txBps > 0 ? 4 : 0) : 0}%` }} />
                    </div>
                  </div>
                </button>
              );
            })}
          </div>
        </article>

        <article className="card apps-card">
          {topApps.length > 0 || !dataLive ? (
            <>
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
                  <EmptyState compact icon={Activity} title="暂无应用流量" description="接入流记录后自动汇总。" />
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
            </>
          ) : (
            <>
              <div className="card-head">
                <div>
                  <div className="card-title"><Activity size={16} />接口累计流量分布</div>
                  <div className="card-sub">内核计数器累计收发字节占比</div>
                </div>
                <button type="button" className="card-link" onClick={() => navigate('/traffic')}>
                  流量审计 <ArrowRight size={14} />
                </button>
              </div>
              <div className="card-body iface-vol-body">
                <div className="iface-vol-donut">
                  <DonutChart
                    segments={ifaceDonutSegments}
                    size={132}
                    thickness={16}
                    centerValue={formatBytes(sumIfaceVolume, 1)}
                    centerLabel="累计总收发"
                  />
                </div>
                <div className="iface-vol-list">
                  {ifaceVolumeItems.slice(0, 4).map((item) => (
                    <div key={item.name} className="iface-vol-row">
                      <div className="iface-vol-head">
                        <span className="iface-vol-dot" style={{ backgroundColor: item.color }} />
                        <strong className="mono">{item.name}</strong>
                        <span className="iface-vol-desc">{item.desc}</span>
                        <span className="iface-vol-total mono">{formatBytes(item.total, 1)}</span>
                      </div>
                      <div className="app-track">
                        <span style={{ width: `${Math.max(4, (item.total / maxIfaceVol) * 100)}%`, backgroundColor: item.color }} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </>
          )}
        </article>

        <article className="card events-card">
          {recentEvents.length > 0 || !dataLive ? (
            <>
              <div className="card-head">
                <div>
                  <div className="card-title"><ShieldAlert size={16} />最近安全事件</div>
                  <div className="card-sub">{recentEvents.length > 0 ? `${recentEvents.filter((event) => !event.resolved).length} 条待关注` : '暂无告警'}</div>
                </div>
                <button type="button" className="card-link" onClick={() => navigate('/security')}>
                  安全中心 <ArrowRight size={14} />
                </button>
              </div>
              <div className="card-body events-compact">
                {recentEvents.length === 0 ? (
                  <EmptyState compact icon={ShieldCheck} title="暂无告警事件" />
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
            </>
          ) : (
            <>
              <div className="card-head">
                <div>
                  <div className="card-title"><ShieldCheck size={16} />配置守护与最近提交</div>
                  <div className="card-sub">双层回滚保护 · WAL 事务追踪</div>
                </div>
                <button type="button" className="card-link" onClick={() => changes.setDrawerOpen(true)}>
                  变更中心 <ArrowRight size={14} />
                </button>
              </div>
              <div className="card-body guard-posture-body">
                <div className="guard-pipeline" aria-label="配置守护流程">
                  <div className="guard-step is-ready">
                    <CheckCircle2 size={14} />
                    <span>LKG 快照预检</span>
                  </div>
                  <i className="guard-connector" />
                  <div className={cx('guard-step', pendingChange ? 'is-active' : 'is-ready')}>
                    <ShieldCheck size={14} />
                    <span>Commit-Confirm</span>
                  </div>
                  <i className="guard-connector" />
                  <div className="guard-step is-ready">
                    <Activity size={14} />
                    <span>链路健康探针</span>
                  </div>
                </div>

                {recentGuardChanges.length === 0 ? (
                  <EmptyState compact icon={FileClock} title="暂无变更记录" description="通过控制台提交的配置变更会在此追踪。" />
                ) : (
                  <div className="change-brief-list guard-change-list">
                    {recentGuardChanges.map((change) => {
                      const meta = CHANGE_STATUS_META[change.status];
                      const ts = change.resolvedAt ?? change.appliedAt ?? change.createdAt;
                      return (
                        <button
                          key={change.id}
                          type="button"
                          className="change-brief-row"
                          onClick={() => changes.setDrawerOpen(true)}
                          title={change.summary || change.title}
                        >
                          <span className="change-brief-copy">
                            <strong>{change.title}</strong>
                            <span>{change.actorName} · {timeAgo(ts)}</span>
                          </span>
                          <Badge tone={meta.tone}>{meta.label}</Badge>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            </>
          )}
        </article>
      </section>
    </div>
  );
}
