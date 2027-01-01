import { useMemo, useState, type FormEvent } from 'react';
import {
  Clock3,
  Globe2,
  HardDrive,
  LockKeyhole,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  Server,
  Trash2,
} from 'lucide-react';
import {
  Badge,
  ConfirmDialog,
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
import { DhcpImportDialog } from '../components/DhcpImportDialog';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatDateTime, formatNumber } from '../lib/format';
import type { DhcpData, DhcpPool, DhcpReservation, DnsUpstream, StaticHostMapping } from '../../shared/types';
import '../styles/secondary.css';

function ipv4ToNumber(ip: string): number | null {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function dnsStatusMeta(status: DnsUpstream['status']) {
  if (status === 'healthy') return { label: '健康', tone: 'success' };
  if (status === 'degraded') return { label: '延迟偏高', tone: 'warning' };
  if (status === 'down') return { label: '不可用', tone: 'danger' };
  return { label: '未探测', tone: 'info' };
}

function formatLeaseTime(seconds: number): string {
  if (seconds >= 86_400) return `${Math.round(seconds / 86_400)} 天`;
  if (seconds >= 3_600) return `${Math.round(seconds / 3_600)} 小时`;
  return `${Math.round(seconds / 60)} 分钟`;
}

export function DhcpPage() {
  useDocumentTitle('DHCP 服务');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const { data, error, loading, refreshing, refetch } = useApi<DhcpData>('/dhcp', { refreshMs: 15000 });
  const editable = canWrite(user?.role);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'active' | 'expired'>('all');
  const [modalOpen, setModalOpen] = useState(false);
  const [importOpen, setImportOpen] = useState(false);
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [hostname, setHostname] = useState('');
  const [poolId, setPoolId] = useState('');
  const [ip, setIp] = useState('');
  const [mac, setMac] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<DhcpReservation | null>(null);
  const [deleting, setDeleting] = useState(false);

  // Pool modal state
  const [poolModalOpen, setPoolModalOpen] = useState(false);
  const [poolEditing, setPoolEditing] = useState(false);
  const [poolSaving, setPoolSaving] = useState(false);
  const [poolError, setPoolError] = useState<string | null>(null);
  const [poolForm, setPoolForm] = useState({
    networkName: '',
    subnet: '',
    rangeStart: '',
    rangeEnd: '',
    gateway: '',
    dnsText: '',
    leaseTimeSeconds: '86400',
  });
  const [deletePoolTarget, setDeletePoolTarget] = useState<DhcpPool | null>(null);
  const [deletingPool, setDeletingPool] = useState(false);

  // Static DNS host mapping modal state
  const [hostModalOpen, setHostModalOpen] = useState(false);
  const [hostSaving, setHostSaving] = useState(false);
  const [hostError, setHostError] = useState<string | null>(null);
  const [hostForm, setHostForm] = useState({ hostname: '', ip: '', aliasesText: '' });
  const [deleteHostTarget, setDeleteHostTarget] = useState<StaticHostMapping | null>(null);
  const [deletingHost, setDeletingHost] = useState(false);

  const pools = data?.pools ?? [];
  const leases = data?.leases ?? [];
  const reservations = data?.reservations ?? [];
  const upstreams = data?.dnsUpstreams ?? [];
  const hostMappings = data?.hostMappings ?? [];

  const activeLeases = leases.filter((lease) => lease.status === 'active');
  const expiredLeases = leases.filter((lease) => lease.status === 'expired');

  // Live responses always carry leaseSummary; demo omits it (null) and legacy servers omit the key.
  const summary = data?.leaseSummary ?? null;
  // Lease counts are only "known" when a source was actually readable. Legacy live servers with no
  // leases at all are treated as unknown instead of showing a fabricated 0 / 0.0%.
  const leaseKnown = summary ? Boolean(summary.available) : Boolean(data && (data.mode !== 'live' || leases.length > 0));
  const activeCountKnown = summary
    ? Boolean(summary.available) && summary.active !== null && summary.active !== undefined
    : leaseKnown;
  const summaryActive = summary && summary.active !== null && summary.active !== undefined ? summary.active : null;

  // DNS probe semantics: "unknown" is not healthy and is not counted as a failed probe either.
  const dnsHealthy = upstreams.filter((upstream) => upstream.status === 'healthy').length;
  const dnsDegraded = upstreams.filter((upstream) => upstream.status === 'degraded').length;
  const dnsDown = upstreams.filter((upstream) => upstream.status === 'down').length;
  const dnsUnknown = upstreams.filter((upstream) => upstream.status === 'unknown').length;
  const dnsProbed = upstreams.length - dnsUnknown;
  const dnsBadge = upstreams.length === 0
    ? { label: '未配置', tone: 'info' }
    : dnsProbed === 0
      ? { label: '未探测 · 状态未知', tone: 'info' }
      : dnsHealthy === dnsProbed
        ? { label: `全部探测通过（${dnsProbed}）`, tone: 'success' }
        : { label: `${dnsHealthy} / ${dnsProbed} 探测通过`, tone: 'warning' };
  const dnsSub = data?.mode === 'live'
    ? '仅对纯 IPv4/IPv6 上游做 DNS 探测，显示最近一次结果；DoH/DoT 不探测，状态未知。'
    : '健康度与延迟取最近一次探测结果';

  const poolStats = useMemo(() => {
    return pools.map((pool) => {
      const start = ipv4ToNumber(pool.rangeStart);
      const end = ipv4ToNumber(pool.rangeEnd);
      const capacity = start !== null && end !== null && end >= start ? end - start + 1 : 0;
      const active = activeCountKnown ? activeLeases.filter((lease) => lease.poolId === pool.id).length : null;
      const percent = active !== null && capacity > 0 ? Math.min(100, (active / capacity) * 100) : null;
      return { pool, capacity: capacity > 0 ? capacity : null, active, percent };
    });
  }, [pools, activeLeases, activeCountKnown]);

  const totalCapacity = poolStats.reduce((sum, item) => sum + (item.capacity ?? 0), 0);
  const totalPoolActive = poolStats.reduce((sum, item) => sum + (item.active ?? 0), 0);
  // Prefer the backend's real summary: utilizationPercent is null unless active + capacity are known.
  const utilizationPercent = summary
    ? summary.utilizationPercent
    : leaseKnown && activeCountKnown && totalCapacity > 0
      ? (totalPoolActive / totalCapacity) * 100
      : null;
  const utilizationKnown = utilizationPercent !== null && utilizationPercent !== undefined;
  const utilizationValue = summary && summary.active !== null && summary.active !== undefined ? summary.active : totalPoolActive;
  const utilizationCapacity = summary && summary.capacity !== null && summary.capacity !== undefined ? summary.capacity : totalCapacity;
  const utilizationHint = summary
    ? !summary.available
      ? '租约数据不可用'
      : summary.active === null || summary.active === undefined
        ? '活动租约数未知'
        : summary.capacity === null || summary.capacity === undefined || summary.capacity <= 0
          ? '无可用地址池容量'
          : undefined
    : !activeCountKnown
      ? '未读取到租约数据'
      : totalCapacity <= 0
        ? '无可用地址池容量'
        : undefined;
  // undefined hides the counter on the filter: an unavailable lease source must not show "0".
  const expiredFilterCount: number | undefined = summary ? (summary.expired ?? undefined) : expiredLeases.length;

  const filteredLeases = useMemo(() => {
    const term = query.trim().toLowerCase();
    return leases.filter((lease) => {
      if (filter !== 'all' && lease.status !== filter) return false;
      if (!term) return true;
      return [lease.hostname, lease.ip, lease.mac].some((value) => value.toLowerCase().includes(term));
    });
  }, [leases, query, filter]);

  const openModal = () => {
    const firstPool = pools[0];
    setHostname('');
    setPoolId(firstPool?.id ?? '');
    setIp(firstPool?.rangeStart ?? '');
    setMac('');
    setFormError(null);
    setModalOpen(true);
  };

  const selectedPool = pools.find((pool) => pool.id === poolId) ?? pools[0];

  const openCreatePoolModal = () => {
    setPoolEditing(false);
    setPoolForm({
      networkName: 'LAN',
      subnet: '192.168.10.0/24',
      rangeStart: '192.168.10.100',
      rangeEnd: '192.168.10.200',
      gateway: '192.168.10.1',
      dnsText: '192.168.10.1, 223.5.5.5',
      leaseTimeSeconds: '86400',
    });
    setPoolError(null);
    setPoolModalOpen(true);
  };

  const openEditPoolModal = (pool: DhcpPool) => {
    setPoolEditing(true);
    setPoolForm({
      networkName: pool.networkName,
      subnet: pool.subnet,
      rangeStart: pool.rangeStart,
      rangeEnd: pool.rangeEnd,
      gateway: pool.gateway,
      dnsText: pool.dnsServers.join(', '),
      leaseTimeSeconds: String(pool.leaseTimeSeconds || 86400),
    });
    setPoolError(null);
    setPoolModalOpen(true);
  };

  const handleSavePool = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    setPoolSaving(true);
    setPoolError(null);
    try {
      const dnsServers = poolForm.dnsText
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const change = await changes.stage({
        type: 'dhcp.pool.upsert',
        payload: {
          networkName: poolForm.networkName.trim(),
          subnet: poolForm.subnet.trim(),
          rangeStart: poolForm.rangeStart.trim(),
          rangeEnd: poolForm.rangeEnd.trim(),
          gateway: poolForm.gateway.trim(),
          dnsServers,
          leaseTimeSeconds: Number(poolForm.leaseTimeSeconds) || 86400,
        },
      });
      toast.info(`“${change.title}”已加入待应用队列。`, '已暂存变更');
      setPoolModalOpen(false);
    } catch (err) {
      setPoolError(errorMessage(err));
    } finally {
      setPoolSaving(false);
    }
  };

  const handleDeletePool = async () => {
    if (!deletePoolTarget || !editable) return;
    setDeletingPool(true);
    try {
      const change = await changes.stage({
        type: 'dhcp.pool.delete',
        payload: { networkName: deletePoolTarget.networkName, subnet: deletePoolTarget.subnet },
      });
      toast.info(`“${change.title}”已加入待应用队列。`, '已暂存变更');
      setDeletePoolTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法删除地址池');
    } finally {
      setDeletingPool(false);
    }
  };

  const openHostModal = (existing?: StaticHostMapping) => {
    setHostForm({
      hostname: existing?.hostname ?? '',
      ip: existing?.ip ?? '',
      aliasesText: existing?.aliases?.join(', ') ?? '',
    });
    setHostError(null);
    setHostModalOpen(true);
  };

  const handleSaveHost = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable) return;
    setHostSaving(true);
    setHostError(null);
    try {
      const aliases = hostForm.aliasesText
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const change = await changes.stage({
        type: 'dns.host_mapping.upsert',
        payload: {
          hostname: hostForm.hostname.trim(),
          ip: hostForm.ip.trim(),
          aliases,
        },
      });
      toast.info(`“${change.title}”已加入待应用队列。`, '已暂存变更');
      setHostModalOpen(false);
    } catch (err) {
      setHostError(errorMessage(err));
    } finally {
      setHostSaving(false);
    }
  };

  const handleDeleteHost = async () => {
    if (!deleteHostTarget || !editable) return;
    setDeletingHost(true);
    try {
      const change = await changes.stage({
        type: 'dns.host_mapping.delete',
        payload: { hostname: deleteHostTarget.hostname },
      });
      toast.info(`“${change.title}”已加入待应用队列。`, '已暂存变更');
      setDeleteHostTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法删除主机映射');
    } finally {
      setDeletingHost(false);
    }
  };

  const handleAdd = async (event: FormEvent) => {
    event.preventDefault();
    if (!editable || !selectedPool) return;
    if (!hostname.trim() || !ip.trim() || !mac.trim()) {
      setFormError('请填写主机名、IP 地址与 MAC 地址。');
      return;
    }
    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage({
        type: 'dhcp.reservation.add',
        payload: {
          hostname: hostname.trim(),
          ip: ip.trim(),
          mac: mac.trim(),
          networkName: selectedPool.networkName,
          subnet: selectedPool.subnet,
        },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      setModalOpen(false);
      refetch();
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget) return;
    setDeleting(true);
    try {
      const change = await changes.stage({ type: 'dhcp.reservation.delete', payload: { id: deleteTarget.id } });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="page dhcp-page">
      <PageHeader
        title="DHCP 服务"
        description="管理租约、静态分配与 DNS 上游。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setImportOpen(true)}
              disabled={!editable || loading || pools.length === 0}
              title={!editable ? '只读访客无法导入静态分配' : pools.length === 0 ? '没有可用的 DHCP 地址池' : undefined}
            >
              批量导入
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={openModal}
              disabled={!editable || loading || pools.length === 0}
              title={!editable ? '只读访客无法添加静态分配' : pools.length === 0 ? '没有可用的 DHCP 地址池' : undefined}
            >
              <Plus size={16} />
              添加静态分配
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在读取 DHCP 与 DNS 配置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="sec-strip" aria-label="DHCP 汇总">
            <span className="sec-stat">
              <span>活动租约</span>
              <strong>
                {activeCountKnown
                  ? <>{summaryActive !== null ? summaryActive : activeLeases.length}<small>{data.mode === 'live' ? ' 条' : ` / ${leases.length} 条`}</small></>
                  : '未知'}
              </strong>
              {summary ? (
                summary.available && (summary.expired !== null || summary.declined !== null) ? (
                  <em>已过期 {summary.expired ?? '未知'} · 已拒绝 {summary.declined ?? '未知'}</em>
                ) : !summary.available ? (
                  <em>租约数据不可用</em>
                ) : null
              ) : expiredLeases.length > 0 ? <em>{expiredLeases.length} 条已过期</em> : null}
            </span>
            <span className="sec-stat">
              <span>静态分配</span>
              <strong>{reservations.length}<small> 台</small></strong>
            </span>
            <span className="sec-stat">
              <span>地址池利用率</span>
              <strong>{utilizationKnown ? `${utilizationPercent.toFixed(1)}%` : '未知'}</strong>
              {utilizationKnown ? (
                <em>{utilizationValue} / {utilizationCapacity} 已租用</em>
              ) : utilizationHint ? (
                <em>{utilizationHint}</em>
              ) : null}
            </span>
            <span className="sec-stat">
              <span>DNS 上游解析</span>
              <strong>
                {upstreams.length === 0
                  ? '未配置'
                  : dnsProbed === 0
                    ? '未探测'
                    : <>{dnsHealthy}<small> / {dnsProbed} 探测通过</small></>}
              </strong>
              {upstreams.length > 0 && dnsUnknown > 0 && <em>{dnsUnknown} 个未探测</em>}
              {dnsProbed > 0 && dnsDown + dnsDegraded > 0 && <em>{dnsDown + dnsDegraded} 个解析失败/延迟偏高</em>}
            </span>
          </section>

          <div className="dhcp-layout">
            <section className="card table-card leases-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Clock3 size={16} />租约列表</div>
                  <div className="card-sub">
                    {summary
                      ? summary.available && summary.source === 'kea'
                        ? '来自当前活动租约；过期或拒绝的记录只计数、不列明细。'
                        : '未读取到租约数据。'
                      : data.mode === 'live'
                        ? '未接入 DHCP 租约数据源。'
                        : '当前与历史租约记录'}
                  </div>
                </div>
                <div className="lease-toolbar">
                  <SearchInput value={query} onChange={setQuery} placeholder="搜索主机、IP 或 MAC" className="lease-search" />
                  <Segmented
                    ariaLabel="租约状态筛选"
                    value={filter}
                    onChange={setFilter}
                    className="segmented-sm"
                    options={[
                      { value: 'all', label: '全部', count: activeCountKnown ? leases.length : undefined },
                      { value: 'active', label: '活动中', count: activeCountKnown ? activeLeases.length : undefined },
                      { value: 'expired', label: '已过期', count: expiredFilterCount },
                    ]}
                  />
                </div>
              </div>
              {leases.length === 0 ? (
                summary ? (
                  <EmptyState
                    icon={Server}
                    title={summary.available ? '当前没有活动租约' : '未读取到租约数据'}
                    description={
                      summary.available
                        ? `已读取租约数据（来源 ${summary.source}），当前没有活动租约${summary.expired !== null && summary.expired !== undefined && summary.expired > 0 ? `；另有 ${summary.expired} 条已过期或回收记录未列出` : ''}。`
                        : '未读取到租约数据，利用率显示为“未知”。'
                    }
                  />
                ) : (
                  <EmptyState
                    icon={Server}
                    title="尚无租约记录"
                    description={data.mode === 'live' ? '尚未接入 DHCP 租约数据源。' : '当前没有客户端获取过地址。'}
                  />
                )
              ) : filteredLeases.length === 0 ? (
                <EmptyState
                  icon={Search}
                  title={filter === 'expired' && summary ? '已过期租约仅计数' : '没有匹配的租约'}
                  description={
                    filter === 'expired' && summary
                      ? `已过期或回收 ${summary.expired ?? '未知'} 条，仅显示活动租约。`
                      : '可更换关键字或切换筛选。'
                  }
                  compact
                />
              ) : (
                <div className="table-wrap leases-scroll">
                  <table className="data-table leases-table">
                    <thead>
                      <tr>
                        <th>客户端</th>
                        <th>IP 地址</th>
                        <th>MAC 地址</th>
                        <th>类型</th>
                        <th>状态</th>
                        <th>租约到期</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredLeases.map((lease) => (
                        <tr key={lease.id} className={cx(lease.status === 'expired' && 'row-muted')}>
                          <td>{lease.hostname ? <strong className="cell-strong">{lease.hostname}</strong> : <span className="cell-muted">未提供主机名</span>}</td>
                          <td><span className="mono cell-strong">{lease.ip}</span></td>
                          <td><span className="mono cell-muted">{lease.mac}</span></td>
                          <td>{lease.isStatic ? <Badge tone="violet">静态保留</Badge> : <Badge tone="neutral">动态分配</Badge>}</td>
                          <td><Badge tone={lease.status === 'active' ? 'success' : 'neutral'} dot>{lease.status === 'active' ? '活动中' : '已过期'}</Badge></td>
                          <td><span className="cell-muted">{lease.expiresAt ? formatDateTime(lease.expiresAt) : '—'}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <div className="table-footnote">
                <span>
                  {query || filter !== 'all'
                    ? `筛选后显示 ${filteredLeases.length} / ${leases.length} 条租约`
                    : summary
                      ? summary.available
                        ? `共 ${leases.length} 条当前活动租约${summary.collectedAt !== null && summary.collectedAt !== undefined ? ` · 采集于 ${formatDateTime(summary.collectedAt, true)}` : ''}`
                        : '租约数据未知。'
                      : `共 ${leases.length} 条租约记录`}
                </span>
              </div>
            </section>

            <div className="dhcp-side">
              <section className="card pools-card">
                <div className="card-head">
                  <div>
                    <div className="card-title"><HardDrive size={16} />地址池</div>
                    <div className="card-sub">{pools.length} 个已配置子网</div>
                  </div>
                  {editable && (
                    <button type="button" className="card-link" onClick={openCreatePoolModal}><Plus size={14} /> 新建地址池</button>
                  )}
                </div>
                <div className="card-body pools-body">
                  {pools.length === 0 && <EmptyState compact icon={HardDrive} title="暂无 DHCP 地址池" description="点击右上角“新建地址池”以配置子网动态分配。" />}
                  {poolStats.map(({ pool, active, capacity, percent }) => (
                    <div key={pool.id} className="pool-item">
                      <div className="pool-head">
                        <div>
                          <strong>{pool.networkName}</strong>
                          <span className="mono">{pool.subnet}</span>
                        </div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <span className="pool-count"><strong>{active === null ? '未知' : active}</strong> / {capacity ?? '—'} 已租用</span>
                          {editable && (
                            <>
                              <button type="button" className="icon-btn" onClick={() => openEditPoolModal(pool)} title="编辑地址池" aria-label={`编辑地址池 ${pool.networkName}`}>
                                <Pencil size={14} />
                              </button>
                              <button type="button" className="icon-btn danger-hover" onClick={() => setDeletePoolTarget(pool)} title="删除地址池" aria-label={`删除地址池 ${pool.networkName}`}>
                                <Trash2 size={14} />
                              </button>
                            </>
                          )}
                        </div>
                      </div>
                      <div className="pool-bar"><span style={{ width: `${percent === null ? 0 : Math.max(percent > 0 ? 2 : 0, percent)}%` }} /></div>
                      <div className="pool-meta">
                        <span>地址段 <code>{pool.rangeStart || '—'} – {pool.rangeEnd || '—'}</code></span>
                        <span>网关 <code>{pool.gateway || '—'}</code></span>
                        <span>租期 <code>{formatLeaseTime(pool.leaseTimeSeconds)}</code></span>
                      </div>
                      {pool.dnsServers.length > 0 && (
                        <div className="pool-dns">
                          <span>DNS</span>
                          {pool.dnsServers.map((server) => <code key={server}>{server}</code>)}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </section>

              <section className="card reservations-card">
                <div className="card-head">
                  <div>
                    <div className="card-title"><LockKeyhole size={16} />静态地址分配</div>
                    <div className="card-sub">为关键设备保留固定地址</div>
                  </div>
                  {editable && pools.length > 0 && (
                    <button type="button" className="card-link" onClick={openModal}><Plus size={14} /> 添加</button>
                  )}
                </div>
                <div className="reservation-list">
                  {reservations.length === 0 && <EmptyState compact icon={LockKeyhole} title="暂无静态分配" description="可添加固定 IP 与 MAC 绑定。" />}
                  {reservations.map((reservation) => (
                    <div key={reservation.id} className="reservation-item">
                      <span className="reservation-icon"><LockKeyhole size={15} /></span>
                      <div className="reservation-copy">
                        <strong>{reservation.hostname}</strong>
                        <span className="mono">{reservation.ip}</span>
                        <em className="mono">{reservation.mac} · {reservation.networkName}</em>
                      </div>
                      <button
                        type="button"
                        className="icon-btn danger-hover"
                        onClick={() => setDeleteTarget(reservation)}
                        disabled={!editable}
                        title={editable ? '删除静态分配' : '只读访客无法删除'}
                        aria-label={`删除静态分配 ${reservation.hostname}`}
                      >
                        <Trash2 size={15} />
                      </button>
                    </div>
                  ))}
                </div>
              </section>
            </div>
          </div>

          <section className="card dns-card" style={{ marginBottom: 16 }}>
            <div className="card-head">
              <div>
                <div className="card-title"><Globe2 size={16} />静态 DNS 主机映射</div>
                <div className="card-sub">将自定义内网域名固定解析到指定 IP（system static-host-mapping）</div>
              </div>
              {editable && (
                <button type="button" className="card-link" onClick={() => openHostModal()}><Plus size={14} /> 添加主机映射</button>
              )}
            </div>
            <div className="card-body">
              {hostMappings.length === 0 ? (
                <EmptyState compact icon={Globe2} title="暂无静态 DNS 主机映射" description="可为 NAS、服务器等内网设备绑定易记域名（如 nas.lan）。" />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>主机名 / 域名</th>
                        <th>目标 IP</th>
                        <th>别名</th>
                        {editable && <th className="col-action">操作</th>}
                      </tr>
                    </thead>
                    <tbody>
                      {hostMappings.map((item) => (
                        <tr key={item.hostname}>
                          <td><strong className="mono">{item.hostname}</strong></td>
                          <td className="mono">{item.ip}</td>
                          <td>
                            {item.aliases && item.aliases.length > 0 ? (
                              <div className="inline-badges">
                                {item.aliases.map((alias) => <Badge key={alias} tone="neutral">{alias}</Badge>)}
                              </div>
                            ) : (
                              <span className="cell-muted">—</span>
                            )}
                          </td>
                          {editable && (
                            <td className="col-action">
                              <button type="button" className="icon-btn" onClick={() => openHostModal(item)} title="编辑映射">
                                <Pencil size={14} />
                              </button>
                              <button type="button" className="icon-btn danger-hover" onClick={() => setDeleteHostTarget(item)} title="删除映射">
                                <Trash2 size={14} />
                              </button>
                            </td>
                          )}
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </section>

          <section className="card dns-card">
            <div className="card-head">
              <div>
                <div className="card-title"><Globe2 size={16} />DNS 上游解析</div>
                <div className="card-sub">{dnsSub}</div>
              </div>
              <Badge tone={dnsBadge.tone} dot>
                {dnsBadge.label}
              </Badge>
            </div>
            <div className="card-body dns-grid">
              {upstreams.length === 0 && <EmptyState compact icon={Globe2} title="暂无 DNS 上游" description="运行配置中没有 DNS 上游。" />}
              {upstreams.map((upstream) => {
                const meta = dnsStatusMeta(upstream.status);
                const latencyKnown = upstream.latencyMs !== null && upstream.latencyMs !== undefined;
                const lastChecked = upstream.lastCheckedAt !== null && upstream.lastCheckedAt !== undefined;
                return (
                  <div key={upstream.address} className="dns-upstream">
                    <div className="dns-upstream-top">
                      <Badge tone={upstream.protocol === 'UDP' ? 'neutral' : 'violet'}>{upstream.protocol}</Badge>
                      <Badge tone={meta.tone} dot>{meta.label}</Badge>
                    </div>
                    <strong className="mono dns-address">{upstream.address}</strong>
                    <div className="dns-stats">
                      <div>
                        <span>响应延迟</span>
                        <strong>{latencyKnown ? `${upstream.latencyMs} ms` : upstream.status === 'unknown' ? '未探测' : '未知'}</strong>
                      </div>
                      <div>
                        <span>24h 查询量</span>
                        <strong>{upstream.queries24h === null || upstream.queries24h === undefined ? '未知' : formatNumber(upstream.queries24h)}</strong>
                      </div>
                    </div>
                    {latencyKnown && (
                      <div className="dns-latency-track" aria-hidden="true">
                        <span className={cx(upstream.latencyMs! > 120 && 'is-high')} style={{ width: `${Math.min(100, Math.max(4, (upstream.latencyMs! / 220) * 100))}%` }} />
                      </div>
                    )}
                    {(upstream.detail || lastChecked || upstream.status === 'unknown') && (
                      <div className="dns-probe-meta">
                        {upstream.detail && <span>{upstream.detail}</span>}
                        {!upstream.detail && upstream.status === 'unknown' && (
                          <span>{upstream.probe === 'none' ? 'DoH/DoT 或非纯 IP 上游不探测。' : '探测未执行。'}</span>
                        )}
                        {lastChecked && <em>探测于 {formatDateTime(upstream.lastCheckedAt, true)}</em>}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title="添加静态地址分配"
        subtitle="为指定 MAC 保留固定 IP。"
        icon={<LockKeyhole size={20} />}
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setModalOpen(false)} disabled={saving}>取消</button>
            <button type="submit" form="reservation-add-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : <Plus size={15} />}
              暂存更改
            </button>
          </>
        }
      >
        <form id="reservation-add-form" className="form-stack" onSubmit={handleAdd}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">主机名 <em>*</em></span>
              <input className="input" value={hostname} onChange={(event) => setHostname(event.target.value)} placeholder="例如：finance-nas" maxLength={32} data-autofocus disabled={saving} spellCheck={false} />
              <span className="field-hint">字母、数字与连字符，首尾不能为连字符。</span>
            </label>
            <label className="field">
              <span className="field-label">所属地址池 <em>*</em></span>
              <select className="select" value={poolId} onChange={(event) => setPoolId(event.target.value)} disabled={saving}>
                {pools.map((pool) => <option key={pool.id} value={pool.id}>{pool.networkName} · {pool.subnet}</option>)}
              </select>
            </label>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">保留 IP 地址 <em>*</em></span>
              <input className="input mono" value={ip} onChange={(event) => setIp(event.target.value)} placeholder={selectedPool ? selectedPool.rangeStart : '10.10.10.50'} spellCheck={false} disabled={saving} />
              <span className="field-hint">{selectedPool ? `位于 ${selectedPool.subnet} 内，不能是网关 ${selectedPool.gateway} 或已租用地址。` : '请选择地址池。'}</span>
            </label>
            <label className="field">
              <span className="field-label">MAC 地址 <em>*</em></span>
              <input className="input mono" value={mac} onChange={(event) => setMac(event.target.value)} placeholder="A8:60:B6:1C:4E:21" spellCheck={false} disabled={saving} />
              <span className="field-hint">支持冒号、连字符或纯十六进制格式。</span>
            </label>
          </div>
          {formError && <Notice tone="danger">{formError}</Notice>}
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除静态地址分配？"
        description={
          deleteTarget ? (
            <>将暂存删除 <strong>{deleteTarget.hostname}</strong> 的固定地址绑定（<span className="mono">{deleteTarget.ip} · {deleteTarget.mac}</span>）。应用前不生效，设备续租时可能获得动态地址。</>
          ) : undefined
        }
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      />
      {importOpen && <DhcpImportDialog pools={pools} initialPoolId={pools[0]?.id} onClose={() => setImportOpen(false)} onStaged={() => { void refetch(); }} />}

      <Modal
        open={poolModalOpen}
        onClose={() => { if (!poolSaving) setPoolModalOpen(false); }}
        title={poolEditing ? '编辑 DHCP 地址池' : '新建 DHCP 地址池'}
        subtitle="配置子网动态分配范围、默认网关、DNS 服务器与租期（自动分配唯一 subnet-id）。"
        icon={<HardDrive size={20} />}
        size="lg"
        closeDisabled={poolSaving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setPoolModalOpen(false)} disabled={poolSaving}>取消</button>
            <button type="submit" form="dhcp-pool-form" className="btn btn-primary" disabled={poolSaving}>
              {poolSaving ? <Spinner size={15} /> : <Plus size={15} />}
              暂存更改
            </button>
          </>
        }
      >
        <form id="dhcp-pool-form" className="form-stack" onSubmit={handleSavePool}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">共享网络名称 <em>*</em></span>
              <input className="input mono" value={poolForm.networkName} onChange={(e) => setPoolForm((p) => ({ ...p, networkName: e.target.value }))} placeholder="LAN" disabled={poolSaving || poolEditing} spellCheck={false} />
            </label>
            <label className="field">
              <span className="field-label">子网 CIDR <em>*</em></span>
              <input className="input mono" value={poolForm.subnet} onChange={(e) => setPoolForm((p) => ({ ...p, subnet: e.target.value }))} placeholder="192.168.10.0/24" disabled={poolSaving || poolEditing} spellCheck={false} />
            </label>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">起始 IP <em>*</em></span>
              <input className="input mono" value={poolForm.rangeStart} onChange={(e) => setPoolForm((p) => ({ ...p, rangeStart: e.target.value }))} placeholder="192.168.10.100" disabled={poolSaving} spellCheck={false} />
            </label>
            <label className="field">
              <span className="field-label">结束 IP <em>*</em></span>
              <input className="input mono" value={poolForm.rangeEnd} onChange={(e) => setPoolForm((p) => ({ ...p, rangeEnd: e.target.value }))} placeholder="192.168.10.200" disabled={poolSaving} spellCheck={false} />
            </label>
          </div>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">默认网关 <em>*</em></span>
              <input className="input mono" value={poolForm.gateway} onChange={(e) => setPoolForm((p) => ({ ...p, gateway: e.target.value }))} placeholder="192.168.10.1" disabled={poolSaving} spellCheck={false} />
            </label>
            <label className="field">
              <span className="field-label">租期（秒）</span>
              <input className="input mono" type="number" min={60} max={2592000} value={poolForm.leaseTimeSeconds} onChange={(e) => setPoolForm((p) => ({ ...p, leaseTimeSeconds: e.target.value }))} placeholder="86400" disabled={poolSaving} />
            </label>
          </div>
          <label className="field">
            <span className="field-label">下发 DNS 服务器（逗号分隔）</span>
            <input className="input mono" value={poolForm.dnsText} onChange={(e) => setPoolForm((p) => ({ ...p, dnsText: e.target.value }))} placeholder="192.168.10.1, 223.5.5.5" disabled={poolSaving} spellCheck={false} />
          </label>
          {poolError && <Notice tone="danger">{poolError}</Notice>}
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deletePoolTarget)}
        title="暂存删除 DHCP 地址池？"
        description={deletePoolTarget ? <>将删除共享网络 <strong>{deletePoolTarget.networkName}</strong> 下的子网 <span className="mono">{deletePoolTarget.subnet}</span>。</> : undefined}
        confirmLabel="暂存删除"
        busy={deletingPool}
        onClose={() => { if (!deletingPool) setDeletePoolTarget(null); }}
        onConfirm={() => void handleDeletePool()}
      />

      <Modal
        open={hostModalOpen}
        onClose={() => { if (!hostSaving) setHostModalOpen(false); }}
        title="静态 DNS 主机映射"
        subtitle="将内网域名固定解析到指定 IPv4/IPv6 地址。"
        icon={<Globe2 size={20} />}
        closeDisabled={hostSaving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setHostModalOpen(false)} disabled={hostSaving}>取消</button>
            <button type="submit" form="dns-host-form" className="btn btn-primary" disabled={hostSaving}>
              {hostSaving ? <Spinner size={15} /> : <Plus size={15} />}
              暂存更改
            </button>
          </>
        }
      >
        <form id="dns-host-form" className="form-stack" onSubmit={handleSaveHost}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">主机名 / 域名 <em>*</em></span>
              <input className="input mono" value={hostForm.hostname} onChange={(e) => setHostForm((p) => ({ ...p, hostname: e.target.value }))} placeholder="nas.lan" disabled={hostSaving} spellCheck={false} />
            </label>
            <label className="field">
              <span className="field-label">目标 IP 地址 <em>*</em></span>
              <input className="input mono" value={hostForm.ip} onChange={(e) => setHostForm((p) => ({ ...p, ip: e.target.value }))} placeholder="192.168.10.20" disabled={hostSaving} spellCheck={false} />
            </label>
          </div>
          <label className="field">
            <span className="field-label">别名（可选，逗号分隔）</span>
            <input className="input mono" value={hostForm.aliasesText} onChange={(e) => setHostForm((p) => ({ ...p, aliasesText: e.target.value }))} placeholder="files.lan, storage.lan" disabled={hostSaving} spellCheck={false} />
          </label>
          {hostError && <Notice tone="danger">{hostError}</Notice>}
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteHostTarget)}
        title="暂存删除静态 DNS 映射？"
        description={deleteHostTarget ? <>将移除 <strong className="mono">{deleteHostTarget.hostname}</strong> → <span className="mono">{deleteHostTarget.ip}</span>。</> : undefined}
        confirmLabel="暂存删除"
        busy={deletingHost}
        onClose={() => { if (!deletingHost) setDeleteHostTarget(null); }}
        onConfirm={() => void handleDeleteHost()}
      />
    </div>
  );
}
