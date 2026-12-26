import { useMemo, useState, type FormEvent } from 'react';
import {
  Clock3,
  Globe2,
  HardDrive,
  LockKeyhole,
  Network,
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
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatCount, formatDateTime, formatNumber } from '../lib/format';
import type { DhcpData, DhcpReservation, DnsUpstream } from '../../shared/types';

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
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [hostname, setHostname] = useState('');
  const [poolId, setPoolId] = useState('');
  const [ip, setIp] = useState('');
  const [mac, setMac] = useState('');
  const [deleteTarget, setDeleteTarget] = useState<DhcpReservation | null>(null);
  const [deleting, setDeleting] = useState(false);

  const pools = data?.pools ?? [];
  const leases = data?.leases ?? [];
  const reservations = data?.reservations ?? [];
  const upstreams = data?.dnsUpstreams ?? [];

  const activeLeases = leases.filter((lease) => lease.status === 'active');
  const expiredLeases = leases.filter((lease) => lease.status === 'expired');
  const healthyDns = upstreams.filter((upstream) => upstream.status === 'healthy').length;

  const poolStats = useMemo(() => {
    return pools.map((pool) => {
      const start = ipv4ToNumber(pool.rangeStart);
      const end = ipv4ToNumber(pool.rangeEnd);
      const capacity = start !== null && end !== null && end >= start ? end - start + 1 : 0;
      const active = activeLeases.filter((lease) => lease.poolId === pool.id).length;
      return { pool, capacity, active, percent: capacity > 0 ? Math.min(100, (active / capacity) * 100) : 0 };
    });
  }, [pools, activeLeases]);

  const totalCapacity = poolStats.reduce((sum, item) => sum + item.capacity, 0);
  const totalPoolActive = poolStats.reduce((sum, item) => sum + item.active, 0);
  const utilization = totalCapacity > 0 ? (totalPoolActive / totalCapacity) * 100 : 0;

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
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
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
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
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
        eyebrow={<><Server size={13} /> NETWORK · DHCP & DNS</>}
        title="DHCP 服务"
        description="查看动态租约、静态地址分配、地址池容量与上游 DNS 健康状态，为关键设备保留固定地址，避免服务发现漂移。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              刷新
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

      {data?.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
      {loading && !data && <LoadingState label="正在读取 DHCP 与 DNS 配置…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          <section className="metric-strip" aria-label="DHCP 汇总">
            <div className="metric-tile">
              <span className="metric-icon tone-green"><Network size={17} /></span>
              <div>
                <span>活动租约</span>
                <strong>{activeLeases.length}<small>/ {leases.length} 条</small></strong>
                <em>{expiredLeases.length} 条已过期或终端离线</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-violet"><LockKeyhole size={17} /></span>
              <div>
                <span>静态地址分配</span>
                <strong>{reservations.length}<small>台</small></strong>
                <em>{pools.length} 个地址池提供 DHCP 服务</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><HardDrive size={17} /></span>
              <div>
                <span>地址池利用率</span>
                <strong>{totalCapacity > 0 ? `${utilization.toFixed(1)}%` : '—'}</strong>
                <em>{totalCapacity > 0 ? `${totalPoolActive} 个活动租约 / 动态池容量 ${totalCapacity}` : '地址池容量未采集'}</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-amber"><Globe2 size={17} /></span>
              <div>
                <span>DNS 上游</span>
                <strong>{upstreams.length > 0 ? <>{healthyDns}<small>/ {upstreams.length} 健康</small></> : '—'}</strong>
                <em>{upstreams.length === 0 ? '未发现上游配置' : healthyDns === upstreams.length ? '全部上游响应正常' : '存在延迟偏高或未探测的上游'}</em>
              </div>
            </div>
          </section>

          <div className="dhcp-layout">
            <section className="card table-card leases-card">
              <div className="card-head">
                <div>
                  <div className="card-title"><Clock3 size={16} />租约列表</div>
                  <div className="card-sub">{data.mode === 'live' ? '运行配置不包含实时租约，需接入租约数据源' : '来自 DHCP 服务的当前与历史租约记录'}</div>
                </div>
                <div className="lease-toolbar">
                  <SearchInput value={query} onChange={setQuery} placeholder="搜索主机、IP 或 MAC" className="lease-search" />
                  <Segmented
                    ariaLabel="租约状态筛选"
                    value={filter}
                    onChange={setFilter}
                    className="segmented-sm"
                    options={[
                      { value: 'all', label: '全部', count: leases.length },
                      { value: 'active', label: '活动中', count: activeLeases.length },
                      { value: 'expired', label: '已过期', count: expiredLeases.length },
                    ]}
                  />
                </div>
              </div>
              {leases.length === 0 ? (
                <EmptyState
                  icon={Server}
                  title="尚无租约记录"
                  description={data.mode === 'live' ? '实时模式从运行配置读取地址池与静态分配，但尚未接入 DHCP 活动租约数据源。' : '当前没有 DHCP 客户端获取过地址。'}
                />
              ) : filteredLeases.length === 0 ? (
                <EmptyState icon={Search} title="没有匹配的租约" description="尝试更换关键字或切换状态筛选条件。" compact />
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
                          <td><strong className="cell-strong">{lease.hostname}</strong></td>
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
                <span>{query || filter !== 'all' ? `筛选后显示 ${filteredLeases.length} / ${leases.length} 条租约` : `共 ${leases.length} 条租约记录`}</span>
              </div>
            </section>

            <div className="dhcp-side">
              <section className="card pools-card">
                <div className="card-head">
                  <div>
                    <div className="card-title"><HardDrive size={16} />地址池</div>
                    <div className="card-sub">{pools.length} 个已配置的 DHCP 子网</div>
                  </div>
                </div>
                <div className="card-body pools-body">
                  {pools.length === 0 && <EmptyState compact icon={HardDrive} title="未发现 DHCP 地址池" description="运行配置中没有 shared-network-name / subnet 节点。" />}
                  {poolStats.map(({ pool, active, capacity, percent }) => (
                    <div key={pool.id} className="pool-item">
                      <div className="pool-head">
                        <div>
                          <strong>{pool.networkName}</strong>
                          <span className="mono">{pool.subnet}</span>
                        </div>
                        <span className="pool-count"><strong>{active}</strong> / {capacity || '—'} 已租用</span>
                      </div>
                      <div className="pool-bar"><span style={{ width: `${Math.max(percent > 0 ? 2 : 0, percent)}%` }} /></div>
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
                    <div className="card-sub">让服务器、打印机与网关始终获得同一地址</div>
                  </div>
                  {editable && pools.length > 0 && (
                    <button type="button" className="card-link" onClick={openModal}><Plus size={14} /> 添加</button>
                  )}
                </div>
                <div className="reservation-list">
                  {reservations.length === 0 && <EmptyState compact icon={LockKeyhole} title="暂无静态分配" description="为关键设备添加固定 IP 与 MAC 的绑定关系。" />}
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

          <section className="card dns-card">
            <div className="card-head">
              <div>
                <div className="card-title"><Globe2 size={16} />DNS 上游解析</div>
                <div className="card-sub">路由器向这些上游转发 DNS 查询；健康度与延迟为最近一次探测结果</div>
              </div>
              <Badge tone={healthyDns === upstreams.length && upstreams.length > 0 ? 'success' : 'info'} dot>
                {upstreams.length === 0 ? '未配置' : healthyDns === upstreams.length ? '全部健康' : `${healthyDns} 个健康`}
              </Badge>
            </div>
            <div className="card-body dns-grid">
              {upstreams.length === 0 && <EmptyState compact icon={Globe2} title="未发现 DNS 上游" description="运行配置中没有 service dns forwarding name-server 节点。" />}
              {upstreams.map((upstream) => {
                const meta = dnsStatusMeta(upstream.status);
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
                        <strong>{upstream.latencyMs === null ? '未探测' : `${upstream.latencyMs} ms`}</strong>
                      </div>
                      <div>
                        <span>24h 查询量</span>
                        <strong>{upstream.queries24h === null ? '未采集' : formatNumber(upstream.queries24h)}</strong>
                      </div>
                    </div>
                    {upstream.latencyMs !== null && (
                      <div className="dns-latency-track" aria-hidden="true">
                        <span className={cx(upstream.latencyMs > 120 && 'is-high')} style={{ width: `${Math.min(100, Math.max(4, (upstream.latencyMs / 220) * 100))}%` }} />
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </section>

          <p className="page-footnote">
            <Clock3 size={13} />
            当前快照：{formatCount(activeLeases.length)} 个活动租约，{formatCount(reservations.length)} 条静态分配。动态租约状态会随终端上下线变化。
          </p>
        </>
      )}

      <Modal
        open={modalOpen}
        onClose={() => { if (!saving) setModalOpen(false); }}
        title="添加静态地址分配"
        subtitle="通过 DHCP 静态映射，让指定 MAC 的设备始终获得固定 IP。"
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
              <span className="field-hint">字母、数字与连字符，不能以连字符开头或结尾</span>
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
              <span className="field-hint">{selectedPool ? `须位于 ${selectedPool.subnet} 内，且不能是网关 ${selectedPool.gateway} 或已被活动租约占用` : '请选择地址池'}</span>
            </label>
            <label className="field">
              <span className="field-label">MAC 地址 <em>*</em></span>
              <input className="input mono" value={mac} onChange={(event) => setMac(event.target.value)} placeholder="A8:60:B6:1C:4E:21" spellCheck={false} disabled={saving} />
              <span className="field-hint">支持冒号、连字符或纯十六进制格式，将自动标准化</span>
            </label>
          </div>
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="info" compact>
            静态分配写入 <code>service dhcp-server … static-mapping</code>；应用并确认后，客户端重新获取租约时生效。
          </Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除静态地址分配？"
        description={
          deleteTarget ? (
            <>将移除 <strong>{deleteTarget.hostname}</strong> 的固定地址绑定（<span className="mono">{deleteTarget.ip} · {deleteTarget.mac}</span>）。设备下次续租时可能获得动态地址，更改在应用前不会生效。</>
          ) : undefined
        }
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      />
    </div>
  );
}
