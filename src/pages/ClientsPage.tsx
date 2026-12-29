import { useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Cable,
  Clock3,
  FileText,
  Network,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Users,
  Wifi,
} from 'lucide-react';
import {
  Badge,
  Drawer,
  EmptyState,
  ErrorState,
  LoadingState,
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
import {
  FLOW_ACTION_META,
  RISK_META,
  categoryColor,
  cx,
  deviceTypeLabel,
  formatBytes,
  formatDateTime,
  formatDuration,
  timeAgo,
} from '../lib/format';
import { categoryIcon, deviceIcon } from '../lib/visual';
import type { ClientData, ClientRecord, FlowPage } from '../../shared/types';
import '../styles/secondary.css';

function sourceLabel(source: string): string {
  if (source === 'lease') return 'DHCP 租约';
  if (source === 'neighbor') return 'ARP / 邻居表';
  return source;
}

function sourceIcon(source: string) {
  return source === 'lease' ? FileText : Network;
}

function lastSeenSourceLabel(source: string | null | undefined): string {
  if (source === 'neighbor') return '邻居表 ARP/NDP 观测';
  if (source === 'lease-cltt') return '租约分配时间 cltt';
  if (source === 'collected') return '本次采集时间';
  return '来源未提供';
}

function hostnameLabel(client: ClientRecord): string {
  return client.hostname && client.hostname.trim() ? client.hostname : '未提供主机名';
}

function vendorLabel(client: ClientRecord): string {
  return client.vendor && client.vendor.trim() ? client.vendor : '厂商未识别';
}

function sourcesOf(client: ClientRecord): string[] {
  return Array.isArray(client.sources) ? client.sources.filter((source): source is string => typeof source === 'string') : [];
}

function ClientCard({
  client,
  quarantined,
  live,
  onOpen,
}: {
  client: ClientRecord;
  quarantined: boolean;
  live: boolean;
  onOpen: () => void;
}) {
  const Icon = deviceIcon(client.deviceType);
  const total = client.uploadBytes + client.downloadBytes;
  const upPercent = total > 0 ? (client.uploadBytes / total) * 100 : 0;
  const sources = sourcesOf(client);
  const ips = Array.isArray(client.ips) ? client.ips : [];
  return (
    <article
      className={cx('card client-card', !client.online && 'is-offline', quarantined && 'is-quarantined', live && 'is-live')}
      role="button"
      tabIndex={0}
      aria-label={`查看终端 ${client.name}`}
      onClick={onOpen}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          onOpen();
        }
      }}
    >
      <div className="client-card-head">
        <span className={`client-avatar device-${client.deviceType}`}><Icon size={20} /></span>
        <div className="client-title">
          <h3>{client.name}</h3>
          {live ? (
            <p>{hostnameLabel(client)}{sources.length > 0 ? ` · ${sources.map(sourceLabel).join(' + ')}` : ''}</p>
          ) : (
            <p>{vendorLabel(client)} · {deviceTypeLabel(client.deviceType)}</p>
          )}
        </div>
        {quarantined ? (
          <Badge tone="danger" dot>已隔离</Badge>
        ) : (
          <Badge tone={client.online ? 'success' : 'neutral'} dot>{client.online ? (live ? '活动（已观测）' : '在线') : '离线'}</Badge>
        )}
      </div>

      <div className="client-ident">
        <div>
          <span>IP 地址</span>
          <strong className="mono">{client.ip || '未观测'}</strong>
        </div>
        <div>
          <span>MAC 地址</span>
          <strong className="mono">{client.mac || '未观测'}</strong>
        </div>
      </div>

      {live ? (
        <div className="client-observed">
          <div className="client-source-tags">
            {sources.length === 0 && <span className="client-source-tag">来源未提供</span>}
            {sources.map((source) => {
              const SrcIcon = sourceIcon(source);
              return (
                <span key={source} className={cx('client-source-tag', `source-${source}`)}>
                  <SrcIcon size={12} aria-hidden="true" /> {sourceLabel(source)}
                </span>
              );
            })}
            {client.interface && <span className="client-source-tag">接口 {client.interface}</span>}
          </div>
          <span className="client-observed-meta">
            最近观测 {timeAgo(client.lastSeen)} · {lastSeenSourceLabel(client.lastSeenSource)}
          </span>
          {ips.length > 1 && <span className="client-observed-meta mono">全部地址 {ips.join(' · ')}</span>}
        </div>
      ) : (
        <>
          <div className="client-access-line">
            <span className="client-access">
              {client.connection === 'wireless' ? <Wifi size={14} /> : <Cable size={14} />}
              {client.connection === 'wireless' ? (client.accessPoint ?? '无线接入') : '有线接入'}
            </span>
            {client.connection === 'wireless' && client.signalDbm !== null && (
              <span className={cx('client-signal', client.signalDbm < -68 && 'is-weak')}>{client.signalDbm} dBm</span>
            )}
            {client.os && <span className="client-os">{client.os}</span>}
          </div>

          <div className="client-usage">
            <div className="client-usage-top">
              <span><ArrowDown size={12} /> {formatBytes(client.downloadBytes)}</span>
              <span><ArrowUp size={12} /> {formatBytes(client.uploadBytes)}</span>
            </div>
            <div className="client-usage-bar" aria-hidden="true">
              <span className="usage-down" style={{ width: `${100 - upPercent}%` }} />
              <span className="usage-up" style={{ width: `${upPercent}%` }} />
            </div>
          </div>
        </>
      )}
    </article>
  );
}

export function ClientsPage() {
  useDocumentTitle('终端设备');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const navigate = useNavigate();
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedId = searchParams.get('client');
  const { data, error, loading, refreshing, refetch } = useApi<ClientData<ClientRecord>>('/clients', { refreshMs: 15000 });
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'online' | 'offline' | 'quarantined'>('all');
  const [actionBusy, setActionBusy] = useState(false);

  const clients = data?.clients ?? [];
  const quarantinedIds = data?.quarantinedIds ?? [];
  const selected = clients.find((client) => client.id === selectedId) ?? null;
  const editable = canWrite(user?.role);
  // Real live inventory from the Go backend always carries leaseDataAvailable/neighborDataAvailable.
  // Demo and legacy servers omit them and keep the original simulated rendering.
  const liveInventory = data?.mode === 'live';
  const liveInventoryFlagsKnown = typeof data?.leaseDataAvailable === 'boolean' || typeof data?.neighborDataAvailable === 'boolean';
  // Live write support for client.block does not exist (LIVE_UNSUPPORTED); only offer isolation when it can work.
  const isolationUnsupported = liveInventory && typeof data?.leaseDataAvailable === 'boolean';
  const recentFlows = useApi<FlowPage>(
    selectedId ? `/audit/flows?clientId=${encodeURIComponent(selectedId)}&range=24h&pageSize=5` : null,
  );

  const online = clients.filter((client) => client.online).length;
  const wireless = clients.filter((client) => client.connection === 'wireless' && client.online).length;
  const offline = clients.length - online;
  const leaseCount = clients.filter((client) => sourcesOf(client).includes('lease')).length;
  const neighborCount = clients.filter((client) => sourcesOf(client).includes('neighbor')).length;

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    return clients.filter((client) => {
      const isQuarantined = quarantinedIds.includes(client.id);
      if (filter === 'online' && !client.online) return false;
      if (filter === 'offline' && client.online) return false;
      if (filter === 'quarantined' && !isQuarantined) return false;
      if (!term) return true;
      return [
        client.name,
        client.hostname ?? '',
        client.ip,
        client.mac,
        client.vendor ?? '',
        client.os ?? '',
        client.accessPoint ?? '',
        client.interface ?? '',
        ...(Array.isArray(client.ips) ? client.ips : []),
      ].some((value) => value.toLowerCase().includes(term));
    });
  }, [clients, query, filter, quarantinedIds]);

  const openClient = (id: string) => setSearchParams({ client: id }, { replace: true });
  const closeClient = () => setSearchParams({}, { replace: true });

  const handleIsolation = async () => {
    if (!selected || !editable || isolationUnsupported) return;
    const quarantined = quarantinedIds.includes(selected.id);
    setActionBusy(true);
    try {
      const change = await changes.stage({
        type: quarantined ? 'client.unblock' : 'client.block',
        payload: { clientId: selected.id },
      });
      toast.info(`“${change.title}”已暂存。应用并确认后，${quarantined ? '终端将恢复网络访问' : '转发链会丢弃该终端的全部流量'}。`, '已加入变更队列');
      closeClient();
    } catch (err) {
      toast.error(errorMessage(err), quarantined ? '无法解除隔离' : '无法隔离终端');
    } finally {
      setActionBusy(false);
    }
  };

  const selectedQuarantined = selected ? quarantinedIds.includes(selected.id) : false;
  const emptyInventoryDescription = liveInventory
    ? (data?.leaseDataAvailable === false && data?.neighborDataAvailable === false)
      ? '未读取到 Kea 租约与 ARP/邻居表数据：需要可读的 Kea 租约文件（/run/kea/kea-leases4.csv、kea-leases6.csv）与内核邻居表（ip neigh）。本页不会展示演示用虚构终端。'
      : (data?.leaseDataAvailable === true || data?.neighborDataAvailable === true)
        ? '已读取的数据源中当前没有活动租约或邻居表项。需要 Kea 租约文件或 ARP/邻居表数据才能发现终端。'
        : '尚未接入 DHCP 租约或 ARP 终端数据源；需要 Kea 租约文件与内核邻居表数据。'
    : '当前网络中没有发现终端。';

  return (
    <div className="page clients-page">
      <PageHeader
        title="终端设备"
        description="查看接入终端与流量画像，隔离可疑设备。"
        actions={
          <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
            <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
            {refreshing ? '同步中' : '刷新列表'}
          </button>
        }
      />

      {data?.notices?.map((notice) => <Notice key={notice} tone="info">{notice}</Notice>)}
      {loading && !data && <LoadingState label="正在发现网络中的终端…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {liveInventory && liveInventoryFlagsKnown && (
            <Notice tone="info" compact>
              实时终端来源：Kea DHCP 租约{data.leaseDataAvailable === true ? '已读取' : data.leaseDataAvailable === false ? '不可用' : '状态未知'}
              {' · '}ARP/邻居表{data.neighborDataAvailable === true ? '已读取' : data.neighborDataAvailable === false ? '不可用' : '状态未知'}
              {data.collectedAt !== null && data.collectedAt !== undefined ? ` · 采集于 ${formatDateTime(data.collectedAt, true)}` : ''}。
              「活动」仅表示存在活动租约或邻居表项，并非可达性探测；不展示离线历史与虚构流量。
            </Notice>
          )}

          {liveInventory ? (
            <section className="sec-strip" aria-label="终端汇总">
              <span className="sec-stat metric-tile">
                <span>活动终端</span>
                <strong>{online}<small> / {clients.length} 台</small></strong>
                <em>存在租约或邻居项（非可达性探测）</em>
              </span>
              <span className="sec-stat metric-tile">
                <span>来自 DHCP 租约</span>
                <strong>{leaseCount}<small> 台</small></strong>
                {data.leaseDataAvailable === false && <em>Kea 租约数据不可用</em>}
              </span>
              <span className="sec-stat metric-tile">
                <span>来自 ARP / 邻居表</span>
                <strong>{neighborCount}<small> 台</small></strong>
                {data.neighborDataAvailable === false && <em>邻居表未读取</em>}
              </span>
              <span className="sec-stat metric-tile">
                <span>隔离中的终端</span>
                <strong>{quarantinedIds.length}<small> 台</small></strong>
              </span>
            </section>
          ) : (
            <section className="sec-strip" aria-label="终端汇总">
              <span className="sec-stat metric-tile">
                <span>在线终端</span>
                <strong>{online}<small> / {clients.length} 台</small></strong>
                <em>{offline} 台离线</em>
              </span>
              <span className="sec-stat metric-tile">
                <span>无线接入</span>
                <strong>{wireless}<small> 台</small></strong>
              </span>
              <span className="sec-stat metric-tile">
                <span>有线接入</span>
                <strong>{clients.filter((client) => client.connection === 'wired' && client.online).length}<small> 台</small></strong>
              </span>
              <span className="sec-stat metric-tile">
                <span>隔离中的终端</span>
                <strong>{quarantinedIds.length}<small> 台</small></strong>
              </span>
            </section>
          )}

          {clients.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={Users}
                title="暂无终端识别数据"
                description={emptyInventoryDescription}
              />
            </div>
          ) : (
            <>
              <div className="list-toolbar">
                <SearchInput value={query} onChange={setQuery} placeholder="搜索终端名称、IP、MAC、主机名或接口…" className="client-search" />
                <Segmented
                  ariaLabel="终端筛选"
                  value={filter}
                  onChange={setFilter}
                  options={[
                    { value: 'all', label: '全部', count: clients.length },
                    { value: 'online', label: liveInventory ? '活动' : '在线', count: online },
                    { value: 'offline', label: '离线', count: offline },
                    { value: 'quarantined', label: '已隔离', count: quarantinedIds.length },
                  ]}
                />
                <span className="toolbar-result">{filtered.length} 台设备</span>
              </div>

              {filtered.length === 0 ? (
                <div className="card">
                  <EmptyState
                    icon={Search}
                    title="没有匹配的终端"
                    description="尝试其他关键字，或清除筛选条件。"
                    action={<button type="button" className="btn btn-secondary" onClick={() => { setQuery(''); setFilter('all'); }}>清除筛选</button>}
                  />
                </div>
              ) : (
                <section className="client-grid" aria-label="终端列表">
                  {filtered.map((client) => (
                    <ClientCard
                      key={client.id}
                      client={client}
                      quarantined={quarantinedIds.includes(client.id)}
                      live={liveInventory}
                      onOpen={() => openClient(client.id)}
                    />
                  ))}
                </section>
              )}
            </>
          )}
        </>
      )}

      <Drawer
        open={Boolean(selected)}
        onClose={closeClient}
        title={selected?.name ?? '终端详情'}
        subtitle={
          selected
            ? liveInventory
              ? `${hostnameLabel(selected)}${sourcesOf(selected).length > 0 ? ` · ${sourcesOf(selected).map(sourceLabel).join(' + ')}` : ''}`
              : `${vendorLabel(selected)} · ${deviceTypeLabel(selected.deviceType)}${selected.os ? ` · ${selected.os}` : ''}`
            : undefined
        }
        icon={selected ? (() => { const Icon = deviceIcon(selected.deviceType); return <Icon size={20} />; })() : <Users size={20} />}
        width={492}
        footer={
          selected ? (
            isolationUnsupported ? (
              <>
                <span className="drawer-footnote">实时模式暂不支持从本页暂存终端隔离/解除（只读观测）</span>
                <button type="button" className="btn btn-secondary" onClick={closeClient}>关闭</button>
              </>
            ) : editable ? (
              <>
                <button type="button" className="btn btn-secondary" onClick={closeClient} disabled={actionBusy}>关闭</button>
                <button
                  type="button"
                  className={cx('btn', selectedQuarantined ? 'btn-primary' : 'btn-danger')}
                  onClick={handleIsolation}
                  disabled={actionBusy}
                >
                  {actionBusy ? <Spinner size={15} /> : selectedQuarantined ? <ShieldCheck size={15} /> : <ShieldOff size={15} />}
                  {selectedQuarantined ? '解除隔离' : '隔离终端'}
                </button>
              </>
            ) : (
              <>
                <span className="drawer-footnote">只读访客无法隔离或解封终端</span>
                <button type="button" className="btn btn-secondary" onClick={closeClient}>关闭</button>
              </>
            )
          ) : undefined
        }
      >
        {selected && (() => {
          const selectedSources = sourcesOf(selected);
          const selectedIps = Array.isArray(selected.ips) ? selected.ips : [];
          return (
            <div className={cx('client-drawer', liveInventory && 'client-drawer-live')}>
              {selectedQuarantined && (
                <Notice tone="danger" title="该终端已被隔离" compact>
                  转发链中存在针对 <span className="mono">{selected.ip}</span> 的 drop 规则；该终端发往其他网段的流量会被丢弃（同网段二层流量不受影响）。
                </Notice>
              )}
              <div className="client-detail-badges">
                <Badge tone={selected.online ? 'success' : 'neutral'} dot>
                  {liveInventory ? (selected.online ? '活动（存在租约或邻居表项）' : '离线（无观测）') : (selected.online ? '当前在线' : '当前离线')}
                </Badge>
                {liveInventory ? (
                  selectedSources.map((source) => (
                    <Badge key={source} tone={source === 'lease' ? 'info' : 'violet'}>{sourceLabel(source)}</Badge>
                  ))
                ) : (
                  <>
                    <Badge tone={selected.connection === 'wireless' ? 'info' : 'violet'}>
                      {selected.connection === 'wireless' ? <Wifi size={12} /> : <Cable size={12} />}
                      {selected.connection === 'wireless' ? (selected.accessPoint ?? '无线接入') : '有线接入'}
                    </Badge>
                    {selected.signalDbm !== null && <Badge tone={selected.signalDbm < -68 ? 'warning' : 'success'}>信号 {selected.signalDbm} dBm</Badge>}
                  </>
                )}
              </div>

              {liveInventory ? (
                <>
                  <section className="detail-section">
                    <h4>网络身份（真实观测）</h4>
                    <dl className="detail-list">
                      <div><dt>主 IP 地址</dt><dd className="mono">{selected.ip || '未观测'}</dd></div>
                      {selectedIps.length > 1 && <div><dt>全部 IP</dt><dd className="mono">{selectedIps.join(', ')}</dd></div>}
                      <div><dt>MAC 地址</dt><dd className="mono">{selected.mac || '未观测'}</dd></div>
                      <div><dt>主机名</dt><dd className="mono">{hostnameLabel(selected)}</dd></div>
                      <div><dt>厂商识别</dt><dd>{selected.vendor && selected.vendor.trim() ? selected.vendor : '未识别（实时模式不查询厂商库）'}</dd></div>
                      <div><dt>证据来源</dt><dd>{selectedSources.length > 0 ? selectedSources.map(sourceLabel).join(' + ') : '未提供'}</dd></div>
                      <div><dt>邻居接口</dt><dd className="mono">{selected.interface ?? '未关联'}</dd></div>
                      <div><dt>最近观测</dt><dd>{timeAgo(selected.lastSeen)}（{formatDateTime(selected.lastSeen)} · {lastSeenSourceLabel(selected.lastSeenSource)}）</dd></div>
                      <div><dt>首次发现</dt><dd>{selected.firstSeen > 0 ? formatDateTime(selected.firstSeen) : '无历史记录（未采集离线历史）'}</dd></div>
                    </dl>
                  </section>

                  <section className="detail-section">
                    <h4>流量画像</h4>
                    <p className="detail-readonly">实时模式不采集终端流量画像：累计上/下行、设备类型、接入方式与厂商均为未采集，不显示为 0 或推断值。</p>
                  </section>
                </>
              ) : (
                <>
                  <section className="detail-section">
                    <h4>网络身份</h4>
                    <dl className="detail-list">
                      <div><dt>IP 地址</dt><dd className="mono">{selected.ip}</dd></div>
                      <div><dt>MAC 地址</dt><dd className="mono">{selected.mac}</dd></div>
                      <div><dt>主机名</dt><dd className="mono">{hostnameLabel(selected)}</dd></div>
                      <div><dt>厂商识别</dt><dd>{vendorLabel(selected)}</dd></div>
                      <div><dt>首次发现</dt><dd>{formatDateTime(selected.firstSeen)}</dd></div>
                      <div><dt>最近活跃</dt><dd>{timeAgo(selected.lastSeen)}（{formatDateTime(selected.lastSeen)}）</dd></div>
                    </dl>
                  </section>

                  <section className="detail-section">
                    <h4>累计流量画像</h4>
                    <div className="client-traffic-grid">
                      <div>
                        <span><ArrowDown size={13} /> 累计下行</span>
                        <strong>{formatBytes(selected.downloadBytes, 2)}</strong>
                        <div className="mini-bar"><span className="down" style={{ width: `${selected.downloadBytes + selected.uploadBytes > 0 ? (selected.downloadBytes / (selected.downloadBytes + selected.uploadBytes)) * 100 : 0}%` }} /></div>
                      </div>
                      <div>
                        <span><ArrowUp size={13} /> 累计上行</span>
                        <strong>{formatBytes(selected.uploadBytes, 2)}</strong>
                        <div className="mini-bar up"><span style={{ width: `${selected.downloadBytes + selected.uploadBytes > 0 ? (selected.uploadBytes / (selected.downloadBytes + selected.uploadBytes)) * 100 : 0}%` }} /></div>
                      </div>
                    </div>
                  </section>
                </>
              )}

              <section className="detail-section">
                <div className="detail-section-head">
                  <h4>最近 24 小时会话</h4>
                  <span>{recentFlows.data?.total ?? 0} 条已采集</span>
                </div>
                {recentFlows.loading && !recentFlows.data && (
                  <div className="inline-loading"><Spinner size={15} /> 正在读取会话…</div>
                )}
                {recentFlows.error && <Notice tone="warning" compact>{recentFlows.error}</Notice>}
                {recentFlows.data && recentFlows.data.items.length === 0 && (
                  <p className="detail-readonly">最近 24 小时没有采集到该终端的会话记录。</p>
                )}
                <div className="client-flow-list">
                  {recentFlows.data?.items.map((flow) => {
                    const Icon = categoryIcon(flow.category);
                    const color = categoryColor(flow.category);
                    const risk = RISK_META[flow.risk];
                    const action = FLOW_ACTION_META[flow.action] ?? FLOW_ACTION_META.allow;
                    return (
                      <button key={flow.id} type="button" className="client-flow-row" onClick={() => { closeClient(); navigate(`/traffic?flow=${flow.id}`); }}>
                        <span className="flow-app-icon" style={{ color, backgroundColor: `${color}18` }}><Icon size={16} /></span>
                        <span className="client-flow-copy">
                          <strong>{flow.domain ?? flow.dstIp}<em>:{flow.dstPort}</em></strong>
                          <span>{flow.app} · {flow.protocol} · {timeAgo(flow.ts)}</span>
                        </span>
                        <span className="client-flow-meta">
                          <strong>{formatBytes(flow.uploadBytes + flow.downloadBytes)}</strong>
                          <span className={`flow-risk-text risk-${flow.risk}`}>{risk.label} · {action.label}</span>
                        </span>
                      </button>
                    );
                  })}
                </div>
              </section>

              {!isolationUnsupported && (
                <div className="client-drawer-tip">
                  <ShieldAlert size={15} />
                  <span>将暂存一条转发链 <code>drop</code> 规则，应用并确认后生效。</span>
                </div>
              )}
              <div className="client-detail-foot">
                <span>
                  <Activity size={13} /> {liveInventory ? '流量画像取自已采集流记录；终端身份来自 Kea 租约与 ARP/邻居表' : '流量画像取自已采集流记录'}
                </span>
                <span><Clock3 size={13} /> 最近观察于 {selected.lastSeen > 0 ? `${formatDuration(Date.now() - selected.lastSeen)}前` : '未采集'}</span>
              </div>
            </div>
          );
        })()}
      </Drawer>
    </div>
  );
}
