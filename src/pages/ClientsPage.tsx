import { useMemo, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Ban,
  Cable,
  Clock3,
  MonitorSmartphone,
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
import type { ClientData, ClientDevice, FlowPage } from '../../shared/types';

function ClientCard({
  client,
  quarantined,
  onOpen,
}: {
  client: ClientDevice;
  quarantined: boolean;
  onOpen: () => void;
}) {
  const Icon = deviceIcon(client.deviceType);
  const total = client.uploadBytes + client.downloadBytes;
  const upPercent = total > 0 ? (client.uploadBytes / total) * 100 : 0;
  return (
    <article
      className={cx('card client-card', !client.online && 'is-offline', quarantined && 'is-quarantined')}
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
          <p>{client.vendor} · {deviceTypeLabel(client.deviceType)}</p>
        </div>
        {quarantined ? (
          <Badge tone="danger" dot>已隔离</Badge>
        ) : (
          <Badge tone={client.online ? 'success' : 'neutral'} dot>{client.online ? '在线' : '离线'}</Badge>
        )}
      </div>

      <div className="client-ident">
        <div>
          <span>IP 地址</span>
          <strong className="mono">{client.ip}</strong>
        </div>
        <div>
          <span>MAC 地址</span>
          <strong className="mono">{client.mac}</strong>
        </div>
      </div>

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
  const { data, error, loading, refreshing, refetch } = useApi<ClientData>('/clients', { refreshMs: 15000 });
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'online' | 'offline' | 'quarantined'>('all');
  const [actionBusy, setActionBusy] = useState(false);

  const clients = data?.clients ?? [];
  const quarantinedIds = data?.quarantinedIds ?? [];
  const selected = clients.find((client) => client.id === selectedId) ?? null;
  const editable = canWrite(user?.role);
  const recentFlows = useApi<FlowPage>(
    selectedId ? `/audit/flows?clientId=${encodeURIComponent(selectedId)}&range=24h&pageSize=5` : null,
  );

  const online = clients.filter((client) => client.online).length;
  const wireless = clients.filter((client) => client.connection === 'wireless' && client.online).length;
  const offline = clients.length - online;

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    return clients.filter((client) => {
      const isQuarantined = quarantinedIds.includes(client.id);
      if (filter === 'online' && !client.online) return false;
      if (filter === 'offline' && client.online) return false;
      if (filter === 'quarantined' && !isQuarantined) return false;
      if (!term) return true;
      return [client.name, client.hostname, client.ip, client.mac, client.vendor, client.os ?? '', client.accessPoint ?? '']
        .some((value) => value.toLowerCase().includes(term));
    });
  }, [clients, query, filter, quarantinedIds]);

  const openClient = (id: string) => setSearchParams({ client: id }, { replace: true });
  const closeClient = () => setSearchParams({}, { replace: true });

  const handleIsolation = async () => {
    if (!selected || !editable) return;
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

  return (
    <div className="page clients-page">
      <PageHeader
        eyebrow={<><Users size={13} /> NETWORK · CLIENTS</>}
        title="终端设备"
        description="识别接入网络的每一台设备，查看其地址、接入位置与流量画像；对可疑终端可一键暂存隔离策略，阻断其全部转发流量。"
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
          <section className="metric-strip" aria-label="终端汇总">
            <div className="metric-tile">
              <span className="metric-icon tone-green"><MonitorSmartphone size={17} /></span>
              <div>
                <span>在线终端</span>
                <strong>{online}<small>/ {clients.length} 台</small></strong>
                <em>{offline} 台离线或长时间未活跃</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-blue"><Wifi size={17} /></span>
              <div>
                <span>无线接入</span>
                <strong>{wireless}<small>台</small></strong>
                <em>办公 AP 与访客 SSID</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className="metric-icon tone-violet"><Cable size={17} /></span>
              <div>
                <span>有线接入</span>
                <strong>{clients.filter((client) => client.connection === 'wired' && client.online).length}<small>台</small></strong>
                <em>办公 LAN 与 DMZ 服务器区</em>
              </div>
            </div>
            <div className="metric-tile">
              <span className={cx('metric-icon', quarantinedIds.length > 0 ? 'tone-red' : 'tone-green')}>
                {quarantinedIds.length > 0 ? <Ban size={17} /> : <ShieldCheck size={17} />}
              </span>
              <div>
                <span>隔离中的终端</span>
                <strong>{quarantinedIds.length}<small>台</small></strong>
                <em>{quarantinedIds.length > 0 ? '转发流量已被丢弃' : '当前没有终端被隔离'}</em>
              </div>
            </div>
          </section>

          {clients.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={Users}
                title="暂无终端识别数据"
                description={data.mode === 'live' ? '实时模式尚未接入 DHCP 租约或 ARP 终端识别数据源。接入后这里会展示真实终端，而不会用模拟设备填充。' : '当前网络中没有发现终端。'}
              />
            </div>
          ) : (
            <>
              <div className="list-toolbar">
                <SearchInput value={query} onChange={setQuery} placeholder="搜索终端名称、IP、MAC、厂商或接入点…" className="client-search" />
                <Segmented
                  ariaLabel="终端筛选"
                  value={filter}
                  onChange={setFilter}
                  options={[
                    { value: 'all', label: '全部', count: clients.length },
                    { value: 'online', label: '在线', count: online },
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
                    description="尝试其他关键字，或清除筛选条件查看全部已登记设备。"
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
        subtitle={selected ? `${selected.vendor} · ${deviceTypeLabel(selected.deviceType)}${selected.os ? ` · ${selected.os}` : ''}` : undefined}
        icon={selected ? (() => { const Icon = deviceIcon(selected.deviceType); return <Icon size={20} />; })() : <Users size={20} />}
        width={492}
        footer={
          selected ? (
            editable ? (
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
        {selected && (
          <div className="client-drawer">
            {selectedQuarantined && (
              <Notice tone="danger" title="该终端已被隔离" compact>
                转发过滤链中存在针对 <span className="mono">{selected.ip}</span> 的 drop 规则；该终端发往其他网段的流量会被丢弃（同网段二层流量不受影响）。
              </Notice>
            )}
            <div className="client-detail-badges">
              <Badge tone={selected.online ? 'success' : 'neutral'} dot>{selected.online ? '当前在线' : '当前离线'}</Badge>
              <Badge tone={selected.connection === 'wireless' ? 'info' : 'violet'}>
                {selected.connection === 'wireless' ? <Wifi size={12} /> : <Cable size={12} />}
                {selected.connection === 'wireless' ? (selected.accessPoint ?? '无线接入') : '有线接入'}
              </Badge>
              {selected.signalDbm !== null && <Badge tone={selected.signalDbm < -68 ? 'warning' : 'success'}>信号 {selected.signalDbm} dBm</Badge>}
            </div>

            <section className="detail-section">
              <h4>网络身份</h4>
              <dl className="detail-list">
                <div><dt>IP 地址</dt><dd className="mono">{selected.ip}</dd></div>
                <div><dt>MAC 地址</dt><dd className="mono">{selected.mac}</dd></div>
                <div><dt>主机名</dt><dd className="mono">{selected.hostname}</dd></div>
                <div><dt>厂商识别</dt><dd>{selected.vendor}</dd></div>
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

            <div className="client-drawer-tip">
              <ShieldAlert size={15} />
              <span>隔离操作只会暂存一条转发链 <code>drop</code> 规则，不会立即执行。应用并确认后生效，超时未确认会自动回滚。</span>
            </div>
            <div className="client-detail-foot">
              <span><Activity size={13} /> 流量画像来自已采集的流记录</span>
              <span><Clock3 size={13} /> 最近观察于 {formatDuration(Date.now() - selected.lastSeen)}前</span>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
}
