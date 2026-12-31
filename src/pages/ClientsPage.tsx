import { useEffect, useMemo, useRef, useState, type FormEvent } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  Cable,
  Check,
  ChevronDown,
  FileText,
  Gauge,
  Network,
  Pin,
  Power,
  RefreshCw,
  Search,
  ShieldCheck,
  ShieldOff,
  Tag,
  Users,
  Wifi,
} from 'lucide-react';
import {
  Badge,
  ConfirmDialog,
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
import { ClientGroupsPanel } from '../components/ClientGroupsPanel';
import { ClientHistoryPanel } from '../components/ClientHistoryPanel';
import { ClientPolicyDialog, type ClientPolicy } from '../components/ClientPolicyDialog';

interface ClientPolicyListResponse {
  supported: boolean;
  reason?: string;
  timezone?: string;
  items: ClientPolicy[];
}
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { api, errorMessage } from '../api';
import {
  FLOW_ACTION_META,
  RISK_META,
  categoryColor,
  cx,
  deviceTypeLabel,
  formatBytes,
  formatDateTime,
  timeAgo,
} from '../lib/format';
import { categoryIcon, deviceIcon } from '../lib/visual';
import type { ClientData, ClientMetadata, ClientMetadataList, ClientRecord, DhcpData, DhcpReservation, FirewallData, FlowPage, WolResult } from '../../shared/types';
import '../styles/secondary.css';

function sourceLabel(source: string): string {
  if (source === 'lease') return 'DHCP 租约';
  if (source === 'neighbor') return 'ARP / 邻居表';
  return source;
}

function sourceIcon(source: string) {
  return source === 'lease' ? FileText : Network;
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

function normalizeMacValue(value: string | null | undefined): string {
  const compact = (value ?? '').replace(/[^0-9a-f]/gi, '').toUpperCase();
  return compact.length === 12 ? compact : '';
}

function ipv4ToNumber(ip: string): number | null {
  const parts = ip.trim().split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function ipv4InSubnet(ip: string, cidr: string): boolean {
  const [network, bitsText] = cidr.trim().split('/');
  const bits = Number(bitsText);
  const ipNumber = ipv4ToNumber(ip);
  const networkNumber = ipv4ToNumber(network ?? '');
  if (ipNumber === null || networkNumber === null || !Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((ipNumber & mask) >>> 0) === ((networkNumber & mask) >>> 0);
}

function reservationHostname(client: ClientRecord): string {
  const raw = (client.hostname ?? client.name ?? '').trim();
  const candidate = raw
    .replace(/[^A-Za-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32)
    .replace(/-+$/g, '');
  if (candidate) return candidate;
  const mac = normalizeMacValue(client.mac);
  return mac ? `client-${mac.slice(-6).toLowerCase()}` : 'client';
}

function findMappedReservation(reservations: DhcpReservation[], client: ClientRecord): DhcpReservation | undefined {
  const clientMac = normalizeMacValue(client.mac);
  if (clientMac) {
    const byMac = reservations.find((reservation) => normalizeMacValue(reservation.mac) === clientMac);
    if (byMac) return byMac;
  }
  if (!clientMac && client.ip) return reservations.find((reservation) => reservation.ip === client.ip);
  return undefined;
}

function hasManagedClientRule(firewall: FirewallData | null, clientId: string): boolean {
  if (!firewall || !clientId) return false;
  for (const chain of ['forward', 'input', 'output'] as const) {
    const state = firewall.chains?.[chain];
    if (!state) continue;
    for (const rules of [state.rules ?? [], state.ipv6?.rules ?? []]) {
      if (rules.some((rule) => rule.enabled && rule.managedBy === 'client' && rule.clientId === clientId)) return true;
    }
  }
  return false;
}

function formatPolicyRate(kbps: number): string {
  if (kbps <= 0) return '不限';
  return kbps >= 1000 && kbps % 1000 === 0 ? `${kbps / 1000} Mbps` : `${kbps} kbps`;
}

function policySummary(policy: ClientPolicy): string {
  const parts: string[] = [];
  if (policy.uploadKbps > 0 || policy.downloadKbps > 0) {
    parts.push(`↑ ${formatPolicyRate(policy.uploadKbps)} · ↓ ${formatPolicyRate(policy.downloadKbps)}`);
  }
  if (policy.scheduleEnabled && policy.windows.length > 0) parts.push(`${policy.windows.length} 组断网时段`);
  if (policy.runtime.state === 'error') parts.push('同步失败');
  else if (policy.runtime.state === 'waiting') parts.push('等待终端上线');
  else if (policy.runtime.state === 'pending') parts.push('同步中');
  else if (policy.runtime.blockedNow) parts.push('断网中');
  else if (policy.runtime.rateApplied) parts.push('已生效');
  return parts.join(' · ') || '未设置';
}

function ClientCard({
  client,
  metadata,
  quarantined,
  live,
  policy,
  selectMode,
  selected,
  onToggleSelect,
  onOpen,
}: {
  client: ClientRecord;
  metadata?: ClientMetadata;
  quarantined: boolean;
  live: boolean;
  policy?: ClientPolicy;
  selectMode?: boolean;
  selected?: boolean;
  onToggleSelect?: () => void;
  onOpen: () => void;
}) {
  const Icon = deviceIcon(client.deviceType);
  const total = client.uploadBytes + client.downloadBytes;
  const upPercent = total > 0 ? (client.uploadBytes / total) * 100 : 0;
  const sources = sourcesOf(client);
  const ips = Array.isArray(client.ips) ? client.ips : [];
  return (
    <article
      className={cx('card client-card', !client.online && 'is-offline', quarantined && 'is-quarantined', live && 'is-live', selected && 'is-selected')}
      role="button"
      tabIndex={0}
      aria-pressed={selectMode ? Boolean(selected) : undefined}
      aria-label={selectMode ? `${selected ? '取消选择' : '选择'}终端 ${client.name}` : `查看终端 ${client.name}`}
      onClick={onOpen}
      onKeyDown={(event) => {
        if (event.key === 'Enter' || event.key === ' ') {
          event.preventDefault();
          onOpen();
        }
      }}
    >
      <div className="client-card-head">
        {selectMode && (
          <input
            type="checkbox"
            className="client-select-check"
            checked={Boolean(selected)}
            aria-label={`选择终端 ${client.name}`}
            onClick={(event) => event.stopPropagation()}
            onChange={onToggleSelect}
          />
        )}
        <span className={`client-avatar device-${client.deviceType}`}><Icon size={20} /></span>
        <div className="client-title">
          <h3>{client.name}</h3>
          {live ? (
            <p>{hostnameLabel(client)}</p>
          ) : (
            <p>{vendorLabel(client)} · {deviceTypeLabel(client.deviceType)}</p>
          )}
        </div>
        {quarantined ? (
          <Badge tone="danger" dot>已拉黑</Badge>
        ) : (
          <Badge tone={client.online ? 'success' : 'neutral'} dot>{client.online ? (live ? '活动' : '在线') : '离线'}</Badge>
        )}
      </div>

      <div className="client-ident">
        <div>
          <span>IP 地址</span>
          <strong className="mono">{client.ip || '未知'}</strong>
        </div>
        <div>
          <span>MAC 地址</span>
          <strong className="mono">{client.mac || '未知'}</strong>
        </div>
      </div>

      {policy && (
        <div className="client-card-policy">
          {(policy.uploadKbps > 0 || policy.downloadKbps > 0) && (
            <Badge tone={policy.runtime.state === 'error' ? 'danger' : 'info'}>
              <Gauge size={11} aria-hidden="true" />
              {policy.runtime.rateApplied ? '限速中' : '限速'}
            </Badge>
          )}
          {policy.scheduleEnabled && policy.windows.length > 0 && (
            <Badge tone={policy.runtime.state === 'error' ? 'danger' : policy.runtime.blockedNow ? 'warning' : 'neutral'}>
              {policy.runtime.blockedNow ? '时段断网中' : '时段断网'}
            </Badge>
          )}
          {policy.runtime.state === 'error' && <span className="client-policy-error">策略异常</span>}
        </div>
      )}
      {metadata && (metadata.group || metadata.note) && (
        <div className="client-card-meta">
          {metadata.group && (
            <Badge tone="violet" className="client-group-badge">
              <Tag size={11} aria-hidden="true" />
              <span>{metadata.group}</span>
            </Badge>
          )}
          {metadata.note && (
            <span className="client-note" title={metadata.note}>
              <FileText size={12} aria-hidden="true" />
              <span>{metadata.note}</span>
            </span>
          )}
        </div>
      )}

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
          <span className="client-observed-meta">最近观测 {timeAgo(client.lastSeen)}</span>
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
  const metadataApi = useApi<ClientMetadataList>('/clients/metadata', { refreshMs: 60000 });
  const policiesApi = useApi<ClientPolicyListResponse>('/clients/policies', { refreshMs: 5000 });
  const [view, setView] = useState<'clients' | 'history'>('clients');
  const [selectMode, setSelectMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkGroup, setBulkGroup] = useState('');
  const [bulkBusy, setBulkBusy] = useState(false);
  const [policyOpen, setPolicyOpen] = useState(false);
  const { data: firewall } = useApi<FirewallData>(selectedId ? '/firewall' : null);
  const { data: dhcp, loading: dhcpLoading, error: dhcpError } = useApi<DhcpData>(selectedId ? '/dhcp' : null);
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<'all' | 'online' | 'offline' | 'quarantined'>('all');
  const [groupFilter, setGroupFilter] = useState('');
  const [actionBusy, setActionBusy] = useState(false);
  const [isolationConfirmOpen, setIsolationConfirmOpen] = useState(false);
  const [wolBusy, setWolBusy] = useState(false);
  const [reservationOpen, setReservationOpen] = useState(false);
  const [reservationBusy, setReservationBusy] = useState<'save' | 'remove' | null>(null);
  const [reservationEditingId, setReservationEditingId] = useState<string | null>(null);
  const [reservationError, setReservationError] = useState<string | null>(null);
  const [reservationPoolId, setReservationPoolId] = useState('');
  const [reservationHostnameValue, setReservationHostnameValue] = useState('');
  const [reservationIp, setReservationIp] = useState('');
  const [reservationMac, setReservationMac] = useState('');

  const clients = data?.clients ?? [];
  const quarantinedIds = data?.quarantinedIds ?? [];
  const selected = clients.find((client) => client.id === selectedId) ?? null;
  const editable = canWrite(user?.role);
  const liveInventory = data?.mode === 'live';
  const metadataByClient = useMemo(() => {
    const map = new Map<string, ClientMetadata>();
    for (const item of metadataApi.data?.items ?? []) map.set(item.clientId, item);
    return map;
  }, [metadataApi.data]);
  const policiesByClient = useMemo(() => {
    const map = new Map<string, ClientPolicy>();
    for (const item of policiesApi.data?.items ?? []) map.set(item.clientId, item);
    return map;
  }, [policiesApi.data]);
  const allGroups = useMemo(() => Array.from(new Set(
    (metadataApi.data?.items ?? []).map((item) => item.group).filter(Boolean),
  )).sort((a, b) => a.localeCompare(b, 'zh-Hans-CN')), [metadataApi.data]);
  const groupCounts = useMemo(() => {
    const counts = new Map<string, number>();
    for (const client of clients) {
      const group = metadataByClient.get(client.id)?.group;
      if (group) counts.set(group, (counts.get(group) ?? 0) + 1);
    }
    return Array.from(counts.entries()).sort(([a], [b]) => a.localeCompare(b, 'zh-Hans-CN'));
  }, [clients, metadataByClient]);
  const activeGroupFilter = groupCounts.some(([group]) => group === groupFilter) ? groupFilter : '';
  useEffect(() => {
    if (groupFilter && activeGroupFilter === '') setGroupFilter('');
  }, [groupFilter, activeGroupFilter]);
  const recentFlows = useApi<FlowPage>(
    selectedId ? `/audit/flows?clientId=${encodeURIComponent(selectedId)}&range=24h&pageSize=5` : null,
  );
  const pools = dhcp?.pools ?? [];
  const reservations = dhcp?.reservations ?? [];
  const selectedMappedReservation = selected ? findMappedReservation(reservations, selected) : undefined;
  const selectedQuarantined = selected
    ? quarantinedIds.includes(selected.id) || hasManagedClientRule(firewall, selected.id)
    : false;
  const selectedPool = pools.find((pool) => pool.id === reservationPoolId);
  const selectedMetadata = selected ? metadataByClient.get(selected.id) : undefined;
  const selectedPolicy = selected ? policiesByClient.get(selected.id) : undefined;

  const online = clients.filter((client) => client.online).length;
  const wireless = clients.filter((client) => client.connection === 'wireless' && client.online).length;
  const offline = clients.length - online;
  const leaseCount = clients.filter((client) => sourcesOf(client).includes('lease')).length;
  const neighborCount = clients.filter((client) => sourcesOf(client).includes('neighbor')).length;

  const filtered = useMemo(() => {
    const term = query.trim().toLowerCase();
    return clients.filter((client) => {
      const metadata = metadataByClient.get(client.id);
      const isQuarantined = quarantinedIds.includes(client.id);
      if (activeGroupFilter && metadata?.group !== activeGroupFilter) return false;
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
        metadata?.group ?? '',
        metadata?.note ?? '',
        ...(Array.isArray(client.ips) ? client.ips : []),
      ].some((value) => value.toLowerCase().includes(term));
    });
  }, [clients, query, filter, quarantinedIds, metadataByClient, activeGroupFilter]);

  const applyClientMetadata = (clientId: string, item: ClientMetadata | null) => {
    metadataApi.setData((previous) => {
      const items = (previous?.items ?? []).filter((entry) => entry.clientId !== clientId);
      if (item) items.push(item);
      items.sort((a, b) => a.clientId.localeCompare(b.clientId));
      return { items };
    });
  };

  const applyPolicy = (clientId: string, item: ClientPolicy | null) => {
    policiesApi.setData((previous) => {
      const items = (previous?.items ?? []).filter((entry) => entry.clientId !== clientId);
      if (item) items.push(item);
      items.sort((a, b) => a.clientId.localeCompare(b.clientId));
      return {
        supported: previous?.supported ?? true,
        reason: previous?.reason,
        timezone: previous?.timezone,
        items,
      };
    });
    window.setTimeout(() => { void policiesApi.refetch(); }, 1600);
  };

  const toggleSelection = (id: string) => {
    setSelectedIds((previous) => {
      const next = new Set(previous);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectMode = () => {
    setSelectMode((current) => !current);
    setSelectedIds(new Set());
    setBulkGroup('');
  };

  const visibleSelectedAll = filtered.length > 0 && filtered.every((client) => selectedIds.has(client.id));
  const toggleSelectAllVisible = () => {
    setSelectedIds((previous) => {
      const next = new Set(previous);
      if (visibleSelectedAll) filtered.forEach((client) => next.delete(client.id));
      else filtered.forEach((client) => next.add(client.id));
      return next;
    });
  };

  const handleBulkGroup = async () => {
    if (!editable || bulkBusy || selectedIds.size === 0) return;
    setBulkBusy(true);
    try {
      const result = await api<{ ok: boolean; updated: number }>('/clients/metadata/bulk', {
        method: 'POST',
        body: { clientIds: Array.from(selectedIds), group: bulkGroup.trim() },
      });
      toast.success(result.updated > 0 ? `已更新 ${result.updated} 台终端分组` : '分组没有变化。', '终端分组');
      await metadataApi.refetch();
      setSelectMode(false);
      setSelectedIds(new Set());
      setBulkGroup('');
    } catch (err) {
      toast.error(errorMessage(err), '无法更新分组');
    } finally {
      setBulkBusy(false);
    }
  };

  const openClient = (id: string) => setSearchParams({ client: id }, { replace: true });
  const closeClient = () => {
    setIsolationConfirmOpen(false);
    setReservationOpen(false);
    setReservationError(null);
    setReservationEditingId(null);
    setPolicyOpen(false);
    setSearchParams({}, { replace: true });
  };

  const handleIsolation = async () => {
    if (!selected || !editable || actionBusy) return;
    const quarantined = selectedQuarantined;
    setActionBusy(true);
    try {
      const change = await changes.stage({
        type: quarantined ? 'client.unblock' : 'client.block',
        payload: { clientId: selected.id },
      });
      toast.info(`“${change.title}”已暂存，应用并确认后${quarantined ? '恢复该终端的转发访问' : '丢弃该终端的转发流量'}。`, '已加入变更队列');
      closeClient();
    } catch (err) {
      setIsolationConfirmOpen(false);
      toast.error(errorMessage(err), quarantined ? '无法解除拉黑' : '无法拉黑终端');
    } finally {
      setActionBusy(false);
    }
  };

  const handleWake = async () => {
    if (!selected || !editable || wolBusy || !selected.mac.trim()) return;
    setWolBusy(true);
    try {
      const result = await api<WolResult>('/tools/wol', { method: 'POST', body: { mac: selected.mac.trim() } });
      const message = result.warning ? `${result.summary} ${result.warning}` : result.summary;
      toast.success(message, result.simulated ? '唤醒已模拟' : '唤醒包已发送');
    } catch (err) {
      toast.error(errorMessage(err), '发送唤醒包失败');
    } finally {
      setWolBusy(false);
    }
  };

  const openFixedIp = () => {
    if (!selected || !editable) return;
    const mapped = findMappedReservation(reservations, selected);
    const inferredPool = mapped
      ? pools.find((pool) => pool.networkName === mapped.networkName && pool.subnet === mapped.subnet)
      : pools.find((pool) => ipv4InSubnet(selected.ip, pool.subnet)) ?? pools[0];
    setReservationEditingId(mapped?.id ?? null);
    setReservationPoolId(inferredPool?.id ?? '');
    setReservationHostnameValue(mapped?.hostname ?? reservationHostname(selected));
    setReservationIp(mapped?.ip ?? selected.ip);
    setReservationMac(mapped?.mac ?? selected.mac);
    setReservationError(null);
    setReservationOpen(true);
  };

  const closeReservationModal = () => {
    if (reservationBusy) return;
    setReservationOpen(false);
    setReservationError(null);
    setReservationEditingId(null);
  };

  const handleReservationSave = async (event: FormEvent) => {
    event.preventDefault();
    if (!selected || !editable || reservationBusy) return;
    const hostname = reservationHostnameValue.trim();
    const ip = reservationIp.trim();
    const mac = reservationMac.trim();
    if (!selectedPool) {
      setReservationError('请选择 DHCP 地址池。');
      return;
    }
    if (!hostname || !ip || !mac) {
      setReservationError('请填写 IP 地址、主机名与 MAC 地址。');
      return;
    }
    setReservationBusy('save');
    setReservationError(null);
    try {
      const draft = {
        hostname,
        ip,
        mac,
        networkName: selectedPool.networkName,
        subnet: selectedPool.subnet,
      };
      const change = reservationEditingId
        ? await changes.stage({ type: 'dhcp.reservation.update', payload: { id: reservationEditingId, ...draft } })
        : await changes.stage({ type: 'dhcp.reservation.add', payload: draft });
      toast.info(`“${change.title}”已暂存，应用并确认后生效。`, '已加入变更队列');
      setReservationOpen(false);
      setReservationEditingId(null);
    } catch (err) {
      setReservationError(errorMessage(err));
    } finally {
      setReservationBusy(null);
    }
  };

  const handleReservationRemove = async () => {
    if (!editable || !reservationEditingId || reservationBusy) return;
    setReservationBusy('remove');
    setReservationError(null);
    try {
      const change = await changes.stage({ type: 'dhcp.reservation.delete', payload: { id: reservationEditingId } });
      toast.info(`“${change.title}”已暂存，应用并确认后生效。`, '已加入变更队列');
      setReservationOpen(false);
      setReservationEditingId(null);
    } catch (err) {
      setReservationError(errorMessage(err));
    } finally {
      setReservationBusy(null);
    }
  };

  const [groupMenuOpen, setGroupMenuOpen] = useState(false);
  const groupMenuRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!groupMenuOpen) return;
    const handleOutside = (event: MouseEvent) => {
      if (groupMenuRef.current && !groupMenuRef.current.contains(event.target as Node)) setGroupMenuOpen(false);
    };
    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setGroupMenuOpen(false);
    };
    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [groupMenuOpen]);

  const emptyInventoryDescription = liveInventory
    ? data?.leaseDataAvailable === false && data?.neighborDataAvailable === false
      ? '未读取到 DHCP 租约或邻居表数据。'
      : '当前没有活动租约或邻居表项。'
    : '当前网络中没有发现终端。';

  const fixedIpDisabled = !selected?.mac || actionBusy || Boolean(reservationBusy) || (dhcpLoading && !dhcp) || (pools.length === 0 && !selectedMappedReservation);
  const fixedIpTitle = !editable
    ? '只读访客无法设置固定 IP'
    : !selected?.mac
      ? '该终端缺少 MAC 地址，无法设置静态分配'
      : dhcpError && !dhcp
        ? dhcpError
        : dhcpLoading && !dhcp
          ? '正在读取 DHCP 配置'
          : pools.length === 0 && !selectedMappedReservation
            ? '没有可用的 DHCP 地址池'
            : undefined;

  return (
    <div className="page clients-page">
      <PageHeader
        title="终端设备"
        description="管理接入终端、分组、限速与在线记录。"
        actions={
          <>
            <Segmented
              ariaLabel="终端视图"
              value={view}
              onChange={setView}
              options={[
                { value: 'clients', label: '终端' },
                { value: 'history', label: '在线报表' },
              ]}
            />
            {view === 'clients' && (
              <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
                <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
                {refreshing ? '同步中' : '刷新列表'}
              </button>
            )}
          </>
        }
      />

      {view === 'history' && (
        <ClientHistoryPanel
          metadata={metadataApi.data ?? undefined}
          onOpenClient={(id) => { setView('clients'); openClient(id); }}
        />
      )}

      {view === 'clients' && loading && !data && <LoadingState label="正在读取终端…" rows={4} />}
      {view === 'clients' && error && !data && <ErrorState message={error} onRetry={refetch} />}

      {view === 'clients' && data && (
        <>
          {liveInventory ? (
            <section className="sec-strip" aria-label="终端汇总">
              <span className="sec-stat">
                <span>活动终端</span>
                <strong>{online}<small> / {clients.length} 台</small></strong>
                <em>有租约或邻居项</em>
              </span>
              <span className="sec-stat">
                <span>来自 DHCP 租约</span>
                <strong>{leaseCount}<small> 台</small></strong>
                {data.leaseDataAvailable === false && <em>租约数据不可用</em>}
              </span>
              <span className="sec-stat">
                <span>来自 ARP / 邻居表</span>
                <strong>{neighborCount}<small> 台</small></strong>
                {data.neighborDataAvailable === false && <em>邻居表未读取</em>}
              </span>
              <span className="sec-stat">
                <span>已拉黑终端</span>
                <strong>{quarantinedIds.length}<small> 台</small></strong>
              </span>
            </section>
          ) : (
            <section className="sec-strip" aria-label="终端汇总">
              <span className="sec-stat">
                <span>在线终端</span>
                <strong>{online}<small> / {clients.length} 台</small></strong>
                <em>{offline} 台离线</em>
              </span>
              <span className="sec-stat">
                <span>无线接入</span>
                <strong>{wireless}<small> 台</small></strong>
              </span>
              <span className="sec-stat">
                <span>有线接入</span>
                <strong>{clients.filter((client) => client.connection === 'wired' && client.online).length}<small> 台</small></strong>
              </span>
              <span className="sec-stat">
                <span>已拉黑终端</span>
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
                <SearchInput value={query} onChange={setQuery} placeholder="搜索终端、IP、MAC、分组或备注…" className="client-search" />
                <Segmented
                  ariaLabel="终端筛选"
                  value={filter}
                  onChange={setFilter}
                  options={[
                    { value: 'all', label: '全部', count: clients.length },
                    { value: 'online', label: liveInventory ? '活动' : '在线', count: online },
                    { value: 'offline', label: '离线', count: offline },
                    { value: 'quarantined', label: '已拉黑', count: quarantinedIds.length },
                  ]}
                />
                <div className="client-group-filter" ref={groupMenuRef}>
                  <span>分组</span>
                  <div className="client-group-dropdown">
                    <button
                      type="button"
                      className={cx('client-group-trigger', groupMenuOpen && 'is-open')}
                      onClick={() => setGroupMenuOpen((open) => !open)}
                      aria-haspopup="listbox"
                      aria-expanded={groupMenuOpen}
                      aria-label="按分组筛选"
                    >
                      <span>{activeGroupFilter ? `${activeGroupFilter}（${groupCounts.find(([g]) => g === activeGroupFilter)?.[1] ?? 0}）` : '全部'}</span>
                      <ChevronDown size={14} aria-hidden="true" />
                    </button>
                    {groupMenuOpen && (
                      <div className="client-group-menu" role="listbox" aria-label="终端分组列表">
                        <button
                          type="button"
                          role="option"
                          aria-selected={activeGroupFilter === ''}
                          className={cx('client-group-option', activeGroupFilter === '' && 'is-selected')}
                          onClick={() => { setGroupFilter(''); setGroupMenuOpen(false); }}
                        >
                          <span>全部</span>
                          {activeGroupFilter === '' && <Check size={14} aria-hidden="true" />}
                        </button>
                        {groupCounts.map(([group, count]) => (
                          <button
                            key={group}
                            type="button"
                            role="option"
                            aria-selected={activeGroupFilter === group}
                            className={cx('client-group-option', activeGroupFilter === group && 'is-selected')}
                            onClick={() => { setGroupFilter(group); setGroupMenuOpen(false); }}
                          >
                            <span>{group}</span>
                            <span className="client-group-option-right">
                              <em>{count}</em>
                              {activeGroupFilter === group && <Check size={14} aria-hidden="true" />}
                            </span>
                          </button>
                        ))}
                      </div>
                    )}
                  </div>
                </div>
                <span className="toolbar-result">{filtered.length} 台设备</span>
                {editable && (
                  <button type="button" className={cx('btn btn-sm', selectMode ? 'btn-secondary' : 'btn-ghost')} onClick={toggleSelectMode}>
                    {selectMode ? '退出批量' : '批量分组'}
                  </button>
                )}
              </div>

              {selectMode && editable && (
                <div className="client-bulk-bar" role="group" aria-label="批量设置终端分组">
                  <span>已选 <strong>{selectedIds.size}</strong> 台</span>
                  <button type="button" className="btn btn-sm btn-secondary" onClick={toggleSelectAllVisible}>
                    {visibleSelectedAll ? '取消全选当前' : '全选当前'}
                  </button>
                  <input
                    className="input client-bulk-input"
                    list="client-bulk-groups"
                    value={bulkGroup}
                    onChange={(event) => setBulkGroup(event.target.value)}
                    placeholder="分组名称，留空清除"
                    maxLength={32}
                    aria-label="批量分组名称"
                  />
                  <datalist id="client-bulk-groups">
                    {allGroups.map((group) => <option key={group} value={group} />)}
                  </datalist>
                  <button
                    type="button"
                    className="btn btn-sm btn-primary"
                    onClick={() => void handleBulkGroup()}
                    disabled={bulkBusy || selectedIds.size === 0}
                  >
                    {bulkBusy ? '应用中…' : bulkGroup.trim() ? '应用分组' : '清除分组'}
                  </button>
                </div>
              )}

              {filtered.length === 0 ? (
                <div className="card">
                  <EmptyState
                    icon={Search}
                    title="没有匹配的终端"
                    description="可更换关键字或清除筛选。"
                    action={<button type="button" className="btn btn-secondary" onClick={() => { setQuery(''); setFilter('all'); setGroupFilter(''); }}>清除筛选</button>}
                  />
                </div>
              ) : (
                <section className="client-grid" aria-label="终端列表">
                  {filtered.map((client) => (
                    <ClientCard
                      key={client.id}
                      client={client}
                      metadata={metadataByClient.get(client.id)}
                      quarantined={quarantinedIds.includes(client.id)}
                      live={liveInventory}
                      policy={policiesByClient.get(client.id)}
                      selectMode={selectMode}
                      selected={selectedIds.has(client.id)}
                      onToggleSelect={() => toggleSelection(client.id)}
                      onOpen={() => { if (selectMode) toggleSelection(client.id); else openClient(client.id); }}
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
              ? hostnameLabel(selected)
              : `${vendorLabel(selected)} · ${deviceTypeLabel(selected.deviceType)}${selected.os ? ` · ${selected.os}` : ''}`
            : undefined
        }
        icon={selected ? (() => { const Icon = deviceIcon(selected.deviceType); return <Icon size={20} />; })() : <Users size={20} />}
        width={492}
        footer={
          selected ? (
            editable ? (
              <>
                <button type="button" className="btn btn-secondary" onClick={closeClient} disabled={actionBusy || Boolean(reservationBusy)}>关闭</button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={openFixedIp}
                  disabled={fixedIpDisabled}
                  title={fixedIpTitle}
                >
                  <Pin size={15} />
                  固定 IP
                </button>
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={() => void handleWake()}
                  disabled={!selected.mac || wolBusy || actionBusy}
                  title={selected.mac ? '发送 Wake-on-LAN 魔术包' : '该终端缺少 MAC 地址'}
                >
                  {wolBusy ? <Spinner size={15} /> : <Power size={15} />}
                  唤醒
                </button>
                <button
                  type="button"
                  className={cx('btn', selectedQuarantined ? 'btn-primary' : 'btn-danger')}
                  onClick={() => setIsolationConfirmOpen(true)}
                  disabled={actionBusy || wolBusy}
                >
                  {selectedQuarantined ? <ShieldCheck size={15} /> : <ShieldOff size={15} />}
                  {selectedQuarantined ? '解除拉黑' : '拉黑'}
                </button>
              </>
            ) : (
              <button type="button" className="btn btn-secondary" onClick={closeClient}>关闭</button>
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
                <Notice tone="danger" title="该终端已拉黑" compact>
                  来自 <span className="mono">{selected.ip}</span> 的转发流量会被丢弃，同网段二层流量不受影响。
                </Notice>
              )}
              <div className="client-detail-badges">
                <Badge tone={selected.online ? 'success' : 'neutral'} dot>
                  {liveInventory ? (selected.online ? '活动' : '离线') : (selected.online ? '在线' : '离线')}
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
                {selectedMetadata?.group && (
                  <Badge tone="violet" className="client-group-badge">
                    <Tag size={12} aria-hidden="true" />
                    <span>{selectedMetadata.group}</span>
                  </Badge>
                )}
                {selectedMetadata?.note && (
                  <Badge tone="neutral" className="client-note-badge">
                    <FileText size={12} aria-hidden="true" />
                    备注
                  </Badge>
                )}
              </div>

              <div className="client-policy-entry">
                <div>
                  <strong><Gauge size={14} aria-hidden="true" /> 限速与时段</strong>
                  <span>{selectedPolicy ? policySummary(selectedPolicy) : '未设置'}</span>
                </div>
                {editable && (
                  <button type="button" className="btn btn-sm btn-secondary" onClick={() => setPolicyOpen(true)}>
                    配置
                  </button>
                )}
              </div>

              <ClientGroupsPanel
                key={selected.id}
                clientId={selected.id}
                metadata={selectedMetadata}
                groups={allGroups}
                editable={editable}
                onSaved={applyClientMetadata}
              />

              {liveInventory ? (
                <section className="detail-section">
                  <h4>网络身份</h4>
                  <dl className="detail-list">
                    <div><dt>主 IP 地址</dt><dd className="mono">{selected.ip || '未知'}</dd></div>
                    {selectedIps.length > 1 && <div><dt>全部 IP</dt><dd className="mono">{selectedIps.join(', ')}</dd></div>}
                    <div><dt>MAC 地址</dt><dd className="mono">{selected.mac || '未知'}</dd></div>
                    <div><dt>主机名</dt><dd className="mono">{hostnameLabel(selected)}</dd></div>
                    <div><dt>厂商识别</dt><dd>{selected.vendor && selected.vendor.trim() ? selected.vendor : '未识别'}</dd></div>
                    <div><dt>邻居接口</dt><dd className="mono">{selected.interface ?? '未关联'}</dd></div>
                    <div><dt>最近观测</dt><dd>{timeAgo(selected.lastSeen)}（{formatDateTime(selected.lastSeen)}）</dd></div>
                    <div><dt>首次发现</dt><dd>{selected.firstSeen > 0 ? formatDateTime(selected.firstSeen) : '无记录'}</dd></div>
                  </dl>
                </section>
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
                    <h4>累计流量</h4>
                    <div className="client-traffic-grid">
                      <div>
                        <span><ArrowDown size={13} /> 累计下行</span>
                        <strong>{formatBytes(selected.downloadBytes, 2)}</strong>
                        <div className="mini-bar"><span className="down" style={{ width: `${selected.downloadBytes + selected.uploadBytes > 0 ? (selected.downloadBytes / (selected.downloadBytes + selected.uploadBytes)) * 100 : 0}%` }} /></div>
                      </div>
                      <div>
                        <span><ArrowUp size={13} /> 累计上行</span>
                        <strong>{formatBytes(selected.uploadBytes, 2)}</strong>
                        <div className="mini-bar up"><span className="up" style={{ width: `${selected.downloadBytes + selected.uploadBytes > 0 ? (selected.uploadBytes / (selected.downloadBytes + selected.uploadBytes)) * 100 : 0}%` }} /></div>
                      </div>
                    </div>
                  </section>
                </>
              )}

              <section className="detail-section">
                <div className="detail-section-head">
                  <h4>最近 24 小时会话</h4>
                  <span>{recentFlows.data?.total ?? 0} 条</span>
                </div>
                {recentFlows.loading && !recentFlows.data && (
                  <div className="inline-loading"><Spinner size={15} /> 正在读取会话…</div>
                )}
                {recentFlows.error && <Notice tone="warning" compact>{recentFlows.error}</Notice>}
                {recentFlows.data && recentFlows.data.items.length === 0 && (
                  <p className="detail-readonly">最近 24 小时没有会话记录。</p>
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
            </div>
          );
        })()}
      </Drawer>

      {policyOpen && selected && (
        <ClientPolicyDialog
          key={selected.id}
          client={{ id: selected.id, name: selected.name, ip: selected.ip, mac: selected.mac }}
          policy={selectedPolicy ?? null}
          supported={policiesApi.data?.supported}
          supportedReason={policiesApi.data?.reason}
          defaultTimezone={policiesApi.data?.timezone}
          onSaved={(saved) => applyPolicy(selected.id, saved)}
          onClose={() => setPolicyOpen(false)}
        />
      )}

      <ConfirmDialog
        open={Boolean(selected) && isolationConfirmOpen}
        title={selected ? (selectedQuarantined ? `解除拉黑 ${selected.name}？` : `拉黑 ${selected.name}？`) : ''}
        description={selected ? (
          selectedQuarantined ? (
            <>将暂存移除该终端的托管拉黑规则，应用并确认后恢复其转发访问。</>
          ) : (
            <>将暂存一条转发链 <code className="mono">drop</code> 规则，应用并确认后丢弃来自 <code className="mono">{selected.ip}</code> 的转发流量；同网段二层流量不受影响。</>
          )
        ) : undefined}
        confirmLabel={selectedQuarantined ? '解除拉黑' : '拉黑'}
        tone={selectedQuarantined ? 'primary' : 'danger'}
        busy={actionBusy}
        onClose={() => { if (!actionBusy) setIsolationConfirmOpen(false); }}
        onConfirm={() => void handleIsolation()}
      />

      <Modal
        open={Boolean(selected) && reservationOpen}
        onClose={closeReservationModal}
        title="固定 IP"
        subtitle={selected ? `${selected.name} · ${selected.ip}` : undefined}
        icon={<Pin size={19} />}
        size="sm"
        closeDisabled={Boolean(reservationBusy)}
        footer={
          <>
            {reservationEditingId && (
              <button
                type="button"
                className="btn btn-danger client-reservation-remove"
                onClick={() => void handleReservationRemove()}
                disabled={Boolean(reservationBusy)}
              >
                {reservationBusy === 'remove' && <Spinner size={15} />}
                移除固定 IP
              </button>
            )}
            <button type="button" className="btn btn-secondary" onClick={closeReservationModal} disabled={Boolean(reservationBusy)}>
              取消
            </button>
            <button
              type="submit"
              form="client-reservation-form"
              className="btn btn-primary"
              disabled={Boolean(reservationBusy) || !selectedPool}
            >
              {reservationBusy === 'save' && <Spinner size={15} />}
              保存
            </button>
          </>
        }
      >
        <form id="client-reservation-form" className="client-reservation-form" onSubmit={handleReservationSave}>
          {reservationError && <Notice tone="danger" compact>{reservationError}</Notice>}
          {reservationEditingId && <p className="client-reservation-note">已固定，保存将更新当前映射，也可移除。</p>}
          {pools.length === 0 && <Notice tone="warning" compact>当前没有可用的 DHCP 地址池。</Notice>}
          <label className="field">
            <span className="field-label">DHCP 地址池</span>
            <select
              className="select"
              value={reservationPoolId}
              onChange={(event) => setReservationPoolId(event.target.value)}
              disabled={Boolean(reservationBusy) || pools.length === 0}
            >
              {pools.length === 0 && <option value="">无可用地址池</option>}
              {pools.map((pool) => (
                <option key={pool.id} value={pool.id}>{pool.networkName} · {pool.subnet}</option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">IP 地址</span>
            <input
              className="input mono"
              value={reservationIp}
              onChange={(event) => setReservationIp(event.target.value)}
              placeholder="10.10.10.50"
              spellCheck={false}
              disabled={Boolean(reservationBusy)}
              data-autofocus
            />
          </label>
          <label className="field">
            <span className="field-label">主机名 / 映射名</span>
            <input
              className="input"
              value={reservationHostnameValue}
              onChange={(event) => setReservationHostnameValue(event.target.value)}
              placeholder="例如 nas-office"
              maxLength={32}
              disabled={Boolean(reservationBusy)}
            />
          </label>
          <label className="field">
            <span className="field-label">MAC 地址</span>
            <input
              className="input mono"
              value={reservationMac}
              onChange={(event) => setReservationMac(event.target.value)}
              placeholder="A8:60:B6:1C:4E:21"
              spellCheck={false}
              disabled={Boolean(reservationBusy)}
            />
          </label>
        </form>
      </Modal>
    </div>
  );
}
