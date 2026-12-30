import { useEffect, useState, type FormEvent } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  Cable,
  Info,
  Link2,
  Lock,
  Network,
  Pencil,
  Plus,
  Power,
  PowerOff,
  Radio,
  RefreshCw,
  Trash2,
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
  Spinner,
} from '../components/ui';
import { useApi } from '../hooks/useApi';
import { useAuth, canWrite } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatBits, formatBytes, formatNumber } from '../lib/format';
import type { ChangeInput, InterfaceAddress, InterfaceInfo } from '../../shared/types';
import '../styles/secondary.css';

type VirtualInterfaceType = 'dummy' | 'bridge';

type PendingInterfaceAction =
  | { kind: 'admin'; iface: InterfaceInfo; nextEnabled: boolean }
  | { kind: 'delete'; iface: InterfaceInfo }
  | { kind: 'member-add'; bridge: InterfaceInfo; member: InterfaceInfo }
  | { kind: 'member-remove'; bridge: InterfaceInfo; memberName: string };

const VIRTUAL_NAME_PATTERNS: Record<VirtualInterfaceType, RegExp> = {
  dummy: /^dum(?:0|[1-9]\d{0,3})$/,
  bridge: /^br(?:0|[1-9]\d{0,3})$/,
};

function nextVirtualName(type: VirtualInterfaceType, interfaces: InterfaceInfo[]): string {
  const prefix = type === 'dummy' ? 'dum' : 'br';
  const used = new Set(interfaces.map((iface) => iface.name));
  for (let i = 0; i < 10000; i += 1) {
    const candidate = `${prefix}${i}`;
    if (!used.has(candidate)) return candidate;
  }
  return `${prefix}0`;
}

function typeLabel(type: string): string {
  const map: Record<string, string> = {
    ethernet: '以太网接口',
    wireguard: 'WireGuard 隧道',
    loopback: '回环接口',
    bridge: '网桥',
    bonding: '链路聚合',
    vlan: 'VLAN 子接口',
    pppoe: 'PPPoE 会话',
    veth: 'veth 虚拟接口',
    tunnel: '隧道接口',
    dummy: '虚拟接口',
  };
  return map[type] ?? type;
}

function ifaceIcon(iface: InterfaceInfo) {
  if (iface.type === 'ethernet') return Cable;
  if (iface.type === 'wireguard') return Radio;
  return Network;
}

/** up/down/unknown are shown as measured; "unknown" is never relabelled as configured/online. */
function statusOf(iface: InterfaceInfo) {
  if (iface.operStatus === 'up') return { label: '在线', tone: 'success' as const };
  if (iface.operStatus === 'down') return { label: '离线', tone: 'neutral' as const };
  return { label: '未知', tone: 'info' as const };
}

const ORIGIN_META: Record<string, { label: string; tone: string }> = {
  'config+runtime': { label: '配置 + 运行态', tone: 'success' },
  'config-only': { label: '仅配置 · 内核未发现', tone: 'warning' },
  'runtime-only': { label: '仅运行态 · 未在配置', tone: 'info' },
  unknown: { label: '运行态未知', tone: 'info' },
};

function isLiveInterface(iface: InterfaceInfo): boolean {
  return typeof iface.origin === 'string' && iface.origin !== 'demo';
}

function bytesOrUnknown(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '未知';
  return formatBytes(value, digits);
}

function countOrUnknown(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '未知';
  return formatNumber(value);
}

function yesNoUnknown(value: boolean | null | undefined): string {
  if (value === null || value === undefined) return '未知';
  return value ? '是' : '否';
}

function addressFlags(address: InterfaceAddress): string[] {
  const flags: string[] = [];
  if (address.dynamic) flags.push('动态');
  if (address.deprecated) flags.push('已弃用');
  if (address.tentative) flags.push('待验证');
  if (address.dadFailed) flags.push('DAD 失败');
  return flags;
}

function AddressChip({ address }: { address: InterfaceAddress }) {
  const flags = addressFlags(address);
  const title = [
    `内核观测地址 · ${address.family.toUpperCase()}`,
    address.scope ? `scope ${address.scope}` : '',
    address.peer ? `peer ${address.peer}` : '',
    flags.length > 0 ? flags.join(' / ') : '非动态获取',
  ].filter(Boolean).join(' · ');
  return (
    <span className={cx('addr-chip mono', address.dynamic && 'is-dynamic', address.deprecated && 'is-deprecated')} title={title}>
      {address.cidr || address.local}
      {address.dynamic && <em>动态</em>}
      {address.deprecated && <em>已弃用</em>}
      {address.tentative && <em>待验证</em>}
      {address.dadFailed && <em>DAD 失败</em>}
    </span>
  );
}

function speedLabel(iface: InterfaceInfo): string {
  return iface.speedMbps ? (iface.speedMbps >= 1000 ? `${iface.speedMbps / 1000} Gbps` : `${iface.speedMbps} Mbps`) : '逻辑接口';
}

function errorCounts(iface: InterfaceInfo): string {
  const rx = iface.rxErrors;
  const tx = iface.txErrors;
  if ((rx === null || rx === undefined) && (tx === null || tx === undefined)) return '未知';
  return `${countOrUnknown(rx)} / ${countOrUnknown(tx)}`;
}

function dropCounts(iface: InterfaceInfo): string {
  const rx = iface.rxDrops;
  const tx = iface.txDrops;
  if ((rx === null || rx === undefined) && (tx === null || tx === undefined)) return '未知';
  return `${countOrUnknown(rx)} / ${countOrUnknown(tx)}`;
}

export function InterfacesPage() {
  useDocumentTitle('接口管理');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const selectedName = searchParams.get('iface');
  const { data, error, loading, refreshing, refetch } = useApi<InterfaceInfo[]>('/interfaces', { refreshMs: 5000 });
  const [description, setDescription] = useState('');
  const [saving, setSaving] = useState(false);
  const [pendingAction, setPendingAction] = useState<PendingInterfaceAction | null>(null);
  const [actionBusy, setActionBusy] = useState(false);
  const [createOpen, setCreateOpen] = useState(false);
  const [createType, setCreateType] = useState<VirtualInterfaceType>('dummy');
  const [createName, setCreateName] = useState('');
  const [createAddress, setCreateAddress] = useState('');
  const [createDescription, setCreateDescription] = useState('');
  const [createEnabled, setCreateEnabled] = useState(true);
  const [createMembers, setCreateMembers] = useState<string[]>([]);
  const [createError, setCreateError] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const [bridgeChoice, setBridgeChoice] = useState('');
  const [memberChoice, setMemberChoice] = useState('');

  const interfaces = data ?? [];
  const canManage = canWrite(user?.role);
  const selected = interfaces.find((iface) => iface.name === selectedName) ?? null;
  const eligibleMembers = interfaces.filter((iface) => iface.config?.bridgeMember);
  const writableBridges = interfaces.filter(
    (iface) => iface.type === 'bridge' && iface.configured !== false && !iface.config?.management,
  );

  useEffect(() => {
    if (selected) setDescription(selected.description);
  }, [selected?.name, selected?.description]);

  useEffect(() => {
    setBridgeChoice('');
    setMemberChoice('');
  }, [selectedName]);

  const openInterface = (name: string) => setSearchParams({ iface: name }, { replace: true });
  const closeInterface = () => setSearchParams({}, { replace: true });

  const handleStage = async () => {
    if (!selected) return;
    if (description.trim() === selected.description) {
      toast.info('接口描述没有变化。');
      return;
    }
    setSaving(true);
    try {
      const change = await changes.stage({
        type: 'interface.description.set',
        payload: { name: selected.name, description: description.trim() },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      closeInterface();
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存更改');
    } finally {
      setSaving(false);
    }
  };

  const openCreate = () => {
    setCreateType('dummy');
    setCreateName(nextVirtualName('dummy', interfaces));
    setCreateAddress('');
    setCreateDescription('');
    setCreateEnabled(true);
    setCreateMembers([]);
    setCreateError(null);
    setCreateOpen(true);
  };

  const changeCreateType = (next: VirtualInterfaceType) => {
    setCreateType(next);
    setCreateName(nextVirtualName(next, interfaces));
    setCreateMembers([]);
    setCreateError(null);
  };

  const toggleCreateMember = (name: string) => {
    setCreateMembers((current) => (current.includes(name) ? current.filter((item) => item !== name) : [...current, name]));
  };

  const handleCreate = async (event: FormEvent) => {
    event.preventDefault();
    if (!canManage || creating) return;
    const name = createName.trim();
    const address = createAddress.trim();
    const descriptionValue = createDescription.trim();
    if (!VIRTUAL_NAME_PATTERNS[createType].test(name)) {
      setCreateError(createType === 'dummy' ? 'dummy 接口名须为 dum 加 1–4 位数字，例如 dum0。' : '网桥名须为 br 加 1–4 位数字，例如 br0。');
      return;
    }
    if (!address && !descriptionValue && !(createType === 'bridge' && createMembers.length > 0)) {
      setCreateError('请至少填写 IPv4 地址或描述（网桥也可选择空闲成员）。');
      return;
    }
    setCreating(true);
    setCreateError(null);
    try {
      const input: ChangeInput = {
        type: 'interface.virtual.create',
        payload: {
          type: createType,
          name,
          address: address || undefined,
          description: descriptionValue || undefined,
          members: createType === 'bridge' && createMembers.length > 0 ? createMembers : undefined,
          enabled: createEnabled,
        },
      };
      const change = await changes.stage(input);
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      setCreateOpen(false);
      refetch();
    } catch (err) {
      setCreateError(errorMessage(err));
    } finally {
      setCreating(false);
    }
  };

  const handlePendingConfirm = async () => {
    if (!pendingAction || !canManage || actionBusy) return;
    let input: ChangeInput;
    switch (pendingAction.kind) {
      case 'admin':
        input = { type: 'interface.admin.set', payload: { name: pendingAction.iface.name, enabled: pendingAction.nextEnabled } };
        break;
      case 'delete': {
        const ifaceType = pendingAction.iface.type;
        if (ifaceType !== 'dummy' && ifaceType !== 'bridge') {
          toast.error('仅 dummy 与网桥接口可删除。', '无法暂存更改');
          setPendingAction(null);
          return;
        }
        input = { type: 'interface.virtual.delete', payload: { type: ifaceType, name: pendingAction.iface.name } };
        break;
      }
      case 'member-add':
        input = {
          type: 'interface.bridge.member.set',
          payload: { bridge: pendingAction.bridge.name, member: pendingAction.member.name, attached: true },
        };
        break;
      case 'member-remove':
        input = {
          type: 'interface.bridge.member.set',
          payload: { bridge: pendingAction.bridge.name, member: pendingAction.memberName, attached: false },
        };
        break;
    }
    setActionBusy(true);
    try {
      const change = await changes.stage(input);
      toast.info(`“${change.title}”已暂存，请在页面底部应用更改。`, '已加入变更队列');
      if (pendingAction.kind === 'delete') closeInterface();
      setPendingAction(null);
      refetch();
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存更改');
    } finally {
      setActionBusy(false);
    }
  };

  const pendingMeta = (() => {
    if (!pendingAction) return null;
    switch (pendingAction.kind) {
      case 'admin':
        return pendingAction.nextEnabled
          ? {
              title: `暂存启用接口 ${pendingAction.iface.name}？`,
              confirmLabel: '暂存启用',
              tone: 'primary' as const,
              description: (
                <>
                  将启用 <strong className="mono">{pendingAction.iface.name}</strong>。应用时会重新执行接口配置脚本，链路可能短暂抖动；未确认时 guardd 会自动回滚。应用前不影响路由器。
                </>
              ),
            }
          : {
              title: `暂存禁用接口 ${pendingAction.iface.name}？`,
              confirmLabel: '暂存禁用',
              tone: 'danger' as const,
              description: (
                <>
                  禁用 <strong className="mono">{pendingAction.iface.name}</strong> 会中断该接口承载的流量；若管理连接经过此接口将失联。未确认时 guardd 会自动回滚到应用前配置。应用前不影响路由器。
                </>
              ),
            };
      case 'delete':
        return {
          title: `暂存删除虚拟接口 ${pendingAction.iface.name}？`,
          confirmLabel: '暂存删除',
          tone: 'danger' as const,
          description: (
            <>
              将删除 <strong className="mono">{pendingAction.iface.name}</strong> 的全部配置与地址
              {pendingAction.iface.type === 'bridge' ? '；网桥还会解除所有成员绑定' : ''}。应用并确认后才会写入路由器，未确认时 guardd 会自动回滚。
            </>
          ),
        };
      case 'member-add':
        return {
          title: `将 ${pendingAction.member.name} 加入网桥 ${pendingAction.bridge.name}？`,
          confirmLabel: '暂存绑定',
          tone: 'danger' as const,
          description: (
            <>
              绑定 <strong className="mono">{pendingAction.member.name}</strong> 为网桥 <strong className="mono">{pendingAction.bridge.name}</strong> 的成员，会重新应用网桥与成员接口脚本，相关链路可能短暂中断；未确认时 guardd 会自动回滚。应用前不影响路由器。
            </>
          ),
        };
      case 'member-remove':
        return {
          title: `从网桥 ${pendingAction.bridge.name} 移除 ${pendingAction.memberName}？`,
          confirmLabel: '暂存解绑',
          tone: 'danger' as const,
          description: (
            <>
              解除 <strong className="mono">{pendingAction.memberName}</strong> 在网桥 <strong className="mono">{pendingAction.bridge.name}</strong> 上的成员关系，会重新应用网桥与成员接口脚本，相关链路可能短暂中断；未确认时 guardd 会自动回滚。应用前不影响路由器。
            </>
          ),
        };
    }
  })();

  const upCount = interfaces.filter((iface) => iface.operStatus === 'up').length;
  const downCount = interfaces.filter((iface) => iface.operStatus === 'down').length;
  const unknownCount = interfaces.filter((iface) => iface.operStatus !== 'up' && iface.operStatus !== 'down').length;
  const knownRates = interfaces.filter((iface) => iface.rxBps !== null && iface.rxBps !== undefined && iface.txBps !== null && iface.txBps !== undefined);
  const totalRx = knownRates.reduce((sum, iface) => sum + (iface.rxBps ?? 0), 0);
  const totalTx = knownRates.reduce((sum, iface) => sum + (iface.txBps ?? 0), 0);
  let maxUtil: { name: string; value: number } | null = null;
  for (const iface of interfaces) {
    if (!iface.speedMbps || iface.rxBps === null || iface.rxBps === undefined || iface.txBps === null || iface.txBps === undefined) continue;
    const value = (Math.max(iface.rxBps, iface.txBps) / (iface.speedMbps * 1_000_000)) * 100;
    if (!maxUtil || value > maxUtil.value) maxUtil = { name: iface.name, value };
  }
  const errorsKnown = interfaces.some((iface) => iface.rxErrors !== null && iface.rxErrors !== undefined || iface.txErrors !== null && iface.txErrors !== undefined);
  const errorTotal = interfaces.reduce((sum, iface) => sum + (iface.rxErrors ?? 0) + (iface.txErrors ?? 0), 0);
  const liveModel = interfaces.some((iface) => typeof iface.origin === 'string');
  const demoModel = interfaces.some((iface) => iface.origin === 'demo') && !interfaces.some((iface) => typeof iface.origin === 'string' && iface.origin !== 'demo');

  return (
    <div className="page interfaces-page">
      <PageHeader
        title="接口管理"
        description="查看接口状态、地址与流量；启停接口、创建虚拟接口、绑定 LAN 与修改描述。"
        actions={
          <>
            <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
              {refreshing ? '同步中' : '刷新状态'}
            </button>
            <button
              type="button"
              className="btn btn-primary"
              onClick={openCreate}
              disabled={!canManage || loading || !data}
              title={!canManage ? '只读账号不可创建接口' : undefined}
            >
              <Plus size={16} />
              新建虚拟接口
            </button>
          </>
        }
      />

      {loading && !data && <LoadingState label="正在读取接口状态…" rows={4} />}
      {error && !data && <ErrorState message={error} onRetry={refetch} />}

      {data && (
        <>
          {liveModel && (
            <div className="iface-source-note" role="note">
              <Info size={14} aria-hidden="true" />
              <span>
                {demoModel
                  ? '演示数据，不代表真实设备。'
                  : '配置来自 VyOS，状态与流量来自实时观测；无数据时显示“未知”。'}
              </span>
            </div>
          )}

          <section className="sec-strip" aria-label="接口汇总">
            <span className="sec-stat">
              <span>接口总数</span>
              <strong>{interfaces.length}<small> 个</small></strong>
              {interfaces.length > 0 && (
                <em>
                  {upCount} 个在线{downCount > 0 ? ` · ${downCount} 个离线` : ''}{unknownCount > 0 ? ` · ${unknownCount} 个状态未知` : ''}
                </em>
              )}
            </span>
            <span className="sec-stat">
              <span>聚合吞吐（观测到的接口）</span>
              <strong>{knownRates.length > 0 ? formatBits(totalRx + totalTx) : '未知'}</strong>
              {knownRates.length > 0 && <em>↓ {formatBits(totalRx)} · ↑ {formatBits(totalTx)} · {knownRates.length}/{interfaces.length} 个接口有速率</em>}
            </span>
            <span className="sec-stat">
              <span>最高链路利用率</span>
              <strong>{maxUtil ? `${maxUtil.value.toFixed(1)}%` : '未知'}</strong>
              {maxUtil && <em>{maxUtil.name} · {speedLabel(interfaces.find((iface) => iface.name === maxUtil!.name)!)}</em>}
            </span>
            <span className="sec-stat">
              <span>收发错误（已观测）</span>
              <strong>{errorsKnown ? formatNumber(errorTotal) : '未知'}</strong>
              {errorsKnown && errorTotal > 0 && <em>建议检查物理链路</em>}
            </span>
          </section>

          {interfaces.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={Cable}
                title="没有可展示的接口"
                description="没有可展示的接口。"
              />
            </div>
          ) : (
            <section className="iface-grid" aria-label="接口列表">
              {interfaces.map((iface) => {
                const Icon = ifaceIcon(iface);
                const status = statusOf(iface);
                const active = iface.adminUp && iface.operStatus === 'up';
                const maxRate = iface.speedMbps ? iface.speedMbps * 1_000_000 : null;
                const rxUtil = active && maxRate && iface.rxBps !== null && iface.rxBps !== undefined ? Math.min(100, (iface.rxBps / maxRate) * 100) : null;
                const txUtil = active && maxRate && iface.txBps !== null && iface.txBps !== undefined ? Math.min(100, (iface.txBps / maxRate) * 100) : null;
                const live = isLiveInterface(iface);
                const originMeta = typeof iface.origin === 'string' ? ORIGIN_META[iface.origin] : undefined;
                const runtimeAddresses = Array.isArray(iface.runtimeAddresses) ? iface.runtimeAddresses : [];
                const runtimeKnown = iface.runtimeAvailable === true;
                const showRuntime = live && iface.addressesSource === 'runtime';
                const showConfigFallback = live && !showRuntime;
                return (
                  <article
                    key={iface.name}
                    className={cx('card iface-card', selectedName === iface.name && 'is-selected', !iface.adminUp && 'is-disabled')}
                    onClick={() => openInterface(iface.name)}
                  >
                    <div className="iface-card-top">
                      <span className={cx('iface-card-icon', iface.type === 'wireguard' && 'is-wireguard', !active && 'is-muted')}>
                        <Icon size={21} />
                      </span>
                      <div className="iface-card-title">
                        <div>
                          <h3>{iface.name}</h3>
                          <Badge tone={status.tone} dot>{status.label}</Badge>
                          {!iface.adminUp && <Badge tone="warning">已禁用</Badge>}
                          {iface.config?.management && (
                            <span title="管理接口或管理桥/聚合成员，受保护">
                              <Badge tone="info"><Lock size={11} /> 管理口</Badge>
                            </span>
                          )}
                          {live && originMeta && <Badge tone={originMeta.tone}>{originMeta.label}</Badge>}
                        </div>
                        <p>{iface.description || (live && !iface.configured ? '未在 VyOS 配置中声明' : '未填写接口描述')}</p>
                      </div>
                      <span className="iface-type-label">{typeLabel(iface.type)}</span>
                    </div>

                    <div className="iface-addresses">
                      {showRuntime ? (
                        runtimeAddresses.length > 0 ? (
                          runtimeAddresses.map((address, index) => <AddressChip key={`${address.cidr}-${index}`} address={address} />)
                        ) : (
                          <span className="addr-chip addr-empty">内核未分配地址</span>
                        )
                      ) : iface.addresses.length > 0 ? (
                        <>
                          {iface.addresses.map((address) => (
                            <span key={address} className="addr-chip mono">{address}</span>
                          ))}
                          {showConfigFallback && (
                            <span className="addr-source-tag" title={runtimeKnown ? '内核中无该接口地址' : '运行态未知，显示的是配置地址'}>
                              配置地址{runtimeKnown ? ' · 内核无地址' : ' · 运行态未知'}
                            </span>
                          )}
                        </>
                      ) : (
                        <span className="addr-chip addr-empty">{showConfigFallback ? '无运行地址 · 运行态未知' : '未配置三层地址'}</span>
                      )}
                    </div>

                    <div className="iface-rate-grid">
                      <div className="iface-rate rx">
                        <span className="rate-label"><ArrowDown size={13} /> 入站 RX</span>
                        <strong>{iface.rxBps === null || iface.rxBps === undefined ? '—' : formatBits(iface.rxBps)}</strong>
                        <div className="rate-track">
                          <span style={{ width: `${rxUtil === null ? 0 : Math.max(active && rxUtil > 0 ? 2 : 0, rxUtil)}%` }} />
                        </div>
                        <em>{rxUtil === null ? '未知利用率' : `利用率 ${rxUtil.toFixed(1)}%`}</em>
                      </div>
                      <div className="iface-rate tx">
                        <span className="rate-label"><ArrowUp size={13} /> 出站 TX</span>
                        <strong>{iface.txBps === null || iface.txBps === undefined ? '—' : formatBits(iface.txBps)}</strong>
                        <div className="rate-track">
                          <span style={{ width: `${txUtil === null ? 0 : Math.max(active && txUtil > 0 ? 2 : 0, txUtil)}%` }} />
                        </div>
                        <em>{txUtil === null ? '未知利用率' : `利用率 ${txUtil.toFixed(1)}%`}</em>
                      </div>
                    </div>

                    <div className="iface-counter-row" aria-label="收发计数">
                      <span><em>RX 累计</em><strong>{bytesOrUnknown(iface.rxBytes)}</strong></span>
                      <span><em>TX 累计</em><strong>{bytesOrUnknown(iface.txBytes)}</strong></span>
                      <span><em>错误 RX/TX</em><strong>{errorCounts(iface)}</strong></span>
                      <span><em>丢包 RX/TX</em><strong>{dropCounts(iface)}</strong></span>
                    </div>

                    <div className="iface-card-foot">
                      <span>{speedLabel(iface)}</span>
                      <i>·</i>
                      <span>MTU {iface.runtimeMTU ?? iface.mtu}</span>
                      {iface.mac && <><i>·</i><span className="mono">{iface.mac}</span></>}
                      {iface.master && <><i>·</i><span>桥接至 {iface.master}</span></>}
                      <span className="iface-card-actions">
                        {canManage && !iface.adminUp && iface.config?.admin && (
                          <button
                            type="button"
                            className="iface-quick-action"
                            onClick={(event) => {
                              event.stopPropagation();
                              setPendingAction({ kind: 'admin', iface, nextEnabled: true });
                            }}
                          >
                            <Power size={12} /> 启用
                          </button>
                        )}
                        {canManage && !iface.adminUp && iface.config && !iface.config.admin && (
                          <span className="iface-protected-hint" title={iface.config.adminReason || '受保护'}>
                            <Lock size={12} /> 受保护
                          </span>
                        )}
                        <button
                          type="button"
                          className="iface-edit-hint"
                          onClick={(event) => {
                            event.stopPropagation();
                            openInterface(iface.name);
                          }}
                        >
                          <Pencil size={13} /> 详情与描述
                        </button>
                      </span>
                    </div>
                  </article>
                );
              })}
            </section>
          )}
        </>
      )}

      <Drawer
        open={Boolean(selected)}
        onClose={closeInterface}
        title={selected ? selected.name : '接口详情'}
        subtitle={selected ? `${typeLabel(selected.type)} · ${speedLabel(selected)}` : undefined}
        icon={selected ? (() => { const Icon = ifaceIcon(selected); return <Icon size={19} />; })() : <Cable size={19} />}
        width={456}
        footer={
          selected ? (
            canWrite(user?.role) ? (
              <>
                <button type="button" className="btn btn-secondary" onClick={closeInterface} disabled={saving}>关闭</button>
                <button type="button" className="btn btn-primary" onClick={handleStage} disabled={saving || description.trim() === selected.description}>
                  {saving && <Spinner size={15} />}
                  暂存描述更改
                </button>
              </>
            ) : (
              <>
                <span className="drawer-footnote">只读账号不可修改</span>
                <button type="button" className="btn btn-secondary" onClick={closeInterface}>关闭</button>
              </>
            )
          ) : undefined
        }
      >
        {selected && (() => {
          const live = isLiveInterface(selected);
          const originMeta = typeof selected.origin === 'string' ? ORIGIN_META[selected.origin] : undefined;
          const runtimeAddresses = Array.isArray(selected.runtimeAddresses) ? selected.runtimeAddresses : [];
          const configuredAddresses = Array.isArray(selected.configuredAddresses) ? selected.configuredAddresses : [];
          const runtimeKnown = selected.runtimeAvailable === true;
          const runtimeFieldsKnown = live && (
            runtimeKnown
            || selected.operState !== null && selected.operState !== undefined
            || selected.carrier !== null && selected.carrier !== undefined
            || selected.lowerUp !== null && selected.lowerUp !== undefined
            || selected.runtimeMTU !== null && selected.runtimeMTU !== undefined
            || selected.master !== null && selected.master !== undefined
            || selected.kind !== null && selected.kind !== undefined
          );
          const currentMembers = selected.members ?? [];
          const bridgeMemberCandidates = eligibleMembers.filter((iface) => !currentMembers.includes(iface.name));
          return (
            <div className="iface-drawer">
              <div className="iface-detail-hero">
                <div className="iface-detail-status">
                  <Badge tone={statusOf(selected).tone} dot>{statusOf(selected).label}</Badge>
                  <span>{selected.adminUp ? '管理状态：启用' : '管理状态：已禁用'}</span>
                  {live && originMeta && <Badge tone={originMeta.tone}>{originMeta.label}</Badge>}
                  {live && selected.operState && <span className="mono iface-operstate">内核 operstate：{selected.operState}</span>}
                </div>
                <div className="iface-detail-rates">
                  <div>
                    <span><ArrowDown size={14} /> 实时入站</span>
                    <strong>{selected.rxBps === null || selected.rxBps === undefined ? '未知' : formatBits(selected.rxBps)}</strong>
                  </div>
                  <div>
                    <span><ArrowUp size={14} /> 实时出站</span>
                    <strong>{selected.txBps === null || selected.txBps === undefined ? '未知' : formatBits(selected.txBps)}</strong>
                  </div>
                </div>
              </div>

              <section className="detail-section">
                <h4>接口信息</h4>
                <dl className="detail-list">
                  <div><dt>接口类型</dt><dd>{typeLabel(selected.type)}</dd></div>
                  <div><dt>IP 地址</dt><dd className="mono">{selected.addresses.length > 0 ? selected.addresses.join(', ') : '无地址'}</dd></div>
                  {live && (
                    <>
                      <div>
                        <dt>地址来源</dt>
                        <dd>
                          {selected.addressesSource === 'runtime'
                            ? '内核实时地址'
                            : selected.addressesSource === 'config'
                              ? 'VyOS 配置地址（运行态未知或内核无地址）'
                              : '无地址来源'}
                        </dd>
                      </div>
                      <div>
                        <dt>配置地址</dt>
                        <dd className="mono">{configuredAddresses.length > 0 ? configuredAddresses.join(', ') : '无'}</dd>
                      </div>
                      <div>
                        <dt>运行地址</dt>
                        <dd className="mono">
                          {runtimeAddresses.length > 0
                            ? runtimeAddresses.map((address) => `${address.cidr || address.local}${address.dynamic ? '（动态）' : ''}${address.peer ? ` → peer ${address.peer}` : ''}`).join(', ')
                            : runtimeKnown ? '无' : '未知'}
                        </dd>
                      </div>
                    </>
                  )}
                  <div><dt>MAC 地址</dt><dd className="mono">{selected.mac ?? (live && selected.configuredMac ? `${selected.configuredMac}（配置）` : '不适用')}</dd></div>
                  {live && selected.configuredMac && selected.mac && selected.configuredMac !== selected.mac && (
                    <div><dt>配置 MAC</dt><dd className="mono">{selected.configuredMac}</dd></div>
                  )}
                  <div><dt>链路速率</dt><dd>{selected.speedMbps ? speedLabel(selected) : '逻辑接口'}</dd></div>
                  <div><dt>MTU</dt><dd>{selected.mtu}{live && selected.runtimeMTU !== null && selected.runtimeMTU !== undefined && selected.runtimeMTU !== selected.mtu ? `（内核 ${selected.runtimeMTU}）` : ''}</dd></div>
                </dl>
              </section>

              {live && (
                <section className="detail-section">
                  <h4>运行态（内核实时观测）</h4>
                  <dl className="detail-list">
                    <div><dt>内核 operstate</dt><dd className="mono">{selected.operState ?? '未知'}</dd></div>
                    <div><dt>载波 carrier</dt><dd>{yesNoUnknown(selected.carrier)}</dd></div>
                    <div><dt>LOWER_UP</dt><dd>{yesNoUnknown(selected.lowerUp)}</dd></div>
                    <div><dt>内核 MTU</dt><dd>{selected.runtimeMTU === null || selected.runtimeMTU === undefined ? '未知' : selected.runtimeMTU}</dd></div>
                    <div><dt>内核类型</dt><dd>{selected.kind || '未知'}</dd></div>
                    <div><dt>桥接/聚合成员关系</dt><dd>{selected.master ? `隶属于 ${selected.master}` : '无'}</dd></div>
                    <div><dt>运行态可用性</dt><dd>{runtimeFieldsKnown ? '已观测' : '未知'}</dd></div>
                  </dl>
                </section>
              )}

              <section className="detail-section">
                <h4>流量计数器</h4>
                <div className="counter-grid">
                  <div><span>累计入站</span><strong>{bytesOrUnknown(selected.rxBytes)}</strong></div>
                  <div><span>累计出站</span><strong>{bytesOrUnknown(selected.txBytes)}</strong></div>
                  <div><span>入站错误</span><strong>{countOrUnknown(selected.rxErrors)}</strong></div>
                  <div><span>出站错误</span><strong>{countOrUnknown(selected.txErrors)}</strong></div>
                  <div><span>入站丢包</span><strong>{countOrUnknown(selected.rxDrops)}</strong></div>
                  <div><span>出站丢包</span><strong>{countOrUnknown(selected.txDrops)}</strong></div>
                  <div><span>入站包数</span><strong>{countOrUnknown(selected.rxPackets)}</strong></div>
                  <div><span>出站包数</span><strong>{countOrUnknown(selected.txPackets)}</strong></div>
                </div>
                <p className="iface-counter-note">内核累计值，非实时速率。</p>
              </section>

              <section className="detail-section">
                <h4>接口配置</h4>
                {!selected.config ? (
                  <p className="detail-readonly">当前后端未提供接口配置能力信息。</p>
                ) : (
                  <div className="iface-config">
                    {selected.config.management && (
                      <Notice tone="warning" compact>
                        管理接口或管理桥/聚合成员受保护：不可禁用、删除或变更桥接关系；如已禁用仍可启用。
                      </Notice>
                    )}
                    {canManage ? (
                      <div className="iface-action-row">
                        <button
                          type="button"
                          className={cx('btn', selected.adminUp ? 'btn-secondary' : 'btn-primary')}
                          disabled={!selected.config.admin || actionBusy}
                          title={!selected.config.admin ? selected.config.adminReason : undefined}
                          onClick={() => setPendingAction({ kind: 'admin', iface: selected, nextEnabled: !selected.adminUp })}
                        >
                          {selected.adminUp ? <PowerOff size={15} /> : <Power size={15} />}
                          {selected.adminUp ? '禁用接口' : '启用接口'}
                        </button>
                        {(selected.type === 'dummy' || selected.type === 'bridge') && (
                          <button
                            type="button"
                            className="btn btn-danger"
                            disabled={!selected.config.delete || actionBusy}
                            title={!selected.config.delete ? selected.config.deleteReason : undefined}
                            onClick={() => setPendingAction({ kind: 'delete', iface: selected })}
                          >
                            <Trash2 size={15} />
                            删除虚拟接口
                          </button>
                        )}
                      </div>
                    ) : (
                      <p className="detail-readonly">只读账号不可修改接口配置。</p>
                    )}
                    {!selected.config.admin && selected.config.adminReason && (
                      <p className="iface-cap-reason">{selected.config.adminReason}</p>
                    )}
                    {canManage && (selected.type === 'dummy' || selected.type === 'bridge') && !selected.config.delete && selected.config.deleteReason && (
                      <p className="iface-cap-reason">{selected.config.deleteReason}</p>
                    )}

                    {selected.type === 'bridge' && (
                      <div className="iface-members">
                        <div className="iface-members-head">
                          <span>网桥成员</span>
                          <em>{currentMembers.length} 个</em>
                        </div>
                        {currentMembers.length === 0 ? (
                          <p className="iface-hint">当前没有成员接口。</p>
                        ) : (
                          <div className="iface-member-list">
                            {currentMembers.map((memberName) => {
                              const memberIface = interfaces.find((iface) => iface.name === memberName);
                              const protectedMember = memberIface?.config?.management === true;
                              return (
                                <span key={memberName} className="iface-member-chip">
                                  <span className="mono">{memberName}</span>
                                  {canManage && (
                                    <button
                                      type="button"
                                      className="iface-chip-action"
                                      disabled={actionBusy || protectedMember}
                                      title={protectedMember ? '管理接口或管理成员受保护，不可解绑' : `从 ${selected.name} 移除 ${memberName}`}
                                      onClick={() => setPendingAction({ kind: 'member-remove', bridge: selected, memberName })}
                                    >
                                      移除
                                    </button>
                                  )}
                                </span>
                              );
                            })}
                          </div>
                        )}
                        {canManage && (
                          <>
                            {bridgeMemberCandidates.length === 0 ? (
                              <p className="iface-hint">暂无可加入的以太网口：需先禁用空闲、无地址且未承载管理或 PPPoE 等用途的以太网端口。</p>
                            ) : (
                              <div className="iface-member-add">
                                <select
                                  className="input"
                                  value={memberChoice}
                                  onChange={(event) => setMemberChoice(event.target.value)}
                                  disabled={actionBusy}
                                  aria-label="选择要加入网桥的以太网接口"
                                >
                                  <option value="">选择空闲以太网口…</option>
                                  {bridgeMemberCandidates.map((iface) => (
                                    <option key={iface.name} value={iface.name}>
                                      {iface.name}{iface.description ? ` · ${iface.description}` : ''}
                                    </option>
                                  ))}
                                </select>
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-sm"
                                  disabled={actionBusy || !bridgeMemberCandidates.some((iface) => iface.name === memberChoice)}
                                  onClick={() => {
                                    const member = bridgeMemberCandidates.find((iface) => iface.name === memberChoice);
                                    if (member) setPendingAction({ kind: 'member-add', bridge: selected, member });
                                  }}
                                >
                                  <Link2 size={14} /> 加入网桥
                                </button>
                              </div>
                            )}
                            <p className="iface-hint">仅支持已禁用、无地址且未承载管理的空闲以太网口；dummy 不能作为网桥成员。</p>
                          </>
                        )}
                      </div>
                    )}

                    {selected.type === 'ethernet' && (
                      <div className="iface-members">
                        <div className="iface-members-head">
                          <span>加入网桥</span>
                        </div>
                        {selected.config.bridgeMember ? (
                          canManage ? (
                            writableBridges.length === 0 ? (
                              <p className="iface-hint">暂无可用网桥，请先新建网桥（brN）。</p>
                            ) : (
                              <div className="iface-member-add">
                                <select
                                  className="input"
                                  value={bridgeChoice}
                                  onChange={(event) => setBridgeChoice(event.target.value)}
                                  disabled={actionBusy}
                                  aria-label="选择要绑定的网桥"
                                >
                                  <option value="">选择网桥…</option>
                                  {writableBridges.map((bridge) => (
                                    <option key={bridge.name} value={bridge.name}>
                                      {bridge.name}{bridge.description ? ` · ${bridge.description}` : ''}
                                    </option>
                                  ))}
                                </select>
                                <button
                                  type="button"
                                  className="btn btn-secondary btn-sm"
                                  disabled={actionBusy || !writableBridges.some((bridge) => bridge.name === bridgeChoice)}
                                  onClick={() => {
                                    const bridge = writableBridges.find((item) => item.name === bridgeChoice);
                                    if (bridge) setPendingAction({ kind: 'member-add', bridge, member: selected });
                                  }}
                                >
                                  <Link2 size={14} /> 绑定到网桥
                                </button>
                              </div>
                            )
                          ) : (
                            <p className="iface-hint">只读账号不可绑定网桥。</p>
                          )
                        ) : (
                          <p className="iface-hint">{selected.config.bridgeMemberReason || '当前不可加入网桥。'}</p>
                        )}
                      </div>
                    )}
                  </div>
                )}
              </section>

              <section className="detail-section">
                <h4>接口描述</h4>
                {canWrite(user?.role) && (
                  <div className="warn-box" role="note">
                    <strong>修改描述会重新应用接口配置。</strong> DHCP/管理口可能短暂断网，请保留本地控制台或备用访问；回滚也会重新应用接口。
                  </div>
                )}
                {canWrite(user?.role) ? (
                  <>
                    <textarea
                      className="textarea iface-desc-input"
                      value={description}
                      onChange={(event) => setDescription(event.target.value)}
                      maxLength={80}
                      rows={2}
                      placeholder="为接口添加用途说明，例如：WAN · 电信千兆"
                      aria-label="接口描述"
                    />
                    <div className="field-foot">
                      <span>暂存后需应用并确认生效。</span>
                      <span>{description.length}/80</span>
                    </div>
                  </>
                ) : (
                  <p className="detail-readonly">{selected.description || '未填写接口描述'}</p>
                )}
              </section>
            </div>
          );
        })()}
      </Drawer>

      <Modal
        open={createOpen}
        onClose={() => {
          if (!creating) setCreateOpen(false);
        }}
        title="新建虚拟接口"
        subtitle="创建 dummy 或网桥（bridge）。暂存并核对差异后，应用并确认才会写入路由器。"
        icon={<Plus size={20} />}
        size="lg"
        closeDisabled={creating}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={() => setCreateOpen(false)} disabled={creating}>
              取消
            </button>
            <button type="submit" form="interface-create-form" className="btn btn-primary" disabled={creating || !canManage}>
              {creating ? <Spinner size={15} /> : <Plus size={15} />}
              暂存创建
            </button>
          </>
        }
      >
        <form id="interface-create-form" className="form-stack" onSubmit={handleCreate}>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">接口类型 <em>*</em></span>
              <select
                className="input"
                value={createType}
                onChange={(event) => changeCreateType(event.target.value as VirtualInterfaceType)}
                disabled={creating}
              >
                <option value="dummy">dummy（虚拟接口）</option>
                <option value="bridge">网桥 bridge（绑定 LAN 端口）</option>
              </select>
              <span className="field-hint">仅支持 dummy（dumN）与网桥（brN）；暂不支持在界面创建 VLAN、veth、bond 或修改物理口地址。</span>
            </label>
            <label className="field">
              <span className="field-label">接口名称 <em>*</em></span>
              <input
                className="input mono"
                value={createName}
                onChange={(event) => setCreateName(event.target.value)}
                placeholder={createType === 'dummy' ? 'dum0' : 'br0'}
                maxLength={12}
                spellCheck={false}
                autoComplete="off"
                disabled={creating}
                data-autofocus
              />
              <span className="field-hint">
                {createType === 'dummy' ? '格式：dum 加 1–4 位数字，例如 dum0。' : '格式：br 加 1–4 位数字，例如 br0。'}
              </span>
            </label>
          </div>
          <label className="field">
            <span className="field-label">IPv4 地址（可选）</span>
            <input
              className="input mono"
              value={createAddress}
              onChange={(event) => setCreateAddress(event.target.value)}
              placeholder="10.10.30.1/24"
              spellCheck={false}
              autoComplete="off"
              disabled={creating}
            />
            <span className="field-hint">仅 IPv4 CIDR（前缀 1–32）；不能使用网络地址、广播地址、管理地址或已占用地址。留空则暂不配置地址。</span>
          </label>
          <label className="field">
            <span className="field-label">描述（可选）</span>
            <input
              className="input"
              value={createDescription}
              onChange={(event) => setCreateDescription(event.target.value)}
              maxLength={80}
              placeholder="例如：LAN 业务网桥"
              disabled={creating}
            />
            <span className="field-hint">最多 80 个字符。</span>
          </label>
          {createType === 'bridge' && (
            <div className="field">
              <span className="field-label">网桥成员（可选）</span>
              {eligibleMembers.length === 0 ? (
                <p className="iface-hint">暂无可选成员：需先禁用空闲、无地址且未承载管理或 PPPoE 等用途的以太网端口。dummy 不能作为网桥成员。</p>
              ) : (
                <div className="iface-member-picker">
                  {eligibleMembers.map((iface) => (
                    <label
                      key={iface.name}
                      className={cx('iface-member-option', createMembers.includes(iface.name) && 'is-checked')}
                    >
                      <input
                        type="checkbox"
                        checked={createMembers.includes(iface.name)}
                        onChange={() => toggleCreateMember(iface.name)}
                        disabled={creating}
                      />
                      <span className="mono">{iface.name}</span>
                      {iface.description && <em>{iface.description}</em>}
                    </label>
                  ))}
                </div>
              )}
              <span className="field-hint">仅列出当前已禁用、无地址、不在其他网桥/聚合中且未被用作源接口的以太网口。</span>
            </div>
          )}
          <label className="iface-check-line">
            <input
              type="checkbox"
              checked={createEnabled}
              onChange={(event) => setCreateEnabled(event.target.checked)}
              disabled={creating}
            />
            <span>创建后启用</span>
            <em>取消则先创建为禁用状态，稍后可在接口详情中启用。</em>
          </label>
          {createError && <Notice tone="danger">{createError}</Notice>}
          <Notice tone="warning" compact>
            创建虚拟接口会改变路由器配置；绑定网桥成员会重新应用网桥与成员接口脚本，相关链路可能短暂中断。应用并确认前不影响路由器，未确认时 guardd 会自动回滚。
          </Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(pendingAction)}
        title={pendingMeta?.title ?? ''}
        description={pendingMeta?.description}
        confirmLabel={pendingMeta?.confirmLabel}
        tone={pendingMeta?.tone}
        busy={actionBusy}
        onClose={() => {
          if (!actionBusy) setPendingAction(null);
        }}
        onConfirm={() => void handlePendingConfirm()}
      />
    </div>
  );
}
