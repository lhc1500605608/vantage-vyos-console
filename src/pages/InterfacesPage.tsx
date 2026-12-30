import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  Cable,
  Info,
  Network,
  Pencil,
  Radio,
  RefreshCw,
} from 'lucide-react';
import { Badge, Drawer, EmptyState, ErrorState, LoadingState, PageHeader, Spinner } from '../components/ui';
import { useApi } from '../hooks/useApi';
import { useAuth, canWrite } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatBits, formatBytes, formatNumber } from '../lib/format';
import type { InterfaceAddress, InterfaceInfo } from '../../shared/types';
import '../styles/secondary.css';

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
  unknown: { label: '运行态未观测', tone: 'info' },
};

function isLiveInterface(iface: InterfaceInfo): boolean {
  return typeof iface.origin === 'string' && iface.origin !== 'demo';
}

function bytesOrUnknown(value: number | null | undefined, digits = 2): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '未采集';
  return formatBytes(value, digits);
}

function countOrUnknown(value: number | null | undefined): string {
  if (value === null || value === undefined || !Number.isFinite(value)) return '未采集';
  return formatNumber(value);
}

function yesNoUnknown(value: boolean | null | undefined): string {
  if (value === null || value === undefined) return '未采集';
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
  if ((rx === null || rx === undefined) && (tx === null || tx === undefined)) return '未采集';
  return `${countOrUnknown(rx)} / ${countOrUnknown(tx)}`;
}

function dropCounts(iface: InterfaceInfo): string {
  const rx = iface.rxDrops;
  const tx = iface.txDrops;
  if ((rx === null || rx === undefined) && (tx === null || tx === undefined)) return '未采集';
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

  const selected = data?.find((iface) => iface.name === selectedName) ?? null;

  useEffect(() => {
    if (selected) setDescription(selected.description);
  }, [selected?.name, selected?.description]);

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

  const interfaces = data ?? [];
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
        description="查看接口状态、地址与流量，修改描述。"
        actions={
          <button type="button" className="btn btn-secondary" onClick={refetch} disabled={refreshing}>
            <RefreshCw size={15} className={refreshing ? 'spin' : undefined} />
            {refreshing ? '同步中' : '刷新状态'}
          </button>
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
                  ? '演示数据：接口状态与吞吐为示例值，不代表真实设备。'
                  : '配置（类型、描述、配置地址）来自 VyOS 运行配置；运行状态、实际地址（含动态获取）、速率与收发包/错误/丢包计数来自内核实时观测（hostfacts）。未观测到的值显示「未知」或「未采集」，不会以 0 代替。'}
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
              <strong>{knownRates.length > 0 ? formatBits(totalRx + totalTx) : '未采集'}</strong>
              {knownRates.length > 0 && <em>↓ {formatBits(totalRx)} · ↑ {formatBits(totalTx)} · {knownRates.length}/{interfaces.length} 个接口有速率</em>}
            </span>
            <span className="sec-stat">
              <span>最高链路利用率</span>
              <strong>{maxUtil ? `${maxUtil.value.toFixed(1)}%` : '未采集'}</strong>
              {maxUtil && <em>{maxUtil.name} · {speedLabel(interfaces.find((iface) => iface.name === maxUtil!.name)!)}</em>}
            </span>
            <span className="sec-stat">
              <span>收发错误（已观测）</span>
              <strong>{errorsKnown ? formatNumber(errorTotal) : '未采集'}</strong>
              {errorsKnown && errorTotal > 0 && <em>建议检查物理链路</em>}
            </span>
          </section>

          {interfaces.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={Cable}
                title="没有可展示的接口"
                description="运行配置中没有 ethernet、wireguard 等接口节点，内核中也未观测到网络接口。"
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
                    className={cx('card iface-card', selectedName === iface.name && 'is-selected')}
                    tabIndex={0}
                    role="button"
                    aria-label={`查看接口 ${iface.name} 详情`}
                    onClick={() => openInterface(iface.name)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        openInterface(iface.name);
                      }
                    }}
                  >
                    <div className="iface-card-top">
                      <span className={cx('iface-card-icon', iface.type === 'wireguard' && 'is-wireguard', !active && 'is-muted')}>
                        <Icon size={21} />
                      </span>
                      <div className="iface-card-title">
                        <div>
                          <h3>{iface.name}</h3>
                          <Badge tone={status.tone} dot>{status.label}</Badge>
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
                            <span className="addr-source-tag" title={runtimeKnown ? '内核中未观测到该接口地址' : '运行态未观测，显示的是配置地址'}>
                              配置地址{runtimeKnown ? ' · 内核无地址' : ' · 运行态未观测'}
                            </span>
                          )}
                        </>
                      ) : (
                        <span className="addr-chip addr-empty">{showConfigFallback ? '无运行地址 · 运行态未观测' : '未配置三层地址'}</span>
                      )}
                    </div>

                    <div className="iface-rate-grid">
                      <div className="iface-rate rx">
                        <span className="rate-label"><ArrowDown size={13} /> 入站 RX</span>
                        <strong>{iface.rxBps === null || iface.rxBps === undefined ? '—' : formatBits(iface.rxBps)}</strong>
                        <div className="rate-track">
                          <span style={{ width: `${rxUtil === null ? 0 : Math.max(active && rxUtil > 0 ? 2 : 0, rxUtil)}%` }} />
                        </div>
                        <em>{rxUtil === null ? '未采集利用率' : `利用率 ${rxUtil.toFixed(1)}%`}</em>
                      </div>
                      <div className="iface-rate tx">
                        <span className="rate-label"><ArrowUp size={13} /> 出站 TX</span>
                        <strong>{iface.txBps === null || iface.txBps === undefined ? '—' : formatBits(iface.txBps)}</strong>
                        <div className="rate-track">
                          <span style={{ width: `${txUtil === null ? 0 : Math.max(active && txUtil > 0 ? 2 : 0, txUtil)}%` }} />
                        </div>
                        <em>{txUtil === null ? '未采集利用率' : `利用率 ${txUtil.toFixed(1)}%`}</em>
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
                      <span className="iface-edit-hint"><Pencil size={13} /> 详情与描述</span>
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
                <span className="drawer-footnote">只读访客无法修改接口配置</span>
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
                    <strong>{selected.rxBps === null || selected.rxBps === undefined ? '未采集' : formatBits(selected.rxBps)}</strong>
                  </div>
                  <div>
                    <span><ArrowUp size={14} /> 实时出站</span>
                    <strong>{selected.txBps === null || selected.txBps === undefined ? '未采集' : formatBits(selected.txBps)}</strong>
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
                            ? '内核实时地址（hostfacts）'
                            : selected.addressesSource === 'config'
                              ? 'VyOS 配置地址（运行态未观测或内核无地址）'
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
                            : runtimeKnown ? '无' : '未观测'}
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
                    <div><dt>内核 operstate</dt><dd className="mono">{selected.operState ?? '未观测'}</dd></div>
                    <div><dt>载波 carrier</dt><dd>{yesNoUnknown(selected.carrier)}</dd></div>
                    <div><dt>LOWER_UP</dt><dd>{yesNoUnknown(selected.lowerUp)}</dd></div>
                    <div><dt>内核 MTU</dt><dd>{selected.runtimeMTU === null || selected.runtimeMTU === undefined ? '未观测' : selected.runtimeMTU}</dd></div>
                    <div><dt>内核类型</dt><dd>{selected.kind || '未观测'}</dd></div>
                    <div><dt>桥接/聚合成员关系</dt><dd>{selected.master ? `隶属于 ${selected.master}` : '无'}</dd></div>
                    <div><dt>运行态可用性</dt><dd>{runtimeFieldsKnown ? '已读取内核接口观测' : '未观测（不推断为不存在）'}</dd></div>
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
                <p className="iface-counter-note">计数为内核累计值（非速率），未观测时显示「未采集」。</p>
              </section>

              <section className="detail-section">
                <h4>接口描述</h4>
                {canWrite(user?.role) && (
                  <div className="warn-box" role="note">
                    <strong>描述不是纯展示字段：</strong>提交后 VyOS 会重新应用该接口脚本。ethernet（尤其 DHCP）可能释放并重新获取地址，导致 SSH/HTTP/业务短暂中断；如果这是唯一管理口，请先准备本地控制台或备用访问。变更风险按接口类型提升为 medium/high，应用后需在 guardd 时限内确认，否则会自动回滚（回滚本身也会重新应用接口）。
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
    </div>
  );
}
