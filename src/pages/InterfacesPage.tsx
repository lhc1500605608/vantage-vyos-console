import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import {
  ArrowDown,
  ArrowUp,
  Cable,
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
import type { InterfaceInfo } from '../../shared/types';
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

function statusOf(iface: InterfaceInfo) {
  if (iface.operStatus === 'up') return { label: '在线', tone: 'success' as const };
  if (iface.operStatus === 'down') return { label: '离线', tone: 'neutral' as const };
  return { label: '已配置', tone: 'info' as const };
}

function speedLabel(iface: InterfaceInfo): string {
  return iface.speedMbps ? (iface.speedMbps >= 1000 ? `${iface.speedMbps / 1000} Gbps` : `${iface.speedMbps} Mbps`) : '逻辑接口';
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
  const knownRates = interfaces.filter((iface) => iface.rxBps !== null && iface.txBps !== null);
  const totalRx = knownRates.reduce((sum, iface) => sum + (iface.rxBps ?? 0), 0);
  const totalTx = knownRates.reduce((sum, iface) => sum + (iface.txBps ?? 0), 0);
  let maxUtil: { name: string; value: number } | null = null;
  for (const iface of interfaces) {
    if (!iface.speedMbps || iface.rxBps === null || iface.txBps === null) continue;
    const value = (Math.max(iface.rxBps, iface.txBps) / (iface.speedMbps * 1_000_000)) * 100;
    if (!maxUtil || value > maxUtil.value) maxUtil = { name: iface.name, value };
  }
  const errorsKnown = interfaces.some((iface) => iface.rxErrors !== null || iface.txErrors !== null);
  const errorTotal = interfaces.reduce((sum, iface) => sum + (iface.rxErrors ?? 0) + (iface.txErrors ?? 0), 0);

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
          <section className="sec-strip" aria-label="接口汇总">
            <span className="sec-stat">
              <span>接口总数</span>
              <strong>{interfaces.length}<small> 个</small></strong>
              {upCount > 0 && <em>{upCount} 个在线</em>}
            </span>
            <span className="sec-stat">
              <span>聚合吞吐</span>
              <strong>{knownRates.length > 0 ? formatBits(totalRx + totalTx) : '未采集'}</strong>
              {knownRates.length > 0 && <em>↓ {formatBits(totalRx)} · ↑ {formatBits(totalTx)}</em>}
            </span>
            <span className="sec-stat">
              <span>最高链路利用率</span>
              <strong>{maxUtil ? `${maxUtil.value.toFixed(1)}%` : '未采集'}</strong>
              {maxUtil && <em>{maxUtil.name} · {speedLabel(interfaces.find((iface) => iface.name === maxUtil!.name)!)}</em>}
            </span>
            <span className="sec-stat">
              <span>收发错误</span>
              <strong>{errorsKnown ? formatNumber(errorTotal) : '未采集'}</strong>
              {errorsKnown && errorTotal > 0 && <em>建议检查物理链路</em>}
            </span>
          </section>

          {interfaces.length === 0 ? (
            <div className="card">
              <EmptyState
                icon={Cable}
                title="没有可展示的接口"
                description="VyOS 运行配置中没有 ethernet、wireguard 等接口节点。"
              />
            </div>
          ) : (
            <section className="iface-grid" aria-label="接口列表">
              {interfaces.map((iface) => {
                const Icon = ifaceIcon(iface);
                const status = statusOf(iface);
                const active = iface.adminUp && iface.operStatus === 'up';
                const maxRate = iface.speedMbps ? iface.speedMbps * 1_000_000 : null;
                const rxUtil = active && maxRate && iface.rxBps !== null ? Math.min(100, (iface.rxBps / maxRate) * 100) : null;
                const txUtil = active && maxRate && iface.txBps !== null ? Math.min(100, (iface.txBps / maxRate) * 100) : null;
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
                        </div>
                        <p>{iface.description || '未填写接口描述'}</p>
                      </div>
                      <span className="iface-type-label">{typeLabel(iface.type)}</span>
                    </div>

                    <div className="iface-addresses">
                      {iface.addresses.length > 0 ? iface.addresses.map((address) => (
                        <span key={address} className="addr-chip mono">{address}</span>
                      )) : (
                        <span className="addr-chip addr-empty">未配置三层地址</span>
                      )}
                    </div>

                    <div className="iface-rate-grid">
                      <div className="iface-rate rx">
                        <span className="rate-label"><ArrowDown size={13} /> 入站 RX</span>
                        <strong>{iface.rxBps === null ? '—' : formatBits(iface.rxBps)}</strong>
                        <div className="rate-track">
                          <span style={{ width: `${rxUtil === null ? 0 : Math.max(active && rxUtil > 0 ? 2 : 0, rxUtil)}%` }} />
                        </div>
                        <em>{rxUtil === null ? '未采集利用率' : `利用率 ${rxUtil.toFixed(1)}%`}</em>
                      </div>
                      <div className="iface-rate tx">
                        <span className="rate-label"><ArrowUp size={13} /> 出站 TX</span>
                        <strong>{iface.txBps === null ? '—' : formatBits(iface.txBps)}</strong>
                        <div className="rate-track">
                          <span style={{ width: `${txUtil === null ? 0 : Math.max(active && txUtil > 0 ? 2 : 0, txUtil)}%` }} />
                        </div>
                        <em>{txUtil === null ? '未采集利用率' : `利用率 ${txUtil.toFixed(1)}%`}</em>
                      </div>
                    </div>

                    <div className="iface-card-foot">
                      <span>{speedLabel(iface)}</span>
                      <i>·</i>
                      <span>MTU {iface.mtu}</span>
                      {iface.mac && <><i>·</i><span className="mono">{iface.mac}</span></>}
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
        {selected && (
          <div className="iface-drawer">
            <div className="iface-detail-hero">
              <div className="iface-detail-status">
                <Badge tone={statusOf(selected).tone} dot>{statusOf(selected).label}</Badge>
                <span>{selected.adminUp ? '管理状态：启用' : '管理状态：已禁用'}</span>
              </div>
              <div className="iface-detail-rates">
                <div>
                  <span><ArrowDown size={14} /> 实时入站</span>
                  <strong>{selected.rxBps === null ? '未采集' : formatBits(selected.rxBps)}</strong>
                </div>
                <div>
                  <span><ArrowUp size={14} /> 实时出站</span>
                  <strong>{selected.txBps === null ? '未采集' : formatBits(selected.txBps)}</strong>
                </div>
              </div>
            </div>

            <section className="detail-section">
              <h4>接口信息</h4>
              <dl className="detail-list">
                <div><dt>接口类型</dt><dd>{typeLabel(selected.type)}</dd></div>
                <div><dt>IP 地址</dt><dd className="mono">{selected.addresses.length > 0 ? selected.addresses.join(', ') : '未配置三层地址'}</dd></div>
                <div><dt>MAC 地址</dt><dd className="mono">{selected.mac ?? '不适用'}</dd></div>
                <div><dt>链路速率</dt><dd>{selected.speedMbps ? speedLabel(selected) : '逻辑接口'}</dd></div>
                <div><dt>MTU</dt><dd>{selected.mtu}</dd></div>
              </dl>
            </section>

            <section className="detail-section">
              <h4>流量计数器</h4>
              <div className="counter-grid">
                <div><span>累计入站</span><strong>{formatBytes(selected.rxBytes, 2)}</strong></div>
                <div><span>累计出站</span><strong>{formatBytes(selected.txBytes, 2)}</strong></div>
                <div><span>入站错误</span><strong>{selected.rxErrors === null ? '未采集' : formatNumber(selected.rxErrors)}</strong></div>
                <div><span>出站错误</span><strong>{selected.txErrors === null ? '未采集' : formatNumber(selected.txErrors)}</strong></div>
              </div>
            </section>

            <section className="detail-section">
              <h4>接口描述</h4>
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
        )}
      </Drawer>
    </div>
  );
}
