import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Copy,
  Download,
  KeyRound,
  Laptop,
  Lock,
  Monitor,
  Network,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  Sparkles,
  Trash2,
  Users,
  Waypoints,
} from 'lucide-react';
import { QRCodeSVG } from 'qrcode.react';
import {
  buildWireGuardClientConfig,
  generateWireGuardKeyPair,
  suggestNextTunnelAddress,
} from '../lib/wireguard';
import {
  Badge,
  ConfirmDialog,
  EmptyState,
  ErrorState,
  LoadingState,
  Modal,
  Notice,
  PageHeader,
  Segmented,
  Spinner,
} from '../components/ui';
import { useApi } from '../hooks/useApi';
import { canWrite, useAuth } from '../context/AuthContext';
import { useChanges } from '../context/ChangesContext';
import { useToast } from '../context/ToastContext';
import { useDocumentTitle } from '../components/AppShell';
import { errorMessage } from '../api';
import { cx, formatBytes, formatDateTime, formatTime } from '../lib/format';
import type {
  TailscaleBackendState,
  TailscaleNode,
  TailscaleStatus,
  WireGuardData,
  WireGuardInterface,
  WireGuardPeer,
  WireGuardPeerDraft,
} from '../../shared/types';

type VpnTab = 'wireguard' | 'tailscale';

interface PeerFormState {
  interface: string;
  name: string;
  description: string;
  publicKey: string;
  allowedIpsText: string;
  endpoint: string;
  persistentKeepalive: string;
}

type CopyHandler = (text: string, label: string) => void;

const EMPTY_PEER_FORM: PeerFormState = {
  interface: '',
  name: '',
  description: '',
  publicKey: '',
  allowedIpsText: '',
  endpoint: '',
  persistentKeepalive: '',
};
const NO_INTERFACES: WireGuardInterface[] = [];

const HANDSHAKE_ACTIVE_MS = 180_000;
const KEY_EXPIRY_WARNING_MS = 14 * 86_400_000;
const DAY_MS = 86_400_000;
const MAX_ALLOWED_IPS = 32;
const PEER_NAME_PATTERN = /^[A-Za-z][A-Za-z0-9_-]{0,31}$/;
const WG_PUBLIC_KEY_PATTERN = /^[A-Za-z0-9+/]{43}=$/;
const ENDPOINT_PATTERN = /^(\[[0-9A-Fa-f:.]+\]|[^\s:\[\]]+):(\d{1,5})$/;

const TS_STATE_META: Record<TailscaleBackendState, { label: string; tone: string; detail: string }> = {
  Running: { label: '已连接 · 运行中', tone: 'success', detail: '已连接到 tailnet。' },
  Starting: { label: '启动中', tone: 'info', detail: '正在启动，状态可能尚未稳定。' },
  Stopped: { label: '已停止', tone: 'neutral', detail: '服务已停止，请在控制台主机启动 Tailscale。' },
  NeedsLogin: { label: '需要登录', tone: 'warning', detail: '尚未登录，请在控制台主机用 tailscale CLI 完成认证。' },
  NeedsMachineAuth: { label: '需要设备授权', tone: 'warning', detail: '等待 tailnet 管理员授权。' },
  NoState: { label: '尚未初始化', tone: 'neutral', detail: '尚未初始化，暂无节点状态。' },
  Unavailable: { label: '不可用', tone: 'danger', detail: '无法读取 Tailscale 状态，请查看排查建议。' },
  Unknown: { label: '未知状态', tone: 'neutral', detail: '无法识别的后端状态。' },
};

function isPeerActive(peer: WireGuardPeer, now: number): boolean {
  return peer.enabled && peer.latestHandshakeAt !== null && now - peer.latestHandshakeAt < HANDSHAKE_ACTIVE_MS;
}

function summarizePeers(peers: WireGuardPeer[], now: number): { active: number; disabled: number } {
  let active = 0;
  let disabled = 0;
  for (const peer of peers) {
    if (!peer.enabled) disabled += 1;
    else if (isPeerActive(peer, now)) active += 1;
  }
  return { active, disabled };
}

function splitAllowedIps(text: string): string[] {
  return [...new Set(text.split(/[\n,]+/).map((item) => item.trim()).filter(Boolean))];
}

function shortKey(key: string): string {
  if (!key) return '—';
  if (key.length <= 14) return key;
  return `${key.slice(0, 6)}…${key.slice(-6)}`;
}

function relativeTime(ts: number, now: number): string {
  const diff = now - ts;
  if (diff < 0) return '刚刚';
  if (diff < 60_000) return `${Math.max(1, Math.floor(diff / 1000))} 秒前`;
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`;
  if (diff < DAY_MS) return `${Math.floor(diff / 3_600_000)} 小时前`;
  return `${Math.floor(diff / DAY_MS)} 天前`;
}

function TrafficLines({ rx, tx }: { rx: number | null; tx: number | null }) {
  return (
    <div className="vpn-traffic-cell">
      <span>
        <ArrowDown size={12} aria-hidden="true" />
        <em>接收</em>
        <strong className="mono">{formatBytes(rx)}</strong>
      </span>
      <span>
        <ArrowUp size={12} aria-hidden="true" />
        <em>发送</em>
        <strong className="mono">{formatBytes(tx)}</strong>
      </span>
    </div>
  );
}

function TimeStack({ ts, now, emptyLabel }: { ts: number | null; now: number; emptyLabel: string }) {
  if (ts === null) {
    return (
      <div className="vpn-stack">
        <strong className="vpn-time-main is-empty">{emptyLabel}</strong>
        <span className="vpn-subline">—</span>
      </div>
    );
  }
  return (
    <div className="vpn-stack">
      <strong className="vpn-time-main" title={formatDateTime(ts, true)}>{relativeTime(ts, now)}</strong>
      <span className="vpn-subline mono">{formatDateTime(ts, true)}</span>
    </div>
  );
}

function NodeTimeStack({ node, now }: { node: TailscaleNode; now: number }) {
  if (node.online) return <TimeStack ts={node.lastHandshakeAt} now={now} emptyLabel="尚无握手" />;
  return (
    <div className="vpn-stack">
      <strong className="vpn-time-main is-offline">上次在线 {node.lastSeenAt !== null ? relativeTime(node.lastSeenAt, now) : '—'}</strong>
      <span className="vpn-subline mono">{node.lastSeenAt !== null ? formatDateTime(node.lastSeenAt, true) : '—'}</span>
      {node.lastHandshakeAt !== null && <span className="vpn-subline">最近握手 {relativeTime(node.lastHandshakeAt, now)}</span>}
    </div>
  );
}

function NodeIps({ ips, copyable = false, onCopy }: { ips: string[]; copyable?: boolean; onCopy?: (ip: string) => void }) {
  if (ips.length === 0) return <span className="vpn-empty-text">—</span>;
  if (!copyable || !onCopy) {
    return (
      <div className="vpn-chips">
        {ips.map((ip, index) => <code key={`${ip}-${index}`} className="mono vpn-chip">{ip}</code>)}
      </div>
    );
  }
  return (
    <div className="vpn-ip-list">
      {ips.map((ip, index) => (
        <span key={`${ip}-${index}`} className="vpn-ip-chip">
          <code className="mono">{ip}</code>
          <button type="button" className="vpn-chip-copy" onClick={() => onCopy(ip)} aria-label={`复制 Tailscale IP ${ip}`} title={`复制 ${ip}`}>
            <Copy size={12} aria-hidden="true" />
          </button>
        </span>
      ))}
    </div>
  );
}

function KeyExpiryInfo({ ts, now }: { ts: number | null; now: number }) {
  if (ts === null || ts <= 0) return <span className="vpn-empty-text">—</span>;
  const remaining = ts - now;
  const days = Math.max(0, Math.ceil(remaining / DAY_MS));
  const expired = remaining <= 0;
  const soon = remaining < KEY_EXPIRY_WARNING_MS;
  const date = formatDateTime(ts, true).slice(0, 10);
  return (
    <span className="vpn-expiry">
      <span className="mono vpn-expiry-date" title={formatDateTime(ts, true)}>{date}</span>
      <Badge tone={soon ? 'warning' : 'neutral'} dot={soon}>{expired ? '密钥已过期' : `还剩 ${days} 天`}</Badge>
    </span>
  );
}

function WireGuardInterfaceCard({
  iface,
  now,
  editable,
  telemetry,
  onCopy,
  onAdd,
  onEdit,
  onDelete,
}: {
  iface: WireGuardInterface;
  now: number;
  editable: boolean;
  telemetry: boolean;
  onCopy: CopyHandler;
  onAdd: (interfaceName: string) => void;
  onEdit: (iface: WireGuardInterface, peer: WireGuardPeer) => void;
  onDelete: (iface: WireGuardInterface, peer: WireGuardPeer) => void;
}) {
  const stats = summarizePeers(iface.peers, now);
  const enabledCount = iface.peers.length - stats.disabled;
  const publicKey = iface.publicKey;

  return (
    <article className="card vpn-iface-card" aria-label={`WireGuard 接口 ${iface.name}`}>
      <header className="vpn-iface-head">
        <span className="vpn-iface-icon" aria-hidden="true"><Waypoints size={20} /></span>
        <div className="vpn-iface-title">
          <div className="vpn-iface-name-row">
            <h2 className="mono">{iface.name}</h2>
            <Badge tone={iface.enabled ? 'success' : 'neutral'} dot>{iface.enabled ? '接口已启用' : '接口已禁用'}</Badge>
          </div>
          <p>{iface.description || '未填写接口描述'}</p>
        </div>
        <div className="vpn-iface-counts" aria-label="对等端统计">
          <span>对等端 <strong>{iface.peers.length}</strong></span>
          {telemetry ? (
            <span className="is-active">近期活跃 <strong>{stats.active}</strong></span>
          ) : (
            <span>已启用 <strong>{enabledCount}</strong></span>
          )}
          {stats.disabled > 0 && <span className="is-disabled">已禁用 <strong>{stats.disabled}</strong></span>}
        </div>
      </header>

      <div className="vpn-iface-specs">
        <div className="vpn-spec">
          <span>监听端口</span>
          {iface.listenPort !== null ? <strong className="mono">{iface.listenPort}<small>/udp</small></strong> : <span className="vpn-empty-text">未配置</span>}
        </div>
        <div className="vpn-spec">
          <span>MTU</span>
          {iface.mtu !== null ? <strong className="mono">{iface.mtu}</strong> : <span className="vpn-empty-text">未配置</span>}
        </div>
        <div className="vpn-spec">
          <span>接口地址</span>
          {iface.addresses.length > 0 ? (
            <div className="vpn-chips">
              {iface.addresses.map((address, index) => <code key={`${address}-${index}`} className="mono vpn-chip">{address}</code>)}
            </div>
          ) : <span className="vpn-empty-text">未配置地址</span>}
        </div>
        <div className="vpn-spec">
          <span>接口私钥</span>
          <Badge tone={iface.privateKeyConfigured ? 'success' : 'warning'} dot>
            {iface.privateKeyConfigured ? '私钥已配置（不回显）' : '未发现接口私钥'}
          </Badge>
        </div>
      </div>

      <div className="vpn-pubkey-bar">
        <div className="vpn-pubkey-head">
          <span className="vpn-pubkey-label"><KeyRound size={14} aria-hidden="true" />接口公钥</span>
          {publicKey && (
            <button
              type="button"
              className="btn btn-secondary btn-sm vpn-copy-btn"
              onClick={() => onCopy(publicKey, `接口 ${iface.name} 公钥`)}
              title="复制接口公钥"
            >
              <Copy size={13} aria-hidden="true" />复制
            </button>
          )}
        </div>
        {publicKey ? (
          <code className="mono vpn-pubkey" title={publicKey}>{publicKey}</code>
        ) : (
          <span className="vpn-pubkey vpn-empty-text">未提供接口公钥</span>
        )}
      </div>

      <div className="vpn-peers-head">
        <div className="vpn-peers-title">
          <h3><Users size={15} aria-hidden="true" />对等端<span className="table-count">{iface.peers.length}</span></h3>
          <span className="vpn-peers-note">{telemetry ? '活跃：3 分钟内有握手' : '运行状态未知。'}</span>
        </div>
      </div>

      {iface.peers.length === 0 ? (
        <div className="vpn-peers-empty">
          <EmptyState
            compact
            icon={Users}
            title="该接口暂无对等端"
            description={editable
              ? '添加第一个对等端，填写客户端公钥与 Allowed IPs。'
              : '只读访客无法添加。'}
            action={editable ? (
              <button type="button" className="btn btn-primary btn-sm" onClick={() => onAdd(iface.name)}>
                <Plus size={15} aria-hidden="true" />添加对等端
              </button>
            ) : undefined}
          />
        </div>
      ) : (
        <div className="table-wrap vpn-peers-wrap">
          <table className="data-table vpn-data-table vpn-peers-table">
            <thead>
              <tr>
                <th scope="col">对等端</th>
                <th scope="col">公钥</th>
                <th scope="col">Allowed IPs</th>
                <th scope="col">接入点 / 保活</th>
                <th scope="col">最近握手</th>
                <th scope="col">收 / 发流量</th>
                <th scope="col" className="vpn-th-actions">操作</th>
              </tr>
            </thead>
            <tbody>
              {iface.peers.map((peer) => {
                const active = isPeerActive(peer, now);
                return (
                  <tr key={peer.name} className={cx('vpn-peer-row', !peer.enabled && 'vpn-row-disabled')}>
                    <td className="vpn-cell-primary" data-label="对等端">
                      <div className="vpn-peer-title">
                        <strong className="mono vpn-peer-name">{peer.name}</strong>
                        {!peer.enabled ? (
                          <Badge tone="neutral">已禁用</Badge>
                        ) : !telemetry ? (
                          <Badge tone="neutral">已启用</Badge>
                        ) : active ? (
                          <Badge tone="success" dot>活跃</Badge>
                        ) : (
                          <Badge tone="neutral" dot>无近期握手</Badge>
                        )}
                        {peer.presharedKeyConfigured && <Badge tone="info">PSK 已配置</Badge>}
                      </div>
                      <p className="vpn-peer-desc">{peer.description || '未填写描述'}</p>
                    </td>
                    <td data-label="公钥">
                      <code className="mono vpn-key-short" title={peer.publicKey} aria-label={`完整公钥 ${peer.publicKey}`}>{shortKey(peer.publicKey)}</code>
                    </td>
                    <td data-label="Allowed IPs">
                      {peer.allowedIps.length > 0 ? (
                        <div className="vpn-chips">
                          {peer.allowedIps.map((ip, index) => <code key={`${ip}-${index}`} className="mono vpn-chip">{ip}</code>)}
                        </div>
                      ) : <span className="vpn-empty-text">—</span>}
                    </td>
                    <td data-label="接入点 / 保活">
                      <div className="vpn-stack">
                        {peer.endpoint ? (
                          <code className="mono vpn-endpoint" title={peer.endpoint}>{peer.endpoint}</code>
                        ) : (
                          <span className="vpn-roam">动态漫游</span>
                        )}
                        <span className="vpn-subline">
                          {peer.persistentKeepalive !== null
                            ? <>Keepalive <span className="mono">{peer.persistentKeepalive}s</span></>
                            : 'Keepalive 未设置'}
                        </span>
                      </div>
                    </td>
                    <td data-label="最近握手"><TimeStack ts={peer.latestHandshakeAt} now={now} emptyLabel={telemetry ? '尚无握手' : '未知'} /></td>
                    <td data-label="收 / 发流量"><TrafficLines rx={peer.rxBytes} tx={peer.txBytes} /></td>
                    <td className="vpn-cell-actions" data-label="操作">
                      <div className="row-actions">
                        <button
                          type="button"
                          className="icon-btn"
                          aria-label={`编辑对等端 ${peer.name}`}
                          title={editable ? `编辑对等端 ${peer.name}` : '只读访客无法编辑'}
                          disabled={!editable}
                          onClick={() => onEdit(iface, peer)}
                        >
                          <Pencil size={15} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          className="icon-btn danger-hover"
                          aria-label={`删除对等端 ${peer.name}`}
                          title={editable ? `删除对等端 ${peer.name}` : '只读访客无法删除'}
                          disabled={!editable}
                          onClick={() => onDelete(iface, peer)}
                        >
                          <Trash2 size={15} aria-hidden="true" />
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </article>
  );
}

function TailscaleBoundary() {
  return (
    <p className="vpn-footnote">
      <Lock size={13} aria-hidden="true" />
      <span>只读状态，读取自控制台主机；登录、退出或变更节点请使用 <code>tailscale</code> CLI 或管理控制台。</span>
    </p>
  );
}

function TailscaleView({ data, now, onCopy }: { data: TailscaleStatus; now: number; onCopy: CopyHandler }) {
  const stateMeta = TS_STATE_META[data.backendState] ?? TS_STATE_META.Unknown;
  const unavailable = !data.available || Boolean(data.error);

  if (unavailable) {
    return (
      <>
        <section className="card vpn-ts-unavailable" aria-label="Tailscale 状态不可用">
          <div className="vpn-ts-unavail-head">
            <span className="vpn-ts-unavail-icon" aria-hidden="true"><AlertTriangle size={19} /></span>
            <div className="vpn-ts-unavail-copy">
              <div className="vpn-ts-unavail-title">
                <h2>Tailscale 不可用</h2>
              </div>
              <p>{data.error || '未读取到 Tailscale 状态。'}</p>
            </div>
          </div>
          <dl className="vpn-ts-base">
            <div><dt>后端状态</dt><dd className="mono">{data.backendState}</dd></div>
            <div><dt>版本</dt><dd className="mono">{data.version ?? '—'}</dd></div>
            <div><dt>读取来源</dt><dd className="mono">{data.source}</dd></div>
            <div><dt>最近读取</dt><dd className="mono">{formatTime(data.fetchedAt, true)}</dd></div>
          </dl>
          <details className="vpn-ts-troubleshoot">
            <summary>排查建议</summary>
            <ul>
              <li>确认控制台主机已安装 <code>tailscale</code>，且在运行 Vantage 的 <code>PATH</code> 中。</li>
              <li>确认 <code>tailscaled</code> 正在同一主机运行，且 Vantage 用户可执行 CLI 并访问其 socket。</li>
              <li>若 <code>tailscale</code> 不在 <code>PATH</code>，可通过 <code>TAILSCALE_BIN</code> 指定完整路径并重启 Vantage。</li>
              <li>此页只读；认证与节点设置请在主机 CLI 或 Tailscale 管理控制台完成。</li>
            </ul>
          </details>
        </section>
        <TailscaleBoundary />
      </>
    );
  }

  const self = data.self;
  const peers = data.peers;
  const onlinePeers = peers.filter((peer) => peer.online).length;

  return (
    <>
      {data.health.map((item, index) => (
        <Notice key={`${index}-${item}`} tone="warning">{item}</Notice>
      ))}

      <section className="card vpn-ts-hero" aria-label="Tailscale 后端概览">
        <div className="vpn-ts-hero-top">
          <span className="vpn-ts-hero-icon" aria-hidden="true"><Network size={20} /></span>
          <div className="vpn-ts-state">
            <div className="vpn-ts-state-line">
              <h2>{stateMeta.label}</h2>
              <Badge tone={stateMeta.tone} dot>{data.backendState}</Badge>
            </div>
            <p>{stateMeta.detail}</p>
          </div>
        </div>
        <dl className="vpn-ts-meta">
          <div><dt>版本</dt><dd className="mono">{data.version ?? '—'}</dd></div>
          <div><dt>Tailnet</dt><dd className="mono">{data.tailnetName ?? '—'}</dd></div>
          <div><dt>MagicDNS 后缀</dt><dd className="mono">{data.magicDnsSuffix ?? '—'}</dd></div>
          <div>
            <dt>账户</dt>
            <dd title={data.account ? undefined : '当前账号无权查看，或未返回该字段。'}>
              {data.account ?? <span className="vpn-empty-text">未提供</span>}
            </dd>
          </div>
          <div>
            <dt>最近读取</dt>
            <dd className="mono" title={formatDateTime(data.fetchedAt, true)}>{formatTime(data.fetchedAt, true)}</dd>
          </div>
        </dl>
      </section>

      <section className="card vpn-ts-self" aria-label="Tailscale 本机节点">
        {self ? (
          <>
            <header className="vpn-self-head">
              <span className="vpn-self-icon" aria-hidden="true"><Monitor size={20} /></span>
              <div className="vpn-self-title">
                <div className="vpn-self-name-row">
                  <h2>{self.hostName || '未命名主机'}</h2>
                  <Badge tone="info">本机</Badge>
                  <Badge tone={self.online ? 'success' : 'neutral'} dot>{self.online ? '在线' : '离线'}</Badge>
                  {self.exitNode && <Badge tone="violet">出口节点</Badge>}
                  {self.exitNodeOption && <Badge tone="neutral">可作出口</Badge>}
                </div>
                <p className="mono vpn-self-dns" title={self.dnsName || undefined}>{self.dnsName || '—'}</p>
              </div>
            </header>
            <div className="vpn-self-body">
              <dl className="vpn-self-facts">
                <div className="vpn-fact">
                  <dt>操作系统</dt>
                  <dd><span className="vpn-os"><Monitor size={13} aria-hidden="true" /><span className="mono">{self.os || 'unknown'}</span></span></dd>
                </div>
                <div className="vpn-fact">
                  <dt>Tailscale IPs</dt>
                  <dd><NodeIps ips={self.ips} copyable onCopy={(ip) => onCopy(ip, `Tailscale IP ${ip}`)} /></dd>
                </div>
                <div className="vpn-fact">
                  <dt>标签 Tags</dt>
                  <dd>
                    {self.tags.length > 0 ? (
                      <div className="vpn-chips">
                        {self.tags.map((tag, index) => <span key={`${tag}-${index}`} className="mono vpn-tag">{tag}</span>)}
                      </div>
                    ) : <span className="vpn-empty-text">无标签</span>}
                  </dd>
                </div>
                <div className="vpn-fact">
                  <dt>密钥到期</dt>
                  <dd><KeyExpiryInfo ts={self.keyExpiryAt} now={now} /></dd>
                </div>
                <div className="vpn-fact">
                  <dt>最近握手</dt>
                  <dd><TimeStack ts={self.lastHandshakeAt} now={now} emptyLabel="尚无握手" /></dd>
                </div>
                <div className="vpn-fact">
                  <dt>当前路径 / Relay</dt>
                  <dd>
                    <div className="vpn-stack">
                      <code
                        className={cx('mono vpn-endpoint', !self.currentAddress && 'is-redacted')}
                        title={self.currentAddress ?? '当前账号无权查看，或未返回该字段。'}
                      >
                        {self.currentAddress ?? '未提供'}
                      </code>
                      <span className="vpn-subline">Relay <span className="mono">{self.relay ?? '—'}</span></span>
                    </div>
                  </dd>
                </div>
              </dl>
              <dl className="vpn-self-traffic" aria-label="本机累计收发流量">
                <div>
                  <dt><ArrowDown size={12} aria-hidden="true" />接收流量</dt>
                  <dd className="mono">{formatBytes(self.rxBytes)}</dd>
                </div>
                <div>
                  <dt><ArrowUp size={12} aria-hidden="true" />发送流量</dt>
                  <dd className="mono">{formatBytes(self.txBytes)}</dd>
                </div>
              </dl>
            </div>
          </>
        ) : (
          <EmptyState
            compact
            icon={Monitor}
            title="暂无本机节点信息"
            description="未读取到本机节点。"
          />
        )}
      </section>

      <section className="card vpn-ts-peers" aria-label="Tailnet 对等端">
        <div className="card-head vpn-ts-peers-head">
          <div>
            <div className="card-title"><Laptop size={16} aria-hidden="true" />Tailnet 对等端</div>
            <div className="card-sub">不含本机 · 在线优先</div>
          </div>
          <div className="vpn-ts-peer-counts">
            <span className="table-count">{peers.length} 台</span>
            {peers.length > 0 && <span className="table-count vpn-count-online">{onlinePeers} 在线</span>}
          </div>
        </div>
        {peers.length === 0 ? (
          <EmptyState
            compact
            icon={Laptop}
            title="暂无其他设备"
            description="tailnet 中没有其他设备。"
          />
        ) : (
          <div className="table-wrap vpn-ts-table-wrap">
            <table className="data-table vpn-data-table vpn-ts-table">
              <thead>
                <tr>
                  <th scope="col">设备 / OS</th>
                  <th scope="col">Tailscale IP</th>
                  <th scope="col">握手 / 离线</th>
                  <th scope="col">收 / 发流量</th>
                  <th scope="col">路径 / Relay</th>
                </tr>
              </thead>
              <tbody>
                {peers.map((peer, index) => (
                  <tr key={`${peer.id}-${index}`} className={cx('vpn-ts-row', !peer.online && 'vpn-ts-row-offline')}>
                    <td className="vpn-cell-primary" data-label="设备">
                      <div className="vpn-node-main">
                        <div className="vpn-node-title">
                          <span className={cx('vpn-status-dot', peer.online ? 'is-online' : 'is-offline')} aria-hidden="true" />
                          <strong className="vpn-node-name">{peer.hostName || '未命名设备'}</strong>
                          <Badge tone={peer.online ? 'success' : 'neutral'}>{peer.online ? '在线' : '离线'}</Badge>
                          {peer.exitNode && <Badge tone="violet">出口节点</Badge>}
                          {peer.exitNodeOption && <Badge tone="info">可作出口</Badge>}
                        </div>
                        <code className="mono vpn-node-dns" title={peer.dnsName || undefined}>{peer.dnsName || '—'}</code>
                        <div className="vpn-node-meta">
                          <span className="vpn-os"><Monitor size={12} aria-hidden="true" /><span className="mono">{peer.os || 'unknown'}</span></span>
                          {peer.tags.length > 0
                            ? peer.tags.map((tag, tagIndex) => <span key={`${tag}-${tagIndex}`} className="mono vpn-tag">{tag}</span>)
                            : <span className="vpn-tag-empty">无标签</span>}
                        </div>
                      </div>
                    </td>
                    <td data-label="Tailscale IP"><NodeIps ips={peer.ips} /></td>
                    <td data-label="握手 / 离线"><NodeTimeStack node={peer} now={now} /></td>
                    <td data-label="收 / 发流量"><TrafficLines rx={peer.rxBytes} tx={peer.txBytes} /></td>
                    <td data-label="路径 / Relay">
                      <div className="vpn-stack">
                        <code
                          className={cx('mono vpn-endpoint', !peer.currentAddress && 'is-redacted')}
                          title={peer.currentAddress ?? '当前账号无权查看，或未返回该字段。'}
                        >
                          {peer.currentAddress ?? '未提供'}
                        </code>
                        <span className="vpn-subline">Relay <span className="mono">{peer.relay || '—'}</span></span>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <TailscaleBoundary />
    </>
  );
}

export function VpnPage() {
  useDocumentTitle('远程接入');
  const { user } = useAuth();
  const changes = useChanges();
  const toast = useToast();
  const editable = canWrite(user?.role);

  const wg = useApi<WireGuardData>('/vpn/wireguard', { refreshMs: 20000 });
  const ts = useApi<TailscaleStatus>('/tailscale', { refreshMs: 15000 });

  const [activeTab, setActiveTab] = useState<VpnTab>('wireguard');
  const [now, setNow] = useState(() => Date.now());
  const [modalOpen, setModalOpen] = useState(false);
  const [editing, setEditing] = useState<{ iface: WireGuardInterface; peer: WireGuardPeer } | null>(null);
  const [form, setForm] = useState<PeerFormState>(EMPTY_PEER_FORM);
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleteTarget, setDeleteTarget] = useState<{ iface: WireGuardInterface; peer: WireGuardPeer } | null>(null);
  const [deleting, setDeleting] = useState(false);

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 15000);
    return () => window.clearInterval(timer);
  }, []);

  const interfaces = wg.data?.interfaces ?? NO_INTERFACES;

  const totalPeers = interfaces.reduce((sum, iface) => sum + iface.peers.length, 0);
  const wireGuardTelemetry = wg.data?.mode === 'demo';

  const tailscalePeerCount = ts.data && ts.data.available && !ts.data.error ? ts.data.peers.length : undefined;
  const hasInterfaces = interfaces.length > 0;
  const refreshing = activeTab === 'wireguard' ? wg.refreshing : ts.refreshing;

  const refreshActive = () => {
    if (activeTab === 'wireguard') wg.refetch();
    else ts.refetch();
  };

  const copyToClipboard = async (text: string, label: string) => {
    try {
      if (!navigator.clipboard?.writeText) throw new Error('clipboard unavailable');
      await navigator.clipboard.writeText(text);
      toast.success('已复制到剪贴板。', `${label} 已复制`);
    } catch {
      toast.error('无法写入剪贴板，请手动复制。', '复制失败');
    }
  };

  const handleCopy: CopyHandler = (text, label) => {
    void copyToClipboard(text, label);
  };

  const [generatedPrivKey, setGeneratedPrivKey] = useState<string | null>(null);
  const [clientConfigModal, setClientConfigModal] = useState<{
    peerName: string;
    clientPrivateKey: string;
    clientAddress: string;
    serverPublicKey: string;
    serverEndpoint: string;
    dns: string;
    allowedIps: string;
    persistentKeepalive: number;
  } | null>(null);

  const openCreate = (interfaceName?: string) => {
    if (!editable) return;
    const fallback = interfaces[0]?.name ?? '';
    setEditing(null);
    setGeneratedPrivKey(null);
    setForm({ ...EMPTY_PEER_FORM, interface: interfaceName ?? fallback });
    setFormError(null);
    setModalOpen(true);
  };

  const handleGenerateClientKeys = () => {
    const pair = generateWireGuardKeyPair();
    const targetIface = interfaces.find((iface) => iface.name === form.interface) ?? interfaces[0];
    const usedIps = targetIface ? targetIface.peers.flatMap((p) => p.allowedIps) : [];
    const suggestedIp = targetIface ? suggestNextTunnelAddress(targetIface.addresses, usedIps) : '10.66.66.2/32';
    setGeneratedPrivKey(pair.privateKey);
    setForm((prev) => ({
      ...prev,
      publicKey: pair.publicKey,
      allowedIpsText: prev.allowedIpsText.trim() ? prev.allowedIpsText : suggestedIp,
      persistentKeepalive: prev.persistentKeepalive.trim() ? prev.persistentKeepalive : '25',
    }));
    toast.success('已在浏览器本地生成 WireGuard 密钥对并自动分配隧道地址。', '密钥对已生成');
  };

  const openEdit = (iface: WireGuardInterface, peer: WireGuardPeer) => {
    if (!editable) return;
    setEditing({ iface, peer });
    setForm({
      interface: iface.name,
      name: peer.name,
      description: peer.description,
      publicKey: peer.publicKey,
      allowedIpsText: peer.allowedIps.join('\n'),
      endpoint: peer.endpoint ?? '',
      persistentKeepalive: peer.persistentKeepalive === null ? '' : String(peer.persistentKeepalive),
    });
    setFormError(null);
    setModalOpen(true);
  };

  const closeModal = () => {
    if (saving) return;
    setModalOpen(false);
    setEditing(null);
    setFormError(null);
  };

  const updateForm = <K extends keyof PeerFormState>(key: K, value: PeerFormState[K]) => {
    setForm((prev) => ({ ...prev, [key]: value }));
  };

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!editable || saving) return;

    const interfaceName = form.interface.trim();
    const name = form.name.trim();
    const description = form.description.trim();
    const publicKey = form.publicKey.trim();
    const endpoint = form.endpoint.trim();
    const keepaliveRaw = form.persistentKeepalive.trim();
    const allowedIps = splitAllowedIps(form.allowedIpsText);

    if (!interfaceName || !interfaces.some((iface) => iface.name === interfaceName)) {
      setFormError('请选择可用的 WireGuard 接口。');
      return;
    }
    if (!name) {
      setFormError('请输入对等端名称。');
      return;
    }
    if (!PEER_NAME_PATTERN.test(name)) {
      setFormError('名称须以字母开头，仅含字母、数字、下划线和连字符，最长 32 个字符。');
      return;
    }
    if (description.length > 80) {
      setFormError('描述不能超过 80 个字符。');
      return;
    }
    if (!publicKey) {
      setFormError('请填写客户端公钥。');
      return;
    }
    if (!WG_PUBLIC_KEY_PATTERN.test(publicKey)) {
      setFormError('公钥应为 44 个字符的 Base64（43 个密钥字符加 =），请从客户端配置复制完整公钥。');
      return;
    }
    if (allowedIps.length === 0) {
      setFormError('至少填写一个 IPv4/IPv6 CIDR，如 10.88.0.2/32；每行一个或用逗号分隔。');
      return;
    }
    if (allowedIps.length > MAX_ALLOWED_IPS) {
      setFormError(`Allowed IPs 最多 ${MAX_ALLOWED_IPS} 项，当前有 ${allowedIps.length} 项。`);
      return;
    }
    if (endpoint) {
      const match = ENDPOINT_PATTERN.exec(endpoint);
      const port = match ? Number(match[2]) : Number.NaN;
      if (!match || !Number.isInteger(port) || port < 1 || port > 65535) {
        setFormError('Endpoint 格式为 主机:端口（1–65535），如 vpn.example.com:51820；IPv6 写作 [地址]:端口。留空表示动态漫游。');
        return;
      }
    }
    let persistentKeepalive: number | null = null;
    if (keepaliveRaw !== '') {
      if (!/^\d{1,5}$/.test(keepaliveRaw)) {
        setFormError('Keepalive 须为 0–65535 的整数（秒），留空表示不设置。');
        return;
      }
      const parsed = Number(keepaliveRaw);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
        setFormError('Keepalive 须为 0–65535 的整数（秒），留空表示不设置。');
        return;
      }
      persistentKeepalive = parsed > 0 ? parsed : null;
    }

    const payload: WireGuardPeerDraft = {
      interface: interfaceName,
      name,
      description,
      publicKey,
      allowedIps,
      endpoint: endpoint || null,
      persistentKeepalive,
    };

    setSaving(true);
    setFormError(null);
    try {
      const change = await changes.stage(editing ? { type: 'wireguard.peer.edit', payload } : { type: 'wireguard.peer.add', payload });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      const targetIface = interfaces.find((iface) => iface.name === interfaceName);
      if (!editing && generatedPrivKey && targetIface) {
        const port = targetIface.listenPort ?? 51820;
        const host = window.location.hostname || 'vpn.example.com';
        setClientConfigModal({
          peerName: name,
          clientPrivateKey: generatedPrivKey,
          clientAddress: allowedIps[0] ?? '10.66.66.2/32',
          serverPublicKey: targetIface.publicKey ?? '<ROUTER_PUBLIC_KEY>',
          serverEndpoint: `${host}:${port}`,
          dns: '1.1.1.1',
          allowedIps: '0.0.0.0/0, ::/0',
          persistentKeepalive: persistentKeepalive ?? 25,
        });
      }
      setGeneratedPrivKey(null);
      setModalOpen(false);
      setEditing(null);
    } catch (err) {
      setFormError(errorMessage(err));
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async () => {
    if (!deleteTarget || deleting || !editable) return;
    setDeleting(true);
    try {
      const change = await changes.stage({
        type: 'wireguard.peer.delete',
        payload: { interface: deleteTarget.iface.name, name: deleteTarget.peer.name },
      });
      toast.info(`“${change.title}”已暂存，请在页面底部应用。`, '已加入变更队列');
      setDeleteTarget(null);
    } catch (err) {
      toast.error(errorMessage(err), '无法暂存删除');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="page vpn-page">
      <PageHeader
        title="远程接入"
        description="WireGuard 对等端与 Tailscale 只读状态"
        actions={
          <>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={refreshActive}
              disabled={refreshing}
              title={activeTab === 'wireguard' ? '刷新 WireGuard 配置与状态' : '刷新 Tailscale 状态'}
            >
              <RefreshCw size={15} className={refreshing ? 'spin' : undefined} aria-hidden="true" />
              刷新
            </button>
            {activeTab === 'wireguard' && editable && hasInterfaces && (
              <button type="button" className="btn btn-primary" onClick={() => openCreate()} title="添加 WireGuard 对等端">
                <Plus size={16} aria-hidden="true" />添加对等端
              </button>
            )}
          </>
        }
      />

      <div className="vpn-tabs-row">
        <Segmented
          className="vpn-tabs"
          ariaLabel="远程接入类型"
          value={activeTab}
          onChange={setActiveTab}
          options={[
            { value: 'wireguard', label: 'WireGuard', icon: Waypoints, count: wg.data ? totalPeers : undefined },
            { value: 'tailscale', label: 'Tailscale', icon: Network, count: tailscalePeerCount },
          ]}
        />
      </div>

      {activeTab === 'wireguard' && (
        <div className="vpn-panel" role="tabpanel" aria-label="WireGuard 对等端管理">
          {wg.loading && !wg.data && <LoadingState label="正在读取 WireGuard 配置…" rows={4} />}
          {wg.error && !wg.data && <ErrorState message={wg.error} onRetry={wg.refetch} />}

          {wg.data && (
            <>
              {wg.error && (
                <Notice tone="warning" compact>刷新失败：{wg.error}。显示的是上次读取的数据。</Notice>
              )}
              {!editable && (
                <Notice tone="info" compact>只读访客无法新增、编辑或删除对等端。</Notice>
              )}

              {interfaces.length === 0 ? (
                <div className="card vpn-wg-empty">
                  <EmptyState
                    icon={Waypoints}
                    title="暂无 WireGuard 接口"
                    description="请先在 VyOS 中创建 WireGuard 接口（如 wg0）。"
                  />
                </div>
              ) : (
                interfaces.map((iface) => (
                  <WireGuardInterfaceCard
                    key={iface.name}
                    iface={iface}
                    now={now}
                    editable={editable}
                    telemetry={wireGuardTelemetry}
                    onCopy={handleCopy}
                    onAdd={openCreate}
                    onEdit={openEdit}
                    onDelete={(targetIface, peer) => setDeleteTarget({ iface: targetIface, peer })}
                  />
                ))
              )}
            </>
          )}
        </div>
      )}

      {activeTab === 'tailscale' && (
        <div className="vpn-panel" role="tabpanel" aria-label="Tailscale 只读状态">
          {ts.loading && !ts.data && <LoadingState label="正在读取 Tailscale 状态…" rows={3} />}
          {ts.error && !ts.data && <ErrorState message={ts.error} onRetry={ts.refetch} />}
          {ts.data && (
            <>
              {ts.error && (
                <Notice tone="warning" compact>
                  刷新失败：{ts.error}。显示的是 {formatTime(ts.data.fetchedAt, true)} 读取的状态。
                </Notice>
              )}
              <TailscaleView data={ts.data} now={now} onCopy={handleCopy} />
            </>
          )}
        </div>
      )}

      <Modal
        open={modalOpen}
        onClose={closeModal}
        title={editing ? `编辑对等端 ${editing.peer.name}` : '添加 WireGuard 对等端'}
        subtitle={editing
          ? `接口 ${editing.iface.name} · 仅修改可编辑字段，已有 PSK 保持不变且不回显。`
          : '更改将先暂存，应用并确认后生效；仅需客户端公钥，不接收或保存客户端私钥。'}
        icon={editing ? <Pencil size={20} aria-hidden="true" /> : <Waypoints size={20} aria-hidden="true" />}
        size="lg"
        closeDisabled={saving}
        footer={
          <>
            <button type="button" className="btn btn-secondary" onClick={closeModal} disabled={saving}>取消</button>
            <button type="submit" form="vpn-peer-form" className="btn btn-primary" disabled={saving}>
              {saving ? <Spinner size={15} /> : editing ? <Pencil size={15} aria-hidden="true" /> : <Plus size={15} aria-hidden="true" />}
              {editing ? '暂存修改' : '暂存新建'}
            </button>
          </>
        }
      >
        <form id="vpn-peer-form" className="form-stack vpn-peer-form" onSubmit={(event) => void handleSubmit(event)} noValidate>
          <div className="form-grid">
            <label className="field">
              <span className="field-label">WireGuard 接口 <em>*</em></span>
              <select
                className="select mono"
                value={form.interface}
                onChange={(event) => updateForm('interface', event.target.value)}
                disabled={saving || Boolean(editing)}
                aria-label="WireGuard 接口"
              >
                {!interfaces.some((iface) => iface.name === form.interface) && form.interface !== '' && (
                  <option value={form.interface}>{form.interface}</option>
                )}
                {interfaces.map((iface) => (
                  <option key={iface.name} value={iface.name}>{iface.name}{iface.description ? ` · ${iface.description}` : ''}</option>
                ))}
              </select>
              <span className="field-hint">{editing ? '接口与名称在编辑时不可更改。' : '仅可选择已有接口。'}</span>
            </label>
            <label className="field">
              <span className="field-label">对等端名称 <em>*</em></span>
              <input
                className="input mono"
                value={form.name}
                onChange={(event) => updateForm('name', event.target.value)}
                placeholder="例如 laptop-chen"
                maxLength={32}
                spellCheck={false}
                autoComplete="off"
                data-autofocus={editing ? undefined : true}
                disabled={saving || Boolean(editing)}
              />
              <span className="field-hint">字母开头，仅含字母、数字、下划线和连字符，最长 32 个字符，接口内唯一。</span>
            </label>
          </div>

          <label className="field">
            <span className="field-label">描述（可选）</span>
            <input
              className="input"
              value={form.description}
              onChange={(event) => updateForm('description', event.target.value)}
              placeholder="例如：陈工的移动办公笔记本"
              maxLength={80}
              disabled={saving}
            />
            <span className="field-hint">最多 80 个字符。</span>
          </label>

          <label className="field">
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
              <span className="field-label">客户端公钥 <em>*</em></span>
              {!editing && (
                <button
                  type="button"
                  className="btn btn-ghost btn-sm"
                  onClick={handleGenerateClientKeys}
                  disabled={saving}
                >
                  <Sparkles size={13} /> 本地生成密钥对与配置
                </button>
              )}
            </div>
            <input
              className="input mono"
              value={form.publicKey}
              onChange={(event) => { setGeneratedPrivKey(null); updateForm('publicKey', event.target.value); }}
              placeholder="粘贴客户端生成的 Base64 公钥，或点击右上角本地生成"
              maxLength={64}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
              data-autofocus={editing ? true : undefined}
              disabled={saving}
            />
            <span className="field-hint">
              {generatedPrivKey
                ? '已在浏览器本地生成 Curve25519 密钥对（私钥仅留存本机内存，不发送至路由器）。暂存后可直接扫码或下载 .conf。'
                : '由客户端生成，标准 Base64 共 44 个字符（43 个密钥字符加 =）。只需客户端公钥，不接收或保存私钥。'}
            </span>
          </label>

          <label className="field">
            <span className="field-label">Allowed IPs <em>*</em></span>
            <textarea
              className="textarea mono vpn-allowed-input"
              rows={4}
              value={form.allowedIpsText}
              onChange={(event) => updateForm('allowedIpsText', event.target.value)}
              placeholder={'10.88.0.2/32\nfd00:88::2/128'}
              spellCheck={false}
              disabled={saving}
            />
            <span className="field-hint">每行一个 IPv4/IPv6 CIDR，或用逗号分隔；1–32 项，自动去重。客户端通常填一个 /32 或 /128。</span>
          </label>

          <div className="form-grid">
            <label className="field">
              <span className="field-label">Endpoint（可选）</span>
              <input
                className="input mono"
                value={form.endpoint}
                onChange={(event) => updateForm('endpoint', event.target.value)}
                placeholder="vpn.example.com:51820"
                maxLength={300}
                spellCheck={false}
                autoComplete="off"
                disabled={saving}
              />
              <span className="field-hint">客户端公网地址与 UDP 端口，如 203.0.113.20:51820；IPv6 写作 [地址]:端口，留空表示动态漫游。</span>
            </label>
            <label className="field">
              <span className="field-label">Persistent Keepalive（可选）</span>
              <input
                className="input mono"
                type="number"
                inputMode="numeric"
                min={0}
                max={65535}
                step={1}
                value={form.persistentKeepalive}
                onChange={(event) => updateForm('persistentKeepalive', event.target.value)}
                placeholder="25"
                disabled={saving}
              />
              <span className="field-hint">0–65535 秒；NAT 后常用 25 秒。留空或 0 表示不设置。</span>
            </label>
          </div>

          {formError && <Notice tone="danger">{formError}</Notice>}
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除 WireGuard 对等端？"
        description={deleteTarget ? (
          <>将从接口 <strong className="mono">{deleteTarget.iface.name}</strong> 的暂存配置中移除对等端 <strong className="mono">{deleteTarget.peer.name}</strong>（{deleteTarget.peer.description || '未填写描述'}）。</>
        ) : undefined}
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      >
        {deleteTarget && (
          <div className="vpn-confirm-note">
            <Notice tone="warning" compact>
              暂存不会立即断开现有连接；应用并确认后该对等端会被移除，该客户端将无法再通过它连接{deleteTarget.peer.presharedKeyConfigured ? '，该对等端已配置的 PSK 也会一并删除' : ''}。请确认该客户端已有替代接入方式。
            </Notice>
          </div>
        )}
      </ConfirmDialog>

      <Modal
        open={Boolean(clientConfigModal)}
        onClose={() => setClientConfigModal(null)}
        title={`WireGuard 客户端配置 · ${clientConfigModal?.peerName ?? ''}`}
        subtitle="私钥仅在当前浏览器内存中生成，关闭后不再留存；请扫码或下载 .conf 保存。"
        icon={<QrCode size={20} />}
        size="lg"
        footer={
          clientConfigModal ? (
            <>
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  const text = buildWireGuardClientConfig(clientConfigModal);
                  void copyToClipboard(text, 'WireGuard 客户端配置');
                }}
              >
                <Copy size={15} /> 复制配置
              </button>
              <button
                type="button"
                className="btn btn-primary"
                onClick={() => {
                  const text = buildWireGuardClientConfig(clientConfigModal);
                  const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
                  const url = URL.createObjectURL(blob);
                  const a = document.createElement('a');
                  a.href = url;
                  a.download = `${clientConfigModal.peerName}.conf`;
                  a.click();
                  URL.revokeObjectURL(url);
                }}
              >
                <Download size={15} /> 下载 {clientConfigModal.peerName}.conf
              </button>
            </>
          ) : undefined
        }
      >
        {clientConfigModal && (() => {
          const confText = buildWireGuardClientConfig(clientConfigModal);
          return (
            <div className="form-stack">
              <div className="form-grid">
                <label className="field">
                  <span className="field-label">服务器 Endpoint（公网域名或 IP:端口）</span>
                  <input
                    className="input mono"
                    value={clientConfigModal.serverEndpoint}
                    onChange={(e) => setClientConfigModal((prev) => prev ? { ...prev, serverEndpoint: e.target.value } : null)}
                    spellCheck={false}
                  />
                </label>
                <label className="field">
                  <span className="field-label">客户端 DNS</span>
                  <input
                    className="input mono"
                    value={clientConfigModal.dns}
                    onChange={(e) => setClientConfigModal((prev) => prev ? { ...prev, dns: e.target.value } : null)}
                    spellCheck={false}
                  />
                </label>
              </div>
              <label className="field">
                <span className="field-label">客户端路由 AllowedIPs（默认全局代理，仅访问内网可改为内网网段）</span>
                <input
                  className="input mono"
                  value={clientConfigModal.allowedIps}
                  onChange={(e) => setClientConfigModal((prev) => prev ? { ...prev, allowedIps: e.target.value } : null)}
                  spellCheck={false}
                />
              </label>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 18, alignItems: 'center' }}>
                <div style={{ background: '#fff', padding: 12, borderRadius: 12, border: '1px solid var(--border)' }}>
                  <QRCodeSVG value={confText} size={180} level="M" />
                </div>
                <pre className="mono" style={{ flex: '1 1 280px', margin: 0, padding: 12, borderRadius: 10, background: 'var(--surface-sunken, rgba(0,0,0,0.06))', fontSize: 12, overflowX: 'auto', lineHeight: 1.55 }}>
                  {confText}
                </pre>
              </div>
            </div>
          );
        })()}
      </Modal>
    </div>
  );
}
