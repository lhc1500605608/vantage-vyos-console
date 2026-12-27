import { useEffect, useMemo, useState, type FormEvent } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  Ban,
  Copy,
  Info,
  KeyRound,
  Laptop,
  Lock,
  Monitor,
  Network,
  Pencil,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Users,
  Waypoints,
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
  Running: { label: '已连接 · 运行中', tone: 'success', detail: 'tailscaled 正在运行，本机已加入 tailnet。' },
  Starting: { label: '启动中', tone: 'info', detail: 'Tailscale 后端正在启动，节点状态可能尚未稳定。' },
  Stopped: { label: '已停止', tone: 'neutral', detail: 'Tailscale 后端已停止；需在控制台主机上启动 tailscaled。' },
  NeedsLogin: { label: '需要登录', tone: 'warning', detail: '当前节点尚未完成登录；请在控制台主机通过 tailscale CLI 完成认证。' },
  NeedsMachineAuth: { label: '需要设备授权', tone: 'warning', detail: '该设备正在等待 tailnet 管理员在管理控制台完成授权。' },
  NoState: { label: '尚未初始化', tone: 'neutral', detail: 'Tailscale 后端尚未初始化，暂时没有可用的节点状态。' },
  Unavailable: { label: '不可用', tone: 'danger', detail: '无法读取本机 Tailscale 状态，请参考排查建议。' },
  Unknown: { label: '未知状态', tone: 'neutral', detail: 'tailscale status 返回了无法识别的后端状态。' },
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
  onCopy,
  onAdd,
  onEdit,
  onDelete,
}: {
  iface: WireGuardInterface;
  now: number;
  editable: boolean;
  onCopy: CopyHandler;
  onAdd: (interfaceName: string) => void;
  onEdit: (iface: WireGuardInterface, peer: WireGuardPeer) => void;
  onDelete: (iface: WireGuardInterface, peer: WireGuardPeer) => void;
}) {
  const stats = summarizePeers(iface.peers, now);
  const idleCount = iface.peers.length - stats.active - stats.disabled;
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
          <span className="vpn-count-pill"><Users size={13} aria-hidden="true" />对等端 <strong>{iface.peers.length}</strong></span>
          <span className="vpn-count-pill is-active"><Activity size={13} aria-hidden="true" />近期活跃 <strong>{stats.active}</strong></span>
          {stats.disabled > 0 && <span className="vpn-count-pill is-disabled"><Ban size={13} aria-hidden="true" />已禁用 <strong>{stats.disabled}</strong></span>}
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
          <span className="vpn-pubkey vpn-empty-text">未报告接口公钥</span>
        )}
      </div>

      <div className="vpn-peers-head">
        <div className="vpn-peers-title">
          <h3><Users size={15} aria-hidden="true" />对等端<span className="table-count">{iface.peers.length}</span></h3>
          <span className="vpn-peers-note">活跃判定：已启用且 3 分钟内有握手</span>
        </div>
        {iface.peers.length > 0 && (
          <div className="vpn-peers-legend" aria-label="对等端状态图例">
            <span className="vpn-legend-item"><i className="vpn-dot is-online" aria-hidden="true" />活跃 <strong>{stats.active}</strong></span>
            <span className="vpn-legend-item"><i className="vpn-dot is-idle" aria-hidden="true" />无近期握手 <strong>{idleCount}</strong></span>
            <span className="vpn-legend-item"><i className="vpn-dot is-disabled" aria-hidden="true" />已禁用 <strong>{stats.disabled}</strong></span>
          </div>
        )}
      </div>

      {iface.peers.length === 0 ? (
        <div className="vpn-peers-empty">
          <EmptyState
            compact
            icon={Users}
            title="该接口暂无对等端"
            description={editable
              ? '添加第一个对等端，填写客户端公钥与 Allowed IPs。变更会先暂存，待管理员应用并确认后才生效。'
              : '该接口尚未配置对等端。只读访客不能新增；管理员或操作员可在此接口添加对等端。'}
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
                          <span className="vpn-roam">动态漫游 / 未固定</span>
                        )}
                        <span className="vpn-subline">
                          {peer.persistentKeepalive !== null
                            ? <>Keepalive <span className="mono">{peer.persistentKeepalive}s</span></>
                            : 'Keepalive 未设置'}
                        </span>
                      </div>
                    </td>
                    <td data-label="最近握手"><TimeStack ts={peer.latestHandshakeAt} now={now} emptyLabel="尚无握手" /></td>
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
    <section className="vpn-note-card" aria-label="Tailscale 只读边界">
      <span className="vpn-note-icon" aria-hidden="true"><Lock size={18} /></span>
      <div className="vpn-note-copy">
        <h3>只读边界：状态可查看，变更在 Tailscale 侧完成</h3>
        <p>Tailscale 的登录与退出、exit node、subnet router、MagicDNS 与 ACL 等变更，仍需在主机 <code>tailscale</code> CLI 或 Tailscale 管理控制台完成。Vantage 不提供登录、退出或节点控制按钮，不保存 auth key 或任何令牌，也不会向页面返回任何私钥。</p>
        <p>如需让容器宿主加入 tailnet，App Center 另行提供 userspace 容器模板；本页只读状态仍读取自运行 Vantage 的控制台主机。</p>
      </div>
    </section>
  );
}

function TailscaleView({ data, now, onCopy }: { data: TailscaleStatus; now: number; onCopy: CopyHandler }) {
  const simulated = data.simulated || data.mode === 'demo' || data.source === 'demo-simulator';
  const stateMeta = TS_STATE_META[data.backendState] ?? TS_STATE_META.Unknown;
  const unavailable = !data.available || Boolean(data.error);
  const modeNotice = simulated ? (
    <Notice tone="info" title="演示模式 · 合成 tailnet 状态">
      演示模式：合成 tailnet 状态，未连接真实 tailscaled 或 Tailscale 网络。本页的版本、节点、握手、密钥到期与流量均为模拟数据，不代表任何真实设备。
    </Notice>
  ) : (
    <Notice tone="info" title="只读状态 · 来自控制台主机">
      以下状态由安装 Vantage 的控制台主机读取：固定执行只读命令 <code>tailscale status --json</code>，不经过 shell，因此 Vantage 必须与 <code>tailscaled</code> 运行在同一台主机。它不是 VyOS 配置 API，不写入路由器配置，也不会返回或保存任何 Tailscale 私钥、auth key 或访问令牌。
    </Notice>
  );

  if (unavailable) {
    return (
      <>
        {modeNotice}
        <section className="card vpn-ts-unavailable" aria-label="Tailscale 状态不可用">
          <div className="vpn-ts-unavail-head">
            <span className="vpn-ts-unavail-icon" aria-hidden="true"><AlertTriangle size={21} /></span>
            <div className="vpn-ts-unavail-copy">
              <span className="vpn-ts-kicker">Tailscale · BackendState</span>
              <div className="vpn-ts-unavail-title">
                <h2>无法读取 Tailscale 状态</h2>
                <Badge tone="warning" dot>{data.backendState}</Badge>
              </div>
              <p>{data.error || 'tailscale CLI 未返回可用的本机状态。'}</p>
            </div>
          </div>
          <dl className="vpn-ts-base">
            <div><dt>BackendState</dt><dd className="mono">{data.backendState}</dd></div>
            <div><dt>版本</dt><dd className="mono">{data.version ?? '—'}</dd></div>
            <div><dt>读取来源</dt><dd className="mono">{data.source}</dd></div>
            <div><dt>最近读取</dt><dd className="mono">{formatTime(data.fetchedAt, true)}</dd></div>
          </dl>
          <div className="vpn-ts-troubleshoot">
            <h3>排查建议</h3>
            <ul>
              <li>确认控制台主机已安装 Tailscale，且 <code>tailscale</code> 位于运行 Vantage 的进程 <code>PATH</code> 中。</li>
              <li>确认 <code>tailscaled</code> 正在同一台主机运行，并且运行 Vantage 的用户有权限执行 CLI 与访问 tailscaled socket。</li>
              <li>若 <code>tailscale</code> 不在 <code>PATH</code>，可在服务环境中通过 <code>TAILSCALE_BIN</code> 指定可执行文件的完整路径，然后重启 Vantage 服务。</li>
              <li>本集成只读执行固定命令，不会尝试登录、启动或修改 Tailscale；认证与节点设置请在主机 CLI 或 Tailscale 管理控制台完成。</li>
            </ul>
          </div>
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
      {modeNotice}
      {data.health.map((item, index) => (
        <Notice key={`${index}-${item}`} tone="warning">{item}</Notice>
      ))}

      <section className="card vpn-ts-hero" aria-label="Tailscale 后端概览">
        <div className="vpn-ts-hero-top">
          <span className="vpn-ts-hero-icon" aria-hidden="true"><Network size={22} /></span>
          <div className="vpn-ts-state">
            <span className="vpn-ts-kicker">BackendState</span>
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
            <dd title={data.account ? undefined : '当前账号无权查看，或 tailscale status 未报告该字段'}>
              {data.account ?? <span className="vpn-empty-text">未提供或已脱敏</span>}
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
                        title={self.currentAddress ?? '当前账号无权查看公网路径地址（已脱敏），或 tailscale status 未报告该字段'}
                      >
                        {self.currentAddress ?? '未提供或已脱敏'}
                      </code>
                      <span className="vpn-subline">Relay <span className="mono">{self.relay ?? '—'}</span></span>
                    </div>
                  </dd>
                </div>
              </dl>
              <div className="vpn-self-traffic" aria-label="本机累计收发流量">
                <div className="metric-tile">
                  <span className="metric-icon tone-blue" aria-hidden="true"><ArrowDown size={17} /></span>
                  <div>
                    <span>接收流量</span>
                    <strong>{formatBytes(self.rxBytes)}</strong>
                    <em>{self.rxBytes === null ? 'tailscale status 未报告' : 'tailscale status 报告值'}</em>
                  </div>
                </div>
                <div className="metric-tile">
                  <span className="metric-icon tone-green" aria-hidden="true"><ArrowUp size={17} /></span>
                  <div>
                    <span>发送流量</span>
                    <strong>{formatBytes(self.txBytes)}</strong>
                    <em>{self.txBytes === null ? 'tailscale status 未报告' : 'tailscale status 报告值'}</em>
                  </div>
                </div>
              </div>
            </div>
          </>
        ) : (
          <EmptyState
            compact
            icon={Monitor}
            title="尚未报告本机节点"
            description="tailscaled 暂未返回本机节点信息，可能尚未登录、正在启动，或后端当前不可用。请结合上方 BackendState 说明排查。"
          />
        )}
      </section>

      <section className="card vpn-ts-peers" aria-label="Tailnet 对等端">
        <div className="card-head vpn-ts-peers-head">
          <div>
            <div className="card-title"><Laptop size={16} aria-hidden="true" />Tailnet 对等端</div>
            <div className="card-sub">不含本机；在线设备优先展示（后端排序）。握手、流量与路径均来自最近一次状态读取。</div>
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
            description="当前 tailnet 尚未报告其他对等端。其他设备加入 tailnet 并完成授权后，会在下一次状态读取时显示在这里。"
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
                          title={peer.currentAddress ?? '当前账号无权查看对等端公网路径地址（已脱敏），或 tailscale status 未报告该字段'}
                        >
                          {peer.currentAddress ?? '未提供或已脱敏'}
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

  const wgSummary = useMemo(() => {
    let enabledInterfaces = 0;
    let totalPeers = 0;
    let pskPeers = 0;
    let activePeers = 0;
    let disabledPeers = 0;
    for (const iface of interfaces) {
      if (iface.enabled) enabledInterfaces += 1;
      for (const peer of iface.peers) {
        totalPeers += 1;
        if (peer.presharedKeyConfigured) pskPeers += 1;
        if (!peer.enabled) disabledPeers += 1;
        else if (isPeerActive(peer, now)) activePeers += 1;
      }
    }
    return { enabledInterfaces, totalPeers, pskPeers, activePeers, disabledPeers };
  }, [interfaces, now]);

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
      toast.success('已写入剪贴板，可直接粘贴。', `${label} 已复制`);
    } catch {
      toast.error('当前环境不允许写入剪贴板，请手动选择文本复制。', '复制失败');
    }
  };

  const handleCopy: CopyHandler = (text, label) => {
    void copyToClipboard(text, label);
  };

  const openCreate = (interfaceName?: string) => {
    if (!editable) return;
    const fallback = interfaces[0]?.name ?? '';
    setEditing(null);
    setForm({ ...EMPTY_PEER_FORM, interface: interfaceName ?? fallback });
    setFormError(null);
    setModalOpen(true);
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
      setFormError('请选择当前存在的 WireGuard 接口。');
      return;
    }
    if (!name) {
      setFormError('请输入对等端名称。');
      return;
    }
    if (!PEER_NAME_PATTERN.test(name)) {
      setFormError('对等端名称须以字母开头，仅可包含字母、数字、下划线和连字符，最长 32 个字符。');
      return;
    }
    if (description.length > 80) {
      setFormError('对等端描述不能超过 80 个字符。');
      return;
    }
    if (!publicKey) {
      setFormError('请填写客户端 WireGuard 公钥。');
      return;
    }
    if (!WG_PUBLIC_KEY_PATTERN.test(publicKey)) {
      setFormError('公钥格式应为 44 个字符的标准 Base64（43 个 Base64 字符并以 = 结尾）；请从客户端配置复制完整公钥。服务端会再次校验密钥有效性。');
      return;
    }
    if (allowedIps.length === 0) {
      setFormError('至少填写一个 Allowed IP，例如 10.88.0.2/32；每行一个 IPv4 或 IPv6 CIDR，也可用逗号分隔。');
      return;
    }
    if (allowedIps.length > MAX_ALLOWED_IPS) {
      setFormError(`Allowed IPs 最多 ${MAX_ALLOWED_IPS} 项，当前去重后为 ${allowedIps.length} 项，请合并网段或删除多余条目。`);
      return;
    }
    if (endpoint) {
      const match = ENDPOINT_PATTERN.exec(endpoint);
      const port = match ? Number(match[2]) : Number.NaN;
      if (!match || !Number.isInteger(port) || port < 1 || port > 65535) {
        setFormError('Endpoint 格式应为 主机:端口（端口 1–65535），例如 vpn.example.com:51820 或 203.0.113.20:51820；IPv6 写作 [地址]:端口。留空表示动态漫游。');
        return;
      }
    }
    let persistentKeepalive: number | null = null;
    if (keepaliveRaw !== '') {
      if (!/^\d{1,5}$/.test(keepaliveRaw)) {
        setFormError('Persistent Keepalive 须为 0–65535 的整数（秒）；留空表示不设置。');
        return;
      }
      const parsed = Number(keepaliveRaw);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 65535) {
        setFormError('Persistent Keepalive 须为 0–65535 的整数（秒）；留空表示不设置。');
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
      toast.info(`“${change.title}”已暂存，请在页面底部核对差异并应用。`, '已加入变更队列');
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
      toast.info(`“${change.title}”已暂存，请在页面底部核对差异并应用。`, '已加入变更队列');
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
        eyebrow={<><ShieldCheck size={13} aria-hidden="true" /> SECURITY · REMOTE ACCESS</>}
        title="远程接入"
        description="统一管理 WireGuard 远程接入对等端，并以只读方式查看控制台主机的 Tailscale 状态。WireGuard 对等端由 VyOS 声明式配置管理，增改删先暂存、再由管理员应用并确认；Tailscale 为同机 CLI 状态集成，不写入 VyOS 配置。"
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
              <button type="button" className="btn btn-primary" onClick={() => openCreate()} title="添加 WireGuard 对等端并暂存变更">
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
            { value: 'wireguard', label: 'WireGuard', icon: Waypoints, count: wg.data ? wgSummary.totalPeers : undefined },
            { value: 'tailscale', label: 'Tailscale', icon: Network, count: tailscalePeerCount },
          ]}
        />
        <span className="vpn-tab-hint">
          {activeTab === 'wireguard' ? (
            <><Info size={13} aria-hidden="true" />对等端变更先暂存，由管理员应用并确认后生效</>
          ) : (
            <><Lock size={13} aria-hidden="true" />只读视图，不写入 VyOS 配置或 Tailscale 账号</>
          )}
        </span>
      </div>

      {activeTab === 'wireguard' && (
        <div className="vpn-panel" role="tabpanel" aria-label="WireGuard 对等端管理">
          {wg.loading && !wg.data && <LoadingState label="正在读取 WireGuard 配置…" rows={4} />}
          {wg.error && !wg.data && <ErrorState message={wg.error} onRetry={wg.refetch} />}

          {wg.data && (
            <>
              {wg.data.mode === 'demo' ? (
                <Notice tone="info" compact title="演示模式 · 合成数据">
                  以下 WireGuard 接口、对等端、握手时间与收发流量为合成模拟值，不会连接或修改真实路由器；暂存与变更流程也只影响演示状态。
                </Notice>
              ) : (
                <Notice tone="info" compact title="实时模式 · 配置 API 数据">
                  接口、对等端、公钥与 Allowed IPs 读取自 VyOS 配置 API；运行时握手时间与收发流量计数不由配置 API 提供，对应字段显示为“—”，Vantage 不会伪造或估算这些数值。
                </Notice>
              )}
              {wg.data.notices.map((notice, index) => (
                <Notice key={`${index}-${notice}`} tone="info" compact>{notice}</Notice>
              ))}
              {wg.error && (
                <Notice tone="warning" compact>刷新 WireGuard 数据失败：{wg.error}。当前展示的是上次成功读取的数据。</Notice>
              )}
              {!editable && (
                <Notice tone="info" compact>当前账号为只读访客，只能查看 WireGuard 配置与状态，不能新增、编辑或删除对等端；管理员与操作员可暂存变更。</Notice>
              )}

              {interfaces.length === 0 ? (
                <div className="card vpn-wg-empty">
                  <EmptyState
                    icon={Waypoints}
                    title="未发现 WireGuard 接口"
                    description="当前 VyOS 配置中没有可管理的 WireGuard 接口。请先在 VyOS 中创建并配置 WireGuard 接口（如 wg0）；本版仅管理已有接口下的对等端，不会自动创建接口或修改接口私钥、监听端口。"
                  />
                </div>
              ) : (
                <>
                  <section className="metric-strip vpn-wg-metrics" aria-label="WireGuard 汇总">
                    <div className="metric-tile">
                      <span className="metric-icon tone-green" aria-hidden="true"><Waypoints size={17} /></span>
                      <div>
                        <span>WireGuard 接口</span>
                        <strong>{interfaces.length}<small>个</small></strong>
                        <em>{wgSummary.enabledInterfaces} 个已启用 · {interfaces.length - wgSummary.enabledInterfaces} 个已禁用</em>
                      </div>
                    </div>
                    <div className="metric-tile">
                      <span className="metric-icon tone-blue" aria-hidden="true"><Users size={17} /></span>
                      <div>
                        <span>对等端总数</span>
                        <strong>{wgSummary.totalPeers}<small>个</small></strong>
                        <em>{wgSummary.totalPeers === 0 ? '尚未添加对等端' : wgSummary.pskPeers > 0 ? `${wgSummary.pskPeers} 个已配置 PSK` : '均未配置 PSK'}</em>
                      </div>
                    </div>
                    <div className="metric-tile">
                      <span className="metric-icon tone-amber" aria-hidden="true"><Activity size={17} /></span>
                      <div>
                        <span>近期活跃</span>
                        <strong>{wgSummary.activePeers}<small>个</small></strong>
                        <em>已启用且 3 分钟内有握手</em>
                      </div>
                    </div>
                    <div className="metric-tile">
                      <span className="metric-icon tone-red" aria-hidden="true"><Ban size={17} /></span>
                      <div>
                        <span>已禁用对等端</span>
                        <strong>{wgSummary.disabledPeers}<small>个</small></strong>
                        <em>{wgSummary.disabledPeers > 0 ? '保留在配置中，不参与握手' : '没有已禁用的对等端'}</em>
                      </div>
                    </div>
                  </section>

                  {interfaces.map((iface) => (
                    <WireGuardInterfaceCard
                      key={iface.name}
                      iface={iface}
                      now={now}
                      editable={editable}
                      onCopy={handleCopy}
                      onAdd={openCreate}
                      onEdit={openEdit}
                      onDelete={(targetIface, peer) => setDeleteTarget({ iface: targetIface, peer })}
                    />
                  ))}
                </>
              )}

              <section className="vpn-note-card" aria-label="WireGuard 密钥安全与配置边界">
                <span className="vpn-note-icon" aria-hidden="true"><ShieldCheck size={18} /></span>
                <div className="vpn-note-copy">
                  <h3>密钥安全与配置边界</h3>
                  <p>密钥安全：Vantage 不保存 WireGuard 私钥；公钥不是秘密但不能替代认证。新增对等端不等于自动配置 VyOS 路由或防火墙，请确认 Allowed IPs 不与现有网段冲突，并按需配置转发规则。</p>
                  <p>本页不自动生成客户端配置或二维码，也不管理接口私钥与预共享密钥（PSK）。对等端变更需暂存、由管理员应用并确认后才写入 VyOS；应用前当前运行状态保持不变，应用后由数据刷新更新。</p>
                </div>
              </section>
            </>
          )}
        </div>
      )}

      {activeTab === 'tailscale' && (
        <div className="vpn-panel" role="tabpanel" aria-label="Tailscale 只读状态">
          {ts.loading && !ts.data && <LoadingState label="正在读取 Tailscale 本机状态…" rows={3} />}
          {ts.error && !ts.data && <ErrorState message={ts.error} onRetry={ts.refetch} />}
          {ts.data && (
            <>
              {ts.error && (
                <Notice tone="warning" compact>
                  刷新 Tailscale 状态失败：{ts.error}。以下展示的是上次成功读取的状态（{formatTime(ts.data.fetchedAt, true)}）。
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
          ? `接口 ${editing.iface.name} · 仅差量修改受管叶子字段，已有预共享密钥（PSK）保持不变且不回显；暂存后仍需管理员应用并确认。`
          : '提交后仅加入暂存变更队列，需由管理员核对差异、应用并确认后才写入 VyOS；本页只接收客户端公钥，不接收或保存客户端私钥。'}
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
              <span className="field-hint">{editing ? '接口与对等端名称作为定位标识，编辑时不可更改。' : '仅可添加到当前已存在的 WireGuard 接口。'}</span>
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
              <span className="field-hint">字母开头，仅可包含字母、数字、下划线和连字符；最长 32 个字符，同一接口内唯一。</span>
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
            <span className="field-hint">用于区分设备或用途，最多 80 个字符。</span>
          </label>

          <label className="field">
            <span className="field-label">客户端公钥 <em>*</em></span>
            <input
              className="input mono"
              value={form.publicKey}
              onChange={(event) => updateForm('publicKey', event.target.value)}
              placeholder="粘贴客户端生成的 Base64 公钥"
              maxLength={64}
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
              data-autofocus={editing ? true : undefined}
              disabled={saving}
            />
            <span className="field-hint">由客户端生成，标准 Base64 为 44 个字符（43 个密钥字符并以 = 结尾）。服务端只需要公钥，不接收或保存客户端私钥；前端仅做格式提示，最终以服务端校验为准。</span>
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
            <span className="field-hint">每行一个 IPv4 或 IPv6 CIDR（如 10.88.0.2/32），也可用逗号分隔；至少 1 项、最多 32 项，提交时自动去空、去重并保留顺序。客户端通常填写一个 /32 或 /128。</span>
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
              <span className="field-hint">客户端公网地址与 UDP 端口，如 203.0.113.20:51820 或 [2001:db8::20]:51820；留空表示动态地址漫游，不固定端点。</span>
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
              <span className="field-hint">0–65535 秒的整数；NAT 后的客户端常用 25 秒。留空或填 0 表示不设置保活。</span>
            </label>
          </div>

          {editing?.peer.presharedKeyConfigured && (
            <Notice tone="info" compact>
              该对等端已配置预共享密钥（PSK）。编辑仅更新上述受管字段，已有 PSK 保持不变且不回显；本版不读取、不修改 PSK。
            </Notice>
          )}
          {formError && <Notice tone="danger">{formError}</Notice>}
          <Notice tone="info" compact>
            {editing
              ? '保存只会暂存本次修改，仍需管理员核对差异、应用并确认后才写入 VyOS；应用并确认后运行时握手与流量才会更新。'
              : '提交只会暂存新对等端，仍需管理员核对差异、应用并确认后才写入 VyOS。Vantage 不保存 WireGuard 私钥，也不会自动生成客户端配置、二维码或修改路由与防火墙规则。'}
          </Notice>
        </form>
      </Modal>

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="暂存删除 WireGuard 对等端？"
        description={deleteTarget ? (
          <>将从接口 <strong className="mono">{deleteTarget.iface.name}</strong> 的暂存配置中移除对等端 <strong className="mono">{deleteTarget.peer.name}</strong>（{deleteTarget.peer.description || '未填写描述'}）。管理员应用并确认后，该客户端将无法再通过此对等端连接；应用前当前运行状态保持不变。</>
        ) : undefined}
        confirmLabel="暂存删除"
        busy={deleting}
        onClose={() => { if (!deleting) setDeleteTarget(null); }}
        onConfirm={() => void handleDelete()}
      >
        {deleteTarget && (
          <div className="vpn-confirm-note">
            <Notice tone="warning" compact>
              暂存不会立即断开现有连接：需由管理员应用并确认后，该对等端才会从 VyOS 配置中移除并停止服务该客户端{deleteTarget.peer.presharedKeyConfigured ? '，其已配置的预共享密钥（PSK）也会一并移除' : ''}。请确认该客户端已有替代接入方式或不再需要接入。
            </Notice>
          </div>
        )}
      </ConfirmDialog>
    </div>
  );
}
