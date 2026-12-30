import {
  Activity,
  ArrowDown,
  ArrowUp,
  CheckCircle2,
  Clock3,
  Info,
  LockKeyhole,
  RadioTower,
  RefreshCw,
  Route,
} from 'lucide-react';
import { Badge, EmptyState, ErrorState, LoadingState, Notice, PageHeader } from '../components/ui';
import { useApi } from '../hooks/useApi';
import { useAuth } from '../context/AuthContext';
import { useDocumentTitle } from '../components/AppShell';
import { formatBits, formatBytes, formatCount, formatDateTime } from '../lib/format';
import type { WanBalanceRule, WanData, WanLoadBalancing, WanRuntime, WanSession, WanSummary, WanVersionProfile } from '../../shared/types';
import '../styles/wan.css';

const HEALTH_META: Record<string, { label: string; tone: string }> = {
  connected: { label: '已连接', tone: 'success' },
  dialing_or_down: { label: '拨号中或未连通', tone: 'warning' },
  disconnected: { label: '未连接', tone: 'danger' },
  disabled: { label: '已禁用', tone: 'neutral' },
  unknown: { label: '未知', tone: 'info' },
};

const UNKNOWN_HEALTH = { label: '未知', tone: 'info' };

function bytesText(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '未采集' : formatBytes(value);
}

function bitsText(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '未采集' : formatBits(value);
}

function countText(value: number | null | undefined): string {
  return value === null || value === undefined || !Number.isFinite(value) ? '未采集' : formatCount(value);
}

function dialModeText(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined) return '常在线（默认持续拨号）';
  if (seconds === 0) return '按需拨号 · 未设空闲超时';
  return `按需拨号 · 空闲 ${seconds} 秒`;
}

function ipv6Text(enabled: boolean | null | undefined): string {
  if (enabled === null || enabled === undefined) return '未配置';
  return enabled ? '已启用' : '已禁用';
}

function defaultRouteText(defaultRoute: string | null | undefined): string {
  if (defaultRoute === null || defaultRoute === undefined || defaultRoute === '') return '未配置';
  if (defaultRoute === 'auto') return '自动安装（VyOS 默认）';
  if (defaultRoute === 'none') return '不安装（no-default-route）';
  return defaultRoute;
}

function splitAddresses(addresses: string[] | null | undefined): { v4: string[]; v6: string[] } {
  const v4: string[] = [];
  const v6: string[] = [];
  for (const address of addresses ?? []) {
    if (!address) continue;
    if (address.includes(':')) v6.push(address);
    else v4.push(address);
  }
  return { v4, v6 };
}

function noticeTone(notice: string): 'info' | 'warning' {
  return /未采集|不可用|无法|失败/.test(notice) ? 'warning' : 'info';
}

function WanOverview({ summary, demoUnmodeled }: { summary: WanSummary; demoUnmodeled: boolean }) {
  const v4 = summary.defaultEgressInterfaces ?? [];
  const v6 = summary.defaultEgressV6 ?? [];
  const value = (count: number) => (demoUnmodeled ? '—' : formatCount(count));
  const egressChips = (devices: string[]) => (
    <div className="wan-chips">
      {devices.map((device) => <code key={device} className="mono wan-chip">{device}</code>)}
    </div>
  );

  return (
    <section className="wan-overview" aria-label="WAN 概览">
      <div className="wan-kpis">
        <div className="wan-kpi">
          <span>总会话</span>
          <strong>{value(summary.total)}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : `${summary.enabled} 个已启用`}</em>
        </div>
        <div className="wan-kpi">
          <span>已连接</span>
          <strong>{value(summary.connected)}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : '健康判定为已连接'}</em>
        </div>
        <div className="wan-kpi">
          <span>未连接</span>
          <strong>{value(summary.disconnected)}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : '含拨号中或未连通'}</em>
        </div>
        <div className="wan-kpi">
          <span>多 WAN</span>
          <strong className="wan-kpi-word">{demoUnmodeled ? '—' : summary.multiWan ? '是' : '否'}</strong>
          <em>{demoUnmodeled ? '演示未模拟' : summary.multiWan ? '已识别多出口条件' : '未识别多出口'}</em>
        </div>
      </div>
      <div className="wan-egress">
        <div className="wan-egress-row">
          <span className="wan-egress-label">IPv4 默认出口</span>
          {demoUnmodeled
            ? <span className="wan-chip-empty">演示未模拟</span>
            : v4.length > 0 ? egressChips(v4) : <span className="wan-chip-empty">未观测到内核默认出口</span>}
        </div>
        <div className="wan-egress-row">
          <span className="wan-egress-label">IPv6 默认出口</span>
          {demoUnmodeled
            ? <span className="wan-chip-empty">演示未模拟</span>
            : v6.length > 0 ? egressChips(v6) : <span className="wan-chip-empty">未观测到内核默认出口</span>}
        </div>
        <div className="wan-egress-note">
          <span>运行态：{demoUnmodeled ? '演示未模拟' : summary.runtimeAvailable ? '已采集' : '未采集'}</span>
          <span>默认出口取自内核默认路由（0.0.0.0/0、::/0）；多 WAN 判定综合启用会话数与默认出口数。</span>
        </div>
      </div>
    </section>
  );
}

function WanRuntimeBlock({ name, runtime }: { name: string; runtime: WanRuntime | null | undefined }) {
  const available = Boolean(runtime?.available);
  const { v4, v6 } = splitAddresses(runtime?.addresses);
  const linkBits: string[] = [];
  if (available && runtime) {
    if (runtime.up !== null && runtime.up !== undefined) linkBits.push(runtime.up ? 'UP' : 'DOWN');
    if (runtime.operState) linkBits.push(`operState ${runtime.operState}`);
    if (runtime.carrier !== null && runtime.carrier !== undefined) linkBits.push(runtime.carrier ? '载波正常' : '无载波');
    if (runtime.lowerUp !== null && runtime.lowerUp !== undefined) linkBits.push(runtime.lowerUp ? '下层 UP' : '下层 DOWN');
  }

  return (
    <section className="wan-runtime" aria-label={`${name} 运行态`} data-wan-runtime={available ? 'available' : 'unavailable'}>
      <div className="wan-runtime-head">
        <h4><Activity size={13} aria-hidden="true" />接口运行态</h4>
        {available
          ? <span className="wan-link-bits">{linkBits.length > 0 ? linkBits.join(' · ') : '链路状态未采集'}</span>
          : <Badge tone="neutral">未采集</Badge>}
      </div>
      {!available ? (
        <p className="wan-runtime-empty">
          未采集到该接口的运行态事实（hostfacts 不可用或内核未发现该设备）；动态地址、速率、累计流量、错误与丢包均为未采集，不以 0 代替。
        </p>
      ) : (
        <>
          <div className="wan-addr-rows">
            <div>
              <span>动态 IPv4</span>
              {v4.length > 0
                ? <div className="wan-chips">{v4.map((address) => <code key={address} className="mono wan-chip">{address}</code>)}</div>
                : <em>未获取到地址</em>}
            </div>
            <div>
              <span>动态 IPv6</span>
              {v6.length > 0
                ? <div className="wan-chips">{v6.map((address) => <code key={address} className="mono wan-chip">{address}</code>)}</div>
                : <em>未获取到地址</em>}
            </div>
          </div>
          <dl className="wan-metrics">
            <div><dt><ArrowDown size={12} aria-hidden="true" />实时接收</dt><dd className="mono">{bitsText(runtime?.rxBps)}</dd></div>
            <div><dt><ArrowUp size={12} aria-hidden="true" />实时发送</dt><dd className="mono">{bitsText(runtime?.txBps)}</dd></div>
            <div><dt><ArrowDown size={12} aria-hidden="true" />累计接收</dt><dd className="mono">{bytesText(runtime?.rxBytes)}</dd></div>
            <div><dt><ArrowUp size={12} aria-hidden="true" />累计发送</dt><dd className="mono">{bytesText(runtime?.txBytes)}</dd></div>
          </dl>
          <dl className="wan-errors">
            <div><dt>接收错误</dt><dd className="mono">{countText(runtime?.rxErrors)}</dd></div>
            <div><dt>发送错误</dt><dd className="mono">{countText(runtime?.txErrors)}</dd></div>
            <div><dt>接收丢包</dt><dd className="mono">{countText(runtime?.rxDrops)}</dd></div>
            <div><dt>发送丢包</dt><dd className="mono">{countText(runtime?.txDrops)}</dd></div>
          </dl>
        </>
      )}
    </section>
  );
}

function WanSessionCard({ session }: { session: WanSession }) {
  const health = HEALTH_META[session.health] ?? UNKNOWN_HEALTH;
  const reasons = session.reasons ?? [];
  const configured = [...(session.configuredIPv4 ?? []), ...(session.configuredIPv6 ?? [])];
  const mtu = session.mtu === null || session.mtu === undefined ? '未配置' : String(session.mtu);

  return (
    <article
      className="card wan-session"
      data-wan-session={session.name}
      data-wan-health={session.health}
      data-wan-egress={session.defaultEgress ? 'true' : 'false'}
    >
      <header className="wan-session-head">
        <div className="wan-session-copy">
          <h3>
            <RadioTower size={15} aria-hidden="true" />
            <span className="mono">{session.name}</span>
            <small>{session.kind === 'pppoe' ? 'PPPoE' : session.kind}</small>
          </h3>
          <p>{session.description?.trim() ? session.description : '未填写描述'}</p>
        </div>
        <div className="wan-session-badges">
          <Badge tone={health.tone} dot>{health.label}</Badge>
          <Badge tone={session.defaultEgress ? 'info' : 'neutral'}>
            {session.defaultEgress ? '当前默认出口' : '非默认出口'}
          </Badge>
        </div>
      </header>

      <div className="wan-session-body">
        <dl className="wan-facts">
          <div><dt>来源物理口</dt><dd className="mono">{session.sourceInterface || '未配置'}</dd></div>
          <div><dt>MTU</dt><dd className="mono">{mtu}</dd></div>
          <div><dt>拨号模式</dt><dd>{dialModeText(session.dialOnDemandSeconds)}</dd></div>
          <div><dt>IPv6 配置</dt><dd>{ipv6Text(session.ipv6Enabled)}</dd></div>
          <div><dt>默认路由配置</dt><dd className="mono">{defaultRouteText(session.defaultRoute)}{session.defaultRouteDistance != null ? ` · distance ${session.defaultRouteDistance}` : ''}</dd></div>
          {session.holdoffSeconds != null && <div><dt>断线重拨等待</dt><dd className="mono">{session.holdoffSeconds} 秒（holdoff）</dd></div>}
          <div>
            <dt>认证配置</dt>
            <dd>
              用户名 {session.hasUsername ? '已配置' : '未配置'} · 密码 {session.hasPasswordConfigured ? '已配置' : '未配置'}
              {session.authRedacted && <em className="wan-fact-note">仅显示布尔值，不回显用户名与密码</em>}
            </dd>
          </div>
          <div><dt>会话开关</dt><dd>{session.enabled ? '已启用' : '已禁用（disable）'}</dd></div>
          <div><dt>当前默认出口</dt><dd>{session.defaultEgress ? '是 · 承载内核默认流量' : '否'}</dd></div>
        </dl>

        {configured.length > 0 && (
          <div className="wan-configured">
            <span>配置地址（非运行态）</span>
            <div className="wan-chips">
              {configured.map((address) => <code key={address} className="mono wan-chip">{address}</code>)}
            </div>
          </div>
        )}

        <WanRuntimeBlock name={session.name} runtime={session.runtime} />

        {reasons.length > 0 && (
          <ul className="wan-reasons" aria-label="健康判定原因">
            {reasons.map((reason, index) => (
              <li key={`${index}-${reason}`}><Info size={12} aria-hidden="true" /><span>{reason}</span></li>
            ))}
          </ul>
        )}
      </div>
    </article>
  );
}

const ERA_LABELS: Record<string, string> = {
  calendar_2026_11_plus: '2026.11 及之后的日历版本',
  rolling_1x: '1.4+ / rolling 滚动版',
  legacy_1x: '1.3 及更早版本',
  unknown: '未知',
};
const DIALECT_LABELS: Record<string, string> = {
  rolling: 'rolling 新语法',
  legacy: '旧版语法',
  mixed: '新旧字段混用',
  not_configured: '未配置 PPPoE 会话',
  unknown: '证据不足',
};
const VERSION_SOURCE_LABELS: Record<string, string> = {
  vyos_info: 'VyOS API 版本信息',
  config_only: '仅运行配置推断（无版本信息）',
  unavailable: '不可用',
};

function WanVersionPanel({ profile }: { profile: WanVersionProfile }) {
  const expected = DIALECT_LABELS[profile.expectedDialect] ?? profile.expectedDialect;
  const configured = DIALECT_LABELS[profile.configDialect] ?? profile.configDialect;
  const warnings = Array.isArray(profile.warnings) ? profile.warnings : [];
  return (
    <section className="card wan-version" aria-label="VyOS版本与拨号语法证据">
      <div className="card-head">
        <div>
          <div className="card-title"><Info size={16} aria-hidden="true" />VyOS 版本与拨号语法证据</div>
          <div className="card-sub">通用只读适配：对照版本预期与运行配置方言，提示兼容性风险；不据此推断可写或已实测</div>
        </div>
        <Badge tone={profile.dialectConflict ? 'warning' : profile.versionSource === 'vyos_info' ? 'info' : 'neutral'}>
          {profile.dialectConflict ? '语法证据不一致' : profile.versionSource === 'vyos_info' ? '已取得版本' : '版本证据有限'}
        </Badge>
      </div>
      <div className="card-body wan-version-body">
        <dl className="wan-version-facts">
          <div><dt>观测版本</dt><dd className="mono">{profile.observedVersion || '未取得'}</dd><small>{VERSION_SOURCE_LABELS[profile.versionSource] ?? profile.versionSource}</small></div>
          <div><dt>版本代际</dt><dd>{ERA_LABELS[profile.era] ?? profile.era}</dd><small>仅依据版本文本分类</small></div>
          <div><dt>版本预期方言</dt><dd>{expected}</dd><small>用于提示，不是命令白名单校验</small></div>
          <div><dt>运行配置方言</dt><dd>{configured}</dd><small>仅检查已知字段名与层级，不读取字段值</small></div>
        </dl>
        {profile.dialectConflict && (
          <div className="wan-version-alert" role="status">
            <Info size={14} aria-hidden="true" />
            <span>版本预期与运行配置方言不一致。保留原始配置只读展示，不自动迁移字段，也不开放写入。</span>
          </div>
        )}
        {warnings.length > 0 && (
          <ul className="wan-version-warnings">
            {warnings.map((warning, index) => <li key={`${index}-${warning}`}>{warning}</li>)}
          </ul>
        )}
        <p className="wan-version-note"><Info size={13} aria-hidden="true" /><span>{profile.notice} 负载均衡配置：{profile.loadBalancingObserved ? '已观测' : '未观测'}。</span></p>
      </div>
    </section>
  );
}

function matcherText(matcher: { addresses: string[]; ports: string[]; groups: string[] }): string {
  const parts = [...matcher.addresses, ...matcher.ports.map((port) => `port ${port}`), ...matcher.groups.map((group) => `@${group}`)];
  return parts.length > 0 ? parts.join(' · ') : '任意';
}

function WanBalanceRuleCard({ rule }: { rule: WanBalanceRule }) {
  const mode = rule.exclude ? '排除（走系统路由表）' : rule.failover ? '故障切换（主备）' : rule.perPacketBalancing ? '逐包均衡' : '逐流均衡';
  return (
    <article className="wan-lb-rule">
      <header className="wan-lb-rule-head">
        <div><strong>规则 #{rule.id}</strong><span>{rule.description || '未填写描述'}</span></div>
        <div className="wan-lb-chips"><Badge tone={rule.exclude ? 'neutral' : rule.failover ? 'warning' : 'info'}>{mode}</Badge>{rule.protocol && <Badge tone="neutral">{rule.protocol.toUpperCase()}</Badge>}</div>
      </header>
      <dl className="wan-lb-facts">
        <div><dt>入接口</dt><dd className="mono">{rule.inboundInterface || '未配置'}</dd></div>
        <div><dt>来源匹配</dt><dd>{matcherText(rule.source)}</dd></div>
        <div><dt>目的匹配</dt><dd>{matcherText(rule.destination)}</dd></div>
        <div><dt>线路 / 权重</dt><dd>{rule.interfaces.length > 0 ? rule.interfaces.map((path) => `${path.interface}${path.weight != null ? ` × ${path.weight}` : ''}`).join('、') : '未配置'}</dd></div>
        {rule.limit && <div><dt>包速率限制</dt><dd className="mono">{[rule.limit.rate && `rate ${rule.limit.rate}`, rule.limit.burst && `burst ${rule.limit.burst}`, rule.limit.period, rule.limit.threshold && `threshold ${rule.limit.threshold}`].filter(Boolean).join(' · ') || '已配置'}</dd></div>}
      </dl>
      {rule.unsupported.length > 0 && <div className="wan-lb-unknown"><span>仅原样标记、未解释的字段代码：</span>{rule.unsupported.map((code) => <code key={code}>{code}</code>)}</div>}
    </article>
  );
}

function WanLoadBalancingPanel({ lb }: { lb: WanLoadBalancing }) {
  return (
    <section className="card wan-lb" aria-label="WAN负载均衡只读观测">
      <div className="card-head">
        <div>
          <div className="card-title"><Activity size={16} aria-hidden="true" />WAN 负载均衡与健康策略</div>
          <div className="card-sub">只读解析 VyOS <code>load-balancing wan</code>；不修改权重、主备、探测目标、脚本或会话表</div>
        </div>
        <Badge tone={lb.configured ? 'info' : 'neutral'}><LockKeyhole size={12} aria-hidden="true" />{lb.configured ? '已配置 · 只读' : '未配置 · 只读'}</Badge>
      </div>
      <div className="card-body wan-lb-body">
        {!lb.configured ? <p className="wan-lb-note"><Info size={13} aria-hidden="true" /><span>{lb.notice}</span></p> : (
          <>
            <div className="wan-lb-chips">
              {lb.disableSourceNat && <Badge tone="neutral">disable-source-nat</Badge>}
              {lb.stickyConnectionsInbound && <Badge tone="neutral">sticky-connections inbound</Badge>}
              {lb.flushConnections && <Badge tone="warning">flush-connections 已配置（可能影响现有会话）</Badge>}
            </div>
            <div className="wan-lb-section-title">线路健康探测 <span>{lb.interfaceHealth.length} 条线路</span></div>
            {lb.interfaceHealth.length === 0 ? <p className="wan-lb-note">未配置 interface-health；未设置探测的线路由 VyOS 使用默认可用性假设，本页不推断其健康。</p> : (
              <div className="wan-lb-health-grid">
                {lb.interfaceHealth.map((item) => (
                  <article className="wan-lb-health" key={item.interface}>
                    <header><strong className="mono">{item.interface}</strong><Badge tone="neutral">只读配置</Badge></header>
                    <dl>
                      <div><dt>下一跳</dt><dd className="mono">{item.nexthop || '未配置'}</dd></div>
                      <div><dt>失败阈值</dt><dd>{item.failureCount ?? '默认'}</dd></div>
                      <div><dt>成功恢复阈值</dt><dd>{item.successCount ?? '默认'}</dd></div>
                    </dl>
                    {item.tests.length > 0 ? <ul>{item.tests.map((test) => <li key={test.id}>#{test.id} <strong>{test.type || '未指定类型'}</strong>{test.target ? <code>{test.target}</code> : null}{test.respTimeSeconds != null && <span>响应≤{test.respTimeSeconds}s</span>}{test.ttlLimit != null && <span>TTL≤{test.ttlLimit}</span>}{test.customScript && <span>自定义脚本已配置（不回显路径/内容）</span>}</li>)}</ul> : <span className="wan-lb-muted">未配置自定义 test，使用 VyOS 默认健康探测。</span>}
                  </article>
                ))}
              </div>
            )}
            <div className="wan-lb-section-title">负载均衡与分流规则 <span>{lb.rules.length} 条</span></div>
            {lb.rules.length === 0 ? <p className="wan-lb-note">未配置规则；该状态下不会有 Vantage 定义的流量均衡策略。</p> : <div className="wan-lb-rules">{lb.rules.map((rule) => <WanBalanceRuleCard key={rule.id} rule={rule} />)}</div>}
          </>
        )}
        {lb.unsupported.length > 0 && <div className="wan-lb-unknown"><span>顶层未建模字段代码（仅名称）：</span>{lb.unsupported.map((code) => <code key={code}>{code}</code>)}</div>}
        <p className="wan-lb-note"><Info size={13} aria-hidden="true" /><span>{lb.notice} 仅展示配置，不读取运行中线路权重/实时健康状态；实际拨号与内核出口见上方会话与概览。</span></p>
      </div>
    </section>
  );
}

function WanRoadmap({ reason }: { reason?: string | null }) {
  return (
    <section className="card wan-roadmap" aria-label="多拨聚合路线只读说明">
      <div className="card-head">
        <div>
          <div className="card-title"><Route size={16} aria-hidden="true" />多拨聚合路线</div>
          <div className="card-sub">能力边界说明：已支持部分仅为只读观测，规划项尚未开放，不代表当前已具备的功能</div>
        </div>
        <Badge tone="neutral"><LockKeyhole size={12} aria-hidden="true" />只读说明</Badge>
      </div>
      <div className="card-body wan-roadmap-body">
        <div className="wan-roadmap-cols">
          <div className="wan-roadmap-col">
            <div className="wan-roadmap-head">
              <CheckCircle2 size={14} aria-hidden="true" />
              <h4>已支持 · 只读观测</h4>
              <Badge tone="success" dot>当前可用</Badge>
            </div>
            <ul className="wan-roadmap-list">
              <li>通用版本与拨号语法证据：依据 VyOS 版本文本与配置中已知字段，提示预期方言、实际方言及不一致；未知版本不臆测，不执行迁移。</li>
              <li>PPPoE 会话清单、启用配置与健康判定（已连接 / 未连接 / 拨号中或未连通 / 已禁用 / 未知）。</li>
              <li>每条线路的来源物理口、MTU、拨号模式、IPv6 与默认路由配置、认证是否已配置（仅布尔）。</li>
              <li>运行态动态地址、实时速率、累计流量、错误与丢包；无事实时明确标注未采集。</li>
              <li>内核 IPv4 / IPv6 默认出口与多 WAN 判定。</li>
              <li>VyOS <code>load-balancing wan</code> 的只读投影：线路健康探测、权重/主备/排除规则、来源与目的匹配及未建模字段提示。</li>
            </ul>
          </div>
          <div className="wan-roadmap-col is-planned">
            <div className="wan-roadmap-head">
              <Clock3 size={14} aria-hidden="true" />
              <h4>规划中 · 尚未开放</h4>
              <Badge tone="neutral" dot>未开放</Badge>
            </div>
            <ul className="wan-roadmap-list">
              <li><strong>多拨写入</strong>：通过 Web 新增、修改或删除 PPPoE 会话与认证配置。</li>
              <li><strong>负载均衡写入</strong>：多线路带宽聚合、策略路由与流量分流的创建/修改及生效验证。</li>
              <li><strong>故障切换</strong>：链路探测、自动切换默认出口与故障恢复回切。</li>
            </ul>
          </div>
        </div>
        <p className="wan-roadmap-reason">
          <Info size={13} aria-hidden="true" />
          <span>{reason || 'WAN 态势接口为只读：不支持新增、修改或删除 PPPoE 会话，不支持拨号/断开、默认路由切换、负载均衡或故障切换配置；本页不提供任何写入、拨号或切换控件。'}</span>
        </p>
      </div>
    </section>
  );
}

export function WanPage() {
  useDocumentTitle('多线接入');
  const { meta } = useAuth();
  // The Go API advertises meta.features and serves /api/wan; the legacy Node server has neither.
  // Gating on the capability avoids issuing a guaranteed 404 on every visit to this page.
  const backendSupportsWan = Boolean(meta?.features);
  const wan = useApi<WanData>(backendSupportsWan ? '/wan' : null);
  const data = wan.data;
  const sessions = data?.sessions ?? [];
  const demoUnmodeled = Boolean(data && data.mode === 'demo' && sessions.length === 0);
  // The demo notice duplicates the empty state and the global mode pill; keep the other notices.
  const notices = (data?.notices ?? []).filter((notice) => !(demoUnmodeled && notice.includes('演示模式')));

  return (
    <div className="page wan-page">
      <PageHeader
        title="多线接入 · WAN 与 PPPoE"
        description="只读观测：仅展示会话状态，不提供拨号写入。"
        actions={backendSupportsWan ? (
          <>
            <Badge tone="neutral"><LockKeyhole size={12} aria-hidden="true" />只读观测</Badge>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={wan.refetch}
              disabled={wan.loading || wan.refreshing}
            >
              <RefreshCw size={15} className={wan.refreshing ? 'spin' : undefined} />
              刷新
            </button>
          </>
        ) : undefined}
      />

      {!backendSupportsWan && (
        <>
          <Notice tone="info" compact title="WAN 观测接口不可用（旧版后端）">
            当前后端未声明 WAN 观测能力，<code>/api/wan</code> 由新版 Go API 提供。本页不会自动探测不存在的接口，因此不会反复产生 404；升级后端后，这里将展示只读的 PPPoE 会话、健康状态与运行态。
          </Notice>
          <div className="wan-unavailable">
            <section className="card wan-empty-card">
              <EmptyState
                icon={RadioTower}
                title="尚无可用的 WAN 观测"
                description="WAN 与 PPPoE 态势只读展示依赖新版后端。当前仍可正常使用接口、路由与流量等既有功能，页面不会伪造会话或运行态。"
              />
            </section>
            <WanRoadmap />
          </div>
        </>
      )}

      {backendSupportsWan && (
        <>
          {wan.loading && !data && <LoadingState label="正在读取 WAN 与 PPPoE 会话态势…" rows={6} />}
          {wan.error && !data && <ErrorState message={wan.error} onRetry={wan.refetch} />}
          {data && (
            <>
              {wan.error && (
                <Notice tone="warning" compact title="刷新 WAN 态势失败">
                  {wan.error} 已保留上次读取的观测，可能不是最新。
                </Notice>
              )}
              {notices.length > 0 && (
                <div className="wan-notices">
                  {notices.map((notice, index) => (
                    <Notice key={`${index}-${notice}`} tone={noticeTone(notice)} compact>{notice}</Notice>
                  ))}
                </div>
              )}
              {data.versionProfile && <WanVersionPanel profile={data.versionProfile} />}
              <WanOverview summary={data.summary} demoUnmodeled={demoUnmodeled} />
              {sessions.length === 0 ? (
                <section className="card wan-empty-card">
                  {demoUnmodeled ? (
                    <EmptyState
                      icon={RadioTower}
                      title="演示环境未模拟多 WAN / PPPoE"
                      description="当前是只读观测界面，不包含演示会话、运行态与速率；连接真实 VyOS 设备后，将展示实际 PPPoE 会话与链路运行态。"
                    />
                  ) : (
                    <EmptyState
                      icon={RadioTower}
                      title="尚未配置 PPPoE 会话"
                      description="在 VyOS running config 的 interfaces pppoe 中配置会话后，这里会展示每条线路的只读态势；本页不会伪造会话，也不提供新增或修改。"
                    />
                  )}
                </section>
              ) : (
                <section className="wan-sessions" aria-label="PPPoE 会话只读列表">
                  {sessions.map((session) => <WanSessionCard key={session.name} session={session} />)}
                </section>
              )}
              {data.loadBalancing && <WanLoadBalancingPanel lb={data.loadBalancing} />}
              <WanRoadmap reason={data.capabilities?.reason} />
              <p className="wan-foot">
                <Info size={13} aria-hidden="true" />
                <span>观测数据生成于 {formatDateTime(data.generatedAt, true)}（本地时间）；点击“刷新”获取最新运行态，本页不自动轮询。</span>
              </p>
            </>
          )}
        </>
      )}
    </div>
  );
}
