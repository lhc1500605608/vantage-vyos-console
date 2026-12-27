import type { AppConfig } from '../config';
import { getKv, setKv, type Db } from '../db';
import { AppError } from '../errors';
import type { AuditService } from '../audit/service';
import { prepareChange as buildPreparedChange } from '../changes/prepare';
import { operationsForAction } from '../changes/operations';
import type { ChangeAction, PreparedChange, StoredChange, VyosOp } from '../changes/types';
import { buildTrafficSeries, trafficAt } from '../demo/traffic';
import { createSeedState, createWireGuardSeed, type DemoState } from '../demo/seed';
import type { RouterService } from './types';
import type {
  ActiveBlock,
  ClientData,
  DhcpData,
  FirewallAlias,
  FirewallChain,
  FirewallData,
  HealthData,
  NatData,
  OverviewData,
  RouteData,
  SearchResults,
  SecurityControl,
  SecurityData,
  SystemData,
  WireGuardData,
} from '../../shared/types';

const STATE_KEY = 'demo.state.v1';
const CHAINS: FirewallChain[] = ['forward', 'input', 'output'];

export class DemoRouterService implements RouterService {
  readonly mode = 'demo' as const;
  private readonly db: Db;
  private readonly config: AppConfig;
  private readonly audit: AuditService;
  private state: DemoState;
  private readonly loadedAt = Date.now();

  constructor(db: Db, config: AppConfig, audit: AuditService) {
    this.db = db;
    this.config = config;
    this.audit = audit;
    const stored = getKv(db, STATE_KEY);
    if (stored) {
      try {
        this.state = JSON.parse(stored) as DemoState;
      } catch {
        this.state = createSeedState(Date.now());
        this.persist();
      }
    } else {
      this.state = createSeedState(Date.now());
      this.persist();
    }
    // Migrate state persisted by earlier versions that predates reusable firewall objects or WireGuard peers.
    this.state.firewallAliases ??= [];
    if (!Array.isArray(this.state.wireguardInterfaces)) this.state.wireguardInterfaces = createWireGuardSeed(Date.now());
    for (const chain of CHAINS) {
      for (const rule of this.state.firewall[chain].rules) {
        rule.sourceGroup ??= null;
        rule.destinationGroup ??= null;
        rule.sourcePortGroup ??= null;
        rule.destinationPortGroup ??= null;
      }
    }
  }

  private persist(): void {
    setKv(this.db, STATE_KEY, JSON.stringify(this.state));
  }

  getRouterName(): string {
    return this.state.router.hostname;
  }

  private decorateInterfaces(now: number): OverviewData['interfaces'] {
    const { down, up } = trafficAt(now);
    const elapsedSec = Math.max(0, (now - this.loadedAt) / 1000);
    const rates: Record<string, [number, number]> = {
      eth0: [down, up],
      eth1: [down * 0.29 + 8, down * 0.63 + 24],
      eth2: [down * 0.065 + 2, down * 0.155 + 5],
      eth3: [down * 0.05 + 1.5, down * 0.105 + 3],
      eth4: [0, 0],
      wg0: [down * 0.018 + 1.2, down * 0.025 + 1.8],
    };
    return this.state.interfaces.map((iface) => {
      const rate = rates[iface.name] ?? [0, 0];
      const active = iface.adminUp && iface.operStatus === 'up';
      const rxMbps = active ? Number(rate[0].toFixed(2)) : 0;
      const txMbps = active ? Number(rate[1].toFixed(2)) : 0;
      const rxBps = Math.round(rxMbps * 1_000_000);
      const txBps = Math.round(txMbps * 1_000_000);
      return {
        ...iface,
        rxBps,
        txBps,
        rxBytes: iface.rxBytes === null ? null : iface.rxBytes + Math.round(elapsedSec * (rxBps / 8)),
        txBytes: iface.txBytes === null ? null : iface.txBytes + Math.round(elapsedSec * (txBps / 8)),
      };
    });
  }

  private healthAt(now: number): HealthData {
    const { down } = trafficAt(now);
    const cpu = Number((18 + down * 0.034 + 2.6 * Math.sin(now / 23_000) + 1.2 * Math.sin(now / 6_000)).toFixed(1));
    const memory = Number((44.2 + 2.4 * Math.sin(now / 91_000) + down * 0.004).toFixed(1));
    const disk = 31.8;
    const temperature = Number((41 + down * 0.018 + 0.8 * Math.sin(now / 61_000)).toFixed(1));
    return {
      cpu,
      memory,
      disk,
      temperature,
      load: [cpu / 26, cpu / 32, cpu / 42].map((value) => Number(value.toFixed(2))),
    };
  }

  private blockedTotal(): number {
    let total = 0;
    for (const chain of CHAINS) {
      for (const rule of this.state.firewall[chain].rules) {
        if (rule.enabled && rule.action !== 'accept' && rule.hits !== null) total += rule.hits;
      }
    }
    return total;
  }

  private activeBlocks(): ActiveBlock[] {
    const groups = new Map<string, ActiveBlock>();
    for (const chain of CHAINS) {
      for (const rule of this.state.firewall[chain].rules) {
        // Only genuine enabled drop rules count as blocks. A tag found on an accept/reject rule
        // (forged description or out-of-band edit) must never be shown as an enforced block.
        if (rule.managedBy !== 'security' || !rule.groupId || !rule.enabled || rule.action !== 'drop') continue;
        let block = groups.get(rule.groupId);
        if (!block) {
          block = {
            groupId: rule.groupId,
            ip: rule.source ?? '',
            reason: rule.description.replace(/^安全封禁\s*·\s*/, ''),
            createdAt: rule.createdAt,
            rules: [],
            degraded: false,
            warning: null,
          };
          groups.set(rule.groupId, block);
        }
        block.rules.push({ chain, id: rule.id });
        if (rule.createdAt !== null && (block.createdAt === null || rule.createdAt < block.createdAt)) block.createdAt = rule.createdAt;
      }
    }
    for (const block of groups.values()) {
      const covered = new Set(block.rules.map((rule) => rule.chain));
      const missing = (['forward', 'input'] as const).filter((chain) => !covered.has(chain));
      if (missing.length > 0) {
        block.degraded = true;
        block.warning = `封禁不完整：规则组 ${block.groupId} 缺少 ${missing.join('、')} 链的 drop 规则，未同时覆盖转发链与管理面入站链；请解除后重新封禁。`;
      }
    }
    return [...groups.values()].sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
  }

  async getOverview(range: '1h' | '24h'): Promise<OverviewData> {
    const now = Date.now();
    const series = buildTrafficSeries(range, now);
    const current = trafficAt(now);
    const insights = this.audit.getInsights('24h');
    const activity = this.audit.getRecentActivity();
    const online = this.state.clients.filter((client) => client.online).length;
    return {
      mode: 'demo',
      generatedAt: now,
      router: {
        hostname: this.state.router.hostname,
        version: this.state.router.version,
        model: this.state.router.model,
        site: this.state.router.site,
        timezone: this.state.router.timezone,
        uptimeSeconds: Math.floor((now - this.state.router.bootAt) / 1000),
      },
      traffic: {
        range,
        down: current.down,
        up: current.up,
        series,
        peakDown: Math.max(...series.map((point) => point.down)),
        peakUp: Math.max(...series.map((point) => point.up)),
      },
      stats: {
        onlineClients: online,
        totalClients: this.state.clients.length,
        activeSessions: activity.activeSessions,
        blockedToday: this.blockedTotal(),
      },
      health: this.healthAt(now),
      interfaces: this.decorateInterfaces(now),
      topApps: insights.apps.slice(0, 5).map((item) => ({
        app: item.name,
        category: item.category,
        bytes: item.bytes,
        sessions: item.sessions,
      })),
      recentEvents: [...this.state.securityEvents].sort((a, b) => b.ts - a.ts).slice(0, 4),
      collector: {
        netflow: this.config.netflow.port !== null,
        httpIngest: Boolean(this.config.ingestToken),
      },
    };
  }

  async getInterfaces(): Promise<OverviewData['interfaces']> {
    return this.decorateInterfaces(Date.now());
  }

  async getRoutes(): Promise<RouteData> {
    return { mode: 'demo', routes: structuredClone(this.state.routes) };
  }

  async getFirewall(): Promise<FirewallData> {
    const chains = structuredClone(this.state.firewall);
    let totalHits = 0;
    let activeRules = 0;
    for (const chain of CHAINS) {
      for (const rule of chains[chain].rules) {
        if (rule.enabled) activeRules += 1;
        if (rule.hits !== null) totalHits += rule.hits;
      }
    }
    const activity = this.audit.getRecentActivity();
    const aliases: FirewallAlias[] = structuredClone(this.state.firewallAliases).map((alias) => {
      let usedBy = 0;
      for (const name of CHAINS) {
        for (const rule of chains[name].rules) {
          if ([rule.sourceGroup, rule.destinationGroup, rule.sourcePortGroup, rule.destinationPortGroup].some((ref) => ref?.name === alias.name)) usedBy += 1;
        }
      }
      return { ...alias, usedBy };
    });
    return {
      mode: 'demo',
      chains,
      aliases,
      blockedToday: this.blockedTotal(),
      totalHits,
      stateful: {
        established: 1_240 + activity.activeSessions * 17,
        related: 86 + activeRules * 4,
        invalid: 42,
      },
    };
  }

  async getNat(): Promise<NatData> {
    return { mode: 'demo', rules: structuredClone(this.state.nat.rules), masquerade: { ...this.state.nat.masquerade } };
  }

  async getClients(): Promise<ClientData> {
    const quarantinedIds = this.state.firewall.forward.rules
      .filter((rule) => rule.enabled && rule.managedBy === 'client' && rule.clientId)
      .map((rule) => rule.clientId!);
    return { mode: 'demo', clients: structuredClone(this.state.clients), quarantinedIds };
  }

  async getDhcp(): Promise<DhcpData> {
    return {
      mode: 'demo',
      pools: structuredClone(this.state.dhcp.pools),
      leases: structuredClone(this.state.dhcp.leases),
      reservations: structuredClone(this.state.dhcp.reservations),
      dnsUpstreams: structuredClone(this.state.dhcp.dnsUpstreams),
    };
  }

  async getWireGuard(): Promise<WireGuardData> {
    const interfaces = structuredClone(this.state.wireguardInterfaces)
      .map((iface) => ({ ...iface, peers: [...iface.peers].sort((a, b) => a.name.localeCompare(b.name)) }))
      .sort((a, b) => a.name.localeCompare(b.name));
    return { mode: 'demo', interfaces, notices: [] };
  }

  private buildControls(): SecurityControl[] {
    const forward = this.state.firewall.forward;
    const input = this.state.firewall.input;
    const boundaryOn = ['drop', 'reject'].includes(forward.defaultAction) && ['drop', 'reject'].includes(input.defaultAction);
    let loggingRules = 0;
    for (const chain of CHAINS) for (const rule of this.state.firewall[chain].rules) if (rule.enabled && rule.log) loggingRules += 1;
    const isolationRules = forward.rules.filter((rule) => rule.enabled && rule.managedBy === 'client').length;
    return [
      {
        id: 'boundary',
        label: '边界访问控制',
        detail: `转发链默认 ${forward.defaultAction} · 入站链默认 ${input.defaultAction}`,
        status: boundaryOn ? 'active' : 'inactive',
      },
      {
        id: 'logging',
        label: '规则命中日志',
        detail: `${loggingRules} 条规则开启 log 记录`,
        status: loggingRules > 0 ? 'active' : 'inactive',
      },
      {
        id: 'intel',
        label: '威胁情报匹配',
        detail: '已加载 128,460 条 IOC（演示情报源）',
        status: 'active',
      },
      {
        id: 'ips',
        label: '入侵防御签名',
        detail: '28,412 条签名 · 告警模式',
        status: 'monitoring',
      },
      {
        id: 'baseline',
        label: '异常流量基线',
        detail: `已学习 ${this.state.clients.length} 台终端 · 7 天窗口`,
        status: 'monitoring',
      },
      {
        id: 'isolation',
        label: '终端隔离',
        detail: isolationRules > 0 ? `${isolationRules} 条隔离规则正在生效` : '通过转发链 drop 规则即时生效',
        status: 'active',
      },
    ];
  }

  async getSecurity(): Promise<SecurityData> {
    const events = structuredClone(this.state.securityEvents).sort((a, b) => b.ts - a.ts);
    const blocks = this.activeBlocks();
    const controls = this.buildControls();
    const forwardDrop = ['drop', 'reject'].includes(this.state.firewall.forward.defaultAction);
    const inputDrop = ['drop', 'reject'].includes(this.state.firewall.input.defaultAction);
    const score = Math.min(98, 70 + (forwardDrop ? 8 : 0) + (inputDrop ? 5 : 0) + (controls[1].status === 'active' ? 4 : 0) + (blocks.length > 0 ? 3 : 0) + 2);
    return {
      mode: 'demo',
      score,
      stats: {
        eventsToday: events.length,
        blocked: events.filter((event) => event.action === 'blocked').length,
        unresolved: events.filter((event) => !event.resolved).length,
        blockedSources: blocks.length,
      },
      events,
      activeBlocks: blocks,
      controls,
    };
  }

  async getSystem(): Promise<SystemData> {
    const now = Date.now();
    const settings = this.audit.getSettings();
    const netflowEnabled = this.config.netflow.port !== null;
    const auditLogs = Number((this.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get() as { n: number }).n);
    return {
      mode: 'demo',
      router: {
        hostname: this.state.router.hostname,
        version: this.state.router.version,
        model: this.state.router.model,
        site: this.state.router.site,
        timezone: this.state.router.timezone,
        uptimeSeconds: Math.floor((now - this.state.router.bootAt) / 1000),
      },
      health: this.healthAt(now),
      services: [
        { name: 'vyos-api', label: 'VyOS HTTP API', status: 'running', detail: '本地演示适配器 · 不连接真实设备' },
        { name: 'ssh', label: 'SSH 管理', status: 'running', detail: 'tcp/22 · 仅办公网可访问' },
        { name: 'dhcp', label: 'DHCP 服务', status: 'running', detail: `${this.state.dhcp.pools.length} 个地址池` },
        { name: 'dns', label: 'DNS 转发', status: 'running', detail: `${this.state.dhcp.dnsUpstreams.length} 个上游` },
        {
          name: 'flow-collector',
          label: '流量审计采集',
          status: 'running',
          detail: netflowEnabled
            ? `演示生成器 + NetFlow v5 UDP :${this.config.netflow.port}`
            : this.config.ingestToken
              ? '演示生成器 + HTTP 流记录接入'
              : '演示流生成器',
        },
        { name: 'config', label: '配置保存', status: 'running', detail: '确认保留后自动保存运行配置' },
      ],
      storage: {
        flowRecords: this.audit.countFlows(),
        auditLogs,
        retentionDays: settings.retentionDays,
        netflowPort: this.config.netflow.port,
        httpIngestEnabled: Boolean(this.config.ingestToken),
        confirmSeconds: this.config.confirmSeconds,
        apiEndpoint: null,
      },
    };
  }

  async getConfigText(): Promise<string> {
    const lines = ['# Vantage 运行配置预览（演示模式，由当前运行状态生成）'];
    lines.push(`set system host-name '${this.state.router.hostname}'`);
    for (const iface of this.state.interfaces) {
      const base = `interfaces ${iface.type} ${iface.name}`;
      for (const address of iface.addresses) lines.push(`set ${base} address '${address}'`);
      if (iface.description) lines.push(`set ${base} description '${iface.description}'`);
      if (!iface.adminUp) lines.push(`set ${base} disable`);
    }
    for (const chain of CHAINS) {
      const state = this.state.firewall[chain];
      lines.push(`set firewall ipv4 ${chain} filter default-action '${state.defaultAction}'`);
      for (const rule of state.rules) {
        const action: ChangeAction = { type: 'firewall.rule.add', payload: { rule: { ...rule, chain } } };
        for (const op of operationsForAction(action)) lines.push(this.formatOp(op));
      }
    }
    for (const route of this.state.routes) {
      const action: ChangeAction = { type: 'route.add', payload: { route } };
      for (const op of operationsForAction(action)) lines.push(this.formatOp(op));
    }
    for (const rule of this.state.nat.rules) {
      const action: ChangeAction = { type: 'nat.rule.add', payload: { rule } };
      for (const op of operationsForAction(action)) lines.push(this.formatOp(op));
    }
    if (this.state.nat.masquerade.enabled) {
      lines.push("set nat source rule 100 translation address 'masquerade'");
      if (this.state.nat.masquerade.interfaceName) {
        lines.push(`set nat source rule 100 outbound-interface name '${this.state.nat.masquerade.interfaceName}'`);
      }
    }
    for (const pool of this.state.dhcp.pools) {
      const base = `service dhcp-server shared-network-name ${pool.networkName} subnet ${pool.subnet}`;
      lines.push(`set ${base} default-router '${pool.gateway}'`);
      lines.push(`set ${base} range ${pool.id} start '${pool.rangeStart}'`);
      lines.push(`set ${base} range ${pool.id} stop '${pool.rangeEnd}'`);
      lines.push(`set ${base} lease '${pool.leaseTimeSeconds}'`);
      for (const dns of pool.dnsServers) lines.push(`set ${base} name-server '${dns}'`);
    }
    for (const reservation of this.state.dhcp.reservations) {
      const action: ChangeAction = { type: 'dhcp.reservation.add', payload: { reservation } };
      for (const op of operationsForAction(action)) lines.push(this.formatOp(op));
    }
    return `${lines.join('\n')}\n`;
  }

  private formatOp(op: VyosOp): string {
    return op.op === 'set' ? `set ${op.path.join(' ')}${op.value !== undefined ? ` '${op.value}'` : ''}` : `delete ${op.path.join(' ')}`;
  }

  async getSearch(query: string): Promise<SearchResults> {
    const needle = query.trim().toLowerCase();
    if (!needle) return { clients: [], rules: [], routes: [], flows: [] };
    const clients = this.state.clients
      .filter((client) => [client.name, client.ip, client.mac, client.hostname].some((value) => value.toLowerCase().includes(needle)))
      .slice(0, 4)
      .map((client) => ({ id: client.id, name: client.name, ip: client.ip, online: client.online }));
    const rules: SearchResults['rules'] = [];
    for (const chain of CHAINS) {
      for (const rule of this.state.firewall[chain].rules) {
        if (`#${rule.id}`.includes(needle) || rule.description.toLowerCase().includes(needle)) {
          rules.push({ chain, id: rule.id, description: rule.description, action: rule.action });
        }
      }
    }
    const routes = this.state.routes
      .filter((route) => [route.destination, route.nextHop, route.description].some((value) => value.toLowerCase().includes(needle)))
      .slice(0, 3)
      .map((route) => ({ destination: route.destination, nextHop: route.nextHop }));
    const flows = this.audit
      .queryFlows({ range: '24h', q: query.trim(), pageSize: 4 })
      .items.map((flow) => ({
        id: flow.id,
        ts: flow.ts,
        label: `${flow.clientName} → ${flow.domain ?? flow.dstIp} · ${flow.app}`,
      }));
    return { clients, rules: rules.slice(0, 6), routes, flows };
  }

  async prepareChange(input: unknown): Promise<PreparedChange> {
    return buildPreparedChange(input, {
      mode: 'demo',
      interfaces: this.state.interfaces,
      firewall: this.state.firewall,
      firewallAliases: this.state.firewallAliases,
      natRules: this.state.nat.rules,
      routes: this.state.routes,
      clients: this.state.clients,
      dhcp: this.state.dhcp,
      wireguard: { mode: 'demo', interfaces: this.state.wireguardInterfaces, notices: [] },
    });
  }

  async applyChange(change: StoredChange): Promise<{ snapshot?: string }> {
    const snapshot = JSON.stringify(this.state);
    const draft = structuredClone(this.state);
    this.applyAction(draft, change.action);
    this.state = draft;
    return { snapshot };
  }

  private applyAction(state: DemoState, action: ChangeAction): void {
    switch (action.type) {
      case 'firewall.rule.add':
      case 'client.block': {
        const rule = action.payload.rule;
        state.firewall[rule.chain].rules.push(structuredClone(rule));
        state.firewall[rule.chain].rules.sort((a, b) => a.id - b.id);
        break;
      }
      case 'firewall.rule.edit': {
        const rules = state.firewall[action.payload.rule.chain].rules;
        const index = rules.findIndex((item) => item.id === action.payload.rule.id);
        if (index < 0) throw new AppError(409, 'RULE_MISSING', '目标规则已不存在，配置可能已被其他管理员修改。');
        rules.splice(index, 1, structuredClone(action.payload.rule));
        rules.sort((a, b) => a.id - b.id);
        break;
      }
      case 'firewall.chain.default.set':
        state.firewall[action.payload.chain].defaultAction = action.payload.defaultAction;
        break;
      case 'firewall.alias.add':
        state.firewallAliases.push(structuredClone(action.payload.alias));
        state.firewallAliases.sort((a, b) => a.name.localeCompare(b.name));
        break;
      case 'firewall.alias.update': {
        const index = state.firewallAliases.findIndex((item) => item.name === action.payload.alias.name);
        if (index < 0) throw new AppError(409, 'ALIAS_MISSING', '目标防火墙对象已不存在。');
        state.firewallAliases.splice(index, 1, structuredClone(action.payload.alias));
        break;
      }
      case 'firewall.alias.delete':
        state.firewallAliases = state.firewallAliases.filter((item) => item.name !== action.payload.alias.name);
        break;
      case 'firewall.rule.toggle': {
        const rule = state.firewall[action.payload.chain].rules.find((item) => item.id === action.payload.id);
        if (!rule) throw new AppError(409, 'RULE_MISSING', '目标规则已不存在，配置可能已被其他管理员修改。');
        rule.enabled = action.payload.enabled;
        break;
      }
      case 'firewall.rule.delete':
      case 'client.unblock': {
        const chain = action.type === 'firewall.rule.delete' ? action.payload.chain : 'forward';
        const id = action.type === 'firewall.rule.delete' ? action.payload.id : action.payload.ruleId;
        state.firewall[chain].rules = state.firewall[chain].rules.filter((item) => item.id !== id);
        break;
      }
      case 'nat.rule.add':
        state.nat.rules.push(structuredClone(action.payload.rule));
        state.nat.rules.sort((a, b) => a.id - b.id);
        break;
      case 'nat.rule.toggle': {
        const rule = state.nat.rules.find((item) => item.id === action.payload.id);
        if (!rule) throw new AppError(409, 'RULE_MISSING', '目标端口转发规则已不存在。');
        rule.enabled = action.payload.enabled;
        break;
      }
      case 'nat.rule.delete':
        state.nat.rules = state.nat.rules.filter((item) => item.id !== action.payload.id);
        break;
      case 'route.add':
        state.routes.push(structuredClone(action.payload.route));
        break;
      case 'route.toggle': {
        const route = state.routes.find((item) => item.destination === action.payload.destination);
        if (!route) throw new AppError(409, 'ROUTE_MISSING', '目标静态路由已不存在。');
        route.enabled = action.payload.enabled;
        break;
      }
      case 'route.delete':
        state.routes = state.routes.filter((item) => item.destination !== action.payload.destination);
        break;
      case 'interface.description.set': {
        const iface = state.interfaces.find((item) => item.name === action.payload.name);
        if (!iface) throw new AppError(409, 'INTERFACE_MISSING', '目标接口已不存在。');
        iface.description = action.payload.description;
        break;
      }
      case 'security.block_source': {
        for (const rule of action.payload.rules) {
          state.firewall[rule.chain].rules.push(structuredClone(rule));
          state.firewall[rule.chain].rules.sort((a, b) => a.id - b.id);
        }
        break;
      }
      case 'security.unblock_source': {
        for (const ref of action.payload.rules) {
          state.firewall[ref.chain].rules = state.firewall[ref.chain].rules.filter((item) => item.id !== ref.id);
        }
        break;
      }
      case 'dhcp.reservation.add': {
        state.dhcp.reservations.push(structuredClone(action.payload.reservation));
        for (const lease of state.dhcp.leases) if (lease.ip === action.payload.reservation.ip) lease.isStatic = true;
        break;
      }
      case 'dhcp.reservation.delete': {
        const reservation = action.payload.reservation;
        state.dhcp.reservations = state.dhcp.reservations.filter((item) => item.id !== reservation.id);
        for (const lease of state.dhcp.leases) if (lease.ip === reservation.ip) lease.isStatic = false;
        break;
      }
      case 'wireguard.peer.add': {
        const iface = state.wireguardInterfaces.find((item) => item.name === action.payload.interface);
        if (!iface) throw new AppError(409, 'WIREGUARD_INTERFACE_MISSING', '目标 WireGuard 接口已不存在，配置可能已被其他管理员修改。');
        const peer = action.payload.peer;
        if (iface.peers.some((item) => item.name === peer.name)) {
          throw new AppError(409, 'WIREGUARD_PEER_EXISTS', `WireGuard 对等端 ${peer.name} 已存在。`);
        }
        if (iface.peers.some((item) => item.publicKey === peer.publicKey)) {
          throw new AppError(409, 'WIREGUARD_KEY_CONFLICT', '该公钥已被同一接口中的其他对等端使用。');
        }
        iface.peers.push(structuredClone(peer));
        iface.peers.sort((a, b) => a.name.localeCompare(b.name));
        break;
      }
      case 'wireguard.peer.edit': {
        const iface = state.wireguardInterfaces.find((item) => item.name === action.payload.interface);
        if (!iface) throw new AppError(409, 'WIREGUARD_INTERFACE_MISSING', '目标 WireGuard 接口已不存在，配置可能已被其他管理员修改。');
        const index = iface.peers.findIndex((item) => item.name === action.payload.peer.name);
        if (index < 0) throw new AppError(409, 'WIREGUARD_PEER_MISSING', '目标 WireGuard 对等端已不存在，配置可能已被其他管理员修改。');
        const existing = iface.peers[index];
        if (iface.peers.some((item, peerIndex) => peerIndex !== index && item.publicKey === action.payload.peer.publicKey)) {
          throw new AppError(409, 'WIREGUARD_KEY_CONFLICT', '该公钥已被同一接口中的其他对等端使用。');
        }
        iface.peers.splice(index, 1, {
          ...structuredClone(action.payload.peer),
          presharedKeyConfigured: existing.presharedKeyConfigured,
          enabled: existing.enabled,
          latestHandshakeAt: existing.latestHandshakeAt,
          rxBytes: existing.rxBytes,
          txBytes: existing.txBytes,
        });
        break;
      }
      case 'wireguard.peer.delete': {
        const iface = state.wireguardInterfaces.find((item) => item.name === action.payload.interface);
        if (!iface) throw new AppError(409, 'WIREGUARD_INTERFACE_MISSING', '目标 WireGuard 接口已不存在，配置可能已被其他管理员修改。');
        const index = iface.peers.findIndex((item) => item.name === action.payload.peer.name);
        if (index < 0) throw new AppError(409, 'WIREGUARD_PEER_MISSING', '目标 WireGuard 对等端已不存在，配置可能已被其他管理员修改。');
        iface.peers.splice(index, 1);
        break;
      }
    }
  }

  async confirmChange(_change: StoredChange): Promise<{ warnings?: string[] }> {
    this.persist();
    return {};
  }

  async revertChange(_change: StoredChange, snapshot: string | null): Promise<void> {
    if (!snapshot) return;
    try {
      this.state = JSON.parse(snapshot) as DemoState;
      this.persist();
    } catch {
      throw new AppError(500, 'REVERT_FAILED', '无法恢复演示状态快照。');
    }
  }

  async resolveEvent(id: string, resolved: boolean): Promise<void> {
    const event = this.state.securityEvents.find((item) => item.id === id);
    if (!event) throw new AppError(404, 'NOT_FOUND', '未找到该安全事件。');
    event.resolved = resolved;
    this.persist();
  }
}
