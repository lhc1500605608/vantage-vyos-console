import { createHash } from 'node:crypto';
import type { AppConfig } from '../config';
import type { Db } from '../db';
import { AppError } from '../errors';
import type { AuditService } from '../audit/service';
import { prepareChange as buildPreparedChange } from '../changes/prepare';
import { FIREWALL_ALIAS_VYOS, operationsForAction } from '../changes/operations';
import { confirmWindow } from '../changes/confirm';
import { redactConfigText } from '../redact';
import type { PreparedChange, StoredChange } from '../changes/types';
import type { VyosClient } from '../vyos/client';
import type { RouterService } from './types';
import type {
  ActiveBlock,
  ClientData,
  DhcpData,
  DhcpPool,
  DhcpReservation,
  DnsUpstream,
  FirewallAlias,
  FirewallAliasRef,
  FirewallChain,
  FirewallChainState,
  FirewallData,
  FirewallRule,
  HealthData,
  InterfaceInfo,
  NatData,
  NatRule,
  OperatingMode,
  OverviewData,
  RouteData,
  SearchResults,
  SecurityData,
  StaticRoute,
  SystemData,
  WireGuardData,
  WireGuardInterface,
  WireGuardPeer,
} from '../../shared/types';
import { deriveWireGuardPublicKey, validateWireGuardKey } from '../wireguard/keys';

type Cfg = Record<string, unknown>;
const CHAINS: FirewallChain[] = ['forward', 'input', 'output'];
const EMPTY_HEALTH: HealthData = { cpu: null, memory: null, disk: null, temperature: null, load: null };

function asObj(value: unknown): Cfg {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Cfg) : {};
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
      .join(',')}}`;
  }
  return JSON.stringify(value ?? null);
}

// VyOS leaves empty container nodes behind after deleting their last child. Prune only container
// nodes so presence leaves such as `log: {}` or `disable: {}` still change the fingerprint.
const CONFIG_CONTAINERS = new Set([
  'firewall', 'ipv4', 'forward', 'input', 'output', 'filter', 'rule',
  'group', 'address-group', 'network-group', 'port-group', 'mac-group',
  'nat', 'destination', 'source', 'protocols', 'static', 'route',
  'interfaces', 'ethernet', 'wireguard', 'peer', 'bridge', 'pppoe',
  'service', 'dhcp-server', 'shared-network-name', 'subnet', 'static-mapping',
]);

function normalizeConfigForFingerprint(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(normalizeConfigForFingerprint);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const normalized: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const child = normalizeConfigForFingerprint(record[key]);
      if (CONFIG_CONTAINERS.has(key) && child && typeof child === 'object' && !Array.isArray(child) && Object.keys(child).length === 0) continue;
      normalized[key] = child;
    }
    return normalized;
  }
  return value ?? null;
}

export function dhcpMacLeafFor(version: string | undefined): 'mac' | 'mac-address' {
  const match = /(?:^|[^0-9])(\d{1,4})\.\d+/.exec(version ?? '');
  return match && Number(match[1]) < 2026 ? 'mac-address' : 'mac';
}

export function configFingerprint(config: Record<string, unknown>): string {
  return createHash('sha256').update(canonicalJson(normalizeConfigForFingerprint(config))).digest('hex');
}

function asList(value: unknown): unknown[] {
  if (value === undefined || value === null) return [];
  return Array.isArray(value) ? value : [value];
}

function asString(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return value.length > 0 ? asString(value[0]) : null;
  return null;
}

function asStringList(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value.flatMap(asStringList);
  if (typeof value === 'string') return value ? [value] : [];
  if (typeof value === 'number' || typeof value === 'boolean') return [String(value)];
  if (typeof value === 'object') return Object.keys(value as Cfg).filter(Boolean);
  return [];
}

function asAddress(value: unknown): string | null {
  if (typeof value === 'string') return value;
  const obj = asObj(value);
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    const addresses = Object.keys(obj);
    if (addresses.length > 0 && addresses[0].includes('/')) return addresses.join(', ').slice(0, 220);
    return asString(obj.address);
  }
  return asString(value);
}

function has(node: Cfg, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(node, key);
}

function stripTag(raw: string): Pick<FirewallRule, 'description' | 'managedBy' | 'clientId' | 'groupId'> {
  const security = /^\[VP:sec:([^\]]+)\]\s*/.exec(raw);
  if (security) return { description: raw.slice(security[0].length), managedBy: 'security', clientId: null, groupId: security[1] };
  const client = /^\[VP:client:([^\]]+)\]\s*/.exec(raw);
  if (client) return { description: raw.slice(client[0].length), managedBy: 'client', clientId: client[1], groupId: null };
  return { description: raw, managedBy: null, clientId: null, groupId: null };
}

function emptyChain(name: FirewallChain): FirewallChainState {
  return { name, defaultAction: 'accept', rules: [] };
}

export function parseInterfaces(config: Cfg): InterfaceInfo[] {
  const result: InterfaceInfo[] = [];
  const interfaces = asObj(config.interfaces);
  for (const [type, rawNodes] of Object.entries(interfaces)) {
    const nodes = asObj(rawNodes);
    for (const [name, raw] of Object.entries(nodes)) {
      const node = asObj(raw);
      if (!name || Object.keys(node).length === 0) continue;
      const disabled = has(node, 'disable');
      const addresses = asList(node.address).map(asString).filter((value): value is string => Boolean(value));
      const mtu = Number(asString(node.mtu) ?? (type === 'wireguard' ? 1420 : 1500));
      const speed = Number(asString(node.speed) ?? '');
      result.push({
        name,
        type,
        description: asString(node.description) ?? '',
        addresses,
        mac: asString(node['hw-id']) ?? asString(node.mac) ?? null,
        mtu: Number.isFinite(mtu) && mtu > 0 ? mtu : 1500,
        speedMbps: Number.isFinite(speed) && speed > 0 ? speed : null,
        adminUp: !disabled,
        operStatus: disabled ? 'down' : 'unknown',
        rxBps: null,
        txBps: null,
        rxBytes: null,
        txBytes: null,
        rxErrors: null,
        txErrors: null,
      });
    }
  }
  return result.sort((a, b) => {
    const order = ['ethernet', 'wireguard'];
    const typeOrder = order.indexOf(a.type) - order.indexOf(b.type);
    return typeOrder !== 0 ? typeOrder : a.name.localeCompare(b.name);
  });
}

export function parseWireGuard(config: Cfg, mode: OperatingMode = 'live'): WireGuardData {
  const interfaces: WireGuardInterface[] = [];
  const nodes = asObj(asObj(config.interfaces).wireguard);
  for (const [name, rawNode] of Object.entries(nodes)) {
    const node = asObj(rawNode);
    const rawPort = asString(node.port) ?? asString(node['listen-port']);
    const listenPortValue = rawPort === null ? Number.NaN : Number(rawPort);
    const listenPort = Number.isInteger(listenPortValue) && listenPortValue >= 1 && listenPortValue <= 65535 ? listenPortValue : null;
    const mtuValue = Number(asString(node.mtu) ?? '');
    const mtu = Number.isInteger(mtuValue) && mtuValue > 0 ? mtuValue : null;
    const privateKeyConfigured = has(node, 'private-key');
    let publicKey: string | null = null;
    if (privateKeyConfigured) {
      const configuredPrivateKey = asString(node['private-key']);
      if (configuredPrivateKey && validateWireGuardKey(configuredPrivateKey)) {
        try {
          publicKey = deriveWireGuardPublicKey(configuredPrivateKey);
        } catch {
          publicKey = null;
        }
      }
    }
    const peers: WireGuardPeer[] = [];
    for (const [peerName, rawPeer] of Object.entries(asObj(node.peer))) {
      const peer = asObj(rawPeer);
      const keepaliveRaw = asString(peer['persistent-keepalive']);
      const keepaliveValue = keepaliveRaw !== null && /^\d+$/.test(keepaliveRaw) ? Number(keepaliveRaw) : Number.NaN;
      const persistentKeepalive =
        Number.isInteger(keepaliveValue) && keepaliveValue > 0 && keepaliveValue <= 65535 ? keepaliveValue : null;
      // VyOS 2026.x stores address/host-name and port separately; older releases used one endpoint leaf.
      const endpointHost = asString(peer.address) ?? asString(peer['host-name']) ?? asString(peer.hostname);
      const endpointPortRaw = asString(peer.port);
      const endpointPort = endpointPortRaw !== null && /^\d+$/.test(endpointPortRaw) ? Number(endpointPortRaw) : Number.NaN;
      const endpoint = endpointHost && Number.isInteger(endpointPort) && endpointPort >= 1 && endpointPort <= 65535
        ? `${endpointHost.includes(':') ? `[${endpointHost}]` : endpointHost}:${endpointPort}`
        : asString(peer.endpoint) || null;
      peers.push({
        name: peerName,
        description: asString(peer.description) ?? '',
        publicKey: asString(peer['public-key']) ?? '',
        presharedKeyConfigured: has(peer, 'preshared-key') || has(peer, 'pre-shared-key'),
        endpoint,
        allowedIps: asStringList(peer['allowed-ips']),
        persistentKeepalive,
        enabled: !has(peer, 'disable'),
        latestHandshakeAt: null,
        rxBytes: null,
        txBytes: null,
      });
    }
    peers.sort((a, b) => a.name.localeCompare(b.name));
    interfaces.push({
      name,
      description: asString(node.description) ?? '',
      addresses: asStringList(node.address),
      listenPort,
      mtu,
      privateKeyConfigured,
      publicKey,
      enabled: !has(node, 'disable'),
      peers,
    });
  }
  interfaces.sort((a, b) => a.name.localeCompare(b.name));
  return {
    mode,
    interfaces,
    notices: ['实时模式仅从运行配置读取 WireGuard 接口与对等端；握手时间、收发流量等运行时遥测尚未采集，相关字段显示为空。'],
  };
}

function asAliasRefs(value: unknown): FirewallAliasRef[] {
  const group = asObj(value);
  const refs: FirewallAliasRef[] = [];
  for (const [type, meta] of Object.entries(FIREWALL_ALIAS_VYOS)) {
    const name = asString(group[meta.group]);
    if (name) refs.push({ type: type as FirewallAliasRef['type'], name });
  }
  return refs;
}

export function parseFirewallAliases(config: Cfg): FirewallAlias[] {
  const groups = asObj(asObj(config.firewall).group);
  const aliases: FirewallAlias[] = [];
  for (const [type, meta] of Object.entries(FIREWALL_ALIAS_VYOS)) {
    for (const [name, raw] of Object.entries(asObj(groups[meta.group]))) {
      const node = asObj(raw);
      const members = asList(node[meta.member]).map(asString).filter((value): value is string => Boolean(value));
      aliases.push({
        name,
        type: type as FirewallAlias['type'],
        description: asString(node.description) ?? '',
        members,
        usedBy: 0,
        createdAt: null,
      });
    }
  }
  return aliases.sort((a, b) => a.name.localeCompare(b.name));
}

function aliasUsageCount(chains: Record<FirewallChain, FirewallChainState>, name: string): number {
  let count = 0;
  for (const chain of CHAINS) {
    for (const rule of chains[chain].rules) {
      if ([rule.sourceGroup, rule.destinationGroup, rule.sourcePortGroup, rule.destinationPortGroup].some((ref) => ref?.name === name)) count += 1;
    }
  }
  return count;
}

export function parseFirewall(config: Cfg): { chains: Record<FirewallChain, FirewallChainState>; notices: string[] } {
  const chains: Record<FirewallChain, FirewallChainState> = {
    forward: emptyChain('forward'),
    input: emptyChain('input'),
    output: emptyChain('output'),
  };
  const notices: string[] = [];
  const ipv4 = asObj(asObj(config.firewall).ipv4);
  for (const chain of CHAINS) {
    const filter = asObj(asObj(ipv4[chain]).filter);
    if (Object.keys(filter).length === 0) continue;
    chains[chain].defaultAction = asString(filter['default-action']) ?? 'accept';
    const rules = asObj(filter.rule);
    for (const [key, raw] of Object.entries(rules)) {
      const id = Number(key);
      const node = asObj(raw);
      if (!Number.isInteger(id) || id <= 0 || Object.keys(node).length === 0) continue;
      const actionRaw = asString(node.action) ?? 'accept';
      if (!['accept', 'drop', 'reject'].includes(actionRaw)) {
        notices.push(`规则 ${chain} #${key} 使用了本控制台暂不支持的 action（${actionRaw}），未在列表中展示。`);
        continue;
      }
      const meta = stripTag(asString(node.description) ?? `规则 #${id}`);
      const sourceNode = asObj(node.source);
      const destinationNode = asObj(node.destination);
      // VyOS can attach both a host/network/MAC group and a port group to one direction.
      const sourceGroupRefs = asAliasRefs(sourceNode.group);
      const destinationGroupRefs = asAliasRefs(destinationNode.group);
      const sourceHostGroup = sourceGroupRefs.find((ref) => ref.type !== 'port') ?? null;
      const destinationHostGroup = destinationGroupRefs.find((ref) => ref.type !== 'port') ?? null;
      chains[chain].rules.push({
        id,
        ...meta,
        action: actionRaw as FirewallRule['action'],
        protocol: asString(node.protocol),
        source: asAddress(node.source),
        sourcePort: asString(node.source) !== null ? null : asString(sourceNode.port),
        destination: asAddress(node.destination),
        destinationPort: asString(node.destination) !== null ? null : asString(destinationNode.port),
        sourceGroup: sourceHostGroup,
        destinationGroup: destinationHostGroup,
        sourcePortGroup: sourceGroupRefs.find((ref) => ref.type === 'port') ?? null,
        destinationPortGroup: destinationGroupRefs.find((ref) => ref.type === 'port') ?? null,
        enabled: !has(node, 'disable'),
        log: has(node, 'log'),
        hits: null,
        bytes: null,
        lastHitAt: null,
        createdAt: null,
      });
    }
    chains[chain].rules.sort((a, b) => a.id - b.id);
  }
  return { chains, notices };
}

export function parseNat(config: Cfg): { rules: NatRule[]; masquerade: { enabled: boolean; interfaceName: string | null } } {
  const rules: NatRule[] = [];
  const destination = asObj(asObj(asObj(config.nat).destination).rule);
  for (const [key, raw] of Object.entries(destination)) {
    const id = Number(key);
    const node = asObj(raw);
    if (!Number.isInteger(id) || id <= 0 || Object.keys(node).length === 0) continue;
    const protocol = asString(node.protocol);
    const external = asString(asObj(node.destination).port);
    const internalAddress = asString(asObj(node.translation).address);
    if (!external || !/^\d+$/.test(external) || !internalAddress) continue;
    if (protocol !== 'tcp' && protocol !== 'udp') continue;
    const inboundNode = node['inbound-interface'];
    const inbound = asString(asObj(inboundNode).name) ?? asString(inboundNode) ?? '';
    const internalPortRaw = asString(asObj(node.translation).port);
    const internalPort = internalPortRaw && /^\d+$/.test(internalPortRaw) ? Number(internalPortRaw) : Number(external);
    rules.push({
      id,
      description: asString(node.description) ?? `端口转发 #${id}`,
      protocol,
      inboundInterface: inbound,
      externalPort: Number(external),
      internalAddress,
      internalPort,
      sourceCidr: asAddress(node.source),
      enabled: !has(node, 'disable'),
      hits: null,
      bytes: null,
      createdAt: null,
    });
  }
  rules.sort((a, b) => a.id - b.id);
  let masquerade = { enabled: false, interfaceName: null as string | null };
  const sourceRules = asObj(asObj(asObj(config.nat).source).rule);
  for (const raw of Object.values(sourceRules)) {
    const node = asObj(raw);
    if (has(node, 'disable')) continue;
    if (asString(asObj(node.translation).address) !== 'masquerade') continue;
    const outbound = node['outbound-interface'];
    masquerade = {
      enabled: true,
      interfaceName: asString(asObj(outbound).name) ?? asString(outbound),
    };
    break;
  }
  return { rules, masquerade };
}

export function parseRoutes(config: Cfg): StaticRoute[] {
  const routes: StaticRoute[] = [];
  const nodes = asObj(asObj(asObj(config.protocols).static).route);
  for (const [destination, raw] of Object.entries(nodes)) {
    const node = asObj(raw);
    const rawNextHop = node['next-hop'];
    // VyOS 2026.x returns tagged nodes as { "<value>": {} }; older fixtures may return a plain string.
    const nextHop = asString(rawNextHop) ?? Object.keys(asObj(rawNextHop))[0] ?? null;
    if (!destination.includes('/') || !nextHop) continue;
    routes.push({
      destination,
      nextHop,
      description: asString(node.description) ?? '静态路由',
      enabled: !has(node, 'disable'),
      createdAt: null,
    });
  }
  return routes.sort((a, b) => a.destination.localeCompare(b.destination));
}

export function parseDhcp(config: Cfg): { pools: DhcpPool[]; reservations: DhcpReservation[]; dnsUpstreams: DnsUpstream[] } {
  const pools: DhcpPool[] = [];
  const reservations: DhcpReservation[] = [];
  const shared = asObj(asObj(asObj(config.service)['dhcp-server'])['shared-network-name']);
  for (const [networkName, rawNetwork] of Object.entries(shared)) {
    const subnets = asObj(asObj(rawNetwork).subnet);
    for (const [subnet, rawSubnet] of Object.entries(subnets)) {
      const node = asObj(rawSubnet);
      const ranges = asObj(node.range);
      const firstRange = asObj(Object.values(ranges)[0]);
      // VyOS 2026.x nests DHCP options under `option`; older configs used direct leaf nodes.
      const option = asObj(node.option);
      const valueList = (value: unknown): string[] => {
        if (Array.isArray(value)) return value.flatMap(valueList);
        if (value && typeof value === 'object') return Object.keys(value as Record<string, unknown>);
        const scalar = asString(value);
        return scalar ? [scalar] : [];
      };
      const dnsServers = valueList(node['name-server'] ?? option['name-server']);
      const gateway = (asString(node['default-router']) ?? asString(option['default-router']) ?? Object.keys(asObj(option['default-router']))[0]) || dnsServers[0] || '';
      const leaseRaw = Number(asString(node.lease) ?? 86400);
      pools.push({
        id: `${networkName}-${subnet}`,
        networkName,
        subnet,
        rangeStart: asString(firstRange.start) ?? '',
        rangeEnd: asString(firstRange.stop) ?? '',
        gateway,
        dnsServers,
        leaseTimeSeconds: Number.isFinite(leaseRaw) ? leaseRaw : 86400,
      });
      const mappings = asObj(node['static-mapping']);
      for (const [mappingId, rawMapping] of Object.entries(mappings)) {
        const mapping = asObj(rawMapping);
        const ip = asString(mapping['ip-address']);
        // VyOS 2026.x uses `mac`; older releases used `mac-address`.
        const mac = asString(mapping['mac-address'] ?? mapping.mac);
        if (!ip || !mac) continue;
        reservations.push({
          id: mappingId,
          hostname: asString(mapping.hostname) ?? mappingId,
          ip,
          mac: mac.toUpperCase(),
          networkName,
          subnet,
          createdAt: null,
        });
      }
    }
  }
  const dnsUpstreams: DnsUpstream[] = [];
  const forwarding = asObj(asObj(asObj(config.service).dns).forwarding);
  for (const raw of asList(forwarding['name-server'])) {
    const address = asString(raw);
    if (address) dnsUpstreams.push({ address, protocol: 'UDP', latencyMs: null, status: 'unknown', queries24h: null });
  }
  return { pools, reservations, dnsUpstreams };
}

function activeBlocksFrom(chains: Record<FirewallChain, FirewallChainState>): ActiveBlock[] {
  const groups = new Map<string, ActiveBlock>();
  for (const chain of CHAINS) {
    for (const rule of chains[chain].rules) {
      // Only genuine enabled drop rules count as blocks. A tag found on an accept/reject rule
      // (forged description or out-of-band edit) must never be shown as an enforced block.
      if (rule.managedBy !== 'security' || !rule.groupId || !rule.enabled || rule.action !== 'drop') continue;
      let block = groups.get(rule.groupId);
      if (!block) {
        block = {
          groupId: rule.groupId,
          ip: rule.source ?? '',
          reason: rule.description.replace(/^安全封禁\s*·\s*/, ''),
          createdAt: null,
          rules: [],
          degraded: false,
          warning: null,
        };
        groups.set(rule.groupId, block);
      }
      block.rules.push({ chain, id: rule.id });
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
  return [...groups.values()];
}

export class VyosRouterService implements RouterService {
  readonly mode = 'live' as const;
  private readonly config: AppConfig;
  private readonly client: VyosClient;
  private readonly audit: AuditService;
  private readonly db: Db;
  private cachedHostname = 'vyos';
  private cachedVersion: string;

  constructor(config: AppConfig, client: VyosClient, audit: AuditService, db: Db) {
    this.config = config;
    this.client = client;
    this.audit = audit;
    this.db = db;
    this.cachedVersion = config.vyos.version;
  }

  getRouterName(): string {
    return this.cachedHostname;
  }

  private async readConfig(): Promise<Cfg> {
    return this.client.showConfig([]);
  }

  private metaFrom(config: Cfg, info: { version?: string; hostname?: string }): { hostname: string; version: string } {
    const hostname = asString(asObj(config.system)['host-name']) ?? info.hostname ?? this.cachedHostname;
    const version = info.version ?? this.cachedVersion;
    this.cachedHostname = hostname;
    this.cachedVersion = version;
    return { hostname, version };
  }

  private routerMeta(config: Cfg, info: { version?: string; hostname?: string }): OverviewData['router'] {
    const meta = this.metaFrom(config, info);
    return {
      hostname: meta.hostname,
      version: meta.version,
      model: 'VyOS Router',
      site: this.config.vyos.site,
      timezone: asString(asObj(config.system)['time-zone']) ?? 'UTC',
      uptimeSeconds: null,
    };
  }

  async getOverview(range: '1h' | '24h'): Promise<OverviewData> {
    const [config, info] = await Promise.all([this.readConfig(), this.client.info()]);
    const now = Date.now();
    const traffic = this.audit.getTrafficSeries(range);
    const insights = this.audit.getInsights('24h');
    const activity = this.audit.getRecentActivity();
    const hasFlowData = this.audit.countFlows() > 0;
    return {
      mode: 'live',
      generatedAt: now,
      router: this.routerMeta(config, info),
      traffic: {
        range,
        down: traffic.down,
        up: traffic.up,
        series: traffic.series,
        peakDown: Math.max(0, ...traffic.series.map((point) => point.down)),
        peakUp: Math.max(0, ...traffic.series.map((point) => point.up)),
      },
      stats: {
        onlineClients: hasFlowData ? activity.activeClients : null,
        totalClients: null,
        activeSessions: hasFlowData ? activity.activeSessions : 0,
        blockedToday: hasFlowData ? insights.totals.blocked : null,
      },
      health: { ...EMPTY_HEALTH },
      interfaces: parseInterfaces(config),
      topApps: insights.apps.slice(0, 5).map((item) => ({
        app: item.name,
        category: item.category,
        bytes: item.bytes,
        sessions: item.sessions,
      })),
      recentEvents: [],
      collector: {
        netflow: this.config.netflow.port !== null,
        httpIngest: Boolean(this.config.ingestToken),
      },
    };
  }

  async getInterfaces(): Promise<OverviewData['interfaces']> {
    return parseInterfaces(await this.readConfig());
  }

  async getRoutes(): Promise<RouteData> {
    return {
      mode: 'live',
      routes: parseRoutes(await this.readConfig()),
      notices: ['此处显示运行配置中的静态路由；BGP / OSPF 等动态路由与内核转发表尚未采集。'],
    };
  }

  async getFirewall(): Promise<FirewallData> {
    const config = await this.readConfig();
    const parsed = parseFirewall(config);
    const aliases = parseFirewallAliases(config).map((alias) => ({ ...alias, usedBy: aliasUsageCount(parsed.chains, alias.name) }));
    const hasFlows = this.audit.countFlows() > 0;
    const blocked = hasFlows ? this.audit.getInsights('24h').totals.blocked : null;
    return {
      mode: 'live',
      chains: parsed.chains,
      aliases,
      blockedToday: blocked,
      totalHits: null,
      stateful: null,
      notices: [
        ...parsed.notices,
        '规则来自 VyOS running config；命中计数、连接跟踪与实时状态需要额外的遥测数据源。',
      ],
    };
  }

  async getNat(): Promise<NatData> {
    const parsed = parseNat(await this.readConfig());
    return { mode: 'live', ...parsed, notices: [] };
  }

  async getClients(): Promise<ClientData> {
    return {
      mode: 'live',
      clients: [],
      quarantinedIds: [],
      notices: ['实时模式尚未接入 DHCP 租约 / ARP 终端识别数据源，因此不会展示虚构的终端列表。可先通过流量审计查看已采集到的源地址。'],
    };
  }

  async getDhcp(): Promise<DhcpData> {
    const parsed = parseDhcp(await this.readConfig());
    return {
      mode: 'live',
      pools: parsed.pools,
      leases: [],
      reservations: parsed.reservations,
      dnsUpstreams: parsed.dnsUpstreams,
      notices: ['实时模式从运行配置读取地址池、静态分配与 DNS 上游；活动租约和上游健康度需要额外的遥测接口。'],
    };
  }

  async getWireGuard(): Promise<WireGuardData> {
    return parseWireGuard(await this.readConfig());
  }

  async getSecurity(): Promise<SecurityData> {
    const parsed = parseFirewall(await this.readConfig());
    const blocks = activeBlocksFrom(parsed.chains);
    let loggingRules = 0;
    for (const chain of CHAINS) {
      for (const rule of parsed.chains[chain].rules) if (rule.enabled && rule.log) loggingRules += 1;
    }
    const forward = parsed.chains.forward.defaultAction;
    const input = parsed.chains.input.defaultAction;
    const boundaryOn = ['drop', 'reject'].includes(forward) && ['drop', 'reject'].includes(input);
    return {
      mode: 'live',
      score: null,
      stats: { eventsToday: 0, blocked: 0, unresolved: 0, blockedSources: blocks.length },
      events: [],
      activeBlocks: blocks,
      controls: [
        {
          id: 'boundary',
          label: '边界访问控制',
          detail: `转发链默认 ${forward} · 入站链默认 ${input}`,
          status: boundaryOn ? 'active' : 'inactive',
        },
        { id: 'logging', label: '规则命中日志', detail: `${loggingRules} 条规则开启 log 记录`, status: loggingRules > 0 ? 'active' : 'inactive' },
        { id: 'intel', label: '威胁情报匹配', detail: '需要接入外部情报源', status: 'unknown' },
        { id: 'ips', label: '入侵防御签名', detail: '需要接入 IDS / IPS 事件源', status: 'unknown' },
        {
          id: 'baseline',
          label: '异常流量基线',
          detail: this.audit.countFlows() > 0 ? '正在根据已接入的流记录建立基线' : '尚未接入流记录',
          status: this.audit.countFlows() > 0 ? 'monitoring' : 'unknown',
        },
      ],
      notices: [
        '实时模式仅展示由本控制台创建并带 [VP:sec:*] 标记的封禁规则组；IDS / IPS 告警事件需要接入独立事件源，本版本未采集。',
      ],
    };
  }

  async getSystem(): Promise<SystemData> {
    const [config, info] = await Promise.all([this.readConfig(), this.client.info()]);
    const settings = this.audit.getSettings();
    const pools = parseDhcp(config);
    const auditLogs = Number((this.db.prepare('SELECT COUNT(*) AS n FROM audit_log').get() as { n: number }).n);
    let apiEndpoint: string | null = null;
    try {
      apiEndpoint = new URL(this.config.vyos.apiUrl ?? '').origin;
    } catch {
      apiEndpoint = null;
    }
    return {
      mode: 'live',
      router: this.routerMeta(config, info),
      health: { ...EMPTY_HEALTH },
      services: [
        { name: 'vyos-api', label: 'VyOS HTTP API', status: 'running', detail: apiEndpoint ? `HTTPS · ${apiEndpoint}` : '已连接' },
        { name: 'ssh', label: 'SSH 管理', status: 'unknown', detail: '未主动探测' },
        {
          name: 'dhcp',
          label: 'DHCP 服务',
          status: pools.pools.length > 0 ? 'running' : 'unknown',
          detail: pools.pools.length > 0 ? `${pools.pools.length} 个地址池（来自配置）` : '运行配置中未发现 DHCP 地址池',
        },
        {
          name: 'dns',
          label: 'DNS 转发',
          status: pools.dnsUpstreams.length > 0 ? 'running' : 'unknown',
          detail: pools.dnsUpstreams.length > 0 ? `${pools.dnsUpstreams.length} 个上游（来自配置）` : '运行配置中未发现 DNS 上游',
        },
        {
          name: 'flow-collector',
          label: '流量审计采集',
          status: this.config.netflow.port !== null || this.config.ingestToken ? 'running' : 'stopped',
          detail:
            this.config.netflow.port !== null
              ? `NetFlow v5 UDP :${this.config.netflow.port}`
              : this.config.ingestToken
                ? 'HTTP 流记录接入已启用'
                : '未启用 NetFlow 或 HTTP 接入',
        },
        { name: 'config', label: '配置保存', status: 'running', detail: '确认保留后调用 /config-file save' },
      ],
      storage: {
        flowRecords: this.audit.countFlows(),
        auditLogs,
        retentionDays: settings.retentionDays,
        netflowPort: this.config.netflow.port,
        httpIngestEnabled: Boolean(this.config.ingestToken),
        confirmSeconds: confirmWindow('live', this.config.confirmSeconds).seconds,
        apiEndpoint,
      },
      notices: ['实时模式不采集 CPU、内存、磁盘、温度与运行时长，相关指标显示为「未采集」而不是模拟值。'],
    };
  }

  async getConfigText(): Promise<string> {
    const data = await this.client.show(['configuration', 'commands']);
    if (typeof data === 'string') return redactConfigText(data);
    throw new AppError(502, 'UNEXPECTED_RESPONSE', 'VyOS API 未返回可识别的运行配置文本。');
  }

  async getSearch(query: string): Promise<SearchResults> {
    const needle = query.trim().toLowerCase();
    if (!needle) return { clients: [], rules: [], routes: [], flows: [] };
    const config = await this.readConfig();
    const parsed = parseFirewall(config);
    const rules: SearchResults['rules'] = [];
    for (const chain of CHAINS) {
      for (const rule of parsed.chains[chain].rules) {
        if (`#${rule.id}`.includes(needle) || rule.description.toLowerCase().includes(needle)) {
          rules.push({ chain, id: rule.id, description: rule.description, action: rule.action });
        }
      }
    }
    const routes = parseRoutes(config)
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
    return { clients: [], rules: rules.slice(0, 6), routes, flows };
  }

  async prepareChange(input: unknown): Promise<PreparedChange> {
    const config = await this.readConfig();
    const interfaces = parseInterfaces(config);
    const firewall = parseFirewall(config).chains;
    const firewallAliases = parseFirewallAliases(config);
    const nat = parseNat(config);
    const routes = parseRoutes(config);
    const dhcp = parseDhcp(config);
    // Rules or routes that the console cannot represent are still present on the router.
    // Reserve their identifiers so a new object can never overwrite an unrecognised node.
    const rawIpv4 = asObj(asObj(config.firewall).ipv4);
    const reservedFirewall: Partial<Record<FirewallChain, number[]>> = {};
    for (const chain of CHAINS) {
      reservedFirewall[chain] = Object.keys(asObj(asObj(asObj(rawIpv4[chain]).filter).rule))
        .map(Number)
        .filter((id) => Number.isInteger(id) && id > 0);
    }
    const natIds = Object.keys(asObj(asObj(asObj(config.nat).destination).rule))
      .map(Number)
      .filter((id) => Number.isInteger(id) && id > 0);
    const routeDestinations = Object.keys(asObj(asObj(asObj(config.protocols).static).route)).filter((key) => key.includes('/'));
    return buildPreparedChange(input, {
      mode: 'live',
      interfaces,
      firewall,
      firewallAliases,
      natRules: nat.rules,
      routes,
      clients: [],
      dhcp: { pools: dhcp.pools, leases: [], reservations: dhcp.reservations },
      wireguard: parseWireGuard(config),
      reserved: { firewallRules: reservedFirewall, natRuleIds: natIds, routeDestinations },
    });
  }

  async applyChange(change: StoredChange): Promise<{ snapshot?: string }> {
    // Store only a one-way fingerprint of the pre-change config, never the config itself:
    // it contains secrets. The fingerprint lets expiry verify that VyOS really rolled back.
    const baseline = configFingerprint(await this.readConfig());
    const info = await this.client.info();
    const version = info.version ?? this.cachedVersion;
    const window = confirmWindow('live', this.config.confirmSeconds);
    await this.client.configure(operationsForAction(change.action, { dhcpMacLeaf: dhcpMacLeafFor(version) }), window.minutes);
    return { snapshot: baseline };
  }

  async confirmChange(_change: StoredChange): Promise<{ warnings?: string[] }> {
    await this.client.confirmConfigure();
    const warnings: string[] = [];
    try {
      await this.client.saveConfig();
    } catch (error) {
      warnings.push(`运行配置已确认，但写入启动配置失败：${error instanceof Error ? error.message : '未知错误'}`);
    }
    return { warnings };
  }

  async revertChange(_change: StoredChange, snapshot: string | null): Promise<void> {
    if (!snapshot) throw new AppError(502, 'ROLLBACK_UNVERIFIED', '缺少应用前配置指纹，无法核对回滚结果，请立即检查路由器。');
    // VyOS owns the timer and may briefly disconnect while reloading or rebooting. Do not
    // report the change as reverted until the running config matches the pre-change fingerprint.
    const deadline = Date.now() + 120_000;
    let lastProblem: string | null = null;
    while (Date.now() < deadline) {
      try {
        const current = configFingerprint(await this.readConfig());
        if (current === snapshot) return;
        lastProblem = null;
      } catch (error) {
        lastProblem = error instanceof Error ? error.message : '路由器 API 暂不可达';
      }
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    throw new AppError(
      504,
      'ROLLBACK_UNCONFIRMED',
      lastProblem
        ? `等待期间无法确认路由器恢复：${lastProblem}`
        : '等待期间运行配置仍未恢复到应用前状态',
    );
  }

  async resolveEvent(_id: string, _resolved: boolean): Promise<void> {
    throw new AppError(404, 'NOT_FOUND', '实时模式没有本地安全事件源。');
  }
}
