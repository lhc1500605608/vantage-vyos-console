export type OperatingMode = 'demo' | 'live';
export type Role = 'admin' | 'operator' | 'viewer';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';

export interface SessionUser {
  id: number;
  username: string;
  displayName: string;
  role: Role;
}

export interface DemoAccount {
  username: string;
  password: string;
  role: Role;
  displayName: string;
}

export interface Meta {
  mode: OperatingMode;
  product: string;
  version: string;
  demoAccounts?: DemoAccount[];
}

export interface AuthInfo {
  user: SessionUser | null;
  mode: OperatingMode;
}

// ── Interfaces & overview ───────────────────────────────────────────────────

export type InterfaceOperStatus = 'up' | 'down' | 'unknown';

export interface InterfaceInfo {
  name: string;
  type: string;
  description: string;
  addresses: string[];
  mac: string | null;
  mtu: number;
  speedMbps: number | null;
  adminUp: boolean;
  operStatus: InterfaceOperStatus;
  rxBps: number | null;
  txBps: number | null;
  rxBytes: number | null;
  txBytes: number | null;
  rxErrors: number | null;
  txErrors: number | null;
}

export interface TrafficPoint {
  t: number;
  down: number;
  up: number;
}

export interface HealthData {
  cpu: number | null;
  memory: number | null;
  disk: number | null;
  temperature: number | null;
  load: number[] | null;
}

export interface AppUsage {
  app: string;
  category: string;
  bytes: number;
  sessions: number;
}

export interface OverviewData {
  mode: OperatingMode;
  generatedAt: number;
  router: {
    hostname: string;
    version: string;
    model: string;
    site: string;
    timezone: string;
    uptimeSeconds: number | null;
  };
  traffic: {
    range: '1h' | '24h';
    down: number;
    up: number;
    series: TrafficPoint[];
    peakDown: number;
    peakUp: number;
  };
  stats: {
    onlineClients: number | null;
    totalClients: number | null;
    activeSessions: number | null;
    blockedToday: number | null;
  };
  health: HealthData;
  interfaces: InterfaceInfo[];
  topApps: AppUsage[];
  recentEvents: SecurityEvent[];
  collector: {
    netflow: boolean;
    httpIngest: boolean;
  };
}

// ── Firewall ────────────────────────────────────────────────────────────────

export type FirewallChain = 'forward' | 'input' | 'output';
export type FirewallAction = 'accept' | 'drop' | 'reject';
export type FirewallAliasType = 'address' | 'network' | 'port' | 'mac';

export interface FirewallAliasRef {
  type: FirewallAliasType;
  name: string;
}

/** Reusable firewall object (VyOS firewall group) referenced by rules. */
export interface FirewallAlias {
  name: string;
  type: FirewallAliasType;
  description: string;
  members: string[];
  usedBy: number;
  createdAt: number | null;
}

export interface FirewallRule {
  id: number;
  description: string;
  action: FirewallAction;
  protocol: string | null;
  source: string | null;
  sourcePort: string | null;
  destination: string | null;
  destinationPort: string | null;
  /** Reusable host/network/MAC groups and TCP/UDP port groups. */
  sourceGroup?: FirewallAliasRef | null;
  destinationGroup?: FirewallAliasRef | null;
  sourcePortGroup?: FirewallAliasRef | null;
  destinationPortGroup?: FirewallAliasRef | null;
  enabled: boolean;
  log: boolean;
  hits: number | null;
  bytes: number | null;
  lastHitAt: number | null;
  createdAt: number | null;
  managedBy: 'client' | 'security' | null;
  clientId: string | null;
  groupId: string | null;
}

export interface FirewallChainState {
  name: string;
  defaultAction: string;
  rules: FirewallRule[];
}

export interface FirewallData {
  mode: OperatingMode;
  chains: Record<FirewallChain, FirewallChainState>;
  aliases: FirewallAlias[];
  blockedToday: number | null;
  totalHits: number | null;
  stateful: { established: number; related: number; invalid: number } | null;
  notices?: string[];
}

// ── NAT ─────────────────────────────────────────────────────────────────────

export interface NatRule {
  id: number;
  description: string;
  protocol: 'tcp' | 'udp';
  inboundInterface: string;
  externalPort: number;
  internalAddress: string;
  internalPort: number;
  sourceCidr: string | null;
  enabled: boolean;
  hits: number | null;
  bytes: number | null;
  createdAt: number | null;
}

export interface NatData {
  mode: OperatingMode;
  rules: NatRule[];
  masquerade: { enabled: boolean; interfaceName: string | null };
  notices?: string[];
}

// ── Routing ─────────────────────────────────────────────────────────────────

export interface StaticRoute {
  destination: string;
  nextHop: string;
  description: string;
  enabled: boolean;
  createdAt: number | null;
}

export interface RouteData {
  mode: OperatingMode;
  routes: StaticRoute[];
  notices?: string[];
}

// ── Clients ─────────────────────────────────────────────────────────────────

export type DeviceType =
  | 'laptop'
  | 'desktop'
  | 'phone'
  | 'tablet'
  | 'tv'
  | 'printer'
  | 'camera'
  | 'server'
  | 'nas'
  | 'iot'
  | 'other';

export interface ClientDevice {
  id: string;
  name: string;
  hostname: string;
  ip: string;
  mac: string;
  vendor: string;
  deviceType: DeviceType;
  connection: 'wired' | 'wireless';
  accessPoint: string | null;
  signalDbm: number | null;
  online: boolean;
  firstSeen: number;
  lastSeen: number;
  uploadBytes: number;
  downloadBytes: number;
  os: string | null;
}

export interface ClientData {
  mode: OperatingMode;
  clients: ClientDevice[];
  quarantinedIds: string[];
  notices?: string[];
}

// ── DHCP / DNS ──────────────────────────────────────────────────────────────

export interface DhcpPool {
  id: string;
  networkName: string;
  subnet: string;
  rangeStart: string;
  rangeEnd: string;
  gateway: string;
  dnsServers: string[];
  leaseTimeSeconds: number;
}

export interface DhcpLease {
  id: string;
  hostname: string;
  ip: string;
  mac: string;
  poolId: string;
  status: 'active' | 'expired';
  expiresAt: number | null;
  isStatic: boolean;
}

export interface DhcpReservation {
  id: string;
  hostname: string;
  ip: string;
  mac: string;
  networkName: string;
  subnet: string;
  createdAt: number | null;
}

export interface DnsUpstream {
  address: string;
  protocol: 'UDP' | 'DoH' | 'DoT';
  latencyMs: number | null;
  status: 'healthy' | 'degraded' | 'down' | 'unknown';
  queries24h: number | null;
}

export interface DhcpData {
  mode: OperatingMode;
  pools: DhcpPool[];
  leases: DhcpLease[];
  reservations: DhcpReservation[];
  dnsUpstreams: DnsUpstream[];
  notices?: string[];
}

// ── Security center ────────────────────────────────────────────────────────

export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low';

export interface SecurityEvent {
  id: string;
  ts: number;
  severity: SecuritySeverity;
  title: string;
  category: string;
  description: string;
  sourceIp: string | null;
  sourcePort: number | null;
  targetIp: string | null;
  targetPort: number | null;
  clientId: string | null;
  clientName: string | null;
  action: 'blocked' | 'alerted';
  rule: string | null;
  signature: string | null;
  protocol: string | null;
  domain: string | null;
  count: number | null;
  resolved: boolean;
}

export interface ActiveBlock {
  groupId: string;
  ip: string;
  reason: string;
  createdAt: number | null;
  rules: { chain: FirewallChain; id: number }[];
}

export interface SecurityControl {
  id: string;
  label: string;
  detail: string;
  status: 'active' | 'monitoring' | 'inactive' | 'unknown';
}

export interface SecurityData {
  mode: OperatingMode;
  score: number | null;
  stats: {
    eventsToday: number | null;
    blocked: number | null;
    unresolved: number | null;
    blockedSources: number | null;
  };
  events: SecurityEvent[];
  activeBlocks: ActiveBlock[];
  controls: SecurityControl[];
  notices?: string[];
}

// ── Audit / flows ───────────────────────────────────────────────────────────

export type FlowAction = 'allow' | 'block' | 'reject';
export type FlowRange = '1h' | '3h' | '24h';

export interface Flow {
  id: number;
  ts: number;
  clientId: string | null;
  clientName: string;
  srcIp: string;
  srcPort: number;
  dstIp: string;
  dstPort: number;
  protocol: string;
  domain: string | null;
  app: string;
  category: string;
  uploadBytes: number;
  downloadBytes: number;
  packets: number;
  durationMs: number;
  action: FlowAction;
  risk: 'low' | 'medium' | 'high' | 'critical';
  riskReason: string | null;
  rule: string | null;
  country: string | null;
  asn: string | null;
}

export interface FlowPage {
  items: Flow[];
  total: number;
  page: number;
  pageSize: number;
  totalPages: number;
}

export interface FlowInsights {
  range: FlowRange;
  totals: {
    sessions: number;
    bytesUp: number;
    bytesDown: number;
    blocked: number;
    highRisk: number;
  };
  categories: { name: string; bytes: number; sessions: number }[];
  apps: { name: string; category: string; bytes: number; sessions: number }[];
  topDomains: { domain: string; category: string; bytes: number; sessions: number }[];
  topClients: {
    clientId: string | null;
    name: string;
    ip: string;
    bytesUp: number;
    bytesDown: number;
    sessions: number;
  }[];
}

export interface AuditSettings {
  retentionDays: number;
  captureDomains: boolean;
  collector: {
    netflow: { enabled: boolean; port: number | null };
    httpIngestEnabled: boolean;
  };
}

// ── Configuration changes ───────────────────────────────────────────────────

export type ChangeStatus = 'staged' | 'pending_confirm' | 'applied' | 'discarded' | 'reverted';

export interface ChangeRecord {
  id: string;
  kind: string;
  title: string;
  summary: string;
  risk: Exclude<RiskLevel, 'critical'>;
  diff: string;
  operationsCount: number;
  status: ChangeStatus;
  actorId: number | null;
  actorName: string;
  createdAt: number;
  appliedAt: number | null;
  confirmDeadline: number | null;
  confirmedAt: number | null;
  resolvedAt: number | null;
  note: string | null;
}

export interface ChangesState {
  staged: ChangeRecord[];
  pendingConfirm: ChangeRecord | null;
  history: ChangeRecord[];
  confirmSeconds: number;
}

export interface FirewallRuleDraft {
  chain: FirewallChain;
  description: string;
  action: FirewallAction;
  protocol: 'any' | 'tcp' | 'udp' | 'tcp_udp' | 'icmp';
  source?: string;
  destination?: string;
  destinationPort?: string;
  sourcePort?: string;
  sourceGroup?: FirewallAliasRef | null;
  destinationGroup?: FirewallAliasRef | null;
  sourcePortGroup?: FirewallAliasRef | null;
  destinationPortGroup?: FirewallAliasRef | null;
  log: boolean;
}

export interface FirewallAliasDraft {
  name: string;
  type: FirewallAliasType;
  description?: string;
  members: string[];
}

export interface NatRuleDraft {
  description: string;
  protocol: 'tcp' | 'udp';
  inboundInterface: string;
  externalPort: number;
  internalAddress: string;
  internalPort: number;
  sourceCidr?: string;
}

export interface RouteDraft {
  destination: string;
  nextHop: string;
  description?: string;
}

export interface ReservationDraft {
  hostname: string;
  ip: string;
  mac: string;
  networkName: string;
  subnet: string;
}

export type ChangeInput =
  | { type: 'firewall.rule.add'; payload: FirewallRuleDraft }
  | { type: 'firewall.rule.edit'; payload: FirewallRuleDraft & { id: number } }
  | { type: 'firewall.rule.toggle'; payload: { chain: FirewallChain; id: number; enabled: boolean } }
  | { type: 'firewall.rule.delete'; payload: { chain: FirewallChain; id: number } }
  | { type: 'firewall.chain.default.set'; payload: { chain: FirewallChain; defaultAction: 'accept' | 'drop' } }
  | { type: 'firewall.alias.add'; payload: FirewallAliasDraft }
  | { type: 'firewall.alias.update'; payload: FirewallAliasDraft }
  | { type: 'firewall.alias.delete'; payload: { name: string } }
  | { type: 'nat.rule.add'; payload: NatRuleDraft }
  | { type: 'nat.rule.toggle'; payload: { id: number; enabled: boolean } }
  | { type: 'nat.rule.delete'; payload: { id: number } }
  | { type: 'route.add'; payload: RouteDraft }
  | { type: 'route.toggle'; payload: { destination: string; enabled: boolean } }
  | { type: 'route.delete'; payload: { destination: string } }
  | { type: 'interface.description.set'; payload: { name: string; description: string } }
  | { type: 'client.block'; payload: { clientId: string } }
  | { type: 'client.unblock'; payload: { clientId: string } }
  | { type: 'security.block_source'; payload: { ip: string; reason: string; eventId?: string } }
  | { type: 'security.unblock_source'; payload: { groupId: string } }
  | { type: 'dhcp.reservation.add'; payload: ReservationDraft }
  | { type: 'dhcp.reservation.delete'; payload: { id: string } };

// ── System / audit trail ────────────────────────────────────────────────────

export interface AuditLogEntry {
  id: number;
  ts: number;
  actorName: string;
  action: string;
  target: string;
  result: 'success' | 'failure';
  detail: string | null;
  ip: string | null;
}

export interface SystemData {
  mode: OperatingMode;
  router: {
    hostname: string;
    version: string;
    model: string;
    site: string;
    timezone: string;
    uptimeSeconds: number | null;
  };
  health: HealthData;
  services: { name: string; label: string; status: 'running' | 'stopped' | 'degraded' | 'unknown'; detail: string }[];
  storage: {
    flowRecords: number;
    auditLogs: number;
    retentionDays: number;
    netflowPort: number | null;
    httpIngestEnabled: boolean;
    confirmSeconds: number;
    apiEndpoint: string | null;
  };
  notices?: string[];
}

export interface SearchResults {
  clients: { id: string; name: string; ip: string; online: boolean }[];
  rules: { chain: FirewallChain; id: number; description: string; action: string }[];
  routes: { destination: string; nextHop: string }[];
  flows: { id: number; label: string; ts: number }[];
}

// ── Network diagnostics ─────────────────────────────────────────────────────

export type DiagnosticKind = 'ping' | 'traceroute' | 'dns' | 'tcp';
export type DnsRecordType = 'A' | 'AAAA' | 'CNAME' | 'MX' | 'TXT' | 'NS';

export interface DiagnosticResult {
  kind: DiagnosticKind;
  target: string;
  mode: OperatingMode;
  /** Whether the result is synthetic (demo) or was measured from the console host. */
  source: 'demo-simulator' | 'console-host';
  simulated: boolean;
  ok: boolean;
  startedAt: number;
  durationMs: number;
  summary: string;
  fields: { label: string; value: string }[];
  lines: string[];
  error: string | null;
}

export interface ApiErrorShape {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}
