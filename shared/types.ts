import type { Permission } from './permissions';

export type { Permission };

export type OperatingMode = 'demo' | 'live';
export type Role = 'admin' | 'operator' | 'viewer';
export type RiskLevel = 'low' | 'medium' | 'high' | 'critical';
export type MfaMethod = 'totp' | 'passkey' | 'recovery';
export type MfaPolicy = 'optional' | 'admins' | 'privileged' | 'all';

export interface SessionUser {
  id: number;
  username: string;
  displayName: string;
  /** Optional contact email shown on the profile; never used for login. */
  email?: string;
  /** Authenticated same-origin avatar image URL; omitted when no avatar is set. */
  avatarUrl?: string;
  role: Role;
  enabled: boolean;
  /** Effective fine-grained permissions; admins implicitly hold all of them. */
  permissions: Permission[];
  /** Whether a primary MFA factor (TOTP or at least one passkey) is enrolled. Optional for legacy literals; the server always populates it. */
  mfaEnabled?: boolean;
  /** Whether the configured MFA policy requires this user to enroll a primary factor before using protected APIs. */
  mfaEnrollmentRequired?: boolean;
}

/** Safe admin-facing user record. Never contains password hashes, TOTP secrets, recovery codes or public keys. */
export interface ManagedUser {
  id: number;
  username: string;
  displayName: string;
  email?: string;
  avatarUrl?: string;
  role: Role;
  enabled: boolean;
  permissions: Permission[];
  createdAt: number;
  updatedAt: number | null;
  sessionCount: number;
  mfaEnabled: boolean;
  totpEnabled: boolean;
  passkeyCount: number;
  recoveryCodesRemaining: number;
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
  features?: {
    containers: boolean;
    registry?: boolean;
  };
  demoAccounts?: DemoAccount[];
}

export interface SessionPolicy {
  idleMinutes: number;
  ttlHours: number;
}

export interface AuthInfo {
  user: SessionUser | null;
  mode: OperatingMode;
  session?: SessionPolicy;
  /** Present on a password-success response that still requires a TOTP code. */
  mfaRequired?: boolean;
  challengeToken?: string;
  expiresAt?: number;
}

/** Response to POST /api/auth/login when the password was correct but an MFA factor is required. */
export interface LoginChallenge {
  mfaRequired: true;
  challengeToken: string;
  expiresAt: number;
  mode: OperatingMode;
  /** Enabled verification methods for this account (recovery only when unused codes remain). */
  methods?: MfaMethod[];
}

export type LoginResponse = AuthInfo | LoginChallenge;

export interface MfaStatus {
  available: boolean;
  /** True when at least one primary factor (TOTP or a passkey) is enrolled. Recovery codes alone never enable MFA. */
  enabled: boolean;
  totpEnabled: boolean;
  passkeyCount: number;
  recoveryCodesRemaining: number;
  mfaMethods: MfaMethod[];
  policy: MfaPolicy;
  enrollmentRequired: boolean;
}

export interface MfaSetupResult {
  secret: string;
  otpauthUri: string;
  expiresAt: number;
  /** Server clock at enrollment creation; used to correct browser countdown skew. */
  serverNow?: number;
}

export interface MfaEnableResult {
  ok: true;
  enabled: true;
  /** Returned once when enabling created the account's first set of recovery codes. */
  recoveryCodes?: string[];
}

export interface MfaDisableResult {
  ok: true;
  /** Overall MFA state after disabling TOTP: remains true when a passkey is still enrolled. */
  enabled: boolean;
}

export interface MfaRecoveryCodesResult {
  recoveryCodes: string[];
  remaining: number;
}

/** Safe passkey metadata. Credential public keys are never part of this DTO. */
export interface WebAuthnCredentialMetadata {
  id: string;
  name: string;
  createdAt: number;
  lastUsedAt: number | null;
  deviceType: string | null;
  backedUp: boolean;
  transports: string[];
}

export interface WebAuthnStatus {
  enabled: boolean;
}

export interface WebAuthnCredentialList {
  available: boolean;
  credentials: WebAuthnCredentialMetadata[];
}

export interface WebAuthnRegistrationResult {
  verified: true;
  credential: WebAuthnCredentialMetadata;
  /** Returned once when this was the account's first primary MFA factor and no recovery codes existed. */
  recoveryCodes?: string[];
}

export interface WebAuthnRemoveResult {
  ok: true;
  id: string;
  mfaEnabled: boolean;
}

/** Short-lived, single-use proof from a passkey assertion for one high-risk action. */
export interface WebAuthnStepUpResult {
  passkeyToken: string;
  expiresAt: number;
}

// ── Independent encrypted Compose Secrets Vault ─────────────────────────────

/** Safe metadata for a vault entry. Secret values and ciphertext are never part of this DTO. */
export interface SecretMetadata {
  name: string;
  createdAt: number;
  updatedAt: number;
  createdBy: number | null;
  updatedBy: number | null;
}

export interface SecretListResult {
  available: boolean;
  secrets: SecretMetadata[];
}

export interface SecretUpsertResult {
  created: boolean;
  secret: SecretMetadata;
}

export interface SecretDeleteResult {
  ok: true;
  name: string;
}

// ── Interfaces & overview ───────────────────────────────────────────────────

export type InterfaceOperStatus = 'up' | 'down' | 'unknown';

/** Where an interface record came from. "demo" is synthetic simulator data; legacy servers omit the field. */
export type InterfaceOrigin = 'config+runtime' | 'config-only' | 'runtime-only' | 'unknown' | 'demo';

/** What the legacy `addresses` array currently holds: kernel observation, VyOS configuration, or nothing. */
export type InterfaceAddressesSource = 'runtime' | 'config' | 'none';

/** One kernel-assigned address (IPv4 or IPv6) observed by the read-only hostfacts collector. */
export interface InterfaceAddress {
  family: 'ipv4' | 'ipv6' | string;
  /** Address with prefix length, e.g. "192.168.10.1/24" or "2408:8207::1/64". */
  cidr: string;
  local: string;
  prefixLen: number | null;
  /** Point-to-point peer (PPPoE / tunnels) when the kernel reports one. */
  peer: string | null;
  scope: string;
  label: string;
  /** True for addresses learned dynamically (DHCP, PPPoE, SLAAC, privacy extensions). */
  dynamic: boolean;
  deprecated: boolean;
  tentative: boolean;
  dadFailed: boolean;
  validLifeTimeSeconds: number | null;
  preferredLifeTimeSeconds: number | null;
}

/** Guarded configuration capabilities for one interface. Reasons are advisory UI text; the API re-validates every staged change. */
export interface InterfaceConfigInfo {
  /** Positively identified management interface or member of a management bridge/bond. */
  management: boolean;
  /** Whether the current admin transition (enable when down, disable when up) may be staged. */
  admin: boolean;
  adminReason?: string;
  /** Whether this dummy/bridge may be deleted. */
  delete: boolean;
  deleteReason?: string;
  /** Whether this disabled, address-less Ethernet port may be added to a bridge. */
  bridgeMember: boolean;
  bridgeMemberReason?: string;
}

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
  // ── Live-only additions (nullable/optional: absent on legacy servers and synthetic in demo) ──
  /** True when the interface has a VyOS running-config node. */
  configured?: boolean;
  /** True when the kernel reports the interface. */
  runtimePresent?: boolean;
  /** True when the kernel interface section was readable; false means "not observed", never "absent". */
  runtimeAvailable?: boolean;
  origin?: InterfaceOrigin | string;
  addressesSource?: InterfaceAddressesSource | string;
  configuredAddresses?: string[];
  /** Configured bridge member interfaces (bridges only). */
  members?: string[];
  /** Guarded configuration capabilities and refusal reasons from the API. */
  config?: InterfaceConfigInfo;
  runtimeAddresses?: InterfaceAddress[];
  configuredMac?: string | null;
  /** Lower-case kernel operstate (up/down/unknown/dormant/lowerlayerdown/notpresent/testing) or null when not observed. */
  operState?: string | null;
  carrier?: boolean | null;
  lowerUp?: boolean | null;
  runtimeMTU?: number | null;
  /** Bridge/bond this interface is enslaved to (for example pod-hpnet -> br0). */
  master?: string | null;
  kind?: string | null;
  rxPackets?: number | null;
  txPackets?: number | null;
  rxDrops?: number | null;
  txDrops?: number | null;
  rxOverrun?: number | null;
  txOverrun?: number | null;
}

export interface TrafficPoint {
  t: number;
  down: number;
  up: number;
}

/** statfs reading for one mount point (live only). Null values mean unknown, never zero. */
export interface DiskUsage {
  path: string;
  totalBytes: number | null;
  usedBytes: number | null;
  availableBytes: number | null;
  usedPercent: number | null;
}

/** One thermal/hwmon sensor reading in degrees Celsius. */
export interface TemperatureReading {
  source: string;
  kind: 'thermal' | 'hwmon' | string;
  label: string;
  chip: string;
  celsius: number;
}

/** One EDAC memory controller's machine-check counters. */
export interface EdacController {
  name: string;
  correctableErrors: number | null;
  uncorrectableErrors: number | null;
}

/** Hardware EDAC memory-error report; null overall when EDAC is unavailable. */
export interface EdacHealth {
  controllers: EdacController[];
  correctableErrors: number | null;
  uncorrectableErrors: number | null;
}

export interface HealthData {
  /**
   * Overall CPU utilisation % from the delta of /proc/stat busy/total jiffies between
   * two live collections. Null until a second sample exists, after a counter reset
   * or CPU hotplug, and when /proc/stat is unavailable. Never a fabricated 0.
   */
  cpu: number | null;
  memory: number | null;
  disk: number | null;
  temperature: number | null;
  /** Linux load averages (1 / 5 / 15 min). Zero is a real idle reading; null means unknown. */
  load: number[] | null;
  // ── Live-only additions; null/absent means unknown, never 0 ──
  cpuCores?: number | null;
  memoryTotalBytes?: number | null;
  memoryUsedBytes?: number | null;
  memoryAvailableBytes?: number | null;
  swapTotalBytes?: number | null;
  swapUsedBytes?: number | null;
  swapPercent?: number | null;
  disks?: DiskUsage[];
  temperatures?: TemperatureReading[];
  edac?: EdacHealth | null;
  collectedAt?: number | null;
  /** Collector errors; [] when none. Not a health verdict. */
  errors?: string[];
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

export type FirewallFamily = 'ipv4' | 'ipv6';

export type FirewallProtocol = 'any' | 'tcp' | 'udp' | 'tcp_udp' | 'icmp' | 'ipv6-icmp';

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
  // ── Live-only lossless model fields. Legacy/demo records omit them or send "", null, [] ──
  /** "ipv4" | "ipv6" | "" (legacy demo: treat as ipv4). */
  family?: FirewallFamily | '' | string | null;
  /** VyOS inbound-interface name match (br0, eth3, pppoe1, lo...). Mutually exclusive with inboundInterfaceGroup. */
  inboundInterface?: string | null;
  /** VyOS inbound-interface group match; read-only model data. */
  inboundInterfaceGroup?: string | null;
  /** VyOS state connection-state values (new/established/related/invalid/untracked). */
  connectionState?: string[] | null;
  /** VyOS limit rate, e.g. "10/second". */
  limitRate?: string | null;
  limitBurst?: number | null;
  icmpType?: string | null;
  icmpCode?: string | null;
  icmpTypeName?: string | null;
  /** True when the rule cannot be rebuilt losslessly; the UI must lock edit/toggle/delete/copy. */
  readOnly?: boolean;
  /** Human-readable reason for readOnly; null/absent when writable. */
  readOnlyReason?: string | null;
  /** Machine-readable codes of attributes that cannot be losslessly rebuilt (e.g. "leaf:time"). */
  unsupported?: string[] | null;
}

/** IPv6 filter chain. Live mode always returns it for all three chains. */
export interface FirewallIPv6Chain {
  configured: boolean;
  defaultAction: string;
  rules: FirewallRule[];
  /** Chain-level flag from older payloads; write access is decided per rule via FirewallRule.readOnly. */
  readOnly?: boolean;
}

export interface FirewallChainState {
  name: string;
  defaultAction: string;
  rules: FirewallRule[];
  /** Absent on demo/legacy data that carries no IPv6 information. */
  ipv6?: FirewallIPv6Chain | null;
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

/** Reference to a VyOS source-NAT group node, e.g. { kind: "network-group", name: "LAN_NETS" }. */
export interface SourceNatGroupRef {
  kind: string;
  name: string;
}

/**
 * Read-only observation of one VyOS `nat source rule <N>`. Source NAT is never written by
 * this console, so readOnly is always true and readOnlyReason explains why. `unsupported`
 * lists field names / structural codes only (never configuration values).
 */
export interface SourceNatRule {
  id: number;
  description: string;
  enabled: boolean;
  log: boolean;
  outboundInterface: string | null;
  /** "name" = interface name, "group" = interface-group name, "" = unknown/absent. */
  outboundInterfaceKind: 'name' | 'group' | '' | string;
  inboundInterface: string | null;
  inboundInterfaceKind: 'name' | 'group' | '' | string;
  sourceAddresses: string[];
  sourcePorts: string[];
  sourceGroups: SourceNatGroupRef[];
  destinationAddresses: string[];
  destinationPorts: string[];
  destinationGroups: SourceNatGroupRef[];
  protocol: string | null;
  /** "masquerade", a translated address, or null when the shape is complex/unsupported. */
  translationAddress: string | null;
  translationPort: string | null;
  readOnly: true;
  readOnlyReason: string | null;
  unsupported: string[];
}

export interface SourceNatRuleBrief {
  id: number;
  description: string;
  enabled: boolean;
  outboundInterface: string | null;
  outboundInterfaceKind: string;
  translationAddress: string | null;
  masquerade: boolean;
  readOnly: boolean;
  unsupportedCount: number;
}

/** Overview derived from configured source NAT rules only; kernel routes are not probed here. */
export interface SourceNatSummary {
  total: number;
  enabled: number;
  disabled: number;
  masquerade: number;
  withUnsupported: number;
  /** Enabled rules' outbound interface names, rule order, deduplicated. Disabled rules excluded. */
  enabledOutboundInterfaces: string[];
  /** Enabled rules' outbound interface groups, rule order, deduplicated. Disabled rules excluded. */
  enabledOutboundGroups: string[];
  rules: SourceNatRuleBrief[];
}

export interface NatData {
  mode: OperatingMode;
  /** Destination NAT (port forwarding) write model. */
  rules: NatRule[];
  /** Legacy summary: the first enabled masquerade rule. */
  masquerade: { enabled: boolean; interfaceName: string | null };
  // ── Live-only read-only source NAT observation (absent on legacy Node backends) ──
  /** All numeric `nat source rule N` entries, ID ascending, disabled rules included. Empty for demo. */
  sourceRules?: SourceNatRule[];
  /** True in live mode (source NAT is read-only; no write operations exist). False for demo. */
  sourceReadOnly?: boolean;
  sourceSummary?: SourceNatSummary;
  /** Live-only explanation, including when no source NAT rules were found. */
  sourceNotice?: string;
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

/** One member of a multipath kernel route. */
export interface KernelRouteNexthop {
  via: string;
  dev: string;
  weight: number;
  flags: string[];
}

export type KernelRouteOrigin = 'connected' | 'static' | 'dynamic' | 'kernel' | 'other';

/** One entry of the actual kernel routing table (IPv4 or IPv6, any table). */
export interface KernelRoute {
  family: 'ipv4' | 'ipv6' | string;
  /** Kernel table: "main" (default), "local", "default" or a name/number. */
  table: string;
  /** "default" or a CIDR. */
  destination: string;
  /** True for 0.0.0.0/0 and ::/0. */
  default: boolean;
  /** Route type: unicast (default), local, broadcast, unreachable, blackhole, ... */
  type: string;
  /** Raw kernel protocol: kernel/static/boot/dhcp/ra/zebra/bgp/ospf/... ("" when not reported). */
  protocol: string;
  origin: KernelRouteOrigin | string;
  scope: string;
  dev: string;
  via: string;
  prefSrc: string;
  metric: number | null;
  pref: string;
  expiresSeconds: number | null;
  mtu: number | null;
  flags: string[];
  nexthops: KernelRouteNexthop[];
}

export interface RouteData {
  mode: OperatingMode;
  /** Configured static-route write model (VyOS running config). */
  routes: StaticRoute[];
  /** Actual kernel routing table; empty when not observed. Absent on legacy servers. */
  kernelRoutes?: KernelRoute[];
  /** True only when the kernel route table was actually read. */
  routeTableAvailable?: boolean;
  kernelRouteErrors?: string[];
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

/** Evidence source for a live endpoint: a Kea active lease and/or an ARP/NDP neighbour entry. */
export type ClientSource = 'lease' | 'neighbor';
export type ClientLastSeenSource = 'neighbor' | 'lease-cltt' | 'collected' | '';

/** Legacy/demo client record (the Node demo backend still stores concrete hostnames and vendors). */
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
  /** Live: true only means "has an active lease or neighbour entry", not a reachability probe. */
  online: boolean;
  /** Live: 0 means no offline history was collected. */
  firstSeen: number;
  lastSeen: number;
  /** Live: 0 = traffic profile not collected (never shown as a measured zero). */
  uploadBytes: number;
  downloadBytes: number;
  os: string | null;
}

/**
 * API client record returned by GET /api/clients. hostname and vendor are nullable because
 * live endpoints built from Kea leases and ARP/neighbour entries may not know them.
 * Demo/legacy payloads still return concrete strings, which are assignable here.
 */
export interface ClientRecord extends Omit<ClientDevice, 'hostname' | 'vendor'> {
  /** Null in live mode when the Kea lease did not carry a hostname. */
  hostname: string | null;
  /** Null in live mode: vendor lookup is not performed. */
  vendor: string | null;
  // ── Live-only additions ──
  /** Every observed address, primary first. */
  ips?: string[];
  /** Evidence sources, subset of ["lease","neighbor"]. Empty for demo/legacy. */
  sources?: ClientSource[] | string[];
  /** Neighbour output interface (br0/eth2/tailscale0/...), or null when unknown. */
  interface?: string | null;
  lastSeenSource?: ClientLastSeenSource | string;
}

/**
 * GET /api/clients payload. The generic defaults to the legacy ClientDevice shape so the
 * Node demo server still type-checks unchanged; the frontend opts into ClientRecord to get
 * honest nullable hostname/vendor plus live-only fields.
 */
export interface ClientData<T = ClientDevice> {
  mode: OperatingMode;
  clients: T[];
  quarantinedIds: string[];
  notices?: string[];
  /** Live-only source availability flags; absent on legacy servers. */
  leaseDataAvailable?: boolean;
  neighborDataAvailable?: boolean;
  collectedAt?: number | null;
}

/**
 * Operator-maintained labels for a discovered client. Persisted independently of the client
 * inventory so a label survives while the device is offline or temporarily missing.
 */
export interface ClientMetadata {
  clientId: string;
  group: string;
  note: string;
  updatedAt: number;
}

/** GET /api/clients/metadata payload. Items are ordered by canonical client id. */
export interface ClientMetadataList {
  items: ClientMetadata[];
}

/** POST /api/clients/metadata payload. */
export interface ClientMetadataPayload {
  clientId: string;
  group: string;
  note: string;
}

/**
 * Response for metadata save and clear requests. A save with content returns `item`; clearing
 * both fields (or DELETE) returns `cleared: true` without an item.
 */
export interface ClientMetadataSaveResponse {
  ok: boolean;
  cleared?: boolean;
  item?: ClientMetadata;
}

// ── DHCP / DNS ──────────────────────────────────────────────────────────────

export interface DhcpPool {
  id: string;
  networkName: string;
  subnet: string;
  subnetId?: number;
  rangeName?: string;
  rangeStart: string;
  rangeEnd: string;
  gateway: string;
  dnsServers: string[];
  leaseTimeSeconds: number;
}

export interface StaticHostMapping {
  hostname: string;
  ip: string;
  aliases: string[];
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
  // ── Live-only probe fields ──
  /** "dns" when an active resolution probe applies, "none" for DoH/DoT/hostname/legacy. */
  probe?: 'dns' | 'none' | string;
  /** Probe failure/not-probed reason; null when healthy or not applicable. */
  detail?: string | null;
  /** Epoch ms of the cached probe result; null when never probed. */
  lastCheckedAt?: number | null;
}

/** Kea lease counts and configured pool capacity. Null counts mean "not collected", never zero. */
export interface DhcpLeaseSummary {
  source: 'kea' | 'none' | string;
  available: boolean;
  active: number | null;
  expired: number | null;
  declined: number | null;
  capacity: number | null;
  /** Only present when both active and a positive capacity are known. */
  utilizationPercent: number | null;
  collectedAt: number | null;
}

export interface DhcpData {
  mode: OperatingMode;
  pools: DhcpPool[];
  /** Live: only currently active Kea leases (state=active and not expired). */
  leases: DhcpLease[];
  reservations: DhcpReservation[];
  dnsUpstreams: DnsUpstream[];
  hostMappings?: StaticHostMapping[];
  /** Live always returns the object; demo/legacy omit it (absent or null). */
  leaseSummary?: DhcpLeaseSummary | null;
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
  /** True when the managed rule pair no longer covers both forward and input drop chains. */
  degraded?: boolean;
  warning?: string | null;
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

export interface ConntrackEntry {
  family: string;
  protocol: string;
  state?: string;
  srcIp: string;
  srcPort?: number;
  dstIp: string;
  dstPort?: number;
  replySrcIp?: string;
  replyDstIp?: string;
  bytesOrig: number;
  bytesReply: number;
  packetsOrig: number;
  packetsReply: number;
  ttlSeconds?: number;
  assured?: boolean;
}

export interface ConntrackData {
  mode: 'live' | 'demo';
  available: boolean;
  source?: string;
  count?: number | null;
  max?: number | null;
  truncated?: boolean;
  collectedAt: number;
  items: ConntrackEntry[];
  errors?: string[];
}

// ── Production ops alerts (admin-only, A1 Go backend) ───────────────────────

/** Redacted outbound alert channel. url is always scheme://host/… — never path/query tokens or secrets. */
export interface AlertChannelView {
  type: string;
  scheme: string;
  host: string;
  url: string;
  signing: boolean;
  hasQuery: boolean;
}

export type AlertChannelMethod = 'POST' | 'PUT' | 'PATCH';

/** Body format for outgoing webhooks: vantage = built-in event JSON; json/form/text = stored custom template. */
export type AlertChannelBodyMode = 'vantage' | 'json' | 'form' | 'text';

/** Configured custom header name only; every header value is redacted and never returned by the API. */
export interface AlertChannelHeaderView {
  name: string;
  /** Always true: the value is stored encrypted and omitted from API responses. */
  secret: boolean;
}

/** One admin-managed (or read-only env) webhook channel; url is redacted and the signing secret is never returned. */
export interface AlertChannelConfig {
  id: string;
  name: string;
  source: 'env' | 'configured' | string;
  type: string;
  scheme: string;
  host: string;
  url: string;
  hasQuery: boolean;
  enabled: boolean;
  secretConfigured: boolean;
  editable: boolean;
  /** HTTP method; absent on older backends (treat as POST). */
  method?: AlertChannelMethod | string;
  /** Header names only; values are never returned. Empty/absent means no custom headers. */
  headers?: AlertChannelHeaderView[];
  /** Request body format; absent on older backends (treat as vantage). */
  bodyMode?: AlertChannelBodyMode | string;
  /** True when a custom body template is stored; template contents are never returned. */
  bodyConfigured?: boolean;
  createdAt: number | null;
  updatedAt: number | null;
}

/** GET /api/alerts/channels response. encryptionAvailable is false when VANTAGE_DATA_KEY is missing. */
export interface AlertChannelList {
  channels: AlertChannelConfig[];
  encryptionAvailable: boolean;
  envConfigured: boolean;
}

/** Per-channel state of one alert delivery (or one target of a test event). */
export interface AlertDeliveryTarget {
  channelId: string;
  channelName: string;
  source: 'env' | 'configured' | string;
  status: AlertDeliveryStatus;
  attempts: number;
  lastError: string | null;
  httpStatus: number | null;
  deliveredAt: number | null;
}

export interface AlertThresholds {
  memoryPercent: number;
  diskPercent: number;
  temperatureC: number;
}

export interface AlertRetryPolicy {
  baseSeconds: number;
  maxSeconds: number;
  maxAttempts: number;
}

export type AlertSeverity = 'info' | 'warning' | 'critical' | string;
export type AlertDeliveryStatus = 'pending' | 'delivered' | 'failed' | string;

export interface AlertActiveCondition {
  key: string;
  severity: AlertSeverity;
  title: string;
  message: string;
  activeSince: number | null;
  lastNotifiedAt: number | null;
  lastEventId: string | null;
  notified: boolean;
}

export interface AlertDelivery {
  eventId: string;
  event: string;
  severity: AlertSeverity;
  title: string;
  message: string;
  status: AlertDeliveryStatus;
  attempts: number;
  lastError: string | null;
  httpStatus: number | null;
  createdAt: number;
  attemptedAt: number | null;
  deliveredAt: number | null;
  nextAttemptAt: number | null;
  /** Per-channel breakdown; empty for legacy rows recorded before per-channel targets existed. */
  targets?: AlertDeliveryTarget[];
}

/** GET /api/alerts/status and POST /api/alerts/check response. */
/** guardd transaction status observed through the read-only API socket (E1). */
export interface AlertGuardObservedState {
  state: string;
  txId: string;
  origin: string;
  active: boolean;
  operationSummary: string;
  error: string;
  reason: string;
  retries: number;
  deadline: number | null;
  createdAt: number | null;
  appliedAt: number | null;
  remainingSeconds: number;
  confirmMinutes: number;
  observedAt: number;
}

/** Where the change/rollback notifications come from and how guardd status was observed. */
export interface AlertSignalsView {
  /** True only when the most recent guardd status sample succeeded. */
  guarddStatusReadable: boolean;
  /** null/absent = not yet known or unreachable; false = disabled by config or old guardd rejected status; true = direct status works. */
  guarddSupported?: boolean | null;
  /** Error category only: disabled | unsupported_status | unreachable | timeout | oversized_response | malformed_response | remote_error | unavailable. */
  guarddLastError?: string | null;
  /** "guardd_direct" iff guarddStatusReadable; otherwise "database_fallback". Absent on older backends. */
  guarddSource?: 'guardd_direct' | 'database_fallback' | string;
  /** Epoch ms of the last sample attempt (null when disabled / never sampled). */
  lastGuardCheckAt?: number | null;
  /** Epoch ms of the last successful sample in this process. */
  lastGuardSuccessAt?: number | null;
  /** Last successful observation, persisted across restarts; null when never observed. */
  observedState?: AlertGuardObservedState | null;
  sources: string[];
  note: string;
}

export interface AlertStatusView {
  enabled: boolean;
  configured: boolean;
  channel: AlertChannelView;
  /** All channels (env + persisted). Absent on older backends. */
  channels?: AlertChannelConfig[];
  minSeverity: AlertSeverity;
  thresholds: AlertThresholds;
  cooldownSeconds: number;
  timeoutMs: number;
  intervalSeconds: number;
  retry: AlertRetryPolicy;
  instance: string;
  hostname: string;
  activeConditions: AlertActiveCondition[];
  recentDeliveries: AlertDelivery[];
  queue: { pending: number; failed: number };
  lastCheckAt: number | null;
  workerRunning: boolean;
  signals: AlertSignalsView;
}

/** Per-channel outcome included in AlertTestResult.channels. */
export interface AlertTestChannelResult {
  channelId: string;
  channelName: string;
  source: 'env' | 'configured' | string;
  status: AlertDeliveryStatus;
  attempts: number;
  lastError: string | null;
  httpStatus: number | null;
}

/** POST /api/alerts/test and POST /api/alerts/channels/{id}/test response (HTTP 200 even when delivery failed; 503 when not configured). */
export interface AlertTestResult {
  ok: boolean;
  delivered: boolean;
  eventId: string;
  event: string;
  severity: AlertSeverity;
  status: AlertDeliveryStatus;
  attempts: number;
  lastError: string | null;
  httpStatus: number | null;
  createdAt: number;
  /** Per-channel outcomes; absent on older backends. */
  channels?: AlertTestChannelResult[];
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
  /** Omitted or 'ipv4' defaults to IPv4. */
  family?: FirewallFamily;
  description: string;
  action: FirewallAction;
  protocol: FirewallProtocol;
  source?: string;
  destination?: string;
  destinationPort?: string;
  sourcePort?: string;
  sourceGroup?: FirewallAliasRef | null;
  destinationGroup?: FirewallAliasRef | null;
  sourcePortGroup?: FirewallAliasRef | null;
  destinationPortGroup?: FirewallAliasRef | null;
  log: boolean;
  // ── Lossless conditions (optional; null/omitted = none). Edit is a full replacement, so the UI sends existing values back. ──
  /** VyOS inbound-interface name (letter then [A-Za-z0-9_.-], max 64). Cannot be combined with inboundInterfaceGroup. */
  inboundInterface?: string | null;
  inboundInterfaceGroup?: string | null;
  connectionState?: string[];
  /** "<1-7 digits>/(second|minute|hour|day)". */
  limitRate?: string | null;
  /** 1..1000000; requires limitRate. */
  limitBurst?: number | null;
  icmpType?: string | null;
  icmpCode?: string | null;
  icmpTypeName?: string | null;
}

export interface FirewallAliasDraft {
  name: string;
  type: FirewallAliasType;
  description?: string;
  members: string[];
}

export interface NatRuleDraft {
  description: string;
  protocol: 'tcp' | 'udp' | 'tcp_udp';
  inboundInterface: string;
  externalPort: number;
  internalAddress: string;
  internalPort: number;
  sourceCidr?: string;
}

export interface NatPortForwardWizardDraft extends NatRuleDraft {
  autoFirewall: boolean;
  hairpinNat: boolean;
  lanInterface?: string;
  lanCidr?: string;
  wanAddress?: string;
}

export interface DhcpPoolDraft {
  networkName: string;
  subnet: string;
  rangeStart: string;
  rangeEnd: string;
  gateway: string;
  dnsServers: string[];
  leaseTimeSeconds: number;
}

export interface DnsHostMappingDraft {
  hostname: string;
  ip: string;
  aliases?: string[];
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

export interface ReservationUpdateDraft extends ReservationDraft {
  id: string;
}

export type ChangeInput =
  | { type: 'firewall.rule.add'; payload: FirewallRuleDraft }
  | { type: 'firewall.rule.edit'; payload: FirewallRuleDraft & { id: number } }
  | { type: 'firewall.rule.toggle'; payload: { chain: FirewallChain; id: number; enabled: boolean; family?: FirewallFamily } }
  | { type: 'firewall.rule.delete'; payload: { chain: FirewallChain; id: number; family?: FirewallFamily } }
  | { type: 'firewall.rule.swap'; payload: { chain: FirewallChain; family?: FirewallFamily; firstId: number; secondId: number } }
  | { type: 'firewall.chain.default.set'; payload: { chain: FirewallChain; defaultAction: 'accept' | 'drop'; family?: FirewallFamily } }
  | { type: 'firewall.alias.add'; payload: FirewallAliasDraft }
  | { type: 'firewall.alias.update'; payload: FirewallAliasDraft }
  | { type: 'firewall.alias.delete'; payload: { name: string } }
  | { type: 'nat.rule.add'; payload: NatRuleDraft }
  | { type: 'nat.port_forward.wizard'; payload: NatPortForwardWizardDraft }
  | { type: 'nat.rule.toggle'; payload: { id: number; enabled: boolean } }
  | { type: 'nat.rule.delete'; payload: { id: number } }
  | { type: 'route.add'; payload: RouteDraft }
  | { type: 'route.toggle'; payload: { destination: string; enabled: boolean } }
  | { type: 'route.delete'; payload: { destination: string } }
  | { type: 'interface.description.set'; payload: { name: string; description: string } }
  | { type: 'interface.admin.set'; payload: { name: string; enabled: boolean } }
  | {
      type: 'interface.virtual.create';
      payload: { type: 'dummy' | 'bridge'; name: string; address?: string; description?: string; members?: string[]; enabled?: boolean };
    }
  | { type: 'interface.virtual.delete'; payload: { type: 'dummy' | 'bridge'; name: string } }
  | { type: 'interface.bridge.member.set'; payload: { bridge: string; member: string; attached: boolean } }
  | { type: 'client.block'; payload: { clientId: string } }
  | { type: 'client.unblock'; payload: { clientId: string } }
  | { type: 'security.block_source'; payload: { ip: string; reason: string; eventId?: string } }
  | { type: 'security.unblock_source'; payload: { groupId: string } }
  | { type: 'dhcp.reservation.add'; payload: ReservationDraft }
  | { type: 'dhcp.reservation.import'; payload: { networkName: string; subnet: string; csv: string } }
  | { type: 'dhcp.reservation.update'; payload: ReservationUpdateDraft }
  | { type: 'dhcp.reservation.delete'; payload: { id: string } }
  | { type: 'dhcp.pool.upsert'; payload: DhcpPoolDraft }
  | { type: 'dhcp.pool.delete'; payload: { networkName: string; subnet: string } }
  | { type: 'dns.host_mapping.upsert'; payload: DnsHostMappingDraft }
  | { type: 'dns.host_mapping.delete'; payload: { hostname: string } }
  | { type: 'wireguard.peer.add'; payload: WireGuardPeerDraft }
  | { type: 'wireguard.peer.edit'; payload: WireGuardPeerDraft }
  | { type: 'wireguard.peer.delete'; payload: { interface: string; name: string } }
  | { type: 'pppoe.session.edit'; payload: WanSessionEditDraft }
  | { type: 'pppoe.session.create'; payload: WanSessionCreateDraft }
  | { type: 'pppoe.session.delete'; payload: { name: string } }
  | { type: 'pppoe.authentication.set'; payload: { name: string; usernameSecret: string; passwordSecret: string } }
  | { type: 'pppoe.mtu.set'; payload: { name: string; mtu: number; mru: number } }
  | { type: 'pppoe.distance.set'; payload: { name: string; distance: number } }
  | {
      type: 'wan.load_balancing.upsert';
      payload: {
        mode: 'weighted' | 'failover';
        inboundInterface: string;
        stickyInbound: boolean;
        disableSourceNat: boolean;
        interfaces: Array<{
          interface: string;
          weight: number;
          nexthop?: string;
          pingTarget?: string;
          failureCount?: number;
          successCount?: number;
        }>;
      };
    }
  | { type: 'wan.load_balancing.delete'; payload: Record<string, never> };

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

export interface WolResult {
  mac: string;
  broadcast: string;
  port: number;
  ok: boolean;
  simulated: boolean;
  bytesSent: number;
  startedAt: number;
  durationMs: number;
  summary: string;
  warning: string | null;
}

/**
 * Saved Wake-on-LAN device (GET /api/wol/targets). A target may be bound to a discovered client
 * (`clientId`/`clientName` snapshot): the server resolves the binding and is authoritative for
 * the bound MAC/IP. Timestamps are Unix milliseconds.
 */
export interface WolTarget {
  id: number;
  name: string;
  /** Normalized colon-separated uppercase unicast MAC. */
  mac: string;
  /** Optional IP address or hostname; informational, never used for packet delivery. */
  host: string | null;
  /** Optional directed broadcast override; null uses 255.255.255.255. */
  broadcast: string | null;
  /** Optional interface label; informational. */
  interface: string | null;
  note: string | null;
  clientId: string | null;
  clientName: string | null;
  enabled: boolean;
  lastWakeAt: number | null;
  lastWakeOk: boolean | null;
  lastWakeSimulated: boolean | null;
  lastWakeBytes: number | null;
  lastWakeSummary: string | null;
  createdAt: number;
  updatedAt: number;
}

/** GET /api/wol/targets payload; readable by every authenticated role. */
export interface WolTargetList {
  targets: WolTarget[];
}

/**
 * Create/update payload for POST /api/wol/targets and PUT /api/wol/targets/{id}.
 * When `clientId` is set the server ignores `mac` and resolves name/MAC/IP from discovered clients;
 * omitting `clientId` on update unbinds the target and `mac` becomes required.
 */
export interface WolTargetPayload {
  name?: string;
  mac?: string;
  host?: string;
  broadcast?: string;
  interface?: string;
  note?: string;
  clientId?: string;
  enabled?: boolean;
}

/** POST/PUT /api/wol/targets response. */
export interface WolTargetResponse {
  target: WolTarget;
}

/** POST /api/wol/targets/{id}/wake response: the updated target plus the packet result. */
export interface WolTargetWakeResult {
  target: WolTarget;
  result: WolResult;
}

// ── Container engine (Podman-first, Docker-compatible) / App Center / declarative plugins ──

export type ContainerState = 'running' | 'stopped' | 'restarting' | 'created' | 'exited' | 'paused' | 'dead' | 'removing' | 'unknown';
export type ContainerHealth = 'healthy' | 'unhealthy' | 'starting' | 'none' | 'unknown';
export type AppCategory = 'dns' | 'proxy' | 'monitoring' | 'storage' | 'home' | 'network' | 'security' | 'utility';

export interface AppEnvField {
  key: string;
  label: string;
  description?: string;
  type: 'text' | 'password' | 'select' | 'number' | 'boolean';
  required?: boolean;
  default?: string;
  options?: { label: string; value: string }[];
}

export interface AppPortSpec {
  name: string;
  label: string;
  containerPort: number;
  protocol: 'tcp' | 'udp';
  hostPort: number;
}

export interface AppVolumeSpec {
  name: string;
  label: string;
  containerPath: string;
  description?: string;
}

/** Vantage App Manifest v1. Declarative container apps only: never packages, scripts or host hooks. */
export interface AppManifest {
  schemaVersion: 1;
  id: string;
  name: string;
  version: string;
  description: string;
  category: AppCategory;
  icon: string;
  image: string;
  /** Optional fixed in-container arguments for curated templates that need a non-root listen port. */
  command?: string[];
  website?: string;
  tags: string[];
  ports: AppPortSpec[];
  volumes: AppVolumeSpec[];
  env: AppEnvField[];
  web?: { port: string; path?: string };
  minMemoryMB?: number;
  notes?: string[];
}

export interface AppTemplateStatus extends AppManifest {
  source: 'builtin' | 'local';
  installedCount: number;
  installedIds: string[];
  /** Whether the exact template image tag is already present in the local engine. */
  imagePresent: boolean;
  imageSizeBytes: number | null;
}

export interface InstalledAppPort {
  name: string;
  hostPort: number;
  containerPort: number;
  protocol: 'tcp' | 'udp';
  hostIp: string | null;
}

export interface InstalledAppSetting {
  key: string;
  label: string;
  value: string;
  secret: boolean;
}

export interface InstalledApp {
  id: string;
  templateId: string;
  name: string;
  version: string;
  icon: string;
  category: AppCategory;
  description: string;
  containerId: string;
  containerName: string;
  status: ContainerState;
  health: ContainerHealth;
  statusText: string;
  image: string;
  createdAt: number;
  ports: InstalledAppPort[];
  volumes: { name: string; mountPath: string }[];
  settings: InstalledAppSetting[];
  webUrl: string | null;
  cpuPercent: number | null;
  memoryBytes: number | null;
  simulated: boolean;
}

export interface AppCenterData {
  mode: OperatingMode;
  engine: DockerEngineInfo;
  catalog: AppTemplateStatus[];
  installed: InstalledApp[];
  pluginErrors: { file: string; message: string }[];
  /** Operator-configured hostname/IP for links to container web UIs. */
  publicHost: string | null;
  /** Default host address used when installing a new app port mapping. */
  defaultBindIp: string;
}

export interface DockerEngineInfo {
  available: boolean;
  simulated: boolean;
  engine: 'podman' | 'docker' | 'simulated' | 'unknown';
  endpoint: string;
  version: string | null;
  apiVersion: string | null;
  os: string | null;
  architecture: string | null;
  cpus: number | null;
  memoryBytes: number | null;
  storageDriver: string | null;
  containersRunning: number | null;
  containersStopped: number | null;
  images: number | null;
  error: string | null;
}

export interface DockerContainer {
  id: string;
  name: string;
  image: string;
  command: string;
  state: ContainerState;
  health: ContainerHealth;
  statusText: string;
  createdAt: number;
  startedAt: number | null;
  /** Writable layer size from the engine when available (not the image size). */
  writableBytes: number | null;
  ports: InstalledAppPort[];
  labels: Record<string, string>;
  appId: string | null;
  cpuPercent: number | null;
  memoryBytes: number | null;
  memoryLimitBytes: number | null;
  restartCount: number | null;
}

export interface DockerImage {
  id: string;
  repoTags: string[];
  sizeBytes: number;
  createdAt: number;
  containers: number;
  dangling: boolean;
}

export interface DockerNetwork {
  id: string;
  name: string;
  driver: string;
  scope: string;
  subnet: string | null;
  gateway: string | null;
  internal: boolean;
  containers: string[];
  createdAt: number;
  builtin: boolean;
}

export interface DockerVolume {
  name: string;
  driver: string;
  mountpoint: string | null;
  createdAt: number;
  labels: Record<string, string>;
  inUse: boolean;
  sizeBytes: number | null;
}

export interface DockerUsage {
  imagesBytes: number;
  volumesBytes: number;
  containersWritableBytes: number;
  totalBytes: number;
  reclaimableImagesBytes: number;
  reclaimableVolumesBytes: number;
  /** False when the engine did not report volume usage; unknown sizes are never presented as zero usage. */
  volumesSizeKnown: boolean;
  containersWritableKnown: boolean;
}

export interface DockerData {
  mode: OperatingMode;
  engine: DockerEngineInfo;
  containers: DockerContainer[];
  images: DockerImage[];
  networks: DockerNetwork[];
  volumes: DockerVolume[];
  usage: DockerUsage;
}

export type ImagePullStatus = 'queued' | 'pulling' | 'done' | 'error';

export interface ImagePullProgress {
  status: string;
  current: number | null;
  total: number | null;
  percent: number | null;
}

export interface ImagePullJob {
  id: string;
  reference: string;
  status: ImagePullStatus;
  progress: ImagePullProgress;
  error: string | null;
  startedAt: number;
  finishedAt: number | null;
  simulated: boolean;
  imageId: string | null;
  sizeBytes: number | null;
}

export interface ComposeValidationResult {
  valid: boolean;
  name: string | null;
  services: { name: string; image: string; ports: number; dependsOn: string[]; hasHealthcheck: boolean }[];
  networks: string[];
  volumes: string[];
  warnings: string[];
  /** Sorted unique vault names referenced as `${SECRET:name}` in service environment values. */
  secretRefs: string[];
  error: string | null;
}

export type ComposeStackStatus = 'running' | 'degraded' | 'stopped' | 'failed' | 'deploying' | 'unknown';

export interface ComposeServiceStatus {
  name: string;
  containerName: string;
  containerId: string | null;
  image: string;
  state: ContainerState | 'missing';
  statusText: string;
  health: ContainerHealth;
  ports: InstalledAppPort[];
  dependsOn: string[];
  cpuPercent: number | null;
  memoryBytes: number | null;
}

export interface ComposeStack {
  name: string;
  description: string;
  status: ComposeStackStatus;
  services: ComposeServiceStatus[];
  runningCount: number;
  totalCount: number;
  networks: string[];
  volumes: string[];
  createdAt: number;
  updatedAt: number;
  /** Null when the caller lacks compose.yaml.read; raw YAML may contain environment secrets. */
  composeYaml: string | null;
  simulated: boolean;
  lastError: string | null;
}

export interface ComposeStackData {
  mode: OperatingMode;
  engine: DockerEngineInfo;
  stacks: ComposeStack[];
}

export interface ContainerLogs {
  containerId: string;
  name: string;
  lines: string[];
  tail: number;
  truncated: boolean;
  simulated: boolean;
}

// ── WireGuard VPN peers ────────────────────────────────────────────────────

export interface WireGuardPeer {
  name: string;
  description: string;
  publicKey: string;
  presharedKeyConfigured: boolean;
  endpoint: string | null;
  allowedIps: string[];
  persistentKeepalive: number | null;
  enabled: boolean;
  latestHandshakeAt: number | null;
  rxBytes: number | null;
  txBytes: number | null;
}

export interface WireGuardInterface {
  name: string;
  description: string;
  addresses: string[];
  listenPort: number | null;
  mtu: number | null;
  privateKeyConfigured: boolean;
  publicKey: string | null;
  enabled: boolean;
  peers: WireGuardPeer[];
}

export interface WireGuardData {
  mode: OperatingMode;
  interfaces: WireGuardInterface[];
  notices: string[];
}

export interface WireGuardPeerDraft {
  interface: string;
  name: string;
  description?: string;
  publicKey: string;
  allowedIps: string[];
  endpoint?: string | null;
  persistentKeepalive?: number | null;
}

// ── Tailscale read-only integration ─────────────────────────────────────────

export type TailscaleBackendState = 'Running' | 'Starting' | 'Stopped' | 'NeedsLogin' | 'NeedsMachineAuth' | 'NoState' | 'Unavailable' | 'Unknown';

export interface TailscaleNode {
  id: string;
  hostName: string;
  dnsName: string;
  ips: string[];
  os: string;
  online: boolean;
  exitNode: boolean;
  exitNodeOption: boolean;
  lastSeenAt: number | null;
  lastHandshakeAt: number | null;
  rxBytes: number | null;
  txBytes: number | null;
  relay: string | null;
  currentAddress: string | null;
  tags: string[];
  keyExpiryAt: number | null;
}

export interface TailscaleStatus {
  mode: OperatingMode;
  source: 'demo-simulator' | 'console-host';
  simulated: boolean;
  available: boolean;
  version: string | null;
  backendState: TailscaleBackendState;
  tailnetName: string | null;
  magicDnsSuffix: string | null;
  account: string | null;
  self: TailscaleNode | null;
  peers: TailscaleNode[];
  health: string[];
  error: string | null;
  fetchedAt: number;
  notes: string[];
}

export interface RegistryImage {
  repository: string;
  name: string;
  description: string;
  official: boolean;
  automated: boolean;
  stars: number;
  pulls: number;
}

export interface RegistrySearchResult {
  query: string;
  page: number;
  pageSize: number;
  total: number;
  hasMore: boolean;
  items: RegistryImage[];
}

export interface RegistryTag {
  name: string;
  sizeBytes: number;
  lastUpdated?: string;
  digest?: string;
  architectures: string[];
}

export interface RegistryRepository extends RegistryImage {
  lastUpdated?: string;
  tags: RegistryTag[];
}

export interface RegistryInstallPort {
  hostPort: number;
  containerPort: number;
  protocol: 'tcp' | 'udp';
}

export interface RegistryInstallInput {
  repository: string;
  tag: string;
  instanceName: string;
  bindIp: string;
  ports: RegistryInstallPort[];
  env: { key: string; value: string }[];
  volumes: { name: string; containerPath: string }[];
}

/** Read-only WAN / PPPoE posture (GET /api/wan). Authentication values are never part of this contract. */
export type WanHealth = 'connected' | 'disconnected' | 'dialing_or_down' | 'disabled' | 'unknown';

export interface WanRuntime {
  available: boolean;
  up: boolean | null;
  operState: string | null;
  carrier: boolean | null;
  lowerUp: boolean | null;
  addresses: string[];
  rxBytes: number | null;
  txBytes: number | null;
  rxErrors: number | null;
  txErrors: number | null;
  rxDrops: number | null;
  txDrops: number | null;
  rxBps: number | null;
  txBps: number | null;
}

export interface WanSession {
  name: string;
  kind: 'pppoe' | string;
  description: string;
  enabled: boolean;
  sourceInterface: string;
  hasUsername: boolean;
  hasPasswordConfigured: boolean;
  authRedacted: boolean;
  defaultRoute: string | null;
  defaultRouteDistance?: number | null;
  mtu: number | null;
  /** Explicit PPPoE MRU when configured (read-only; preflight forbids MTU below it). */
  mru?: number | null;
  dialOnDemandSeconds: number | null;
  holdoffSeconds?: number | null;
  ipv6Enabled: boolean | null;
  configuredIPv4: string[];
  configuredIPv6: string[];
  runtime: WanRuntime;
  defaultEgress: boolean;
  health: WanHealth | string;
  reasons: string[];
}

export interface WanSummary {
  total: number;
  enabled: number;
  connected: number;
  disconnected: number;
  multiWan: boolean;
  defaultEgressInterfaces: string[];
  defaultEgressV6: string[];
  runtimeAvailable: boolean;
}

export interface WanCapabilities {
  /** True when at least one guarded write slice is available (currently existing-session metadata/lifecycle only). */
  write: boolean;
  sessionSettings: boolean;
  sessionCreate: boolean;
  sessionDelete: boolean;
  credentials: boolean;
  loadBalancing: boolean;
  reason: string;
}

/** Guarded nested write of an existing PPPoE session; never includes credentials or routing fields. */
export interface WanSessionEditDraft {
  name: string;
  description: string;
  enabled: boolean;
  /** null clears the configured MTU and restores the VyOS default. */
  mtu: number | null;
}

export interface WanData {
  mode: OperatingMode | string;
  generatedAt: number;
  summary: WanSummary;
  sessions: WanSession[];
  capabilities: WanCapabilities;
  loadBalancing?: WanLoadBalancing;
  versionProfile?: WanVersionProfile;
  notices: string[];
}

/** Advisory version/syntax evidence for the read-only WAN view; never proof of writable support. */
export interface WanVersionProfile {
  observedVersion: string;
  versionSource: 'vyos_info' | 'config_only' | 'unavailable' | string;
  era: 'calendar_2026_11_plus' | 'rolling_1x' | 'legacy_1x' | 'unknown' | string;
  expectedDialect: 'rolling' | 'legacy' | 'unknown' | string;
  configDialect: 'rolling' | 'legacy' | 'mixed' | 'not_configured' | 'unknown' | string;
  dialectConflict: boolean;
  loadBalancingObserved: boolean;
  warnings: string[];
  notice: string;
}

export interface WanHealthTest {
  id: number;
  type: string;
  target?: string;
  respTimeSeconds?: number | null;
  ttlLimit?: number | null;
  customScript: boolean;
}

export interface WanInterfaceHealth {
  interface: string;
  nexthop: string;
  failureCount: number | null;
  successCount: number | null;
  tests: WanHealthTest[];
}

export interface WanBalanceMatcher {
  addresses: string[];
  ports: string[];
  groups: string[];
}

export interface WanBalanceRule {
  id: number;
  description: string;
  inboundInterface: string;
  interfaces: { interface: string; weight: number | null }[];
  protocol?: string;
  failover: boolean;
  exclude: boolean;
  perPacketBalancing: boolean;
  source: WanBalanceMatcher;
  destination: WanBalanceMatcher;
  limit?: { rate?: string; burst?: string; period?: string; threshold?: string } | null;
  unsupported: string[];
}

export interface WanLoadBalancing {
  readOnly: boolean;
  configured: boolean;
  disableSourceNat: boolean;
  stickyConnectionsInbound: boolean;
  flushConnections: boolean;
  interfaceHealth: WanInterfaceHealth[];
  rules: WanBalanceRule[];
  unsupported: string[];
  notice: string;
}

/** Admin-only creation of a disabled PPPoE session using two Vault secret references. */
export interface WanSessionCreateDraft {
  name: string;
  description: string;
  sourceInterface: string;
  usernameSecret: string;
  passwordSecret: string;
  mtu?: number;
  mru?: number;
}

/** Admin-only backup management (GET /api/backups/status, POST /run, POST /verify, GET /download/{name}). */
export interface BackupEntry {
  name: string;
  size: number;
  /** RFC 3339 timestamp from guardd. */
  createdAt: string;
  snapshot: string;
  hostname: string;
  formatVersion: number;
  /** Consolidated archive (.tar.gz, current default) or legacy .vngbak envelope. */
  container?: 'tar.gz' | 'vngbak' | string;
  /** Optional WebDAV upload outcome recorded in the manifest. */
  uploadStatus?: 'ok' | 'failed' | string;
  uploadCode?: string;
  uploadedAt?: string | null;
}

export interface BackupLastOperation {
  kind: 'run' | 'verify' | string;
  startedAt: string;
  finishedAt: string;
  ok: boolean;
  code?: 'OK' | 'FAILED' | 'BUSY' | 'TIMEOUT' | 'CANCELED' | 'UPLOAD_FAILED' | string;
  name?: string;
  size?: number;
  kept?: number;
  pruned?: number;
  skipped?: number;
  verified?: number;
  failed?: number;
  uploadStatus?: 'ok' | 'failed' | string;
  uploadCode?: string;
}

export interface BackupLimits {
  maxDownloadBytes: number;
  downloadChunkBytes: number;
  jobTimeoutSeconds?: number;
}

export interface BackupWebDAVStatus {
  configured: boolean;
  /** Redacted scheme://host destination; never includes path or credentials. */
  target?: string;
  code: string;
  notice?: string;
}

/** Admin WebDAV destination stored by the Go API (GET/PUT/DELETE /api/backups/webdav). */
export interface BackupWebDAVConfigView {
  configured: boolean;
  enabled: boolean;
  /** Redacted scheme://host[:port] only; the URL path and credentials are never returned. */
  target?: string;
  usernameConfigured: boolean;
  passwordConfigured: boolean;
  /** Optional pinned leaf-certificate SHA-256 fingerprint (64 lowercase hex); not secret. */
  tlsPin?: string;
  tlsPinConfigured: boolean;
  /** False when stored config cannot be read or no data key is configured. */
  available: boolean;
  /** False when VANTAGE_DATA_KEY is absent and credentials cannot be encrypted. */
  encryptionAvailable: boolean;
}

/** Full PUT body; blank URL/username/password/tlsPin keep existing values and clear flags remove fields. */
export interface BackupWebDAVConfigInput {
  enabled: boolean;
  url: string;
  username: string;
  password: string;
  tlsPin?: string;
  clearUsername?: boolean;
  clearPassword?: boolean;
  clearPin?: boolean;
}

/** Presented leaf certificate returned by POST /api/backups/webdav/probe-cert (no HTTP request/credentials). */
export interface BackupWebDAVCertificate {
  subject: string;
  issuer: string;
  notBefore: string;
  notAfter: string;
  /** SHA-256 of the leaf certificate DER as 64 lowercase hex characters. */
  sha256: string;
  sans: string[];
}

export interface BackupUploadView {
  name: string;
  status: 'ok' | 'failed' | string;
  code?: string;
  at: string;
  target?: string;
}

export interface BackupStatus {
  reachable: boolean;
  supported: boolean;
  available: boolean;
  configured: boolean;
  code: string;
  notice?: string;
  retention: number;
  entries: BackupEntry[];
  totalEntries: number;
  updatedAt?: string | null;
  lastOperation?: BackupLastOperation | null;
  busy: boolean;
  restorePolicy: 'cli-only' | string;
  limits: BackupLimits;
  webdav?: BackupWebDAVStatus;
  lastUpload?: BackupUploadView | null;
}

export interface BackupRunResult {
  name: string;
  size: number;
  createdAt: string;
  snapshot: string;
  kept: number;
  pruned: number;
  skipped: number;
  retention: number;
  container?: 'tar.gz' | 'vngbak' | string;
  uploadStatus?: 'ok' | 'failed' | string;
  uploadCode?: string;
  uploadTarget?: string;
  uploadedAt?: string | null;
}

export interface BackupVerifyEntry {
  name: string;
  ok: boolean;
  size: number;
  reason?: string;
}

export interface BackupVerifyResult {
  ok: boolean;
  total: number;
  passed: number;
  failed: number;
  results: BackupVerifyEntry[];
}

export interface ApiErrorShape {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

/** Global console appearance persisted by the Go API (GET/PUT /api/appearance). */
export type AppearanceRadiusStyle = 'sharp' | 'default' | 'soft';
export type AppearanceDensity = 'compact' | 'comfortable';
export type AppearanceSurfaceStyle = 'flat' | 'crisp' | 'elevated';
export type AppearanceThemeStyle = 'vantage' | 'nordic' | 'obsidian' | 'terminal' | 'porcelain';

export interface AppearanceConfig {
  /** Custom primary color as `#rrggbb`; `null` keeps the built-in palette. */
  primaryColor: string | null;
  /** Login wallpaper: an http(s) URL or `/api/appearance/assets/<id>`; `null` means none. */
  loginWallpaper: string | null;
  /** Application background: an http(s) URL or `/api/appearance/assets/<id>`; `null` means none. */
  pageBackground: string | null;
  /** Background dimming strength, 0–85 percent. */
  overlay: number;
  /** Background blur radius in pixels, 0–40. */
  blurPx: number;
  /** Whether the background follows the mouse with a subtle parallax offset. */
  mouseFollow: boolean;
  /** Surface/card/sidebar opacity percentage, 40–100 (100 = solid). */
  panelOpacity: number;
  /** Frosted glass backdrop blur radius on translucent panels, 0–32 px. */
  panelBlurPx: number;
  /** Global corner radius preset. */
  radiusStyle: AppearanceRadiusStyle;
  /** Table/card/navigation layout density. */
  density: AppearanceDensity;
  /** Surface border and elevation style. */
  surfaceStyle: AppearanceSurfaceStyle;
  /** Built-in theme style preset. */
  themeStyle: AppearanceThemeStyle;
  /** Server update time in epoch milliseconds; `null` until first saved. */
  updatedAt: number | null;
}

/** Writable appearance fields accepted by PUT /api/appearance. */
export type AppearanceUpdate = Omit<AppearanceConfig, 'updatedAt'>;

/** Response of POST /api/appearance/assets (admin-only upload stored in SQLite). */
export interface AppearanceAsset {
  id: string;
  url: string;
  mime: 'image/png' | 'image/jpeg' | 'image/webp';
  size: number;
}

/** Lifecycle state of an admin-managed API key; only `active` keys authenticate requests. */
export type ApiKeyStatus = 'active' | 'revoked' | 'expired';

/** Redacted API key metadata returned by GET /api/auth/api-keys. Never contains the token or its hash. */
export interface ApiKeyMetadata {
  id: number;
  name: string;
  /** Non-secret display prefix (`vnt_` + first 8 random characters). */
  prefix: string;
  role: Role;
  /** Snapshot of explicit grants captured at creation; admins hold every permission implicitly. */
  permissions: Permission[];
  createdBy: number | null;
  createdAt: number;
  lastUsedAt: number | null;
  expiresAt: number | null;
  revokedAt: number | null;
  status: ApiKeyStatus;
}

/** Response of GET /api/auth/api-keys (admin browser session only). */
export interface ApiKeyListResult {
  apiKeys: ApiKeyMetadata[];
  maxActive: number;
}

/**
 * Response of POST /api/auth/api-keys. `token` is the plaintext API key and is returned
 * exactly once; it is never persisted or retrievable again.
 */
export interface ApiKeyCreateResult {
  apiKey: ApiKeyMetadata;
  token: string;
}

/** Container pull source: Docker Hub direct, the tested domestic mirror, or a custom mirror host. */
export type RegistryMode = 'official' | 'mirror' | 'custom';

/** Registry selection returned by GET/PUT /api/settings/system; never affects VyOS config. */
export interface SystemRegistrySettings {
  mode: RegistryMode;
  /** Server-provided domestic mirror preset (currently docker.m.daocloud.io). */
  presetMirror: string;
  /** Validated host[:port] used when mode is `custom`; empty for other modes. */
  custom: string;
}

/** Redacted proxy configuration; the password is never returned, only whether one is stored. */
export interface SystemProxySettings {
  httpProxy: string;
  httpsProxy: string;
  noProxy: string;
  username: string;
  passwordConfigured: boolean;
}

/** Response of GET/PUT /api/settings/system and POST /api/settings/system/proxy/ack. */
export interface SystemSettings {
  registry: SystemRegistrySettings;
  proxy: SystemProxySettings;
  /** True after generated Podman files changed until an admin acknowledges restarting vantage-podman. */
  restartRequired: boolean;
  /** False when the server has no valid VANTAGE_DATA_KEY, so proxy credentials cannot be saved. */
  credentialsAvailable: boolean;
  updatedAt: number | null;
}

/** Full-replacement body accepted by PUT /api/settings/system (admin). */
export interface SystemSettingsUpdate {
  registry: {
    mode: RegistryMode;
    custom: string;
  };
  proxy: {
    httpProxy: string;
    httpsProxy: string;
    noProxy: string;
    username: string;
    /** Empty keeps the stored password for the same username; never echoed back by the API. */
    password: string;
    /** Clears stored username/password; conflicts with non-empty username/password. */
    clearCredentials: boolean;
  };
}

// ── Container insights ──────────────────────────────────────────────────────

export interface ContainerInsightCounts {
  total: number;
  running: number;
  /** Dead/restarting/removing/unknown containers or containers with unhealthy health; can overlap running. */
  error: number;
  /** Exited, stopped, or paused containers, excluding error states. */
  stopped: number;
  /** Created containers that have not been started. */
  unused: number;
}

export interface ImageInsightCounts {
  total: number;
  /** Images whose ID is referenced by at least one container. */
  used: number;
  unused: number;
}

export interface ComposeInsightCounts {
  /** False when the stacks service is unreachable or its engine snapshot is unavailable. */
  available: boolean;
  running: number;
  abnormal: number;
}

export interface ContainerInsightsReport {
  containers: ContainerInsightCounts;
  images: ImageInsightCounts;
  compose: ComposeInsightCounts;
}

export interface ContainerInsightPoint {
  timestamp: number;
  /** Sum of running-container CPU percentages (can exceed 100 on multi-core hosts). */
  cpuPercent: number;
  memoryBytes: number;
  /** Cumulative across running containers; null when network counters were unavailable. */
  networkRxBytes: number | null;
  networkTxBytes: number | null;
}

export interface ContainerInsightsData {
  engine: DockerEngineInfo;
  /** True for demo simulation, including demo-only synthetic network counters. */
  simulated: boolean;
  generatedAt: number;
  sampleIntervalMs: number;
  retentionMs: number;
  report: ContainerInsightsReport;
  series: ContainerInsightPoint[];
}

// ── Client online history ──────────────────────────────────────────────────

export type ClientHistoryRange = '24h' | '7d' | '30d';

export interface ClientHistorySummary {
  clients: number;
  online: number;
}

export interface ClientHistoryBucket {
  start: number;
  end: number;
  /** Distinct clients at the bucket midpoint, or at the latest real sample for a still-current bucket. */
  online: number;
}

/** One tracked client row in GET /api/clients/history. Timestamps are epoch milliseconds. */
export interface ClientHistoryClient {
  clientId: string;
  name: string;
  ip: string;
  mac: string;
  /** True only when the latest sample was available and the client has an open interval. */
  online: boolean;
  onlineSeconds: number;
  observedSeconds: number;
  /** onlineSeconds / observedSeconds * 100, clamped to 0–100; null when observedSeconds is 0. */
  onlinePercent: number | null;
  sessions: number;
  firstSeen: number;
  lastSeen: number;
}

export interface ClientHistoryReport {
  range: ClientHistoryRange;
  from: number;
  to: number;
  generatedAt: number;
  sampleIntervalSeconds: number;
  /** Availability of the most recent sample attempt. */
  observationAvailable: boolean;
  /** Timestamp of the most recent successful sample, or null when none exists. */
  lastSampledAt: number | null;
  /** Timestamp of the earliest retained successful sample, or null when none exists. */
  observedSince: number | null;
  sampleCount: number;
  summary: ClientHistorySummary;
  buckets: ClientHistoryBucket[];
  clients: ClientHistoryClient[];
}

export interface ClientHistoryDetailInterval {
  start: number;
  /** Effective end: ended_at for closed intervals, last_seen for open ones. */
  end: number;
  lastSeen: number;
  ongoing: boolean;
}

export interface ClientHistoryDetailBucket {
  start: number;
  end: number;
  online: boolean;
}

export interface ClientHistoryDetail {
  clientId: string;
  range: ClientHistoryRange;
  from: number;
  to: number;
  generatedAt: number;
  sampleIntervalSeconds: number;
  intervals: ClientHistoryDetailInterval[];
  buckets: ClientHistoryDetailBucket[];
}
