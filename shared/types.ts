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

export interface AuthInfo {
  user: SessionUser | null;
  mode: OperatingMode;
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
  | { type: 'dhcp.reservation.delete'; payload: { id: string } }
  | { type: 'wireguard.peer.add'; payload: WireGuardPeerDraft }
  | { type: 'wireguard.peer.edit'; payload: WireGuardPeerDraft }
  | { type: 'wireguard.peer.delete'; payload: { interface: string; name: string } };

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

export interface ApiErrorShape {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}
