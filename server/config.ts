import { isIP } from 'node:net';
import path from 'node:path';
import type { DemoAccount, MfaPolicy, OperatingMode, Role } from '../shared/types';
import { isMfaPolicy } from './mfa-policy';

export const BUILTIN_DEMO_PASSWORDS: Record<string, string> = { admin: 'admin', operator: 'ops-demo', viewer: 'view-demo' };

export interface AppConfig {
  mode: OperatingMode;
  product: string;
  version: string;
  nodeEnv: string;
  host: string;
  port: number;
  dataDir: string;
  dbPath: string;
  cookieSecure: boolean;
  trustProxy: boolean;
  /** Require the `X-Vantage-Client: web` header on browser-initiated unsafe API requests. */
  csrfRequireHeader: boolean;
  sessionTtlHours: number;
  confirmSeconds: number;
  /** Optional 32-byte hex/base64 key (or strong passphrase) for encrypting Compose YAML at rest. */
  vantageDataKey: string | null;
  /** Which accounts must enroll TOTP or a passkey before protected APIs are available. */
  mfaPolicy: MfaPolicy;
  /** WebAuthn relying-party settings. Origins are exact scheme://host[:port] values (no path). */
  webauthn: {
    enabled: boolean;
    rpName: string;
    rpId: string;
    origins: string[];
    timeoutMs: number;
  };
  demoAccounts: DemoAccount[];
  simulate: boolean;
  seedFlows: boolean;
  adminUser: string;
  adminPassword: string | null;
  ingestMaxRecordsPerSecond: number;
  exportRateLimitPerMinute: number;
  auditRetentionDays: number;
  auditMaxRows: number;
  vyos: {
    apiUrl: string | null;
    apiKey: string | null;
    tlsInsecure: boolean;
    allowHttp: boolean;
    version: string;
    site: string;
    timeoutMs: number;
  };
  netflow: { host: string; port: number | null; allowedSources: string[] };
  ingestToken: string | null;
  tailscale: {
    /** CLI executable used only for read-only `status --json` in live mode. Must run on the same host as tailscaled. */
    bin: string;
    timeoutMs: number;
  };
  containers: {
    /** Podman socket (or explicit Docker-compatible endpoint) for live mode. Demo always uses a simulated engine. */
    host: string | null;
    allowInsecureTcp: boolean;
    timeoutMs: number;
    /** Directory containing declarative *.vapp.json manifests. */
    pluginDir: string;
    /** Optional public hostname/IPv4 of this console used when building links to container web UIs. */
    publicHost: string | null;
    /** Default host IPv4 address for newly published container ports; never all interfaces unless explicitly configured. */
    defaultBindIp: string;
  };
}

const PLACEHOLDER_SECRETS = new Set([
  'generate-a-long-random-token',
  'replace-with-a-long-random-api-key',
  'use-a-long-random-password-here',
]);

function looksLikePlaceholderSecret(value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (PLACEHOLDER_SECRETS.has(normalized)) return true;
  if (normalized.startsWith('replace-with-') || normalized.startsWith('generate-a-long-') || normalized.startsWith('use-a-long-')) return true;
  if (normalized === 'changeme' || normalized.startsWith('change-me') || normalized.startsWith('change-this-')) return true;
  if (/^<[^<>]+>$/.test(normalized)) return true;
  return /^(?:your|my)[-_].*[-_](?:here|password|passwd|secret|token|api[-_]?key)$/.test(normalized);
}

function rejectPlaceholderSecret(envName: string, value: string | null | undefined): void {
  if (value && looksLikePlaceholderSecret(value)) {
    throw new Error(`${envName} 仍是公开的示例占位值，请替换为高强度随机密钥后再启动。`);
  }
}

function clampInt(value: string | undefined, fallback: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, int(value, fallback)));
}

function parsePublicHost(raw: string | undefined): string | null {
  if (raw === undefined || raw === '') return null;
  if (raw.length > 253 || raw !== raw.trim() || /[\s\x00-\x1f\x7f]/.test(raw)) {
    throw new Error('CONTAINER_PUBLIC_HOST 必须是纯主机名或 IPv4 地址，不能包含协议、路径、端口、空白或控制字符。');
  }
  if (raw !== raw.toLowerCase()) throw new Error('CONTAINER_PUBLIC_HOST 必须使用小写主机名或 IPv4 地址。');
  if (raw.includes('://') || raw.includes('/') || raw.includes(':')) {
    throw new Error('CONTAINER_PUBLIC_HOST 不能包含协议、路径或端口，请只填写主机名或 IPv4 地址。');
  }
  if (isIP(raw) === 4) return raw;
  if (/^[0-9.]+$/.test(raw)) throw new Error('CONTAINER_PUBLIC_HOST 不是有效的 IPv4 地址。');
  if (!/^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/.test(raw)) {
    throw new Error('CONTAINER_PUBLIC_HOST 不是有效的 DNS 主机名。');
  }
  return raw;
}

function parseDefaultBindIp(raw: string | undefined): string {
  const value = (raw ?? '').trim() || '127.0.0.1';
  if (isIP(value) !== 4) throw new Error('CONTAINER_DEFAULT_BIND_IP 必须是有效的 IPv4 地址（推荐 127.0.0.1）。');
  // Match AppCenterService bind validation: 0.0.0.0 is the explicit all-interfaces opt-in, but
  // multicast (224/4), reserved/broadcast (240/4) and other 0/8 addresses are never valid binds.
  const octets = value.split('.').map(Number);
  const first = octets[0]!;
  if (first === 0 && !octets.every((octet) => octet === 0)) {
    throw new Error('CONTAINER_DEFAULT_BIND_IP 不能使用 0.0.0.0/8 中的非全零地址；请使用 127.0.0.1、指定内网 IPv4 或显式 0.0.0.0。');
  }
  if (first >= 224) {
    throw new Error('CONTAINER_DEFAULT_BIND_IP 不能是组播、广播或保留段地址；请使用 127.0.0.1、指定内网 IPv4 或显式 0.0.0.0。');
  }
  return value;
}

function bool(value: string | undefined, fallback = false): boolean {
  if (value === undefined || value === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(value.toLowerCase());
}

function int(value: string | undefined, fallback: number): number {
  if (value === undefined || value === '') return fallback;
  const parsed = Number.parseInt(value, 10);
  return Number.isFinite(parsed) ? parsed : fallback;
}

const DEFAULT_WEBAUTHN_ORIGINS = ['http://localhost:8787', 'http://localhost:8799'];
const RP_ID_PATTERN = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$/;

function parseWebAuthnConfig(env: Record<string, string | undefined>): AppConfig['webauthn'] {
  const enabled = bool(env.WEBAUTHN_ENABLED, true);
  const rpName = (env.WEBAUTHN_RP_NAME ?? '').trim() || 'Vantage';
  const rawRpId = (env.WEBAUTHN_RP_ID ?? '').trim() || 'localhost';
  const rpId = rawRpId.toLowerCase();
  const origins = (env.WEBAUTHN_ORIGINS === undefined ? DEFAULT_WEBAUTHN_ORIGINS.join(',') : env.WEBAUTHN_ORIGINS)
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  const timeoutMs = clampInt(env.WEBAUTHN_TIMEOUT_MS, 60_000, 10_000, 300_000);
  if (!enabled) return { enabled, rpName, rpId, origins, timeoutMs };
  if (rpName.length > 100 || /[\u0000-\u001f\u007f]/.test(rpName)) {
    throw new Error('WEBAUTHN_RP_NAME 必须是 1–100 个字符且不能包含控制字符。');
  }
  if (
    rawRpId.length > 253 ||
    /[\s\u0000-\u001f\u007f]/.test(rawRpId) ||
    rawRpId.includes('://') ||
    /[/:?#@\\]/.test(rawRpId) ||
    !RP_ID_PATTERN.test(rpId)
  ) {
    throw new Error('WEBAUTHN_RP_ID 必须是有效的主机名（例如 localhost 或 console.example.com），不能包含协议、端口、路径或空白。');
  }
  if (origins.length === 0) throw new Error('WEBAUTHN_ORIGINS 至少需要配置一个 http(s) 来源，例如 http://localhost:8787。');
  for (const origin of origins) {
    let url: URL;
    try {
      url = new URL(origin);
    } catch {
      throw new Error(`WEBAUTHN_ORIGINS 包含无效的来源：${origin}`);
    }
    if (!['http:', 'https:'].includes(url.protocol)) {
      throw new Error('WEBAUTHN_ORIGINS 仅支持 http:// 或 https:// 来源。');
    }
    if (url.username || url.password || url.pathname !== '/' || url.search || url.hash || origin !== url.origin) {
      throw new Error('WEBAUTHN_ORIGINS 每项必须是纯来源（scheme://host[:port]），不能包含路径、查询参数、片段、凭据或末尾斜杠。');
    }
  }
  return { enabled, rpName, rpId, origins, timeoutMs };
}

function isLoopbackHost(host: string): boolean {
  const value = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return value === 'localhost' || value === '::1' || value === '0:0:0:0:0:0:0:1' || /^127(?:\.\d{1,3}){3}$/.test(value);
}

export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const rawMode = (env.VYOS_MODE ?? '').trim().toLowerCase();
  if (rawMode && !['demo', 'live', 'vyos', 'production'].includes(rawMode)) {
    throw new Error('VYOS_MODE 仅支持 demo 或 live，拒绝静默回退到演示模式。');
  }
  const mode: OperatingMode = ['live', 'vyos', 'production'].includes(rawMode) ? 'live' : 'demo';
  const dataDir = path.resolve(env.DATA_DIR || path.join(process.cwd(), 'data'));
  const dbPath = env.DB_PATH || path.join(dataDir, 'vantage.sqlite');
  const nodeEnv = env.NODE_ENV || 'development';
  const host = env.HOST || '127.0.0.1';

  const demoAccounts: DemoAccount[] = [
    {
      username: 'admin',
      // Demo-only convenience login. Live mode requires DASHBOARD_ADMIN_PASSWORD (12+ chars).
      password: env.DEMO_ADMIN_PASSWORD || BUILTIN_DEMO_PASSWORDS.admin,
      role: 'admin',
      displayName: '陈默',
    },
    {
      username: 'operator',
      password: env.DEMO_OPERATOR_PASSWORD || BUILTIN_DEMO_PASSWORDS.operator,
      role: 'operator',
      displayName: '周奕',
    },
    {
      username: 'viewer',
      password: env.DEMO_VIEWER_PASSWORD || BUILTIN_DEMO_PASSWORDS.viewer,
      role: 'viewer',
      displayName: '林夏',
    },
  ];
  if (mode === 'demo' && !isLoopbackHost(host) && !bool(env.DEMO_ALLOW_REMOTE)) {
    throw new Error('演示模式只允许绑定回环地址；如确需在可信实验网络远程演示，请显式设置 DEMO_ALLOW_REMOTE=true，并使用非默认的演示密码。');
  }
  if (mode === 'demo' && !isLoopbackHost(host)) {
    const stillDefault = demoAccounts.some((account) => account.password === BUILTIN_DEMO_PASSWORDS[account.username]);
    if (stillDefault) throw new Error('远程演示模式禁止使用内置默认密码，请先覆盖全部 DEMO_*_PASSWORD。');
  }

  const adminPassword = env.DASHBOARD_ADMIN_PASSWORD || null;
  rejectPlaceholderSecret('DASHBOARD_ADMIN_PASSWORD', adminPassword);
  rejectPlaceholderSecret('VYOS_API_KEY', env.VYOS_API_KEY);
  const ingestToken = env.INGEST_TOKEN || null;
  if (ingestToken !== null) {
    rejectPlaceholderSecret('INGEST_TOKEN', ingestToken);
    if (ingestToken.length < 24) throw new Error('INGEST_TOKEN 至少需要 24 个字符的高强度随机令牌。');
  }
  if (mode === 'live') {
    if (!env.VYOS_API_URL || !env.VYOS_API_KEY) {
      throw new Error('实时模式需要设置 VYOS_API_URL 与 VYOS_API_KEY。');
    }
    if (!adminPassword || adminPassword.length < 12) {
      throw new Error('实时模式需要设置至少 12 位的 DASHBOARD_ADMIN_PASSWORD。');
    }
    let url: URL;
    try {
      url = new URL(env.VYOS_API_URL);
    } catch {
      throw new Error('VYOS_API_URL 不是有效的 URL。');
    }
    if (!['https:', 'http:'].includes(url.protocol)) {
      throw new Error('VYOS_API_URL 只支持 https://（或实验环境显式允许的 http://）。');
    }
    if (url.protocol === 'http:' && !bool(env.VYOS_API_ALLOW_HTTP)) {
      throw new Error('拒绝通过明文 HTTP 连接 VyOS。请使用 HTTPS，或在隔离实验环境设置 VYOS_API_ALLOW_HTTP=true。');
    }
  }

  const port = int(env.PORT, 8787);
  const netflowPortRaw = env.NETFLOW_PORT ? int(env.NETFLOW_PORT, 0) : null;
  if (netflowPortRaw !== null && (netflowPortRaw < 1 || netflowPortRaw > 65535)) {
    throw new Error('NETFLOW_PORT 必须在 1–65535 之间。');
  }

  const confirmSeconds = Math.min(600, Math.max(1, int(env.CONFIRM_SECONDS, 90)));
  const netflowHost = env.NETFLOW_HOST || '127.0.0.1';
  const allowedSources = (env.NETFLOW_ALLOWED_SOURCES ?? '').split(',').map((value) => value.trim()).filter(Boolean);
  if (allowedSources.some((value) => isIP(value) !== 4)) {
    throw new Error('NETFLOW_ALLOWED_SOURCES 必须是逗号分隔的 IPv4 地址列表。');
  }
  if (netflowPortRaw !== null && netflowHost.includes(':')) {
    throw new Error('NetFlow v5 收集器当前仅支持 IPv4 监听地址，请使用 127.0.0.1 或明确的 IPv4 地址。');
  }
  if (netflowPortRaw !== null && !isLoopbackHost(netflowHost) && allowedSources.length === 0) {
    throw new Error('NetFlow 监听非回环地址时必须设置 NETFLOW_ALLOWED_SOURCES，仅接受可信导出器地址。');
  }

  // Production default is Podman's Docker-compatible service socket. Docker Desktop named pipe is only a developer fallback.
  const defaultContainerHost = process.platform === 'win32'
    ? 'npipe:////./pipe/docker_engine'
    : `unix://${env.XDG_RUNTIME_DIR ? path.join(env.XDG_RUNTIME_DIR, 'podman', 'podman.sock') : '/run/podman/podman.sock'}`;
  const configuredContainerHost = (env.PODMAN_HOST ?? env.CONTAINER_HOST ?? env.DOCKER_HOST ?? '').trim();
  const containerHost = configuredContainerHost || (mode === 'live' ? defaultContainerHost : null);
  const containerAllowInsecure = bool(env.CONTAINER_ALLOW_INSECURE_TCP ?? env.DOCKER_ALLOW_INSECURE_TCP);
  if (containerHost && mode === 'live') {
    if (/^(tcp|http):\/\//i.test(containerHost)) {
      let endpoint: URL;
      try {
        endpoint = new URL(containerHost.replace(/^tcp:\/\//i, 'http://'));
      } catch {
        throw new Error('PODMAN_HOST / CONTAINER_HOST 不是有效的 TCP 地址。');
      }
      const loopback = ['127.0.0.1', 'localhost', '[::1]', '::1'].includes(endpoint.hostname.toLowerCase());
      if (!loopback && !containerAllowInsecure) throw new Error('拒绝通过明文 TCP 连接远程容器引擎；仅允许回环地址，或在隔离实验网络显式设置 CONTAINER_ALLOW_INSECURE_TCP=true。');
      if (!containerAllowInsecure) throw new Error('明文 TCP 容器端点需要显式设置 CONTAINER_ALLOW_INSECURE_TCP=true；生产环境请优先使用本机 Podman Unix Socket。');
    } else if (!/^(unix:\/\/|npipe:\/\/)/i.test(containerHost)) {
      throw new Error('PODMAN_HOST / CONTAINER_HOST 仅支持 unix://、npipe://，或显式允许的实验性 tcp:// 端点。');
    }
  }
  const pluginDir = path.resolve(env.PLUGIN_DIR || path.join(process.cwd(), 'plugins'));
  const publicHost = parsePublicHost(env.CONTAINER_PUBLIC_HOST);
  const defaultBindIp = parseDefaultBindIp(env.CONTAINER_DEFAULT_BIND_IP);
  const rawMfaPolicy = (env.MFA_ENFORCEMENT ?? '').trim().toLowerCase() || 'optional';
  if (!isMfaPolicy(rawMfaPolicy)) {
    throw new Error('MFA_ENFORCEMENT 仅支持 optional、admins、privileged 或 all。');
  }
  const mfaPolicy: MfaPolicy = rawMfaPolicy;
  const webauthn = parseWebAuthnConfig(env);

  return {
    mode,
    product: 'Vantage',
    version: '0.1.0',
    nodeEnv,
    host,
    port,
    dataDir,
    dbPath,
    cookieSecure: bool(env.COOKIE_SECURE),
    trustProxy: bool(env.TRUST_PROXY),
    csrfRequireHeader: bool(env.CSRF_REQUIRE_HEADER, true),
    sessionTtlHours: Math.max(1, int(env.SESSION_TTL_HOURS, 12)),
    confirmSeconds,
    vantageDataKey: (env.VANTAGE_DATA_KEY ?? '').trim() || null,
    mfaPolicy,
    webauthn,
    demoAccounts,
    simulate: bool(env.DEMO_SIMULATION, true),
    seedFlows: bool(env.DEMO_SEED_FLOWS, true),
    adminUser: env.DASHBOARD_ADMIN_USER || 'admin',
    adminPassword,
    ingestMaxRecordsPerSecond: clampInt(env.INGEST_MAX_RECORDS_PER_SECOND, 2000, 1, 1_000_000),
    exportRateLimitPerMinute: clampInt(env.EXPORT_RATE_LIMIT_PER_MINUTE, 5, 1, 1000),
    auditRetentionDays: clampInt(env.AUDIT_RETENTION_DAYS, 180, 1, 3650),
    auditMaxRows: clampInt(env.AUDIT_MAX_ROWS, 200_000, 1, 10_000_000),
    vyos: {
      apiUrl: env.VYOS_API_URL || null,
      apiKey: env.VYOS_API_KEY || null,
      tlsInsecure: bool(env.VYOS_TLS_INSECURE),
      allowHttp: bool(env.VYOS_API_ALLOW_HTTP),
      version: env.VYOS_VERSION || 'VyOS 2026.x',
      site: env.ROUTER_SITE || 'Edge Network',
      timeoutMs: int(env.VYOS_TIMEOUT_MS, 15000),
    },
    netflow: {
      host: netflowHost,
      port: netflowPortRaw,
      allowedSources,
    },
    ingestToken,
    tailscale: {
      bin: (env.TAILSCALE_BIN || 'tailscale').trim(),
      timeoutMs: Math.min(30_000, Math.max(1000, int(env.TAILSCALE_TIMEOUT_MS, 6000))),
    },
    containers: {
      host: mode === 'live' ? containerHost : null,
      allowInsecureTcp: containerAllowInsecure,
      timeoutMs: Math.min(600_000, Math.max(1000, int(env.CONTAINER_ENGINE_TIMEOUT_MS ?? env.DOCKER_TIMEOUT_MS, 30_000))),
      pluginDir,
      publicHost,
      defaultBindIp,
    },
  };
}

export const ROLE_LABELS: Record<Role, string> = {
  admin: '管理员',
  operator: '操作员',
  viewer: '只读访客',
};
