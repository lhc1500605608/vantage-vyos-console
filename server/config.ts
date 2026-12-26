import path from 'node:path';
import type { DemoAccount, OperatingMode, Role } from '../shared/types';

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
  sessionTtlHours: number;
  confirmSeconds: number;
  demoAccounts: DemoAccount[];
  simulate: boolean;
  seedFlows: boolean;
  adminUser: string;
  adminPassword: string | null;
  vyos: {
    apiUrl: string | null;
    apiKey: string | null;
    tlsInsecure: boolean;
    allowHttp: boolean;
    version: string;
    site: string;
    timeoutMs: number;
  };
  netflow: { host: string; port: number | null };
  ingestToken: string | null;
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

export function loadConfig(env: Record<string, string | undefined> = process.env): AppConfig {
  const mode: OperatingMode = ['live', 'vyos', 'production'].includes((env.VYOS_MODE ?? '').toLowerCase())
    ? 'live'
    : 'demo';
  const dataDir = path.resolve(env.DATA_DIR || path.join(process.cwd(), 'data'));
  const dbPath = env.DB_PATH || path.join(dataDir, 'vantage.sqlite');
  const nodeEnv = env.NODE_ENV || 'development';

  const demoAccounts: DemoAccount[] = [
    {
      username: 'admin',
      password: env.DEMO_ADMIN_PASSWORD || 'vyos-demo',
      role: 'admin',
      displayName: '陈默',
    },
    {
      username: 'operator',
      password: env.DEMO_OPERATOR_PASSWORD || 'ops-demo',
      role: 'operator',
      displayName: '周奕',
    },
    {
      username: 'viewer',
      password: env.DEMO_VIEWER_PASSWORD || 'view-demo',
      role: 'viewer',
      displayName: '林夏',
    },
  ];

  const adminPassword = env.DASHBOARD_ADMIN_PASSWORD || null;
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

  return {
    mode,
    product: 'Vantage',
    version: '0.1.0',
    nodeEnv,
    host: env.HOST || '127.0.0.1',
    port,
    dataDir,
    dbPath,
    cookieSecure: bool(env.COOKIE_SECURE),
    trustProxy: bool(env.TRUST_PROXY),
    sessionTtlHours: Math.max(1, int(env.SESSION_TTL_HOURS, 12)),
    confirmSeconds,
    demoAccounts,
    simulate: bool(env.DEMO_SIMULATION, true),
    seedFlows: bool(env.DEMO_SEED_FLOWS, true),
    adminUser: env.DASHBOARD_ADMIN_USER || 'admin',
    adminPassword,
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
      host: env.NETFLOW_HOST || '0.0.0.0',
      port: netflowPortRaw,
    },
    ingestToken: env.INGEST_TOKEN || null,
  };
}

export const ROLE_LABELS: Record<Role, string> = {
  admin: '管理员',
  operator: '操作员',
  viewer: '只读访客',
};
