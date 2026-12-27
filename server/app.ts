import { createHash, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import { BUILTIN_DEMO_PASSWORDS, type AppConfig } from './config';
import { closeDatabase, openDatabase, prepareDatabaseMode, secureDatabaseFiles, type Db } from './db';
import { AppError, errorMessage } from './errors';
import { AuthService, LoginRateGate, LoginThrottle, requireAuth, requirePermission, requireRole, seedUsers } from './auth';
import { UserService } from './users';
import {
  canUseContainer,
  containerForUser,
  dockerDataForUser,
  findContainer,
  sanitizeStackDataForUser,
  sanitizeStackForUser,
  tailscaleForUser,
} from './access';
import { sortPermissions } from '../shared/permissions';
import { AuditService, type FlowQuery } from './audit/service';
import { AuditTrail } from './audit/trail';
import { parseIngestBody } from './audit/ingest';
import { startNetflowCollector, type NetflowCollector } from './audit/netflow';
import { ChangeService } from './changes/service';
import { DiagnosticsService } from './diagnostics';
import { AppCenterService } from './apps/service';
import { WolService } from './tools/wol';
import { TailscaleService } from './tailscale';
import { DemoDockerBackend } from './docker/demo';
import { LiveDockerBackend } from './docker/engine';
import { ImagePullService } from './docker/pulls';
import { MfaService } from './mfa';
import { SecretVault } from './secret-vault';
import { StacksService } from './stacks/service';
import { COMPOSE_EXAMPLES } from './stacks/samples';
import type { DockerBackend } from './docker/backend';
import { DemoRouterService } from './routers/demo';
import { VyosRouterService } from './routers/live';
import type { RouterService } from './routers/types';
import { RouterApiError, VyosClient } from './vyos/client';
import { generateLiveFlow, generateSeedFlows } from './demo/flows';
import type { AuthInfo, DiagnosticResult, FlowRange, LoginChallenge, Meta, OperatingMode, Role, SessionUser, Permission } from '../shared/types';

export interface Application {
  app: express.Express;
  db: Db;
  close: () => Promise<void>;
}

const loginSchema = z.object({ username: z.string().trim().min(1).max(64), password: z.string().min(1).max(256) }).strict();
const loginTotpSchema = z
  .object({ challengeToken: z.string().min(20).max(256), code: z.string().min(1).max(32) })
  .strict();
const mfaCodeSchema = z.object({ code: z.string().min(1).max(32) }).strict();
const mfaDisableSchema = z.object({ password: z.string().min(1).max(256), code: z.string().min(1).max(32) }).strict();
const mfaActionSchema = z.object({ totpCode: z.string() }).strict();
const secretUpsertSchema = z
  .object({
    value: z
      .string()
      .min(1, '密钥值不能为空。')
      .max(16_384, '密钥值不能超过 16384 个字符。'),
  })
  .strict();
const resolveSchema = z.object({ resolved: z.boolean() }).strict();
const settingsSchema = z
  .object({
    retentionDays: z.number().int().refine((value) => [7, 30, 90].includes(value), '日志保留天数仅支持 7、30 或 90 天').optional(),
    captureDomains: z.boolean().optional(),
  })
  .strict()
  .refine((value) => value.retentionDays !== undefined || value.captureDomains !== undefined, '没有需要更新的设置。');

function queryString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined;
}

function paramString(value: unknown): string {
  if (typeof value === 'string') return value;
  if (Array.isArray(value) && typeof value[0] === 'string') return value[0];
  return '';
}

function positiveIntParam(value: unknown, name: string, fallback: number, max: number): number {
  const raw = queryString(value);
  if (raw === undefined) return fallback;
  if (!/^[1-9]\d*$/.test(raw)) throw new AppError(400, 'VALIDATION_ERROR', `分页参数 ${name} 必须是正整数。`);
  const parsed = Number(raw);
  if (!Number.isSafeInteger(parsed) || parsed < 1) throw new AppError(400, 'VALIDATION_ERROR', `分页参数 ${name} 超出有效范围。`);
  return Math.min(parsed, max);
}

function flowQueryFrom(req: Request): FlowQuery {
  const range = queryString(req.query.range);
  return {
    range: (range === '1h' || range === '3h' || range === '24h' ? range : '3h') as FlowRange,
    q: queryString(req.query.q),
    category: queryString(req.query.category),
    risk: queryString(req.query.risk),
    action: queryString(req.query.action),
    clientId: queryString(req.query.clientId),
    page: positiveIntParam(req.query.page, 'page', 1, 1_000_000),
    pageSize: positiveIntParam(req.query.pageSize, 'pageSize', 20, 100),
  };
}

function bearerMatches(header: string | undefined, token: string): boolean {
  if (!header?.startsWith('Bearer ')) return false;
  const supplied = createHash('sha256').update(header.slice(7)).digest();
  const expected = createHash('sha256').update(token).digest();
  return timingSafeEqual(supplied, expected);
}

/** Rate-limit key from the TCP peer address only; X-Forwarded-For is never trusted for throttling. */
function clientIp(req: Request): string {
  let raw = req.socket?.remoteAddress ?? '';
  if (raw.startsWith('::ffff:')) raw = raw.slice(7);
  const zone = raw.indexOf('%');
  if (zone >= 0) raw = raw.slice(0, zone);
  if (raw === '::1') return '127.0.0.1';
  return raw || 'unknown';
}

function userIdParam(value: unknown): number {
  const raw = paramString(value);
  if (!/^[1-9]\d{0,15}$/.test(raw)) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
  const id = Number(raw);
  if (!Number.isSafeInteger(id)) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
  return id;
}

function permissionAuditDetail(role: Role, permissions: readonly Permission[]): string {
  if (role === 'admin') return '管理员隐式拥有全部权限';
  return permissions.length > 0 ? sortPermissions(permissions).join(', ') : '无附加权限';
}

function samePermissionSet(left: readonly Permission[], right: readonly Permission[]): boolean {
  const a = sortPermissions(left);
  const b = sortPermissions(right);
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

/**
 * Bounds the security audit trail by retention and total row count. Only audit_log is pruned;
 * flow telemetry, change history and simulated router state are never touched here.
 */
export function pruneAuditLog(db: Db, options: { retentionDays: number; maxRows: number }): number {
  const cutoff = Date.now() - options.retentionDays * 86_400_000;
  let removed = Number(db.prepare('DELETE FROM audit_log WHERE ts < ?').run(cutoff).changes);
  const total = Number((db.prepare('SELECT COUNT(*) AS n FROM audit_log').get() as { n: number }).n);
  if (total > options.maxRows) {
    const result = db
      .prepare('DELETE FROM audit_log WHERE id NOT IN (SELECT id FROM audit_log ORDER BY ts DESC, id DESC LIMIT ?)')
      .run(options.maxRows);
    removed += Number(result.changes);
  }
  return removed;
}

export async function createApplication(config: AppConfig): Promise<Application> {
  const db = openDatabase(config);
  const migratedFromDemo = prepareDatabaseMode(db, config.mode);
  if (migratedFromDemo) {
    process.stderr.write('[vantage] 检测到数据库从演示模式切换为实时模式：已清除合成流量、演示审计与变更历史。\n');
  }
  seedUsers(db, config, migratedFromDemo);
  secureDatabaseFiles(config.dbPath);
  const auth = new AuthService(db, config);
  const users = new UserService(db);
  const vault = new SecretVault(db, config);
  const mfa = new MfaService(db, config);
  const sourceAccountThrottle = new LoginThrottle(5);
  const ipFailureThrottle = new LoginThrottle(20);
  const accountThrottle = new LoginThrottle(20);
  const loginGate = new LoginRateGate(30);
  // Caps security-event log amplification: at most five denied/throttled audit entries per source per minute.
  const securityLogGate = new LoginRateGate(5, 60_000, 5000);
  type SecurityAuditAction =
    | 'auth.login.throttled'
    | 'auth.login.mfa.failure'
    | 'authz.denied'
    | 'csrf.rejected'
    | 'ingest.auth.failure'
    | 'flows.export.throttled';
  const logSecurityEvent = (
    req: Request,
    action: SecurityAuditAction,
    target: string,
    detail: string,
  ): void => {
    try {
      securityLogGate.consume(clientIp(req));
    } catch {
      return;
    }
    trail.log({
      actorId: req.user?.id,
      actorName: req.user?.displayName ?? '匿名请求',
      action,
      target: target.slice(0, 200),
      result: 'failure',
      detail: detail.slice(0, 300),
      ip: ipOf(req),
    });
  };
  const audit = new AuditService(db, config);
  const trail = new AuditTrail(db);
  let router: RouterService;
  if (config.mode === 'demo') {
    router = new DemoRouterService(db, config, audit);
  } else {
    const client = new VyosClient({
      baseUrl: config.vyos.apiUrl!,
      apiKey: config.vyos.apiKey!,
      timeoutMs: config.vyos.timeoutMs,
      tlsInsecure: config.vyos.tlsInsecure,
      allowHttp: config.vyos.allowHttp,
    });
    router = new VyosRouterService(config, client, audit, db);
  }
  const changes = new ChangeService(db, router, trail, config);
  const diagnostics = new DiagnosticsService(config.mode);
  const wol = new WolService(config.mode);
  const tailscale = new TailscaleService({ mode: config.mode, ...config.tailscale });
  const wolGate = new LoginRateGate(10, 60_000, 5000, 'WOL_RATE_LIMITED', '唤醒请求过于频繁，请稍后重试。');
  const diagnosticGate = new LoginRateGate(20, 60_000, 5000, 'DIAGNOSTIC_RATE_LIMITED', '诊断请求过于频繁，请稍后重试。');
  const exportGate = new LoginRateGate(
    config.exportRateLimitPerMinute,
    60_000,
    5000,
    'EXPORT_RATE_LIMITED',
    '导出请求过于频繁，请稍后重试。',
  );
  let ingestWindowStart = 0;
  let ingestWindowCount = 0;
  const containerBackend: DockerBackend = config.mode === 'demo'
    ? new DemoDockerBackend(db)
    : new LiveDockerBackend({ host: config.containers.host!, timeoutMs: config.containers.timeoutMs, resolveHealth: true });
  const appCenter = new AppCenterService(containerBackend, config);
  const imagePulls = new ImagePullService(containerBackend);
  const stacks = new StacksService(containerBackend, db, config, vault);
  mfa.cleanupExpired();
  await changes.initialize();
  audit.cleanup();
  pruneAuditLog(db, { retentionDays: config.auditRetentionDays, maxRows: config.auditMaxRows });

  if (config.mode === 'demo' && config.seedFlows) {
    const recent = Number((db.prepare('SELECT COUNT(*) AS n FROM flows WHERE ts >= ?').get(Date.now() - 3_600_000) as { n: number }).n);
    if (recent === 0) {
      const clients = (await router.getClients()).clients;
      audit.insertFlows(generateSeedFlows(clients, Date.now()));
    }
  }

  const intervals: NodeJS.Timeout[] = [];
  let collector: NetflowCollector | null = null;
  if (config.mode === 'demo' && config.simulate) {
    const clients = (await router.getClients()).clients;
    const timer = setInterval(() => {
      try {
        const now = Date.now();
        const count = 1 + Math.floor(Math.random() * 2);
        const flows = Array.from({ length: count }, () => generateLiveFlow(clients, now));
        audit.insertFlows(flows);
      } catch {
        // A transient simulator failure must not affect the API.
      }
    }, 3500);
    timer.unref?.();
    intervals.push(timer);
  }
  if (config.netflow.port !== null) {
    collector = await startNetflowCollector({
      host: config.netflow.host,
      port: config.netflow.port,
      allowedSources: config.netflow.allowedSources,
      onRecords: (flows) => {
        try {
          audit.insertFlows(flows);
        } catch {
          // Never let malformed telemetry crash the collector.
        }
      },
    });
  }
  const cleanupTimer = setInterval(() => {
    try {
      audit.cleanup();
      mfa.cleanupExpired();
      pruneAuditLog(db, { retentionDays: config.auditRetentionDays, maxRows: config.auditMaxRows });
      secureDatabaseFiles(config.dbPath);
    } catch {
      // Retention cleanup will retry at the next interval.
    }
  }, 6 * 3600_000);
  cleanupTimer.unref?.();
  intervals.push(cleanupTimer);

  const app = express();
  app.disable('x-powered-by');
  if (config.trustProxy) app.set('trust proxy', 1);

  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    );
    if (req.secure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
  });
  app.use('/api', (_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());
  app.use((req, _res, next) => {
    req.user = auth.resolveSession(req);
    next();
  });

  // Machine-to-machine telemetry ingestion authenticates with a bearer token, not a browser cookie,
  // and is mounted before the browser CSRF middleware so it is exempt from the custom client header.
  app.post('/api/ingest/flows', (req, res) => {
    if (!config.ingestToken) throw new AppError(404, 'NOT_FOUND', '流记录接入未启用。');
    if (!bearerMatches(req.get('authorization'), config.ingestToken)) {
      logSecurityEvent(req, 'ingest.auth.failure', 'ingest:flows', '接入令牌无效。');
      throw new AppError(401, 'UNAUTHENTICATED', '接入令牌无效。');
    }
    const flows = parseIngestBody(req.body);
    const now = Date.now();
    if (now - ingestWindowStart >= 1000) {
      ingestWindowStart = now;
      ingestWindowCount = 0;
    }
    if (ingestWindowCount + flows.length > config.ingestMaxRecordsPerSecond) {
      const retryAfter = Math.max(1, Math.ceil((ingestWindowStart + 1000 - now) / 1000));
      throw new AppError(429, 'INGEST_RATE_LIMITED', '遥测接入速率超过每秒入库配额，请稍后重试。', { retryAfter });
    }
    const accepted = audit.insertFlows(flows);
    ingestWindowCount += accepted;
    res.status(202).json({ accepted });
  });

  app.use('/api', (req, _res, next) => {
    if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) {
      next();
      return;
    }
    const origin = req.get('origin');
    if (origin) {
      const expected = `${req.protocol}://${req.get('host')}`;
      if (origin !== expected) {
        next(new AppError(403, 'CSRF_FAILED', '跨站请求已被拒绝。'));
        return;
      }
    }
    // A custom header cannot be attached by cross-site HTML forms, and unlike Origin/Referer it is
    // also required for DELETE and for requests that omit Origin entirely.
    if (config.csrfRequireHeader && req.get('x-vantage-client') !== 'web') {
      next(new AppError(403, 'CSRF_FAILED', '缺少浏览器客户端校验请求头，写请求已被拒绝。'));
      return;
    }
    const mediaType = (req.get('content-type') ?? '').split(';', 1)[0].trim().toLowerCase();
    if (req.method !== 'DELETE' && mediaType !== 'application/json') {
      next(new AppError(415, 'UNSUPPORTED_MEDIA_TYPE', '写操作需要使用 application/json。'));
      return;
    }
    next();
  });

  const ipOf = (req: Request): string | null => req.ip ?? null;

  // ── Public metadata & authentication ──────────────────────────────────────
  app.get('/api/health', (_req, res) => {
    res.json({ status: 'ok', mode: config.mode });
  });

  app.get('/api/meta', (_req, res) => {
    const meta: Meta = {
      mode: config.mode,
      product: config.product,
      version: config.version,
      // Only built-in, intentionally public demo credentials are advertised for quick login.
      // Custom DEMO_*_PASSWORD overrides are never echoed by this unauthenticated endpoint.
      demoAccounts:
        config.mode === 'demo'
          ? config.demoAccounts
              .filter((account) => BUILTIN_DEMO_PASSWORDS[account.username] === account.password)
              .map((account) => ({ ...account }))
          : undefined,
    };
    res.json(meta);
  });

  app.get('/api/auth/me', (req, res) => {
    const info: AuthInfo = { user: req.user ?? null, mode: config.mode };
    res.json(info);
  });

  app.post('/api/auth/login', (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', '请输入用户名和密码。');
    const ipKey = clientIp(req);
    const username = parsed.data.username;
    const accountKey = username.toLowerCase();
    const sourceAccountKey = `${ipKey}|${accountKey}`;
    try {
      loginGate.consume(ipKey);
      sourceAccountThrottle.check(sourceAccountKey);
      ipFailureThrottle.check(ipKey);
      // A high global threshold resists distributed guessing without letting one source lock an account for everyone.
      accountThrottle.check(accountKey);
    } catch (error) {
      logSecurityEvent(req, 'auth.login.throttled', `login:${username}`, errorMessage(error));
      throw error;
    }
    const user = auth.verifyCredentials(username, parsed.data.password);
    if (!user) {
      sourceAccountThrottle.fail(sourceAccountKey);
      ipFailureThrottle.fail(ipKey);
      accountThrottle.fail(accountKey);
      trail.log({
        actorName: username.slice(0, 80),
        action: 'auth.login.failure',
        target: username.slice(0, 80),
        result: 'failure',
        detail: '凭据不正确',
        ip: ipOf(req),
      });
      throw new AppError(401, 'INVALID_CREDENTIALS', '用户名或密码不正确。');
    }
    sourceAccountThrottle.succeed(sourceAccountKey);
    accountThrottle.succeed(accountKey);
    if (user.mfaEnabled) {
      // Correct password alone never creates a session when MFA is enabled. Challenges are created
      // even without a data key; verification fails closed with 503 MFA_UNAVAILABLE in that case.
      const { token, expiresAt } = mfa.createChallenge(user.id, ipOf(req));
      trail.log({
        actorId: user.id,
        actorName: user.displayName,
        action: 'auth.login.mfa.challenge',
        target: user.username,
        detail: '密码校验通过，等待动态码验证',
        ip: ipOf(req),
      });
      const challenge: LoginChallenge = { mfaRequired: true, challengeToken: token, expiresAt, mode: config.mode };
      res.json(challenge);
      return;
    }
    auth.createSession(user, req, res);
    trail.log({
      actorId: user.id,
      actorName: user.displayName,
      action: 'auth.login.success',
      target: user.username,
      ip: ipOf(req),
    });
    const info: AuthInfo = { user, mode: config.mode };
    res.json(info);
  });

  app.post('/api/auth/login/totp', (req, res) => {
    try {
      loginGate.consume(clientIp(req));
    } catch (error) {
      logSecurityEvent(req, 'auth.login.throttled', 'login:mfa', errorMessage(error));
      throw error;
    }
    const parsed = loginTotpSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', '请提供有效的 MFA 挑战令牌与 6 位动态码。');
    try {
      const user = mfa.verifyChallenge(parsed.data.challengeToken, parsed.data.code);
      auth.createSession(user, req, res);
      trail.log({
        actorId: user.id,
        actorName: user.displayName,
        action: 'auth.login.mfa.success',
        target: user.username,
        detail: '密码与动态码验证通过',
        ip: ipOf(req),
      });
      const info: AuthInfo = { user, mode: config.mode };
      res.json(info);
    } catch (error) {
      if (error instanceof AppError && ['MFA_INVALID_CODE', 'MFA_CHALLENGE_INVALID', 'MFA_UNAVAILABLE'].includes(error.code)) {
        // Bounded per source by securityLogGate; never include the code, token or secret.
        logSecurityEvent(
          req,
          'auth.login.mfa.failure',
          'login:mfa',
          error.code === 'MFA_INVALID_CODE' ? '动态码校验失败' : error.code === 'MFA_UNAVAILABLE' ? 'MFA 数据密钥不可用' : '验证请求无效或已过期',
        );
      }
      throw error;
    }
  });

  app.post('/api/auth/logout', (req, res) => {
    if (req.user) {
      trail.log({ actorId: req.user.id, actorName: req.user.displayName, action: 'auth.logout', target: req.user.username, ip: ipOf(req) });
    }
    auth.destroySession(req, res);
    res.json({ ok: true });
  });

  // ── Read APIs ─────────────────────────────────────────────────────────────
  app.use('/api', requireAuth);

  // ── TOTP MFA enrollment and self-service (authenticated; secrets/codes are never logged) ──
  app.get('/api/auth/mfa', (req, res) => {
    res.json(mfa.status(req.user!.id));
  });
  app.post('/api/auth/mfa/setup', (req, res) => {
    // The raw secret and otpauth URI are returned only in this response and never persisted or audited.
    res.json(mfa.setup(req.user!.id, req.user!.username));
  });
  app.post('/api/auth/mfa/enable', (req, res) => {
    const parsed = mfaCodeSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', '请输入身份验证器中的 6 位动态码。');
    const result = mfa.enable(req.user!.id, parsed.data.code);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'auth.mfa.enabled',
      target: req.user!.username,
      detail: '已启用 TOTP 多因素认证',
      ip: ipOf(req),
    });
    res.json(result);
  });
  app.post('/api/auth/mfa/disable', (req, res) => {
    const parsed = mfaDisableSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', '请提供当前密码与动态验证码。');
    const result = mfa.disable(req.user!.id, parsed.data.password, parsed.data.code);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'auth.mfa.disabled',
      target: req.user!.username,
      detail: '已停用 TOTP 多因素认证；当前会话保留',
      ip: ipOf(req),
    });
    res.json(result);
  });

  app.get('/api/overview', async (req, res) => {
    const range = queryString(req.query.range) === '1h' ? '1h' : '24h';
    res.json(await router.getOverview(range));
  });
  app.get('/api/interfaces', async (_req, res) => {
    res.json(await router.getInterfaces());
  });
  app.get('/api/routes', async (_req, res) => {
    res.json(await router.getRoutes());
  });
  app.get('/api/firewall', async (_req, res) => {
    res.json(await router.getFirewall());
  });
  app.get('/api/nat', async (_req, res) => {
    res.json(await router.getNat());
  });
  app.get('/api/clients', async (_req, res) => {
    res.json(await router.getClients());
  });
  app.get('/api/dhcp', async (_req, res) => {
    res.json(await router.getDhcp());
  });
  app.get('/api/security', async (_req, res) => {
    res.json(await router.getSecurity());
  });
  app.get('/api/system', async (_req, res) => {
    res.json(await router.getSystem());
  });
  app.get('/api/config/running', requireRole('admin'), async (req, res) => {
    const text = await router.getConfigText();
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'config.snapshot.read',
      target: '运行配置脱敏快照',
      detail: `读取 ${text.split('\n').length} 行脱敏配置`,
      ip: ipOf(req),
    });
    res.json({ text });
  });
  app.get('/api/search', async (req, res) => {
    const query = (queryString(req.query.q) ?? '').trim().slice(0, 80);
    if (!query) {
      res.json({ clients: [], rules: [], routes: [], flows: [] });
      return;
    }
    res.json(await router.getSearch(query));
  });
  app.get('/api/admin/audit', requireRole('admin'), (req, res) => {
    const page = positiveIntParam(req.query.page, 'page', 1, 1_000_000);
    const pageSize = positiveIntParam(req.query.pageSize, 'pageSize', 30, 100);
    res.json(trail.list(page, pageSize));
  });

  // ── Multi-user administration (admin only; every mutation is audited without credentials) ──
  app.get('/api/admin/users', requireRole('admin'), (_req, res) => {
    res.json({ users: users.list() });
  });
  app.post('/api/admin/users', requireRole('admin'), (req, res) => {
    const created = users.create(req.body, req.user!);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'user.created',
      target: created.username,
      detail: `角色 ${created.role} · 权限 ${permissionAuditDetail(created.role, created.permissions)}`.slice(0, 300),
      ip: ipOf(req),
    });
    res.status(201).json(created);
  });
  app.put('/api/admin/users/:id/permissions', requireRole('admin'), (req, res) => {
    const id = userIdParam(req.params.id);
    const before = users.get(id);
    const updated = users.update(id, req.body, req.user!);
    if (before.role !== updated.role) {
      trail.log({
        actorId: req.user!.id,
        actorName: req.user!.displayName,
        action: 'user.role.updated',
        target: updated.username,
        detail: `角色 ${before.role} → ${updated.role}`,
        ip: ipOf(req),
      });
    }
    if (before.role !== updated.role || !samePermissionSet(before.permissions, updated.permissions)) {
      trail.log({
        actorId: req.user!.id,
        actorName: req.user!.displayName,
        action: 'user.permissions.updated',
        target: updated.username,
        detail: `权限 ${permissionAuditDetail(updated.role, updated.permissions)}`.slice(0, 300),
        ip: ipOf(req),
      });
    }
    res.json(updated);
  });
  app.post('/api/admin/users/:id/reset-password', requireRole('admin'), (req, res) => {
    const id = userIdParam(req.params.id);
    const target = users.get(id);
    users.resetPassword(id, req.body);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'user.password.reset',
      target: target.username,
      detail: '管理员重置密码，并撤销该账号的全部会话',
      ip: ipOf(req),
    });
    res.json({ ok: true });
  });
  app.put('/api/admin/users/:id/status', requireRole('admin'), (req, res) => {
    const id = userIdParam(req.params.id);
    const before = users.get(id);
    const updated = users.setStatus(id, req.body, req.user!);
    if (before.enabled !== updated.enabled) {
      trail.log({
        actorId: req.user!.id,
        actorName: req.user!.displayName,
        action: updated.enabled ? 'user.enabled' : 'user.disabled',
        target: updated.username,
        detail: updated.enabled ? '账号已启用' : '账号已停用，并撤销该账号的全部会话',
        ip: ipOf(req),
      });
    }
    res.json(updated);
  });
  app.post('/api/admin/users/:id/reset-mfa', requireRole('admin'), (req, res) => {
    const id = userIdParam(req.params.id);
    const target = users.get(id);
    mfa.reset(id);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'user.mfa.reset',
      target: target.username,
      detail: `操作人 ${req.user!.displayName} (#${req.user!.id}) 重置多因素认证，清除 TOTP 配置并撤销该账号全部会话`,
      ip: ipOf(req),
    });
    res.json({ ok: true, id });
  });

  // ── Independent encrypted Compose Secrets Vault (admin only; values are write-only) ─────────
  app.get('/api/admin/secrets', requireRole('admin'), (_req, res) => {
    res.json({ available: vault.available(), secrets: vault.list() });
  });
  app.put('/api/admin/secrets/:name', requireRole('admin'), (req, res) => {
    const name = paramString(req.params.name);
    vault.validateName(name);
    const parsed = secretUpsertSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', parsed.error.issues[0]?.message ?? '密钥值无效。');
    const result = vault.upsert(name, parsed.data.value, req.user!.id);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: result.created ? 'secret.created' : 'secret.updated',
      target: name,
      detail: result.created
        ? `新建密钥（值已使用 VANTAGE_DATA_KEY 加密，createdBy=${result.secret.createdBy}）`
        : `更新密钥密文（updatedBy=${result.secret.updatedBy}），旧值已被覆盖`,
      ip: ipOf(req),
    });
    res.status(result.created ? 201 : 200).json(result);
  });
  app.delete('/api/admin/secrets/:name', requireRole('admin'), (req, res) => {
    const name = paramString(req.params.name);
    vault.validateName(name);
    const stacksUsing = stacks.namesUsingSecret(name);
    if (stacksUsing.length > 0) {
      throw new AppError(409, 'SECRET_IN_USE', `无法删除密钥 ${name}：仍被 Compose 栈 ${stacksUsing.join('、')} 引用。`, {
        stacks: stacksUsing,
      });
    }
    vault.remove(name);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'secret.deleted',
      target: name,
      detail: '删除密钥密文与元数据；仍引用该密钥的 Compose 栈数量：0',
      ip: ipOf(req),
    });
    res.json({ ok: true, name });
  });

  // ── Network diagnostics (admin / operator; live probes run from the console host) ─────────
  const runDiagnostic = async (
    req: Request,
    res: Response,
    kind: 'ping' | 'traceroute' | 'dns' | 'tcp',
    probe: (body: unknown) => Promise<DiagnosticResult>,
  ): Promise<void> => {
    diagnosticGate.consume(clientIp(req));
    const result = await probe(req.body);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: `diagnostics.${kind}`,
      target: result.target,
      result: result.ok ? 'success' : 'failure',
      detail: `${result.simulated ? '演示模拟' : '控制台主机实测'} · ${result.summary}`.slice(0, 300),
      ip: ipOf(req),
    });
    res.json(result);
  };
  app.post('/api/diagnostics/ping', requireRole('admin', 'operator'), (req, res) => runDiagnostic(req, res, 'ping', (body) => diagnostics.ping(body)));
  app.post('/api/diagnostics/traceroute', requireRole('admin', 'operator'), (req, res) => runDiagnostic(req, res, 'traceroute', (body) => diagnostics.traceroute(body)));
  app.post('/api/diagnostics/dns', requireRole('admin', 'operator'), (req, res) => runDiagnostic(req, res, 'dns', (body) => diagnostics.dns(body)));
  app.post('/api/diagnostics/tcp', requireRole('admin', 'operator'), (req, res) => runDiagnostic(req, res, 'tcp', (body) => diagnostics.tcp(body)));
  app.post('/api/tools/wol', requireRole('admin', 'operator'), async (req, res) => {
    wolGate.consume(clientIp(req));
    const result = await wol.wake(req.body);
    trail.log({
      actorId: req.user!.id, actorName: req.user!.displayName, action: 'tools.wol', target: `${result.mac} @ ${result.broadcast}:9`,
      result: 'success', detail: result.summary.slice(0, 300), ip: ipOf(req),
    });
    res.json(result);
  });

  app.get('/api/tailscale', async (req, res) => {
    res.json(tailscaleForUser(await tailscale.status(), req.user!));
  });
  app.get('/api/vpn/wireguard', async (_req, res) => {
    res.json(await router.getWireGuard());
  });

  // ── Container engine (Podman-first, Docker-compatible) & declarative App Center ──────────
  const auditContainer = (req: Request, action: string, target: string, detail?: string): void => {
    trail.log({ actorId: req.user!.id, actorName: req.user!.displayName, action, target, detail: detail?.slice(0, 300) ?? null, ip: ipOf(req) });
  };
  app.get('/api/containers', async (req, res) => {
    const data = await appCenter.getContainers();
    res.json(dockerDataForUser(data, req.user!));
  });
  app.get('/api/containers/:id/logs', async (req, res) => {
    const rawTail = queryString(req.query.tail);
    if (rawTail !== undefined && (!/^\d+$/.test(rawTail) || Number(rawTail) < 1 || Number(rawTail) > 500)) throw new AppError(400, 'VALIDATION_ERROR', '日志行数 tail 必须在 1–500 之间。');
    const reference = paramString(req.params.id);
    const raw = await appCenter.getContainers();
    const target = findContainer(raw.containers, reference);
    if (!canUseContainer(req.user!, target, 'logs')) {
      throw new AppError(403, 'FORBIDDEN', '当前账号没有查看该容器日志的权限。');
    }
    res.json(await appCenter.logs(target?.id ?? reference, rawTail ? Number(rawTail) : 200));
  });
  for (const action of ['start', 'stop', 'restart'] as const) {
    app.post(`/api/containers/:id/${action}`, async (req, res) => {
      const reference = paramString(req.params.id);
      const raw = await appCenter.getContainers();
      const target = findContainer(raw.containers, reference);
      if (!canUseContainer(req.user!, target, 'operate')) {
        throw new AppError(403, 'FORBIDDEN', '当前账号没有执行此容器操作的权限。');
      }
      const container = await appCenter.containerAction(target?.id ?? reference, action);
      auditContainer(req, `container.${action}`, container.name, `${container.image} · ${container.statusText}`);
      res.json(containerForUser(container, req.user!));
    });
  }
  app.delete('/api/containers/:id', async (req, res) => {
    const reference = paramString(req.params.id);
    const raw = await appCenter.getContainers();
    const target = findContainer(raw.containers, reference);
    if (!canUseContainer(req.user!, target, 'delete')) {
      throw new AppError(403, 'FORBIDDEN', '当前账号没有删除该容器的权限。');
    }
    const removeVolumes = req.body?.removeVolumes === true;
    const removed = await appCenter.removeContainer(target?.id ?? reference, removeVolumes);
    auditContainer(req, 'container.removed', removed.name, removeVolumes ? '同时删除匿名/命名卷（由引擎决定）' : '保留存储卷');
    res.json({ ok: true, ...removed });
  });
  app.delete('/api/images/:id', requirePermission('containers.unmanaged.admin'), async (req, res) => {
    const removed = await appCenter.removeImage(paramString(req.params.id));
    auditContainer(req, 'image.removed', removed.tags[0] ?? removed.id.replace(/^sha256:/, '').slice(0, 12), '删除未使用镜像');
    res.json({ ok: true, ...removed });
  });
  app.post('/api/images/prune', requirePermission('containers.unmanaged.admin'), async (req, res) => {
    const result = await appCenter.pruneImages();
    auditContainer(req, 'image.pruned', '悬空镜像清理', `移除 ${result.removed} 个，回收 ${result.reclaimedBytes} 字节`);
    res.json(result);
  });
  app.post('/api/images/pull', requireRole('admin'), async (req, res) => {
    const job = await imagePulls.start(req.body);
    auditContainer(req, 'image.pull.started', job.reference, `${job.simulated ? '演示模拟拉取' : '真实拉取'} · job=${job.id}`);
    res.status(202).json(job);
  });
  app.get('/api/images/pulls', requireRole('admin', 'operator'), (_req, res) => {
    res.json({ jobs: imagePulls.list() });
  });
  app.get('/api/images/pulls/:id', requireRole('admin', 'operator'), (req, res) => {
    res.json(imagePulls.get(paramString(req.params.id)));
  });

  // ── Native Compose stacks (restricted declarative subset over the same container backend) ─────────
  // Viewing stack summaries follows the managed-container permission; raw YAML still requires
  // compose.yaml.read (or admin) and is stripped by sanitizeStackDataForUser otherwise.
  app.get('/api/stacks', requirePermission('containers.managed.operate', 'compose.yaml.read'), async (req, res) => {
    res.json(sanitizeStackDataForUser(await stacks.list(), req.user!));
  });
  app.get('/api/stacks/examples', requirePermission('containers.managed.operate'), (_req, res) => {
    res.json({ examples: COMPOSE_EXAMPLES });
  });
  app.post('/api/stacks/validate', requirePermission('containers.managed.operate'), (req, res) => {
    res.json(stacks.validate(req.body));
  });
  app.post('/api/stacks', requirePermission('compose.deploy'), async (req, res) => {
    const stack = await stacks.deploy(req.body);
    auditContainer(req, 'stack.deployed', stack.name, `${stack.totalCount} 个服务 · 网络 ${stack.networks.length} · 命名卷 ${stack.volumes.length}`);
    res.status(201).json(sanitizeStackForUser(stack, req.user!));
  });
  for (const action of ['start', 'stop', 'restart'] as const) {
    app.post(`/api/stacks/:name/${action}`, requirePermission('containers.managed.operate'), async (req, res) => {
      const stack = await stacks.lifecycle(paramString(req.params.name), action);
      auditContainer(req, `stack.${action}`, stack.name, `${stack.runningCount}/${stack.totalCount} 个服务运行中`);
      res.json(sanitizeStackForUser(stack, req.user!));
    });
  }
  app.post('/api/stacks/:name/redeploy', requirePermission('compose.deploy'), async (req, res) => {
    const stack = await stacks.redeploy(paramString(req.params.name), req.body);
    auditContainer(req, 'stack.redeployed', stack.name, `${stack.totalCount} 个服务 · 保留命名数据卷`);
    res.json(sanitizeStackForUser(stack, req.user!));
  });
  app.post('/api/stacks/:name/down', requirePermission('compose.deploy'), async (req, res) => {
    const result = await stacks.down(paramString(req.params.name), req.body);
    auditContainer(req, 'stack.down', result.name, result.volumesRemoved.length > 0 ? `已删除命名卷：${result.volumesRemoved.join(', ')}` : '已移除容器与网络，保留命名卷');
    res.json(result);
  });
  app.post('/api/networks', requirePermission('containers.unmanaged.admin'), async (req, res) => {
    const network = await appCenter.createNetwork(req.body);
    auditContainer(req, 'network.created', network.name, `${network.driver} · ${network.subnet ?? '自动子网'}`);
    res.json(network);
  });
  app.delete('/api/networks/:id', requirePermission('containers.unmanaged.admin'), async (req, res) => {
    const removed = await appCenter.removeNetwork(paramString(req.params.id));
    auditContainer(req, 'network.removed', removed.name);
    res.json({ ok: true, ...removed });
  });
  app.post('/api/volumes', requirePermission('containers.unmanaged.admin'), async (req, res) => {
    const volume = await appCenter.createVolume(req.body);
    auditContainer(req, 'volume.created', volume.name);
    res.json(req.user!.role === 'admin' ? volume : { ...volume, mountpoint: null });
  });
  app.delete('/api/volumes/:name', requirePermission('containers.unmanaged.admin'), async (req, res) => {
    const removed = await appCenter.removeVolume(paramString(req.params.name));
    auditContainer(req, 'volume.removed', removed.name);
    res.json({ ok: true, ...removed });
  });
  app.get('/api/apps', async (req, res) => {
    const center = await appCenter.getCenter();
    res.json({
      ...center,
      engine: req.user!.role === 'admin' ? center.engine : { ...center.engine, endpoint: '' },
      publicHost: config.containers.publicHost,
      defaultBindIp: config.containers.defaultBindIp,
    });
  });
  app.post('/api/apps/reload', requireRole('admin'), (req, res) => {
    const result = appCenter.reloadCatalog();
    auditContainer(req, 'apps.catalog.reloaded', '声明式插件目录', `已加载 ${result.loaded} 个模板，${result.errors.length} 个无效清单`);
    res.json(result);
  });
  app.post('/api/apps/install', requireRole('admin'), async (req, res) => {
    const installed = await appCenter.install(req.body);
    auditContainer(req, 'app.installed', `${installed.name}@${installed.id}`, `${installed.image} · 端口 ${installed.ports.map((port) => `${port.hostPort}/${port.protocol}`).join(', ')}`);
    res.json(installed);
  });
  for (const action of ['start', 'stop', 'restart'] as const) {
    app.post(`/api/apps/:id/${action}`, requirePermission('containers.managed.operate'), async (req, res) => {
      const appItem = await appCenter.appAction(paramString(req.params.id), action);
      auditContainer(req, `app.${action}`, `${appItem.name}@${appItem.id}`, appItem.statusText);
      res.json(appItem);
    });
  }
  app.post('/api/apps/:id/uninstall', requireRole('admin'), async (req, res) => {
    const removeVolumes = req.body?.removeVolumes === true;
    const { removed, volumesRemoved } = await appCenter.uninstall(paramString(req.params.id), removeVolumes);
    auditContainer(req, 'app.uninstalled', `${removed.name}@${removed.id}`, volumesRemoved ? '卸载并删除应用命名卷' : '卸载并保留数据卷');
    res.json({ ok: true, removed, volumesRemoved });
  });

  // ── Audit / flow APIs ─────────────────────────────────────────────────────
  app.get('/api/audit/settings', (_req, res) => {
    res.json(audit.getSettings());
  });
  app.put('/api/audit/settings', requireRole('admin', 'operator'), (req, res) => {
    const parsed = settingsSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', parsed.error.issues[0]?.message ?? '设置无效。');
    const settings = audit.updateSettings(parsed.data);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'audit.settings.updated',
      target: '审计策略',
      detail: `保留 ${settings.retentionDays} 天 · 域名记录${settings.captureDomains ? '开启' : '关闭'}`,
      ip: ipOf(req),
    });
    res.json(settings);
  });
  app.get('/api/audit/flows', (req, res) => {
    res.json(audit.queryFlows(flowQueryFrom(req)));
  });
  app.get('/api/audit/flows/export', (req, res) => {
    try {
      exportGate.consume(`user:${req.user!.id}`);
    } catch (error) {
      logSecurityEvent(req, 'flows.export.throttled', '流量审计导出', errorMessage(error));
      throw error;
    }
    const { csv, count, truncated } = audit.exportCsv(flowQueryFrom(req));
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'flows.exported',
      target: '流量审计导出',
      detail: `导出 ${count} 条会话记录${truncated ? '（触及上限）' : ''}`,
      ip: ipOf(req),
    });
    const stamp = new Date().toISOString().replace(/[-:T]/g, '').slice(0, 12);
    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="vantage-audit-${stamp}.csv"`);
    res.setHeader('X-Export-Count', String(count));
    res.setHeader('X-Export-Truncated', truncated ? 'true' : 'false');
    res.send(csv);
  });
  app.get('/api/audit/flows/:id', (req, res) => {
    const id = Number(req.params.id);
    const flow = Number.isInteger(id) && id > 0 ? audit.getFlow(id) : null;
    if (!flow) throw new AppError(404, 'NOT_FOUND', '未找到该会话记录，可能已超过保留期限。');
    res.json(flow);
  });
  app.get('/api/audit/insights', (req, res) => {
    res.json(audit.getInsights(queryString(req.query.range) ?? '3h'));
  });

  // ── Change workflow ───────────────────────────────────────────────────────
  app.get('/api/changes', (_req, res) => {
    res.json(changes.getState());
  });
  app.post('/api/changes', requireRole('admin', 'operator'), async (req, res) => {
    const change = await changes.stage(req.body, req.user!, ipOf(req));
    res.status(201).json({ change });
  });
  app.post('/api/changes/:id/apply', requirePermission('changes.apply'), async (req, res) => {
    if (req.user!.mfaEnabled === true) {
      // High-risk apply is gated for MFA-enabled users. The TOTP time step is consumed before the
      // change is attempted, so a failed apply still burns the code. Confirm is not re-gated.
      const candidate = req.body !== null && typeof req.body === 'object' && !Array.isArray(req.body)
        ? (req.body as Record<string, unknown>)
        : {};
      const supplied = candidate.totpCode;
      const missing = supplied === undefined || supplied === null || (typeof supplied === 'string' && supplied.trim() === '');
      if (missing) {
        throw new AppError(403, 'MFA_REQUIRED', '此高风险操作需要身份验证器动态码。', { mfaRequired: true });
      }
      const parsed = mfaActionSchema.safeParse(req.body);
      if (!parsed.success) throw new AppError(400, 'MFA_INVALID_CODE', '请输入身份验证器中的 6 位动态码。');
      mfa.verifyForAction(req.user!.id, parsed.data.totpCode);
    }
    const change = await changes.apply(paramString(req.params.id), req.user!, ipOf(req));
    res.json({ change });
  });
  app.post('/api/changes/:id/confirm', requirePermission('changes.apply'), async (req, res) => {
    const result = await changes.confirm(paramString(req.params.id), req.user!, ipOf(req));
    res.json(result);
  });
  app.post('/api/changes/:id/discard', requireRole('admin', 'operator'), async (req, res) => {
    const id = paramString(req.params.id);
    const staged = changes.getState().staged.find((item) => item.id === id);
    if (staged && !changes.canDiscard(staged, req.user!)) {
      throw new AppError(403, 'FORBIDDEN', '只能放弃由自己暂存的更改。');
    }
    const change = await changes.discard(id, req.user!, ipOf(req));
    res.json({ change });
  });

  app.post('/api/security/events/:id/resolve', requireRole('admin', 'operator'), async (req, res) => {
    const parsed = resolveSchema.safeParse(req.body);
    if (!parsed.success) throw new AppError(400, 'VALIDATION_ERROR', '请提供 resolved 布尔值。');
    const eventId = paramString(req.params.id);
    await router.resolveEvent(eventId, parsed.data.resolved);
    trail.log({
      actorId: req.user!.id,
      actorName: req.user!.displayName,
      action: 'security.event.resolved',
      target: eventId,
      detail: parsed.data.resolved ? '标记为已处理' : '重新打开事件',
      ip: ipOf(req),
    });
    res.json({ ok: true });
  });

  // ── API fallbacks & error boundary ────────────────────────────────────────
  app.use('/api', (_req, _res, next) => {
    next(new AppError(404, 'NOT_FOUND', '接口不存在。'));
  });

  if (config.nodeEnv !== 'test') {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexFile = path.join(distDir, 'index.html');
    if (fs.existsSync(indexFile)) {
      app.use(express.static(distDir, { index: false, maxAge: '1h' }));
      app.use((req, res, next) => {
        if (req.method === 'GET' && !req.path.startsWith('/api') && req.accepts('html') && !path.extname(req.path)) {
          res.setHeader('Cache-Control', 'no-cache');
          res.sendFile(indexFile);
          return;
        }
        next();
      });
    }
  }

  app.use((_req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: '资源不存在。' } });
  });

  app.use((error: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return;
    if (error instanceof AppError) {
      if (error.code === 'FORBIDDEN') {
        logSecurityEvent(req, 'authz.denied', `${req.method} ${req.originalUrl.split('?')[0]}`, error.message);
      } else if (error.code === 'CSRF_FAILED') {
        logSecurityEvent(req, 'csrf.rejected', `${req.method} ${req.originalUrl.split('?')[0]}`, error.message);
      }
      res.status(error.status).json({ error: { code: error.code, message: error.message, details: error.details } });
      return;
    }
    if (error instanceof RouterApiError) {
      res.status(502).json({ error: { code: 'VYOS_API_ERROR', message: error.message } });
      return;
    }
    const candidate = error as { type?: string; status?: number; message?: string };
    if (candidate?.type === 'entity.parse.failed') {
      res.status(400).json({ error: { code: 'INVALID_JSON', message: '请求体不是有效的 JSON。' } });
      return;
    }
    if (candidate?.type === 'entity.too.large') {
      res.status(413).json({ error: { code: 'PAYLOAD_TOO_LARGE', message: '请求体超过大小限制。' } });
      return;
    }
    // body-parser reports unsupported charsets/encodings and malformed compressed bodies with a 4xx status.
    if (typeof candidate?.status === 'number' && candidate.status >= 400 && candidate.status < 500) {
      if (candidate.status === 415) {
        res.status(415).json({ error: { code: 'UNSUPPORTED_MEDIA_TYPE', message: '请求的字符集或内容编码不受支持。' } });
      } else if (candidate.status === 413) {
        res.status(413).json({ error: { code: 'PAYLOAD_TOO_LARGE', message: '请求体超过大小限制。' } });
      } else {
        res.status(400).json({ error: { code: 'INVALID_REQUEST', message: '请求体或内容编码无效。' } });
      }
      return;
    }
    process.stderr.write(`[vantage] unexpected error: ${errorMessage(error)}\n`);
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: '服务器处理请求时发生错误。' } });
  });

  let closed = false;
  return {
    app,
    db,
    close: async () => {
      if (closed) return;
      closed = true;
      for (const timer of intervals) clearInterval(timer);
      await changes.whenIdle();
      changes.dispose();
      if (collector) await collector.close();
      secureDatabaseFiles(config.dbPath);
      closeDatabase(db);
    },
  };
}

export function isDemoMode(config: AppConfig): boolean {
  return config.mode === 'demo';
}

export type { OperatingMode, SessionUser };
