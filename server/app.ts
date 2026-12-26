import { createHash, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import cookieParser from 'cookie-parser';
import express, { type NextFunction, type Request, type Response } from 'express';
import { z } from 'zod';
import type { AppConfig } from './config';
import { closeDatabase, openDatabase, type Db } from './db';
import { AppError, errorMessage } from './errors';
import { AuthService, LoginThrottle, requireAuth, requireRole, seedUsers } from './auth';
import { AuditService, type FlowQuery } from './audit/service';
import { AuditTrail } from './audit/trail';
import { parseIngestBody } from './audit/ingest';
import { startNetflowCollector, type NetflowCollector } from './audit/netflow';
import { ChangeService } from './changes/service';
import { DemoRouterService } from './routers/demo';
import { VyosRouterService } from './routers/live';
import type { RouterService } from './routers/types';
import { RouterApiError, VyosClient } from './vyos/client';
import { generateLiveFlow, generateSeedFlows } from './demo/flows';
import type { AuthInfo, FlowRange, Meta, OperatingMode, SessionUser } from '../shared/types';

export interface Application {
  app: express.Express;
  db: Db;
  close: () => Promise<void>;
}

const loginSchema = z.object({ username: z.string().trim().min(1).max(64), password: z.string().min(1).max(256) }).strict();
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

function flowQueryFrom(req: Request): FlowQuery {
  const range = queryString(req.query.range);
  return {
    range: (range === '1h' || range === '3h' || range === '24h' ? range : '3h') as FlowRange,
    q: queryString(req.query.q),
    category: queryString(req.query.category),
    risk: queryString(req.query.risk),
    action: queryString(req.query.action),
    clientId: queryString(req.query.clientId),
    page: queryString(req.query.page) ? Number(queryString(req.query.page)) : undefined,
    pageSize: queryString(req.query.pageSize) ? Number(queryString(req.query.pageSize)) : undefined,
  };
}

function bearerMatches(header: string | undefined, token: string): boolean {
  if (!header?.startsWith('Bearer ')) return false;
  const supplied = createHash('sha256').update(header.slice(7)).digest();
  const expected = createHash('sha256').update(token).digest();
  return timingSafeEqual(supplied, expected);
}

export async function createApplication(config: AppConfig): Promise<Application> {
  const db = openDatabase(config);
  seedUsers(db, config);
  const auth = new AuthService(db, config);
  const throttle = new LoginThrottle();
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
  await changes.initialize();
  audit.cleanup();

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
  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());
  app.use((req, _res, next) => {
    req.user = auth.resolveSession(req);
    next();
  });

  // Machine-to-machine telemetry ingestion authenticates with a bearer token, not a browser cookie.
  app.post('/api/ingest/flows', (req, res) => {
    if (!config.ingestToken) throw new AppError(404, 'NOT_FOUND', '流记录接入未启用。');
    if (!bearerMatches(req.get('authorization'), config.ingestToken)) {
      throw new AppError(401, 'UNAUTHENTICATED', '接入令牌无效。');
    }
    const flows = parseIngestBody(req.body);
    const accepted = audit.insertFlows(flows);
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
    const contentType = req.get('content-type') ?? '';
    if (req.method !== 'DELETE' && !contentType.toLowerCase().includes('application/json')) {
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
      demoAccounts:
        config.mode === 'demo'
          ? config.demoAccounts.map((account) => ({ ...account }))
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
    const username = parsed.data.username;
    const key = `${req.ip ?? 'unknown'}|${username.toLowerCase()}`;
    throttle.check(key);
    const user = auth.verifyCredentials(username, parsed.data.password);
    if (!user) {
      throttle.fail(key);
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
    throttle.succeed(key);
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

  app.post('/api/auth/logout', (req, res) => {
    if (req.user) {
      trail.log({ actorId: req.user.id, actorName: req.user.displayName, action: 'auth.logout', target: req.user.username, ip: ipOf(req) });
    }
    auth.destroySession(req, res);
    res.json({ ok: true });
  });

  // ── Read APIs ─────────────────────────────────────────────────────────────
  app.use('/api', requireAuth);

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
  app.get('/api/config/running', requireRole('admin'), async (_req, res) => {
    res.json({ text: await router.getConfigText() });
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
    const page = Math.max(1, Number(queryString(req.query.page) ?? 1) || 1);
    const pageSize = Math.min(100, Math.max(1, Number(queryString(req.query.pageSize) ?? 30) || 30));
    res.json(trail.list(page, pageSize));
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
  app.post('/api/changes/:id/apply', requireRole('admin'), async (req, res) => {
    const change = await changes.apply(paramString(req.params.id), req.user!, ipOf(req));
    res.json({ change });
  });
  app.post('/api/changes/:id/confirm', requireRole('admin'), async (req, res) => {
    const result = await changes.confirm(paramString(req.params.id), req.user!, ipOf(req));
    res.json(result);
  });
  app.post('/api/changes/:id/discard', requireRole('admin', 'operator'), (req, res) => {
    const id = paramString(req.params.id);
    const staged = changes.getState().staged.find((item) => item.id === id);
    if (staged && !changes.canDiscard(staged, req.user!)) {
      throw new AppError(403, 'FORBIDDEN', '只能放弃由自己暂存的更改。');
    }
    const change = changes.discard(id, req.user!, ipOf(req));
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
        if (req.method === 'GET' && !req.path.startsWith('/api') && req.accepts('html')) {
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

  app.use((error: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (res.headersSent) return;
    if (error instanceof AppError) {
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
      changes.dispose();
      if (collector) await collector.close();
      closeDatabase(db);
    },
  };
}

export function isDemoMode(config: AppConfig): boolean {
  return config.mode === 'demo';
}

export type { OperatingMode, SessionUser };
