import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { AppConfig } from './config';
import type { Db } from './db';
import { AppError } from './errors';
import type { Role, SessionUser } from '../shared/types';

export const SESSION_COOKIE = 'vantage_session';
const SCRYPT_N = 16384;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const KEY_LENGTH = 64;

export function hashPassword(password: string): string {
  const salt = randomBytes(16);
  const hash = scryptSync(password, salt, KEY_LENGTH, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('hex')}$${hash.toString('hex')}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return false;
  const n = Number(parts[1]);
  const r = Number(parts[2]);
  const p = Number(parts[3]);
  if (![n, r, p].every(Number.isInteger) || n > 131072 || r > 32 || p > 16) return false;
  try {
    const salt = Buffer.from(parts[4], 'hex');
    const expected = Buffer.from(parts[5], 'hex');
    const actual = scryptSync(password, salt, expected.length, { N: n, r, p });
    return actual.length === expected.length && timingSafeEqual(actual, expected);
  } catch {
    return false;
  }
}

// A fixed hash makes the "unknown user" path cost roughly the same as a real verification.
const DUMMY_HASH = hashPassword('not-a-real-password');

export function seedUsers(db: Db, config: AppConfig): void {
  const now = Date.now();
  const accounts =
    config.mode === 'demo'
      ? config.demoAccounts
      : [{ username: config.adminUser, password: config.adminPassword ?? '', role: 'admin' as Role, displayName: '路由器管理员' }];
  for (const account of accounts) {
    db.prepare(
      `INSERT INTO users(username, password_hash, display_name, role, created_at)
       VALUES(?, ?, ?, ?, ?)
       ON CONFLICT(username) DO UPDATE SET password_hash = excluded.password_hash,
         display_name = excluded.display_name, role = excluded.role`,
    ).run(account.username, hashPassword(account.password), account.displayName, account.role, now);
  }
}

export function hashToken(token: string): string {
  return createHash('sha256').update(token).digest('hex');
}

export class AuthService {
  private readonly db: Db;
  private readonly config: AppConfig;

  constructor(db: Db, config: AppConfig) {
    this.db = db;
    this.config = config;
  }

  verifyCredentials(username: string, password: string): SessionUser | null {
    const row = this.db
      .prepare('SELECT id, username, password_hash, display_name, role FROM users WHERE username = ?')
      .get(username) as
      | { id: number; username: string; password_hash: string; display_name: string; role: Role }
      | undefined;
    if (!row) {
      verifyPassword(password, DUMMY_HASH);
      return null;
    }
    if (!verifyPassword(password, row.password_hash)) return null;
    return { id: row.id, username: row.username, displayName: row.display_name, role: row.role };
  }

  createSession(user: SessionUser, req: Request, res: Response): void {
    const token = randomBytes(32).toString('base64url');
    const now = Date.now();
    const ttlMs = this.config.sessionTtlHours * 3600 * 1000;
    this.db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now);
    this.db
      .prepare('INSERT INTO sessions(token_hash, user_id, created_at, expires_at, ip, user_agent) VALUES(?, ?, ?, ?, ?, ?)')
      .run(hashToken(token), user.id, now, now + ttlMs, req.ip ?? null, String(req.get('user-agent') ?? '').slice(0, 200));
    res.cookie(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: this.config.cookieSecure,
      path: '/',
      maxAge: ttlMs,
    });
  }

  resolveSession(req: Request): SessionUser | null {
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token !== 'string' || token.length < 20) return null;
    const row = this.db
      .prepare(
        `SELECT u.id, u.username, u.display_name, u.role, s.expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`,
      )
      .get(hashToken(token)) as
      | { id: number; username: string; display_name: string; role: Role; expires_at: number }
      | undefined;
    if (!row) return null;
    if (row.expires_at < Date.now()) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
      return null;
    }
    return { id: row.id, username: row.username, displayName: row.display_name, role: row.role };
  }

  destroySession(req: Request, res: Response): void {
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token === 'string') {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    }
    res.clearCookie(SESSION_COOKIE, { httpOnly: true, sameSite: 'strict', secure: this.config.cookieSecure, path: '/' });
  }
}

export function requireAuth(req: Request, _res: Response, next: NextFunction): void {
  if (!req.user) {
    next(new AppError(401, 'UNAUTHENTICATED', '请先登录控制台。'));
    return;
  }
  next();
}

export function requireRole(...roles: Role[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      next(new AppError(401, 'UNAUTHENTICATED', '请先登录控制台。'));
      return;
    }
    if (!roles.includes(req.user.role)) {
      next(new AppError(403, 'FORBIDDEN', '当前账号没有执行此操作的权限。'));
      return;
    }
    next();
  };
}

interface Attempt {
  failures: number;
  windowStart: number;
  blockedUntil: number;
}

export class LoginThrottle {
  private readonly attempts = new Map<string, Attempt>();
  private readonly windowMs = 15 * 60 * 1000;
  private readonly maxFailures = 5;

  check(key: string): void {
    const entry = this.attempts.get(key);
    if (!entry) return;
    const now = Date.now();
    if (entry.blockedUntil > now) {
      const retry = Math.ceil((entry.blockedUntil - now) / 1000);
      throw new AppError(429, 'LOGIN_THROTTLED', `尝试次数过多，请在 ${retry} 秒后重试。`, { retryAfter: retry });
    }
    if (now - entry.windowStart > this.windowMs) this.attempts.delete(key);
  }

  fail(key: string): void {
    const now = Date.now();
    const entry = this.attempts.get(key);
    if (!entry || now - entry.windowStart > this.windowMs) {
      this.attempts.set(key, { failures: 1, windowStart: now, blockedUntil: 0 });
    } else {
      entry.failures += 1;
      if (entry.failures >= this.maxFailures) entry.blockedUntil = now + this.windowMs;
    }
    if (this.attempts.size > 2000) {
      for (const [k, v] of this.attempts) {
        if (v.windowStart < now - this.windowMs && v.blockedUntil < now) this.attempts.delete(k);
      }
    }
  }

  succeed(key: string): void {
    this.attempts.delete(key);
  }
}
