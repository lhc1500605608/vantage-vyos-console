import { createHash, randomBytes, scryptSync, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { AppConfig } from './config';
import { withTransaction, type Db } from './db';
import { AppError } from './errors';
import { isMfaEnrollmentRequired } from './mfa-policy';
import { PERMISSIONS, defaultPermissionsForRole, hasPermission, isPermission, type Permission } from '../shared/permissions';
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

interface StoredUserRow {
  id: number;
  username: string;
  password_hash: string;
  display_name: string;
  role: Role;
  enabled: number;
  totp_enabled?: number;
}

export function loadUserPermissions(db: Db, userId: number, role: Role): Permission[] {
  if (role === 'admin') return [...PERMISSIONS];
  const rows = db.prepare('SELECT permission FROM user_permissions WHERE user_id = ? ORDER BY permission').all(userId) as { permission: string }[];
  return rows.map((row) => row.permission).filter(isPermission);
}

export function revokeUserSessions(db: Db, userId: number): void {
  db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
}

export interface UserMfaFacts {
  totpEnabled: boolean;
  passkeyCount: number;
  recoveryCodesRemaining: number;
  /** Primary-factor status: TOTP or at least one passkey. Recovery codes alone never enable MFA. */
  mfaEnabled: boolean;
}

/** Loads current MFA enrollment facts. Pass `totpEnabled` when the caller already selected `users.totp_enabled`. */
export function loadUserMfaFacts(db: Db, userId: number, totpEnabled?: boolean | number): UserMfaFacts {
  let totp = typeof totpEnabled === 'boolean' ? totpEnabled : totpEnabled === 1;
  if (totpEnabled === undefined) {
    const row = db.prepare('SELECT totp_enabled FROM users WHERE id = ?').get(userId) as { totp_enabled: number } | undefined;
    totp = row?.totp_enabled === 1;
  }
  const passkeys = db.prepare('SELECT COUNT(*) AS n FROM webauthn_credentials WHERE user_id = ?').get(userId) as { n: number };
  const recovery = db
    .prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL')
    .get(userId) as { n: number };
  const passkeyCount = Number(passkeys.n);
  return {
    totpEnabled: totp,
    passkeyCount,
    recoveryCodesRemaining: Number(recovery.n),
    mfaEnabled: totp || passkeyCount > 0,
  };
}

/**
 * Builds the canonical SessionUser from current database state, including MFA enrollment and policy
 * requirement. Callers remain responsible for session/password/challenge checks.
 */
export function buildSessionUser(db: Db, config: Pick<AppConfig, 'mfaPolicy'>, userId: number): SessionUser | null {
  const row = db
    .prepare('SELECT id, username, display_name, role, enabled, totp_enabled FROM users WHERE id = ?')
    .get(userId) as
    | { id: number; username: string; display_name: string; role: Role; enabled: number; totp_enabled: number }
    | undefined;
  if (!row) return null;
  const facts = loadUserMfaFacts(db, row.id, row.totp_enabled === 1);
  const permissions = loadUserPermissions(db, row.id, row.role);
  const enabled = row.enabled === 1;
  return {
    id: row.id,
    username: row.username,
    displayName: row.display_name,
    role: row.role,
    enabled,
    permissions,
    mfaEnabled: facts.mfaEnabled,
    mfaEnrollmentRequired: isMfaEnrollmentRequired(config.mfaPolicy, {
      role: row.role,
      permissions,
      enabled,
      mfaEnabled: facts.mfaEnabled,
    }),
  };
}

/**
 * Seeds demo accounts or the live bootstrap administrator. `migratedFromDemo` is true only when
 * prepareDatabaseMode detected a demo→live transition; normal live restarts keep custom users and sessions.
 */
export function seedUsers(db: Db, config: AppConfig, migratedFromDemo = false): void {
  const now = Date.now();
  const insertPermission = db.prepare(
    'INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)',
  );
  if (config.mode === 'live') {
    const bootstrapPassword = config.adminPassword ?? '';
    withTransaction(db, () => {
      if (migratedFromDemo) {
        // A database previously used for demo must never carry demo accounts, grants or sessions into live mode.
        db.prepare('DELETE FROM sessions').run();
        db.prepare('DELETE FROM user_permissions').run();
        db.prepare('DELETE FROM users').run();
      }
      const existing = db
        .prepare('SELECT id, username, password_hash, display_name, role, enabled, totp_enabled FROM users WHERE username = ?')
        .get(config.adminUser) as StoredUserRow | undefined;
      if (!existing) {
        db.prepare(
          `INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled)
           VALUES(?, ?, ?, ?, ?, ?, 1)`,
        ).run(config.adminUser, hashPassword(bootstrapPassword), '路由器管理员', 'admin' satisfies Role, now, now);
        return;
      }
      const passwordChanged = !verifyPassword(bootstrapPassword, existing.password_hash);
      if (passwordChanged) {
        // Rotating DASHBOARD_ADMIN_PASSWORD is the documented recovery path for the bootstrap admin:
        // it also clears MFA so a lost authenticator cannot lock the sole administrator out.
        db.prepare(
          `UPDATE users
           SET password_hash = ?, display_name = ?, role = 'admin', enabled = 1, updated_at = ?,
               totp_secret = NULL, totp_pending_secret = NULL, totp_pending_expires_at = NULL,
               totp_last_step = NULL, totp_enabled = 0
           WHERE id = ?`,
        ).run(hashPassword(bootstrapPassword), '路由器管理员', now, existing.id);
        db.prepare('DELETE FROM mfa_challenges WHERE user_id = ?').run(existing.id);
        db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(existing.id);
        db.prepare('DELETE FROM webauthn_credentials WHERE user_id = ?').run(existing.id);
        db.prepare('DELETE FROM webauthn_action_tokens WHERE user_id = ?').run(existing.id);
        revokeUserSessions(db, existing.id);
      } else if (existing.role !== 'admin' || existing.enabled !== 1) {
        db.prepare(`UPDATE users SET role = 'admin', enabled = 1, updated_at = ? WHERE id = ?`).run(now, existing.id);
        revokeUserSessions(db, existing.id);
      }
      // Admin permissions are implicit; any stored grants on the bootstrap account are irrelevant.
      db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(existing.id);
    });
    return;
  }
  withTransaction(db, () => {
    for (const account of config.demoAccounts) {
      const existing = db.prepare('SELECT id, role FROM users WHERE username = ?').get(account.username) as
        | { id: number; role: Role }
        | undefined;
      if (!existing) {
        const result = db
          .prepare(
            `INSERT INTO users(username, password_hash, display_name, role, created_at, enabled)
             VALUES(?, ?, ?, ?, ?, 1)`,
          )
          .run(account.username, hashPassword(account.password), account.displayName, account.role, now);
        const userId = Number(result.lastInsertRowid);
        if (account.role !== 'admin') {
          for (const permission of defaultPermissionsForRole(account.role)) insertPermission.run(userId, permission, now);
        }
        continue;
      }
      // Demo reseeding intentionally leaves all TOTP columns untouched so an enrolled built-in user
      // keeps MFA across normal restarts; test isolation relies on fresh databases instead.
      db.prepare(
        `UPDATE users SET password_hash = ?, display_name = ?, role = ?, enabled = 1 WHERE id = ?`,
      ).run(hashPassword(account.password), account.displayName, account.role, existing.id);
      if (existing.role !== account.role) {
        db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(existing.id);
        if (account.role !== 'admin') {
          for (const permission of defaultPermissionsForRole(account.role)) insertPermission.run(existing.id, permission, now);
        }
      } else if (account.role === 'admin') {
        db.prepare('DELETE FROM user_permissions WHERE user_id = ?').run(existing.id);
      }
    }
  });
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
      .prepare('SELECT id, username, password_hash, display_name, role, enabled, totp_enabled FROM users WHERE username = ?')
      .get(username) as StoredUserRow | undefined;
    if (!row) {
      verifyPassword(password, DUMMY_HASH);
      return null;
    }
    if (!verifyPassword(password, row.password_hash)) return null;
    if (row.enabled !== 1) return null;
    return buildSessionUser(this.db, this.config, row.id);
  }

  createSession(user: SessionUser, req: Request, res: Response): void {
    const token = randomBytes(32).toString('base64url');
    const now = Date.now();
    const ttlMs = this.config.sessionTtlHours * 3600 * 1000;
    this.db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now);
    this.db
      .prepare('INSERT INTO sessions(token_hash, user_id, created_at, expires_at, ip, user_agent) VALUES(?, ?, ?, ?, ?, ?)')
      .run(hashToken(token), user.id, now, now + ttlMs, req.ip ?? null, String(req.get('user-agent') ?? '').slice(0, 200));
    // Scoped to /api so the session token is never sent to container web UIs on other ports of this host.
    res.cookie(SESSION_COOKIE, token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: this.config.cookieSecure,
      path: '/api',
      maxAge: ttlMs,
    });
  }

  resolveSession(req: Request): SessionUser | null {
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token !== 'string' || token.length < 20) return null;
    const tokenHash = hashToken(token);
    const row = this.db
      .prepare(
        `SELECT u.id, u.username, u.display_name, u.role, u.enabled, u.totp_enabled, s.expires_at
         FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?`,
      )
      .get(tokenHash) as
      | { id: number; username: string; display_name: string; role: Role; enabled: number; totp_enabled: number; expires_at: number }
      | undefined;
    if (!row) return null;
    if (row.expires_at < Date.now() || row.enabled !== 1) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      return null;
    }
    // Grants, MFA state and policy requirements are reloaded on every request so changes take effect immediately.
    const user = buildSessionUser(this.db, this.config, row.id);
    if (!user) {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
      return null;
    }
    return user;
  }

  destroySession(req: Request, res: Response): void {
    const token = req.cookies?.[SESSION_COOKIE];
    if (typeof token === 'string') {
      this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(hashToken(token));
    }
    res.clearCookie(SESSION_COOKIE, {
      httpOnly: true,
      sameSite: 'strict',
      secure: this.config.cookieSecure,
      path: '/api',
    });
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

export function requestHasPermission(req: Request, permission: Permission): boolean {
  return hasPermission(req.user, permission);
}

/** Allows the request when the user holds at least one of the listed permissions; admins always pass. */
export function requirePermission(...permissions: Permission[]) {
  return (req: Request, _res: Response, next: NextFunction): void => {
    if (!req.user) {
      next(new AppError(401, 'UNAUTHENTICATED', '请先登录控制台。'));
      return;
    }
    if (!permissions.some((permission) => hasPermission(req.user, permission))) {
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

  constructor(
    private readonly maxFailures = 5,
    private readonly windowMs = 15 * 60 * 1000,
    private readonly maxEntries = 5000,
  ) {}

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

  private makeRoom(now: number): boolean {
    for (const [key, entry] of this.attempts) {
      if (entry.blockedUntil <= now && now - entry.windowStart > this.windowMs) this.attempts.delete(key);
    }
    while (this.attempts.size >= this.maxEntries) {
      // Never evict a still-blocked key: flooding new usernames must not lift an active lockout.
      const removable = [...this.attempts].find(([, entry]) => entry.blockedUntil <= now);
      if (!removable) return false;
      this.attempts.delete(removable[0]);
    }
    return true;
  }

  fail(key: string): void {
    const now = Date.now();
    const entry = this.attempts.get(key);
    if (!entry || now - entry.windowStart > this.windowMs) {
      if (entry) this.attempts.delete(key);
      if (!this.makeRoom(now)) return;
      this.attempts.set(key, { failures: 1, windowStart: now, blockedUntil: 0 });
    } else {
      entry.failures += 1;
      if (entry.failures >= this.maxFailures) entry.blockedUntil = now + this.windowMs;
    }
  }

  succeed(key: string): void {
    this.attempts.delete(key);
  }
}

interface RateWindow {
  start: number;
  count: number;
}

/** Bounds total password-verification work per source, including successful logins. */
export class LoginRateGate {
  private readonly windows = new Map<string, RateWindow>();

  constructor(
    private readonly maxRequests = 30,
    private readonly windowMs = 60_000,
    private readonly maxEntries = 10_000,
    private readonly limitedCode = 'LOGIN_RATE_LIMITED',
    private readonly limitedMessage = '登录请求过于频繁，请稍后重试。',
  ) {}

  consume(key: string): void {
    const now = Date.now();
    let entry = this.windows.get(key);
    if (!entry || now - entry.start >= this.windowMs) {
      if (!entry) {
        for (const [existing, window] of this.windows) {
          if (now - window.start >= this.windowMs) this.windows.delete(existing);
        }
        if (this.windows.size >= this.maxEntries) {
          throw new AppError(429, this.limitedCode, this.limitedMessage, { retryAfter: Math.ceil(this.windowMs / 1000) });
        }
      }
      entry = { start: now, count: 0 };
      this.windows.set(key, entry);
    }
    if (entry.count >= this.maxRequests) {
      const retryAfter = Math.max(1, Math.ceil((entry.start + this.windowMs - now) / 1000));
      throw new AppError(429, this.limitedCode, this.limitedMessage, { retryAfter });
    }
    entry.count += 1;
  }
}
