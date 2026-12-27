import { randomBytes } from 'node:crypto';
import type { AppConfig } from './config';
import { hashToken, loadUserPermissions, revokeUserSessions, verifyPassword } from './auth';
import { decryptSecretWithContext, encryptSecretWithContext, parseDataKey, type DataKey } from './data-crypto';
import { withTransaction, type Db } from './db';
import { AppError } from './errors';
import { generateTotpSecret, totpUri, verifyTotp } from './totp';
import type { MfaDisableResult, MfaEnableResult, MfaSetupResult, MfaStatus, Role, SessionUser } from '../shared/types';

export const MFA_CONTEXT = 'vantage.mfa.v1';
export const MFA_PENDING_TTL_MS = 10 * 60_000;
export const MFA_CHALLENGE_TTL_MS = 5 * 60_000;
export const MFA_MAX_CHALLENGE_ATTEMPTS = 5;
const MFA_ISSUER = 'Vantage';

interface MfaUserRow {
  id: number;
  username: string;
  display_name: string;
  role: Role;
  enabled: number;
  totp_enabled: number;
  totp_secret: string | null;
  totp_pending_secret: string | null;
  totp_pending_expires_at: number | null;
  totp_last_step: number | null;
  password_hash?: string;
}

interface ChallengeRow {
  token_hash: string;
  user_id: number;
  expires_at: number;
  attempts: number;
}

function unavailable(): AppError {
  return new AppError(
    503,
    'MFA_UNAVAILABLE',
    '多因素认证暂时不可用：未配置有效的 VANTAGE_DATA_KEY，无法加密、解密或校验 TOTP 配置。请配置正确的数据加密密钥后重试。',
  );
}

function invalidChallenge(): AppError {
  return new AppError(401, 'MFA_CHALLENGE_INVALID', 'MFA 验证请求无效或已过期，请重新登录。');
}

function invalidLoginCode(attemptsRemaining: number): AppError {
  return new AppError(401, 'MFA_INVALID_CODE', '动态验证码不正确、已过期或已被使用，请重试。', { attemptsRemaining });
}

function invalidActionCode(): AppError {
  return new AppError(400, 'MFA_INVALID_CODE', '动态验证码不正确、已过期或已被使用，请等待下一个动态码后重试。');
}

/**
 * TOTP MFA for local users. Secrets are encrypted at rest with the vault-style domain-separated
 * key, login challenges store only SHA-256 token hashes, and every TOTP code step is single-use.
 */
export class MfaService {
  private readonly key: DataKey | null;

  constructor(private readonly db: Db, config: Pick<AppConfig, 'vantageDataKey'>) {
    this.key = parseDataKey(config.vantageDataKey);
  }

  available(): boolean {
    return this.key !== null;
  }

  cleanupExpired(now: number = Date.now()): number {
    // Expired but never confirmed enrollments are unusable immediately; clear their ciphertext too.
    this.db
      .prepare(
        'UPDATE users SET totp_pending_secret = NULL, totp_pending_expires_at = NULL WHERE totp_enabled = 0 AND totp_pending_expires_at IS NOT NULL AND totp_pending_expires_at <= ?',
      )
      .run(now);
    const result = this.db.prepare('DELETE FROM mfa_challenges WHERE expires_at <= ?').run(now);
    return Number(result.changes);
  }

  private encrypt(plaintext: string): string {
    const key = this.key;
    if (!key) throw unavailable();
    return encryptSecretWithContext(plaintext, key, MFA_CONTEXT);
  }

  private decrypt(ciphertext: string): string {
    const key = this.key;
    if (!key) throw unavailable();
    try {
      return decryptSecretWithContext(ciphertext, key, MFA_CONTEXT);
    } catch {
      // Never surface ciphertext or the underlying crypto error to API callers.
      throw new AppError(
        503,
        'MFA_UNAVAILABLE',
        '多因素认证配置无法使用当前 VANTAGE_DATA_KEY 解密，请检查数据密钥是否与启用时一致。',
      );
    }
  }

  private findUser(userId: number, withPassword = false): MfaUserRow | undefined {
    const passwordColumn = withPassword ? ', password_hash' : '';
    return this.db
      .prepare(
        `SELECT id, username, display_name, role, enabled, totp_enabled, totp_secret,
                totp_pending_secret, totp_pending_expires_at, totp_last_step${passwordColumn}
         FROM users WHERE id = ?`,
      )
      .get(userId) as MfaUserRow | undefined;
  }

  status(userId: number): MfaStatus {
    const row = this.db.prepare('SELECT totp_enabled FROM users WHERE id = ?').get(userId) as
      | { totp_enabled: number }
      | undefined;
    return { available: this.available(), enabled: row?.totp_enabled === 1 };
  }

  /** Starts or restarts enrollment. Returns the raw secret exactly once; only ciphertext is persisted. */
  setup(userId: number, username: string): MfaSetupResult {
    if (!this.key) throw unavailable();
    const row = this.findUser(userId);
    if (!row) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    if (row.totp_enabled === 1) throw new AppError(409, 'MFA_ALREADY_ENABLED', '多因素认证已启用，如需更换请先停用。');
    const secret = generateTotpSecret();
    const now = Date.now();
    const expiresAt = now + MFA_PENDING_TTL_MS;
    const result = this.db
      .prepare(
        'UPDATE users SET totp_pending_secret = ?, totp_pending_expires_at = ?, totp_last_step = NULL WHERE id = ? AND totp_enabled = 0',
      )
      .run(this.encrypt(secret), expiresAt, userId);
    if (Number(result.changes) !== 1) throw new AppError(409, 'MFA_ALREADY_ENABLED', '多因素认证已启用，如需更换请先停用。');
    return { secret, otpauthUri: totpUri(MFA_ISSUER, `${MFA_ISSUER}:${username}`, secret), expiresAt };
  }

  /** Confirms the pending enrollment with a live code. The successful code step is marked consumed. */
  enable(userId: number, code: string): MfaEnableResult {
    if (!this.key) throw unavailable();
    const row = this.findUser(userId);
    if (!row) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    if (row.totp_enabled === 1) throw new AppError(409, 'MFA_ALREADY_ENABLED', '多因素认证已启用。');
    const now = Date.now();
    if (!row.totp_pending_secret || row.totp_pending_expires_at === null || row.totp_pending_expires_at <= now) {
      if (row.totp_pending_secret) {
        this.db
          .prepare('UPDATE users SET totp_pending_secret = NULL, totp_pending_expires_at = NULL WHERE id = ? AND totp_enabled = 0')
          .run(userId);
      }
      throw new AppError(400, 'MFA_SETUP_EXPIRED', '多因素认证设置已过期，请重新生成二维码。');
    }
    const pendingCiphertext = row.totp_pending_secret;
    const secret = this.decrypt(pendingCiphertext);
    const verified = verifyTotp(secret, code, now, null);
    if (!verified.valid || verified.step === undefined) {
      throw new AppError(400, 'MFA_INVALID_CODE', '动态验证码不正确或已过期，请重新输入。');
    }
    const result = this.db
      .prepare(
        `UPDATE users
         SET totp_secret = ?, totp_enabled = 1, totp_last_step = ?,
             totp_pending_secret = NULL, totp_pending_expires_at = NULL, updated_at = ?
         WHERE id = ? AND totp_enabled = 0 AND totp_pending_secret = ?`,
      )
      .run(pendingCiphertext, verified.step, now, userId, pendingCiphertext);
    if (Number(result.changes) !== 1) throw new AppError(409, 'MFA_ALREADY_ENABLED', '多因素认证已启用，请刷新后重试。');
    return { ok: true, enabled: true };
  }

  /** Disabling requires the current password and a fresh TOTP code; it keeps the current session. */
  disable(userId: number, password: string, code: string): MfaDisableResult {
    if (!this.key) throw unavailable();
    const row = this.findUser(userId, true);
    if (!row) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
    if (!verifyPassword(password, row.password_hash ?? '')) {
      throw new AppError(401, 'INVALID_CREDENTIALS', '密码不正确。');
    }
    if (row.totp_enabled !== 1 || !row.totp_secret) {
      throw new AppError(409, 'MFA_NOT_ENABLED', '当前账号尚未启用多因素认证。');
    }
    const currentCiphertext = row.totp_secret;
    const secret = this.decrypt(currentCiphertext);
    const now = Date.now();
    const verified = verifyTotp(secret, code, now, row.totp_last_step);
    if (!verified.valid || verified.step === undefined) throw invalidActionCode();
    let cleared = false;
    withTransaction(this.db, () => {
      const result = this.db
        .prepare(
          `UPDATE users
           SET totp_secret = NULL, totp_pending_secret = NULL, totp_pending_expires_at = NULL,
               totp_last_step = NULL, totp_enabled = 0, updated_at = ?
           WHERE id = ? AND totp_enabled = 1 AND totp_secret = ?`,
        )
        .run(now, userId, currentCiphertext);
      if (Number(result.changes) === 1) {
        this.db.prepare('DELETE FROM mfa_challenges WHERE user_id = ?').run(userId);
        cleared = true;
      }
    });
    if (!cleared) throw new AppError(409, 'MFA_NOT_ENABLED', '当前账号尚未启用多因素认证。');
    return { ok: true, enabled: false };
  }

  /** Administrative or recovery reset: clears every TOTP field, challenges and all sessions. Needs no data key. */
  reset(userId: number, now: number = Date.now()): boolean {
    return withTransaction(this.db, () => {
      const result = this.db
        .prepare(
          `UPDATE users
           SET totp_secret = NULL, totp_pending_secret = NULL, totp_pending_expires_at = NULL,
               totp_last_step = NULL, totp_enabled = 0, updated_at = ?
           WHERE id = ?`,
        )
        .run(now, userId);
      if (Number(result.changes) === 0) return false;
      this.db.prepare('DELETE FROM mfa_challenges WHERE user_id = ?').run(userId);
      revokeUserSessions(this.db, userId);
      return true;
    });
  }

  /** Creates an opaque password-stage challenge. Only its SHA-256 hash is stored. Works without a key so login fails closed at verification. */
  createChallenge(userId: number, ip: string | null = null, now: number = Date.now()): { token: string; expiresAt: number } {
    this.cleanupExpired(now);
    const token = randomBytes(32).toString('base64url');
    const expiresAt = now + MFA_CHALLENGE_TTL_MS;
    this.db
      .prepare('INSERT INTO mfa_challenges(token_hash, user_id, created_at, expires_at, attempts, ip) VALUES(?, ?, ?, ?, 0, ?)')
      .run(hashToken(token), userId, now, expiresAt, ip ? ip.slice(0, 200) : null);
    return { token, expiresAt };
  }

  private recordChallengeFailure(tokenHash: string): number {
    this.db.prepare('UPDATE mfa_challenges SET attempts = attempts + 1 WHERE token_hash = ?').run(tokenHash);
    const row = this.db.prepare('SELECT attempts FROM mfa_challenges WHERE token_hash = ?').get(tokenHash) as
      | { attempts: number }
      | undefined;
    const attempts = row ? Number(row.attempts) : MFA_MAX_CHALLENGE_ATTEMPTS;
    if (attempts >= MFA_MAX_CHALLENGE_ATTEMPTS) {
      this.db.prepare('DELETE FROM mfa_challenges WHERE token_hash = ?').run(tokenHash);
    }
    return attempts;
  }

  /**
   * Verifies a login challenge and its TOTP code. Missing key/wrong key for an enabled user always
   * fails closed with 503 and never creates a session. A valid code consumes its time step atomically.
   */
  verifyChallenge(token: string, code: string, now: number = Date.now()): SessionUser {
    if (!this.key) throw unavailable();
    if (typeof token !== 'string' || token.length < 20 || token.length > 256) throw invalidChallenge();
    this.cleanupExpired(now);
    const tokenHash = hashToken(token);
    const challenge = this.db
      .prepare('SELECT token_hash, user_id, expires_at, attempts FROM mfa_challenges WHERE token_hash = ?')
      .get(tokenHash) as ChallengeRow | undefined;
    if (!challenge) throw invalidChallenge();
    if (challenge.expires_at <= now || Number(challenge.attempts) >= MFA_MAX_CHALLENGE_ATTEMPTS) {
      this.db.prepare('DELETE FROM mfa_challenges WHERE token_hash = ?').run(tokenHash);
      throw invalidChallenge();
    }
    const user = this.findUser(challenge.user_id);
    if (!user || user.enabled !== 1 || user.totp_enabled !== 1 || !user.totp_secret) {
      this.db.prepare('DELETE FROM mfa_challenges WHERE token_hash = ?').run(tokenHash);
      throw invalidChallenge();
    }
    const secret = this.decrypt(user.totp_secret);
    const verified = verifyTotp(secret, code, now, user.totp_last_step);
    let consumed = false;
    if (verified.valid && verified.step !== undefined) {
      const step = verified.step;
      withTransaction(this.db, () => {
        const fresh = this.db
          .prepare('SELECT totp_enabled, totp_last_step FROM users WHERE id = ?')
          .get(user.id) as { totp_enabled: number; totp_last_step: number | null } | undefined;
        if (fresh && fresh.totp_enabled === 1 && (fresh.totp_last_step === null || fresh.totp_last_step < step)) {
          const update = this.db
            .prepare(
              'UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_enabled = 1 AND (totp_last_step IS NULL OR totp_last_step < ?)',
            )
            .run(step, user.id, step);
          if (Number(update.changes) === 1) {
            this.db.prepare('DELETE FROM mfa_challenges WHERE token_hash = ?').run(tokenHash);
            consumed = true;
          }
        }
      });
    }
    if (!consumed) {
      const attempts = this.recordChallengeFailure(tokenHash);
      throw invalidLoginCode(Math.max(0, MFA_MAX_CHALLENGE_ATTEMPTS - attempts));
    }
    return {
      id: user.id,
      username: user.username,
      displayName: user.display_name,
      role: user.role,
      enabled: true,
      permissions: loadUserPermissions(this.db, user.id, user.role),
      mfaEnabled: true,
    };
  }

  /** Consumes a fresh code for a high-risk authenticated action. The step is burned even if the action later fails. */
  verifyForAction(userId: number, code: string, now: number = Date.now()): number {
    if (!this.key) throw unavailable();
    const user = this.findUser(userId);
    if (!user || user.enabled !== 1) throw new AppError(401, 'UNAUTHENTICATED', '请先登录控制台。');
    if (user.totp_enabled !== 1 || !user.totp_secret) {
      throw new AppError(409, 'MFA_NOT_ENABLED', '当前账号尚未启用多因素认证。');
    }
    const secret = this.decrypt(user.totp_secret);
    const verified = verifyTotp(secret, code, now, user.totp_last_step);
    if (!verified.valid || verified.step === undefined) throw invalidActionCode();
    const update = this.db
      .prepare(
        `UPDATE users SET totp_last_step = ?, updated_at = ?
         WHERE id = ? AND totp_enabled = 1 AND totp_secret = ? AND (totp_last_step IS NULL OR totp_last_step < ?)`,
      )
      .run(verified.step, now, userId, user.totp_secret, verified.step);
    if (Number(update.changes) !== 1) throw invalidActionCode();
    return verified.step;
  }
}
