import { createHash, randomInt } from 'node:crypto';
import { withTransaction, type Db } from './db';
import { AppError } from './errors';

export const RECOVERY_CODE_COUNT = 10;
// 31 unambiguous uppercase symbols (no 0/O, 1/I/L). randomInt rejection sampling keeps them uniform.
export const RECOVERY_CODE_ALPHABET = '23456789ABCDEFGHJKMNPQRSTUVWXYZ';
export const RECOVERY_CODE_LENGTH = 12;

function generateNormalizedCode(): string {
  let code = '';
  for (let index = 0; index < RECOVERY_CODE_LENGTH; index += 1) {
    // crypto.randomInt uses rejection sampling, so every symbol is uniformly distributed.
    code += RECOVERY_CODE_ALPHABET[randomInt(0, RECOVERY_CODE_ALPHABET.length)];
  }
  return code;
}

export function formatRecoveryCode(normalized: string): string {
  return normalized.replace(/(.{4})(?=.)/g, '$1-');
}

/** Accepts lowercase, spaces or missing dashes; returns the uppercase 12-character form or null. */
export function normalizeRecoveryCode(input: unknown): string | null {
  if (typeof input !== 'string') return null;
  const normalized = input.toUpperCase().replace(/[\s-]+/g, '');
  if (normalized.length !== RECOVERY_CODE_LENGTH) return null;
  for (const character of normalized) {
    if (!RECOVERY_CODE_ALPHABET.includes(character)) return null;
  }
  return normalized;
}

/** Only this SHA-256 digest of the normalized code is persisted; plaintext is never stored or logged. */
export function hashRecoveryCode(normalized: string): string {
  return createHash('sha256').update(normalized, 'utf8').digest('hex');
}

export function generateRecoveryCodes(): string[] {
  return Array.from({ length: RECOVERY_CODE_COUNT }, () => formatRecoveryCode(generateNormalizedCode()));
}

/**
 * One-time recovery codes. Each code carries about 59.5 bits of entropy (12 uniform symbols from a
 * 31-symbol alphabet), persisted exclusively as a SHA-256 digest and consumed with one conditional UPDATE.
 */
export class RecoveryService {
  constructor(private readonly db: Db) {}

  countRemaining(userId: number): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS n FROM mfa_recovery_codes WHERE user_id = ? AND used_at IS NULL')
      .get(userId) as { n: number };
    return Number(row.n);
  }

  clear(userId: number): void {
    this.db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(userId);
  }

  /** Deletes every existing code (used or unused) and inserts a fresh set. Caller must hold a transaction. */
  replaceCodes(userId: number, now: number = Date.now()): string[] {
    const codes = generateRecoveryCodes();
    this.db.prepare('DELETE FROM mfa_recovery_codes WHERE user_id = ?').run(userId);
    const insert = this.db.prepare(
      'INSERT INTO mfa_recovery_codes(user_id, code_hash, used_at, created_at) VALUES(?, ?, NULL, ?)',
    );
    for (const code of codes) {
      const normalized = normalizeRecoveryCode(code);
      if (!normalized) throw new Error('recovery code generation failed');
      insert.run(userId, hashRecoveryCode(normalized), now);
    }
    return codes;
  }

  /** Atomically replaces all recovery codes in one transaction. Plaintext is returned once, never persisted. */
  generateRecoveryCodes(userId: number, now: number = Date.now()): string[] {
    return withTransaction(this.db, () => {
      const user = this.db.prepare('SELECT id FROM users WHERE id = ?').get(userId);
      if (!user) throw new AppError(404, 'USER_NOT_FOUND', '用户不存在。');
      return this.replaceCodes(userId, now);
    });
  }

  /** Atomically burns one unused matching code. Returns false for malformed, unknown, used or replaced codes. */
  consume(userId: number, code: unknown, now: number = Date.now()): boolean {
    const normalized = normalizeRecoveryCode(code);
    if (!normalized) return false;
    const result = this.db
      .prepare('UPDATE mfa_recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
      .run(now, userId, hashRecoveryCode(normalized));
    return Number(result.changes) === 1;
  }
}
