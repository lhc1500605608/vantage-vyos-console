import type { AppConfig } from './config';
import { decryptSecretWithContext, encryptSecretWithContext, parseDataKey, type DataKey } from './data-crypto';
import { withTransaction, type Db } from './db';
import { AppError } from './errors';
import type { SecretMetadata, SecretUpsertResult } from '../shared/types';

export const VAULT_CONTEXT = 'vantage.vault.v1';
export const SECRET_NAME_PATTERN = /^[a-z][a-z0-9_]{1,63}$/;
const SECRET_VALUE_MAX = 16_384;
const REF_PREFIX = '${SECRET:';
const INVALID_VALUE_CHARS = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/;

export type SecretActor = number | { id: number };

interface VaultRow {
  name: string;
  ciphertext: string;
  created_at: number;
  updated_at: number;
  created_by: number | null;
  updated_by: number | null;
}

function unavailable(): AppError {
  return new AppError(
    503,
    'SECRET_VAULT_UNAVAILABLE',
    '密钥库不可用：未配置有效的 VANTAGE_DATA_KEY，无法加密或解析密钥。请配置数据加密密钥后重启服务。',
  );
}

function sanitizeForMessage(text: string): string {
  const cleaned = text.replace(/[\u0000-\u001f\u007f]/g, '?');
  return cleaned.length > 80 ? `${cleaned.slice(0, 80)}…` : cleaned;
}

function invalidReferenceName(name: string): AppError {
  return new AppError(
    400,
    'SECRET_INVALID_NAME',
    `密钥引用格式无效：引用的密钥名称 ${sanitizeForMessage(name)} 不合法。占位符必须为 \${SECRET:name}，name 仅允许小写字母、数字、下划线，以字母开头，长度 2–64。`,
  );
}

function invalidReferenceSyntax(): AppError {
  return new AppError(
    400,
    'SECRET_INVALID_REFERENCE',
    '密钥引用格式无效：占位符缺少闭合的 }；正确语法为 ${SECRET:name}。',
  );
}

function toMetadata(row: VaultRow): SecretMetadata {
  return {
    name: row.name,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    createdBy: row.created_by,
    updatedBy: row.updated_by,
  };
}

function isValidUtf16(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

/** Walks only the original template; replacement values are never rescanned, so references do not recurse. */
function resolveTemplate(template: string, lookup: (name: string) => string): string {
  let output = '';
  let cursor = 0;
  let searchFrom = 0;
  for (;;) {
    const start = template.indexOf(REF_PREFIX, searchFrom);
    if (start < 0) break;
    const end = template.indexOf('}', start + REF_PREFIX.length);
    if (end < 0) throw invalidReferenceSyntax();
    const name = template.slice(start + REF_PREFIX.length, end);
    if (!SECRET_NAME_PATTERN.test(name)) throw invalidReferenceName(name);
    output += template.slice(cursor, start) + lookup(name);
    cursor = end + 1;
    searchFrom = cursor;
  }
  return output + template.slice(cursor);
}

function normalizeActor(actor: SecretActor): number {
  const id = typeof actor === 'number' ? actor : actor?.id;
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new AppError(400, 'VALIDATION_ERROR', '密钥操作缺少有效的操作人。');
  }
  return id;
}

/**
 * Independent encrypted Compose Secrets Vault. Only AES-256-GCM ciphertext under the vault AAD is
 * persisted; plaintext exists in memory only for the duration of an upsert or a deployment resolve.
 */
export class SecretVault {
  private readonly key: DataKey | null;

  constructor(private readonly db: Db, config: Pick<AppConfig, 'vantageDataKey'>) {
    this.key = parseDataKey(config.vantageDataKey);
  }

  available(): boolean {
    return this.key !== null;
  }

  validateName(name: unknown): string {
    if (typeof name !== 'string' || !SECRET_NAME_PATTERN.test(name)) {
      throw new AppError(
        400,
        'SECRET_INVALID_NAME',
        '密钥名称无效：必须以小写字母开头，仅包含小写字母、数字、下划线，长度 2–64。',
      );
    }
    return name;
  }

  private validateValue(value: unknown): string {
    if (typeof value !== 'string') {
      throw new AppError(400, 'SECRET_INVALID_VALUE', '密钥值必须是字符串。');
    }
    if (value.length < 1 || value.length > SECRET_VALUE_MAX) {
      throw new AppError(400, 'SECRET_INVALID_VALUE', `密钥值长度必须在 1–${SECRET_VALUE_MAX} 个字符之间。`);
    }
    if (INVALID_VALUE_CHARS.test(value) || !isValidUtf16(value)) {
      throw new AppError(400, 'SECRET_INVALID_VALUE', '密钥值不能包含 NUL、其他控制字符或无效的 UTF-16 代理项。');
    }
    return value;
  }

  /** Lists metadata only. Never selects or decrypts the ciphertext/value column. */
  list(): SecretMetadata[] {
    const rows = this.db
      .prepare('SELECT name, created_at, updated_at, created_by, updated_by FROM vault_secrets ORDER BY name')
      .all() as unknown as Omit<VaultRow, 'ciphertext'>[];
    return rows.map((row) => toMetadata({ ...row, ciphertext: '' }));
  }

  has(name: string): boolean {
    return Boolean(this.db.prepare('SELECT 1 AS present FROM vault_secrets WHERE name = ?').get(name));
  }

  upsert(name: string, value: string, actor: SecretActor): SecretUpsertResult {
    const validName = this.validateName(name);
    const validValue = this.validateValue(value);
    const key = this.key;
    if (!key) throw unavailable();
    const actorId = normalizeActor(actor);
    const ciphertext = encryptSecretWithContext(validValue, key, VAULT_CONTEXT);
    const now = Date.now();
    return withTransaction(this.db, () => {
      const existing = this.db.prepare('SELECT created_at, created_by, updated_at FROM vault_secrets WHERE name = ?').get(validName) as
        | { created_at: number; created_by: number | null; updated_at: number }
        | undefined;
      // Keep update timestamps strictly monotonic even when two writes land in the same millisecond.
      const updatedAt = existing ? Math.max(now, existing.updated_at + 1) : now;
      if (existing) {
        this.db
          .prepare('UPDATE vault_secrets SET ciphertext = ?, updated_at = ?, updated_by = ? WHERE name = ?')
          .run(ciphertext, updatedAt, actorId, validName);
      } else {
        this.db
          .prepare(
            'INSERT INTO vault_secrets(name, ciphertext, created_at, updated_at, created_by, updated_by) VALUES(?, ?, ?, ?, ?, ?)',
          )
          .run(validName, ciphertext, now, updatedAt, actorId, actorId);
      }
      const row = this.db
        .prepare('SELECT name, created_at, updated_at, created_by, updated_by FROM vault_secrets WHERE name = ?')
        .get(validName) as unknown as Omit<VaultRow, 'ciphertext'>;
      return { created: !existing, secret: toMetadata({ ...row, ciphertext: '' }) };
    });
  }

  /** Idempotent metadata/ciphertext deletion. Does not require the data key because nothing is decrypted. */
  remove(name: string): boolean {
    const validName = this.validateName(name);
    const result = this.db.prepare('DELETE FROM vault_secrets WHERE name = ?').run(validName);
    return Number(result.changes) > 0;
  }

  /** Returns sorted unique valid names. Malformed `${SECRET:...}` placeholders throw instead of staying literal. */
  extractReferences(template: string): string[] {
    if (typeof template !== 'string') {
      throw new AppError(400, 'SECRET_INVALID_REFERENCE', '密钥引用模板必须是字符串。');
    }
    const names = new Set<string>();
    resolveTemplate(template, (name) => {
      names.add(name);
      return '';
    });
    return [...names].sort();
  }

  private valueFor(name: string): string {
    const key = this.key;
    if (!key) throw unavailable();
    const row = this.db.prepare('SELECT name, ciphertext FROM vault_secrets WHERE name = ?').get(name) as
      | { name: string; ciphertext: string }
      | undefined;
    if (!row) {
      throw new AppError(400, 'SECRET_NOT_FOUND', `密钥库中不存在引用的密钥 ${name}。`);
    }
    try {
      return decryptSecretWithContext(row.ciphertext, key, VAULT_CONTEXT);
    } catch {
      // Deliberately omit the underlying error/ciphertext: only the referenced name is safe to disclose.
      throw new AppError(
        503,
        'SECRET_VAULT_UNAVAILABLE',
        `密钥库条目 ${name} 无法使用当前 VANTAGE_DATA_KEY 解密，请检查数据密钥或重新保存该密钥。`,
      );
    }
  }

  /**
   * Resolves every `${SECRET:name}` in a single pass. Fails closed without the data key, validates
   * all references before decrypting, and never recursively expands a value that looks like a reference.
   */
  resolveReferences(template: string): string {
    if (!this.key) throw unavailable();
    if (typeof template !== 'string') {
      throw new AppError(400, 'SECRET_INVALID_REFERENCE', '密钥引用模板必须是字符串。');
    }
    const names = this.extractReferences(template);
    if (names.length === 0) return template;
    const values = new Map<string, string>();
    return resolveTemplate(template, (name) => {
      let value = values.get(name);
      if (value === undefined) {
        value = this.valueFor(name);
        values.set(name, value);
      }
      return value;
    });
  }
}
