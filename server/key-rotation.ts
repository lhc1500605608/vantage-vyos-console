import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  decryptSecret,
  decryptSecretWithContext,
  encryptSecret,
  encryptSecretWithContext,
  isEncryptedSecret,
  parseDataKey,
  type DataKey,
} from './data-crypto';

export interface RotationResult {
  composeStacks: number;
  vaultSecrets: number;
  /** Number of non-null TOTP ciphertext fields re-encrypted; a user with active and pending enrollment counts twice. */
  totpSecrets: number;
}

const STACKS_KEY = 'container.stacks.v1';
const VAULT_CONTEXT = 'vantage.vault.v1';
const MFA_CONTEXT = 'vantage.mfa.v1';
const BUSY_TIMEOUT_MS = 5000;
const TOTP_FIELDS = ['totp_secret', 'totp_pending_secret'] as const;

function safeErrorDetail(error: unknown): string {
  const message = error instanceof Error ? error.message : '未知错误';
  return message.replace(/[\u0000-\u001f\u007f]+/g, ' ').slice(0, 300);
}

function safeLabel(value: unknown): string {
  return String(value).replace(/[\u0000-\u001f\u007f]+/g, '?').slice(0, 64);
}

function fileErrorCode(error: unknown): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return typeof code === 'string' && /^[A-Z0-9_]+$/.test(code) ? code : '访问失败';
}

function rotateComposeStacks(db: DatabaseSync, oldKey: DataKey, newKey: DataKey): number {
  const row = db.prepare('SELECT value FROM kv WHERE key = ?').get(STACKS_KEY) as { value: unknown } | undefined;
  if (row === undefined) return 0;
  if (typeof row.value !== 'string') throw new Error('无法轮换 Compose 栈：container.stacks.v1 的值不是字符串，已回滚。');
  let parsed: unknown;
  try {
    parsed = JSON.parse(row.value) as unknown;
  } catch {
    throw new Error('无法轮换 Compose 栈：container.stacks.v1 不是有效的 JSON，已回滚。');
  }
  if (!Array.isArray(parsed)) throw new Error('无法轮换 Compose 栈：container.stacks.v1 不是数组，已回滚。');

  let count = 0;
  const updated = parsed.map((item: unknown, index: number) => {
    const position = `第 ${index + 1} 项`;
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(`无法轮换 Compose 栈：${position}不是对象，已回滚。`);
    }
    const stack = item as Record<string, unknown>;
    if (typeof stack.composeYaml !== 'string') {
      throw new Error(`无法轮换 Compose 栈：${position}的 composeYaml 不是字符串，已回滚。`);
    }
    let plaintext: string;
    try {
      plaintext = isEncryptedSecret(stack.composeYaml) ? decryptSecret(stack.composeYaml, oldKey) : stack.composeYaml;
    } catch (error) {
      throw new Error(`无法轮换 Compose 栈：${position}无法使用旧数据密钥解密（${safeErrorDetail(error)}），已回滚，未写入任何更改。`);
    }
    let ciphertext: string;
    try {
      ciphertext = encryptSecret(plaintext, newKey);
    } catch (error) {
      throw new Error(`无法轮换 Compose 栈：${position}无法使用新数据密钥重新加密（${safeErrorDetail(error)}），已回滚。`);
    }
    count += 1;
    return { ...stack, composeYaml: ciphertext };
  });

  const nextValue = JSON.stringify(updated);
  if (count > 0 && nextValue !== row.value) {
    const info = db.prepare('UPDATE kv SET value = ? WHERE key = ?').run(nextValue, STACKS_KEY);
    if (Number(info.changes) !== 1) throw new Error('无法轮换 Compose 栈：更新 kv 记录失败，已回滚。');
  }
  return count;
}

function rotateVaultSecrets(db: DatabaseSync, oldKey: DataKey, newKey: DataKey): number {
  const rows = db.prepare('SELECT name, ciphertext FROM vault_secrets ORDER BY name').all() as unknown as { name: unknown; ciphertext: unknown }[];
  const update = db.prepare('UPDATE vault_secrets SET ciphertext = ? WHERE name = ?');
  let count = 0;
  for (const row of rows) {
    const label = safeLabel(row.name);
    if (typeof row.ciphertext !== 'string') {
      throw new Error(`无法轮换密钥库条目 ${label}：密文不是文本，已回滚。`);
    }
    let plaintext: string;
    try {
      plaintext = decryptSecretWithContext(row.ciphertext, oldKey, VAULT_CONTEXT);
    } catch (error) {
      throw new Error(`无法轮换密钥库条目 ${label}：无法使用旧数据密钥解密（${safeErrorDetail(error)}），已回滚，未写入任何更改。`);
    }
    let ciphertext: string;
    try {
      ciphertext = encryptSecretWithContext(plaintext, newKey, VAULT_CONTEXT);
    } catch (error) {
      throw new Error(`无法轮换密钥库条目 ${label}：无法使用新数据密钥重新加密（${safeErrorDetail(error)}），已回滚。`);
    }
    const info = update.run(ciphertext, row.name as string);
    if (Number(info.changes) !== 1) throw new Error(`无法轮换密钥库条目 ${label}：更新失败，已回滚。`);
    count += 1;
  }
  return count;
}

function rotateTotpSecrets(db: DatabaseSync, oldKey: DataKey, newKey: DataKey): number {
  const columns = new Set((db.prepare('PRAGMA table_info(users)').all() as unknown as { name: string }[]).map((column) => column.name));
  const fields = TOTP_FIELDS.filter((field) => columns.has(field));
  if (fields.length === 0) return 0;

  const rows = db.prepare(`SELECT id, ${fields.join(', ')} FROM users ORDER BY id`).all() as unknown as Record<string, unknown>[];
  let count = 0;
  for (const row of rows) {
    const label = safeLabel(row.id);
    const replacements: string[] = [];
    const values: string[] = [];
    for (const field of fields) {
      const value = row[field];
      if (value === null || value === undefined) continue;
      if (typeof value !== 'string' || !isEncryptedSecret(value)) {
        throw new Error(`无法轮换用户 ${label} 的 ${field}：字段不是受支持的 enc:v1 密文（拒绝处理明文或未知格式），已回滚。`);
      }
      let plaintext: string;
      try {
        plaintext = decryptSecretWithContext(value, oldKey, MFA_CONTEXT);
      } catch (error) {
        throw new Error(`无法轮换用户 ${label} 的 ${field}：无法使用旧数据密钥解密（${safeErrorDetail(error)}），已回滚，未写入任何更改。`);
      }
      let ciphertext: string;
      try {
        ciphertext = encryptSecretWithContext(plaintext, newKey, MFA_CONTEXT);
      } catch (error) {
        throw new Error(`无法轮换用户 ${label} 的 ${field}：无法使用新数据密钥重新加密（${safeErrorDetail(error)}），已回滚。`);
      }
      replacements.push(`${field} = ?`);
      values.push(ciphertext);
      count += 1;
    }
    if (replacements.length === 0) continue;
    const info = db.prepare(`UPDATE users SET ${replacements.join(', ')} WHERE id = ?`).run(...values, row.id as string | number);
    if (Number(info.changes) !== 1) throw new Error(`无法轮换用户 ${label} 的 TOTP 字段：更新失败，已回滚。`);
  }
  return count;
}

/**
 * Offline, guided re-encryption of every Vantage-managed ciphertext from oldMaterial to newMaterial.
 * All rewrites happen in one BEGIN IMMEDIATE transaction; any failure rolls the whole rotation back.
 * The database must not be in use by a running Vantage process. After commit the file is vacuumed
 * and its WAL truncated so replaced ciphertext and legacy plaintext pages do not linger.
 */
export function rotateDataKey(dbPath: string, oldMaterial: string, newMaterial: string): RotationResult {
  if (typeof dbPath !== 'string' || dbPath.trim() === '') throw new Error('数据库路径不能为空。');
  if (dbPath === ':memory:') throw new Error('不支持对内存数据库执行数据密钥轮换。');
  const resolvedDb = path.resolve(dbPath);
  let stats: fs.Stats;
  try {
    stats = fs.statSync(resolvedDb);
  } catch (error) {
    throw new Error(`无法访问数据库文件 ${resolvedDb}（${fileErrorCode(error)}）；请确认路径，轮换不会创建新数据库。`);
  }
  if (!stats.isFile()) throw new Error(`数据库路径不是常规文件：${resolvedDb}。`);

  let oldKey: DataKey | null = null;
  let newKey: DataKey | null = null;
  let db: DatabaseSync | null = null;
  try {
    oldKey = parseDataKey(oldMaterial);
    newKey = parseDataKey(newMaterial);
    if (oldKey === null) throw new Error('缺少旧数据密钥（VANTAGE_DATA_KEY_OLD）。');
    if (newKey === null) throw new Error('缺少新数据密钥（VANTAGE_DATA_KEY_NEW）。');
    if (oldKey.equals(newKey)) throw new Error('新旧数据密钥相同，拒绝执行无意义的轮换。');

    try {
      db = new DatabaseSync(resolvedDb);
    } catch (error) {
      throw new Error(`无法打开数据库文件 ${resolvedDb}：${safeErrorDetail(error)}`);
    }
    const database = db;
    try {
      database.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}; PRAGMA secure_delete = ON;`);
    } catch (error) {
      throw new Error(`无法准备数据库 ${resolvedDb}：${safeErrorDetail(error)}`);
    }

    const tables = new Set(
      (database.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as unknown as { name: string }[]).map((row) => row.name),
    );
    const missing = ['kv', 'vault_secrets', 'users'].filter((table) => !tables.has(table));
    if (missing.length > 0) {
      throw new Error(`数据库不是受支持的 Vantage 数据库：缺少表 ${missing.join('、')}。`);
    }

    let result: RotationResult;
    try {
      database.exec('BEGIN IMMEDIATE');
      const composeStacks = rotateComposeStacks(database, oldKey, newKey);
      const vaultSecrets = rotateVaultSecrets(database, oldKey, newKey);
      const totpSecrets = rotateTotpSecrets(database, oldKey, newKey);
      database.exec('COMMIT');
      result = { composeStacks, vaultSecrets, totpSecrets };
    } catch (error) {
      try {
        database.exec('ROLLBACK');
      } catch {
        // BEGIN itself may have failed, or SQLite already rolled back; the original error is more useful.
      }
      throw error;
    }

    try {
      database.exec('VACUUM');
      const checkpoint = database.prepare('PRAGMA wal_checkpoint(TRUNCATE)').get() as { busy?: number | bigint } | undefined;
      if (checkpoint !== undefined && Number(checkpoint.busy ?? 0) !== 0) {
        throw new Error('WAL checkpoint 报告数据库仍被其他连接占用');
      }
    } catch (error) {
      throw new Error(
        `数据已使用新数据密钥重新加密并提交，但提交后的数据库整理（VACUUM / WAL checkpoint(TRUNCATE)）未完成：${safeErrorDetail(error)}。请使用新密钥；旧密文页可能仍残留在数据库文件中，建议停止 Vantage 后手动对数据库执行 VACUUM 并截断 WAL。`,
      );
    }
    return result;
  } finally {
    if (db !== null) {
      try {
        db.close();
      } catch {
        // Closing is best effort; the rotation result or original error has already been determined.
      }
    }
    oldKey?.fill(0);
    newKey?.fill(0);
  }
}
