import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { defaultPermissionsForRole } from '../shared/permissions';
import type { Role } from '../shared/types';
import type { AppConfig } from './config';

export type Db = DatabaseSync;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  created_at INTEGER NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER,
  totp_secret TEXT,
  totp_pending_secret TEXT,
  totp_pending_expires_at INTEGER,
  totp_last_step INTEGER,
  totp_enabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS mfa_challenges (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_expires ON mfa_challenges(expires_at);

CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, code_hash)
);
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_codes_user ON mfa_recovery_codes(user_id, used_at);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  id TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports_json TEXT,
  name TEXT NOT NULL,
  device_type TEXT,
  backed_up INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_webauthn_credentials_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS webauthn_action_tokens (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL CHECK (purpose IN ('changes.apply')),
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_webauthn_action_tokens_expires ON webauthn_action_tokens(expires_at);

CREATE TABLE IF NOT EXISTS vault_secrets (
  name TEXT PRIMARY KEY,
  ciphertext TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  created_by INTEGER,
  updated_by INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS user_permissions (
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  granted_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
  granted_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, permission)
);

CREATE TABLE IF NOT EXISTS kv (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS changes (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  risk TEXT NOT NULL,
  diff_text TEXT NOT NULL,
  operations_json TEXT NOT NULL,
  action_json TEXT NOT NULL,
  status TEXT NOT NULL,
  actor_id INTEGER,
  actor_name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  applied_at INTEGER,
  confirm_deadline INTEGER,
  confirmed_at INTEGER,
  resolved_at INTEGER,
  snapshot_json TEXT,
  note TEXT
);
CREATE INDEX IF NOT EXISTS idx_changes_status ON changes(status, created_at);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  actor_id INTEGER,
  actor_name TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  result TEXT NOT NULL CHECK (result IN ('success', 'failure')),
  detail TEXT,
  ip TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  client_id TEXT,
  client_name TEXT NOT NULL,
  src_ip TEXT NOT NULL,
  src_port INTEGER NOT NULL,
  dst_ip TEXT NOT NULL,
  dst_port INTEGER NOT NULL,
  protocol TEXT NOT NULL,
  domain TEXT,
  app TEXT NOT NULL,
  category TEXT NOT NULL,
  upload_bytes INTEGER NOT NULL,
  download_bytes INTEGER NOT NULL,
  packets INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  action TEXT NOT NULL,
  risk TEXT NOT NULL,
  risk_reason TEXT,
  rule TEXT,
  country TEXT,
  asn TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_client ON flows(client_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_risk ON flows(risk, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_category ON flows(category, ts DESC);
CREATE INDEX IF NOT EXISTS idx_flows_action ON flows(action, ts DESC);
`;

/**
 * Tightens the directory holding the SQLite database to 0700 on POSIX. Shared system directories are
 * never changed when DB_PATH points directly into them (for example /tmp/vantage.sqlite).
 */
function tightenDatabaseDirectory(dbPath: string): void {
  const dir = path.dirname(path.resolve(dbPath));
  let existingMode: number | null = null;
  try {
    const stat = fs.statSync(dir);
    if (stat.isDirectory()) existingMode = stat.mode & 0o777;
  } catch {
    existingMode = null;
  }
  if (existingMode === null) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const protectedDirs = new Set([path.parse(dir).root, os.tmpdir(), os.homedir(), process.cwd()].map((entry) => path.resolve(entry)));
  if (protectedDirs.has(dir)) return;
  if (existingMode === null) {
    fs.chmodSync(dir, 0o700);
    return;
  }
  if (existingMode === 0o700) return;
  fs.chmodSync(dir, 0o700);
  if ((existingMode & 0o077) !== 0) {
    process.stderr.write(`[vantage] 数据目录权限过宽（${existingMode.toString(8)}），已收紧为 0700: ${dir}\n`);
  }
}

/**
 * Enforces owner-only permissions on the SQLite database, WAL and SHM files. Safe to call repeatedly,
 * including after WAL/SHM files appear following writes. No-op on Windows and for in-memory databases.
 */
export function secureDatabaseFiles(dbPath: string): void {
  if (dbPath === ':memory:' || process.platform === 'win32') return;
  for (const file of [dbPath, `${dbPath}-wal`, `${dbPath}-shm`]) {
    let mode: number;
    try {
      const stat = fs.statSync(file);
      if (!stat.isFile()) continue;
      mode = stat.mode & 0o777;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
      process.stderr.write(`[vantage] 无法检查数据库文件权限 ${file}: ${(error as Error).message}\n`);
      continue;
    }
    if (mode === 0o600) continue;
    try {
      fs.chmodSync(file, 0o600);
      if ((mode & 0o077) !== 0) {
        process.stderr.write(`[vantage] 检测到数据库文件权限过宽（${mode.toString(8)}），已收紧为 0600: ${file}\n`);
      }
    } catch (error) {
      process.stderr.write(`[vantage] 无法收紧数据库文件权限 ${file}: ${(error as Error).message}\n`);
    }
  }
}

function migrateUserSchema(db: Db): void {
  const columns = new Set((db.prepare('PRAGMA table_info(users)').all() as { name: string }[]).map((column) => column.name));
  if (!columns.has('enabled')) db.exec('ALTER TABLE users ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1');
  if (!columns.has('updated_at')) db.exec('ALTER TABLE users ADD COLUMN updated_at INTEGER');
  if (!columns.has('totp_secret')) db.exec('ALTER TABLE users ADD COLUMN totp_secret TEXT');
  if (!columns.has('totp_pending_secret')) db.exec('ALTER TABLE users ADD COLUMN totp_pending_secret TEXT');
  if (!columns.has('totp_pending_expires_at')) db.exec('ALTER TABLE users ADD COLUMN totp_pending_expires_at INTEGER');
  if (!columns.has('totp_last_step')) db.exec('ALTER TABLE users ADD COLUMN totp_last_step INTEGER');
  if (!columns.has('totp_enabled')) db.exec('ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0');
}

/** First run of the fine-grained permission schema: materialize role defaults for pre-existing non-admin users. */
function backfillDefaultPermissions(db: Db): void {
  const users = db.prepare("SELECT id, role FROM users WHERE role <> 'admin'").all() as { id: number; role: Role }[];
  if (users.length === 0) return;
  const insert = db.prepare('INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)');
  const now = Date.now();
  withTransaction(db, () => {
    for (const user of users) {
      for (const permission of defaultPermissionsForRole(user.role)) insert.run(user.id, permission, now);
    }
  });
}

export function openDatabase(config: Pick<AppConfig, 'dbPath'>): Db {
  const inMemory = config.dbPath === ':memory:';
  if (!inMemory) {
    if (process.platform === 'win32') fs.mkdirSync(path.dirname(path.resolve(config.dbPath)), { recursive: true });
    else tightenDatabaseDirectory(config.dbPath);
  }
  const db = new DatabaseSync(config.dbPath);
  db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  if (!inMemory) {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
  }
  const hadPermissionsTable = Boolean(db.prepare("SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'user_permissions'").get());
  db.exec(SCHEMA);
  migrateUserSchema(db);
  if (!hadPermissionsTable) backfillDefaultPermissions(db);
  if (!inMemory) secureDatabaseFiles(config.dbPath);
  return db;
}

export function withTransaction<T>(db: Db, fn: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = fn();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    try {
      db.exec('ROLLBACK');
    } catch {
      // The original error is more useful than a rollback failure.
    }
    throw error;
  }
}

const DB_MODE_KEY = 'vantage.dbMode';

/**
 * Keeps simulated data out of live operations. A legacy demo database is detected by its router state key.
 * Returns true when a demo→live transition purged simulated rows.
 */
export function prepareDatabaseMode(db: Db, mode: 'demo' | 'live'): boolean {
  const stored = getKv(db, DB_MODE_KEY);
  const existing = stored ?? (getKv(db, 'demo.state.v1') !== null ? 'demo' : null);
  if (mode === 'demo' && existing !== 'demo') {
    const hasExistingData = existing === 'live' || ['users', 'flows', 'changes', 'audit_log'].some((table) => {
      const row = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as { n: number };
      return row.n > 0;
    });
    if (hasExistingData) throw new Error('该数据库包含实时模式的审计或变更记录，拒绝在原地启动演示模式；请为演示模式使用独立的 DATA_DIR。');
  }
  if (existing === 'demo' && mode === 'live') {
    withTransaction(db, () => {
      db.exec('DELETE FROM flows; DELETE FROM changes; DELETE FROM audit_log; DELETE FROM settings; DELETE FROM kv;');
      setKv(db, DB_MODE_KEY, 'live');
    });
    return true;
  }
  if (stored !== mode) setKv(db, DB_MODE_KEY, mode);
  return false;
}

export function getSetting(db: Db, key: string): string | null {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key) as { value: string } | undefined;
  return row?.value ?? null;
}

export function setSetting(db: Db, key: string, value: string): void {
  db.prepare(
    'INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value',
  ).run(key, value);
}

export function getKv(db: Db, key: string): string | null {
  const row = db.prepare('SELECT value FROM kv WHERE key = ?').get(key) as { value: string } | undefined;
  return row?.value ?? null;
}

export function setKv(db: Db, key: string, value: string): void {
  db.prepare('INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value').run(
    key,
    value,
  );
}

export function closeDatabase(db: Db): void {
  try {
    db.close();
  } catch {
    // Already closed.
  }
}
