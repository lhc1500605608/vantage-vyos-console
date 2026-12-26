import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AppConfig } from './config';

export type Db = DatabaseSync;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'viewer')),
  created_at INTEGER NOT NULL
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

export function openDatabase(config: Pick<AppConfig, 'dbPath'>): Db {
  if (config.dbPath !== ':memory:') {
    fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
  }
  const db = new DatabaseSync(config.dbPath);
  db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  if (config.dbPath !== ':memory:') {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
  }
  db.exec(SCHEMA);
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
