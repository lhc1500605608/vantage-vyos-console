// Package store owns the SQLite database: Node-compatible schema, permissions,
// KV/settings helpers, transaction helper and the audit trail.
package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	_ "modernc.org/sqlite"

	"vantage/internal/model"
)

type Store struct {
	db   *sql.DB
	Path string
}

// Open opens (creating if needed) the SQLite database with WAL, foreign keys and a 5s busy timeout.
// It mirrors server/db.ts openDatabase: data directory tightened to 0700, database/WAL/SHM to 0600.
func Open(dbPath string) (*Store, error) {
	if dbPath == "" {
		return nil, errors.New("database path is empty")
	}
	inMemory := dbPath == ":memory:"
	if !inMemory {
		if runtime.GOOS != "windows" {
			if err := tightenDatabaseDirectory(dbPath); err != nil {
				return nil, err
			}
		} else {
			if err := os.MkdirAll(filepath.Dir(absPath(dbPath)), 0o755); err != nil {
				return nil, err
			}
		}
		if f, err := os.OpenFile(dbPath, os.O_RDWR|os.O_CREATE, 0o600); err == nil {
			_ = f.Close()
		}
	}
	dsn := dbPath
	if !inMemory {
		// Query pragmas ride on the DSN so a replacement connection keeps foreign keys and WAL.
		dsn += "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)"
	}
	// For ":memory:" keep the bare DSN (query parameters would turn it into a literal filename);
	// the single pooled connection is configured by the explicit PRAGMA execs below.
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	// One connection serializes writers inside this process and makes nested statement usage predictable.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	if _, err := db.Exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;"); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("configure sqlite: %w", err)
	}
	if !inMemory {
		if _, err := db.Exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("configure sqlite wal: %w", err)
		}
	}
	st := &Store{db: db, Path: dbPath}
	if err := st.EnsureSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if !inMemory {
		SecureDatabaseFiles(dbPath)
	}
	return st, nil
}

func absPath(p string) string {
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

func (s *Store) DB() *sql.DB { return s.db }
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

func (s *Store) Exec(query string, args ...any) (sql.Result, error) {
	return s.db.Exec(query, args...)
}
func (s *Store) Query(query string, args ...any) (*sql.Rows, error) {
	return s.db.Query(query, args...)
}
func (s *Store) QueryRow(query string, args ...any) *sql.Row {
	return s.db.QueryRow(query, args...)
}

// Tx runs fn inside a transaction, committing on success and rolling back on error/panic.
func (s *Store) Tx(fn func(tx *sql.Tx) error) error {
	return Tx(s.db, fn)
}

func Tx(db *sql.DB, fn func(tx *sql.Tx) error) (err error) {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			_ = tx.Rollback()
			panic(p)
		}
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// TxCapable is implemented by *sql.DB and *sql.Tx so helpers can run inside or outside a transaction.
type TxCapable interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

const schema = `
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  display_name TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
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

CREATE TABLE IF NOT EXISTS user_avatars (
  user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  mime TEXT NOT NULL CHECK (mime IN ('image/png', 'image/jpeg', 'image/webp')),
  data BLOB NOT NULL,
  updated_at INTEGER NOT NULL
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
  user_agent TEXT,
  last_seen_at INTEGER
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

CREATE TABLE IF NOT EXISTS oidc_identities (
  subject TEXT NOT NULL,
  issuer TEXT NOT NULL,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT,
  created_at INTEGER NOT NULL,
  last_login_at INTEGER,
  PRIMARY KEY(issuer, subject)
);

CREATE TABLE IF NOT EXISTS wol_targets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  mac TEXT NOT NULL UNIQUE,
  host TEXT,
  broadcast TEXT,
  "interface" TEXT,
  note TEXT,
  client_id TEXT,
  client_name TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_wake_at INTEGER,
  last_wake_ok INTEGER,
  last_wake_simulated INTEGER,
  last_wake_bytes INTEGER,
  last_wake_summary TEXT,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS client_metadata (
  client_id TEXT PRIMARY KEY,
  group_name TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL
);
`

// EnsureSchema is idempotent and matches Node's db.ts schema plus legacy user-column migrations.
func (s *Store) EnsureSchema() error {
	hadPermissions := false
	var present int
	if err := s.db.QueryRow("SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = 'user_permissions'").Scan(&present); err == nil {
		hadPermissions = true
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("ensure schema: %w", err)
	}
	if err := migrateUserSchema(s.db); err != nil {
		return err
	}
	if err := migrateSessionSchema(s.db); err != nil {
		return err
	}
	if !hadPermissions {
		if err := backfillDefaultPermissions(s.db); err != nil {
			return err
		}
	}
	return nil
}

// migrateSessionSchema adds the inactivity-tracking column to databases created before it existed.
func migrateSessionSchema(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(sessions)")
	if err != nil {
		return err
	}
	has := false
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		if name == "last_seen_at" {
			has = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if has {
		return nil
	}
	_, err = db.Exec("ALTER TABLE sessions ADD COLUMN last_seen_at INTEGER")
	return err
}

func migrateUserSchema(db *sql.DB) error {
	rows, err := db.Query("PRAGMA table_info(users)")
	if err != nil {
		return err
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			_ = rows.Close()
			return err
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	add := func(column, ddl string) error {
		if columns[column] {
			return nil
		}
		_, err := db.Exec("ALTER TABLE users ADD COLUMN " + ddl)
		return err
	}
	if err := add("email", "email TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := add("enabled", "enabled INTEGER NOT NULL DEFAULT 1"); err != nil {
		return err
	}
	if err := add("updated_at", "updated_at INTEGER"); err != nil {
		return err
	}
	if err := add("totp_secret", "totp_secret TEXT"); err != nil {
		return err
	}
	if err := add("totp_pending_secret", "totp_pending_secret TEXT"); err != nil {
		return err
	}
	if err := add("totp_pending_expires_at", "totp_pending_expires_at INTEGER"); err != nil {
		return err
	}
	if err := add("totp_last_step", "totp_last_step INTEGER"); err != nil {
		return err
	}
	return add("totp_enabled", "totp_enabled INTEGER NOT NULL DEFAULT 0")
}

func backfillDefaultPermissions(db *sql.DB) error {
	type row struct {
		id   int64
		role string
	}
	rows, err := db.Query("SELECT id, role FROM users WHERE role <> 'admin'")
	if err != nil {
		return err
	}
	users := []row{}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.role); err != nil {
			_ = rows.Close()
			return err
		}
		users = append(users, r)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	if len(users) == 0 {
		return nil
	}
	now := nowMillis()
	return Tx(db, func(tx *sql.Tx) error {
		for _, user := range users {
			for _, permission := range model.DefaultPermissionsForRole(model.Role(user.role)) {
				if _, err := tx.Exec("INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)", user.id, string(permission), now); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

func tightenDatabaseDirectory(dbPath string) error {
	dir := filepath.Dir(absPath(dbPath))
	var existingMode os.FileMode
	info, err := os.Stat(dir)
	exists := err == nil && info.IsDir()
	if !exists {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	} else {
		existingMode = info.Mode().Perm()
	}
	protected := map[string]bool{}
	for _, p := range []string{filepath.VolumeName(dir) + string(filepath.Separator), os.TempDir(), homeDir(), "."} {
		if p == "" {
			continue
		}
		protected[absPath(p)] = true
	}
	if protected[dir] {
		return nil
	}
	if !exists {
		return os.Chmod(dir, 0o700)
	}
	if existingMode == 0o700 {
		return nil
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	if existingMode&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "[vantage] 数据目录权限过宽（%o），已收紧为 0700: %s\n", uint32(existingMode), dir)
	}
	return nil
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return h
}

// SecureDatabaseFiles enforces 0600 on the SQLite database, WAL and SHM files (no-op on Windows/in-memory).
func SecureDatabaseFiles(dbPath string) {
	if dbPath == ":memory:" || runtime.GOOS == "windows" {
		return
	}
	for _, file := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
		info, err := os.Stat(file)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		mode := info.Mode().Perm()
		if mode == 0o600 {
			continue
		}
		if err := os.Chmod(file, 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "[vantage] 无法收紧数据库文件权限 %s: %v\n", file, err)
		} else if mode&0o077 != 0 {
			fmt.Fprintf(os.Stderr, "[vantage] 检测到数据库文件权限过宽（%o），已收紧为 0600: %s\n", uint32(mode), file)
		}
	}
}

const dbModeKey = "vantage.dbMode"

func GetKv(q TxCapable, key string) (string, bool, error) {
	var value string
	err := q.QueryRow("SELECT value FROM kv WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func SetKv(q TxCapable, key, value string) error {
	_, err := q.Exec("INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

func GetSetting(q TxCapable, key string) (string, bool, error) {
	var value string
	err := q.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return value, true, nil
}

func SetSetting(q TxCapable, key, value string) error {
	_, err := q.Exec("INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", key, value)
	return err
}

// PrepareDatabaseMode keeps simulated data out of live operations (Node prepareDatabaseMode).
// Returns true when a demo->live transition purged simulated rows.
func (s *Store) PrepareDatabaseMode(mode model.OperatingMode) (bool, error) {
	stored, hasStored, err := GetKv(s.db, dbModeKey)
	if err != nil {
		return false, err
	}
	existing := ""
	if hasStored {
		existing = stored
	} else if _, ok, err := GetKv(s.db, "demo.state.v1"); err != nil {
		return false, err
	} else if ok {
		existing = "demo"
	}
	if mode == model.ModeDemo && existing != "demo" {
		hasData := existing == "live"
		if !hasData {
			for _, table := range []string{"users", "flows", "changes", "audit_log"} {
				var n int64
				if err := s.db.QueryRow("SELECT COUNT(*) AS n FROM " + table).Scan(&n); err != nil {
					return false, err
				}
				if n > 0 {
					hasData = true
					break
				}
			}
		}
		if hasData {
			return false, errors.New("该数据库包含实时模式的审计或变更记录，拒绝在原地启动演示模式；请为演示模式使用独立的 DATA_DIR。")
		}
	}
	if existing == "demo" && mode == model.ModeLive {
		err := Tx(s.db, func(tx *sql.Tx) error {
			if _, err := tx.Exec("DELETE FROM flows; DELETE FROM changes; DELETE FROM audit_log; DELETE FROM settings; DELETE FROM kv;"); err != nil {
				return err
			}
			return SetKv(tx, dbModeKey, string(mode))
		})
		return err == nil, err
	}
	if !hasStored || stored != string(mode) {
		if err := SetKv(s.db, dbModeKey, string(mode)); err != nil {
			return false, err
		}
	}
	return false, nil
}

func (s *Store) GetSetting(key string) (string, bool, error) { return GetSetting(s.db, key) }
func (s *Store) SetSetting(key, value string) error          { return SetSetting(s.db, key, value) }
func (s *Store) GetKv(key string) (string, bool, error)      { return GetKv(s.db, key) }
func (s *Store) SetKv(key, value string) error               { return SetKv(s.db, key, value) }

// ExecContext is a small convenience for modules that only carry a context.
func (s *Store) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return s.db.ExecContext(ctx, query, args...)
}

func IsUniqueConstraint(err error) bool {
	if err == nil {
		return false
	}
	return strings.Contains(strings.ToLower(err.Error()), "unique constraint failed")
}
