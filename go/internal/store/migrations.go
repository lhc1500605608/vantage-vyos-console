package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CurrentSchemaVersion is the single authoritative SQLite PRAGMA user_version
// owned by Vantage. Any future DDL change must append a new numbered migration
// here and bump this constant; older binaries refuse databases whose version is
// higher than CurrentSchemaVersion rather than opening them blindly.
const CurrentSchemaVersion = 1

// DefaultMaxSnapshotBytes caps the serialized control-plane database snapshot
// included in a backup archive (64 MiB).
const DefaultMaxSnapshotBytes = 64 << 20

// UnifiedModuleSchemas creates all module-owned tables (alerts, appearance,
// backup_webdav_config, client_history, client_policies) in the same baseline
// schema so a fresh database and an upgraded legacy database converge to the
// exact same normalized table set under PRAGMA user_version.
const unifiedModuleSchemas = `
CREATE TABLE IF NOT EXISTS alerts_deliveries (
  event_id TEXT PRIMARY KEY,
  event TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  payload_json TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  http_status INTEGER,
  created_at INTEGER NOT NULL,
  attempted_at INTEGER,
  delivered_at INTEGER,
  next_attempt_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_alerts_deliveries_created ON alerts_deliveries(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_deliveries_pending ON alerts_deliveries(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS alerts_conditions (
  condition_key TEXT PRIMARY KEY,
  active INTEGER NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  notified INTEGER NOT NULL DEFAULT 0,
  active_since INTEGER,
  last_notified_at INTEGER,
  last_event_id TEXT,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts_state (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts_channels (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  url_enc TEXT NOT NULL,
  secret_enc TEXT,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  method TEXT NOT NULL DEFAULT 'POST',
  headers_enc TEXT,
  body_mode TEXT NOT NULL DEFAULT 'vantage',
  body_template_enc TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_channels_name ON alerts_channels(name COLLATE NOCASE);

CREATE TABLE IF NOT EXISTS alerts_delivery_targets (
  event_id TEXT NOT NULL,
  channel_id TEXT NOT NULL,
  channel_name TEXT NOT NULL,
  status TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  last_error TEXT,
  http_status INTEGER,
  attempted_at INTEGER,
  delivered_at INTEGER,
  next_attempt_at INTEGER,
  PRIMARY KEY (event_id, channel_id)
);
CREATE INDEX IF NOT EXISTS idx_alerts_delivery_targets_pending ON alerts_delivery_targets(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS appearance_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  config_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by INTEGER
);

CREATE TABLE IF NOT EXISTS appearance_assets (
  id TEXT PRIMARY KEY,
  mime TEXT NOT NULL CHECK (mime IN ('image/png', 'image/jpeg', 'image/webp')),
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_appearance_assets_created ON appearance_assets(created_at);

CREATE TABLE IF NOT EXISTS backup_webdav_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
  url_enc TEXT NOT NULL,
  username_enc TEXT NOT NULL,
  password_enc TEXT NOT NULL,
  tls_pin TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS client_history_intervals (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  mac TEXT NOT NULL DEFAULT '',
  started_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  ended_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_client_history_intervals_client
  ON client_history_intervals(client_id, started_at);
CREATE INDEX IF NOT EXISTS idx_client_history_intervals_window
  ON client_history_intervals(started_at, last_seen_at);
CREATE INDEX IF NOT EXISTS idx_client_history_intervals_ended
  ON client_history_intervals(ended_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_client_history_intervals_one_open
  ON client_history_intervals(client_id) WHERE ended_at IS NULL;

CREATE TABLE IF NOT EXISTS client_history_samples (
  sampled_at INTEGER PRIMARY KEY,
  available INTEGER NOT NULL CHECK (available IN (0, 1)),
  observed_count INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS client_policies (
  client_id TEXT PRIMARY KEY,
  upload_kbps INTEGER NOT NULL DEFAULT 0,
  download_kbps INTEGER NOT NULL DEFAULT 0,
  schedule_enabled INTEGER NOT NULL DEFAULT 0,
  windows_json TEXT NOT NULL DEFAULT '[]',
  timezone TEXT NOT NULL DEFAULT 'UTC',
  desired INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL,
  last_sync_at INTEGER NOT NULL DEFAULT 0,
  last_success_at INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '',
  last_status TEXT NOT NULL DEFAULT 'pending',
  rate_applied INTEGER NOT NULL DEFAULT 0,
  blocked_now INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS client_policy_state (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  qos_signature TEXT NOT NULL DEFAULT '',
  last_attempt_at INTEGER NOT NULL DEFAULT 0,
  last_success_at INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT ''
);
INSERT OR IGNORE INTO client_policy_state (id) VALUES (1);
`

type schemaMigration struct {
	Version int
	Name    string
	Up      func(tx *sql.Tx) error
}

var schemaMigrations = []schemaMigration{
	{
		Version: 1,
		Name:    "unified-v1-baseline",
		Up: func(tx *sql.Tx) error {
			if _, err := tx.Exec(schema); err != nil {
				return fmt.Errorf("core schema: %w", err)
			}
			if _, err := tx.Exec(apiKeysSchema); err != nil {
				return fmt.Errorf("api_keys schema: %w", err)
			}
			if _, err := tx.Exec(unifiedModuleSchemas); err != nil {
				return fmt.Errorf("module schemas: %w", err)
			}
			if err := migrateUserSchemaTx(tx); err != nil {
				return err
			}
			if err := migrateSessionSchemaTx(tx); err != nil {
				return err
			}
			if err := migrateAlertsChannelsTx(tx); err != nil {
				return err
			}
			if err := migrateBackupWebDAVTx(tx); err != nil {
				return err
			}
			return nil
		},
	},
}

// SchemaVersion reads SQLite's PRAGMA user_version.
func SchemaVersion(db *sql.DB) (int, error) {
	if db == nil {
		return 0, errors.New("store: nil database")
	}
	var version int
	if err := db.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return 0, fmt.Errorf("read schema user_version: %w", err)
	}
	return version, nil
}

// runSchemaMigrations upgrades db to CurrentSchemaVersion transactionally.
// Databases with user_version > CurrentSchemaVersion are rejected so an older
// binary never silently opens or corrupts a newer database.
func runSchemaMigrations(db *sql.DB) error {
	version, err := SchemaVersion(db)
	if err != nil {
		return err
	}
	if version < 0 {
		return fmt.Errorf("database has invalid schema version %d", version)
	}
	if version > CurrentSchemaVersion {
		return fmt.Errorf("database schema version %d is newer than supported version %d; upgrade Vantage before starting", version, CurrentSchemaVersion)
	}
	if version == CurrentSchemaVersion {
		// Ensure idempotent table definitions remain present even if an operator
		// or legacy tool dropped an auxiliary table on a matching schema version.
		return Tx(db, func(tx *sql.Tx) error {
			if _, err := tx.Exec(schema); err != nil {
				return fmt.Errorf("core schema: %w", err)
			}
			if _, err := tx.Exec(apiKeysSchema); err != nil {
				return fmt.Errorf("api_keys schema: %w", err)
			}
			if _, err := tx.Exec(unifiedModuleSchemas); err != nil {
				return fmt.Errorf("module schemas: %w", err)
			}
			return nil
		})
	}
	for _, m := range schemaMigrations {
		if m.Version <= version {
			continue
		}
		if err := Tx(db, func(tx *sql.Tx) error {
			if err := m.Up(tx); err != nil {
				return fmt.Errorf("migration v%d (%s): %w", m.Version, m.Name, err)
			}
			if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", m.Version)); err != nil {
				return fmt.Errorf("set schema user_version=%d: %w", m.Version, err)
			}
			return nil
		}); err != nil {
			return err
		}
		version = m.Version
	}
	return nil
}

func tableColumnsTx(tx *sql.Tx, table string) (map[string]bool, error) {
	rows, err := tx.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols := map[string]bool{}
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return nil, err
		}
		cols[name] = true
	}
	return cols, rows.Err()
}

func addMissingColumnsTx(tx *sql.Tx, table string, defs []struct{ name, ddl string }) error {
	cols, err := tableColumnsTx(tx, table)
	if err != nil {
		return err
	}
	for _, def := range defs {
		if cols[def.name] {
			continue
		}
		if _, err := tx.Exec("ALTER TABLE " + table + " ADD COLUMN " + def.ddl); err != nil {
			return err
		}
	}
	return nil
}

func migrateUserSchemaTx(tx *sql.Tx) error {
	if err := addMissingColumnsTx(tx, "users", []struct{ name, ddl string }{
		{"email", "email TEXT NOT NULL DEFAULT ''"},
		{"enabled", "enabled INTEGER NOT NULL DEFAULT 1"},
		{"updated_at", "updated_at INTEGER"},
		{"totp_secret", "totp_secret TEXT"},
		{"totp_pending_secret", "totp_pending_secret TEXT"},
		{"totp_pending_expires_at", "totp_pending_expires_at INTEGER"},
		{"totp_enabled", "totp_enabled INTEGER NOT NULL DEFAULT 0"},
		{"totp_last_step", "totp_last_step INTEGER"},
	}); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE users SET updated_at = created_at WHERE updated_at IS NULL")
	return err
}

func migrateSessionSchemaTx(tx *sql.Tx) error {
	return addMissingColumnsTx(tx, "sessions", []struct{ name, ddl string }{
		{"last_seen_at", "last_seen_at INTEGER"},
	})
}

func migrateAlertsChannelsTx(tx *sql.Tx) error {
	if err := addMissingColumnsTx(tx, "alerts_channels", []struct{ name, ddl string }{
		{"method", "method TEXT NOT NULL DEFAULT 'POST'"},
		{"headers_enc", "headers_enc TEXT"},
		{"body_mode", "body_mode TEXT NOT NULL DEFAULT 'vantage'"},
		{"body_template_enc", "body_template_enc TEXT"},
	}); err != nil {
		return err
	}
	if _, err := tx.Exec("UPDATE alerts_channels SET method = 'POST' WHERE method IS NULL OR TRIM(method) = ''"); err != nil {
		return err
	}
	_, err := tx.Exec("UPDATE alerts_channels SET body_mode = 'vantage' WHERE body_mode IS NULL OR TRIM(body_mode) = ''")
	return err
}

func migrateBackupWebDAVTx(tx *sql.Tx) error {
	return addMissingColumnsTx(tx, "backup_webdav_config", []struct{ name, ddl string }{
		{"tls_pin", "tls_pin TEXT NOT NULL DEFAULT ''"},
	})
}

// DatabaseVerifyInfo summarizes a verified SQLite database file.
type DatabaseVerifyInfo struct {
	SchemaVersion int
	SizeBytes     int64
}

// VerifyDatabaseFile opens a standalone SQLite database file and verifies its
// integrity, foreign keys and schema version compatibility.
func VerifyDatabaseFile(ctx context.Context, dbPath string) (DatabaseVerifyInfo, error) {
	info, err := os.Stat(dbPath)
	if err != nil {
		return DatabaseVerifyInfo{}, fmt.Errorf("stat database: %w", err)
	}
	if info.IsDir() || info.Size() <= 0 {
		return DatabaseVerifyInfo{}, errors.New("database snapshot file is empty or invalid")
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return DatabaseVerifyInfo{}, fmt.Errorf("open database for verify: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	var integrity string
	if err := db.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity); err != nil {
		return DatabaseVerifyInfo{}, fmt.Errorf("sqlite integrity_check: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(integrity), "ok") {
		return DatabaseVerifyInfo{}, fmt.Errorf("sqlite integrity_check failed: %s", integrity)
	}
	fkRows, err := db.QueryContext(ctx, "PRAGMA foreign_key_check")
	if err != nil {
		return DatabaseVerifyInfo{}, fmt.Errorf("sqlite foreign_key_check: %w", err)
	}
	hasFKViolation := fkRows.Next()
	_ = fkRows.Close()
	if hasFKViolation {
		return DatabaseVerifyInfo{}, errors.New("sqlite foreign_key_check reported constraint violations")
	}

	ver, err := SchemaVersion(db)
	if err != nil {
		return DatabaseVerifyInfo{}, err
	}
	if ver <= 0 || ver > CurrentSchemaVersion {
		return DatabaseVerifyInfo{}, fmt.Errorf("unsupported database schema version %d (supported: 1..%d)", ver, CurrentSchemaVersion)
	}
	return DatabaseVerifyInfo{
		SchemaVersion: ver,
		SizeBytes:     info.Size(),
	}, nil
}

// SnapshotConsistentDB writes a self-contained, consistent, non-WAL copy of
// srcDB into destPath using SQLite's VACUUM INTO, strips ephemeral auth/session
// rows from the snapshot copy, enforces 0600 permissions, and runs integrity
// and schema checks before returning.
func SnapshotConsistentDB(ctx context.Context, srcDB *sql.DB, destPath string, maxBytes int64) (DatabaseVerifyInfo, error) {
	if srcDB == nil {
		return DatabaseVerifyInfo{}, errors.New("store: nil source database")
	}
	if strings.TrimSpace(destPath) == "" || strings.ContainsAny(destPath, "\x00\r\n") {
		return DatabaseVerifyInfo{}, errors.New("store: invalid snapshot destination path")
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxSnapshotBytes
	}
	cleanDest := filepath.Clean(destPath)
	_ = os.Remove(cleanDest)
	if err := os.MkdirAll(filepath.Dir(cleanDest), 0o700); err != nil {
		return DatabaseVerifyInfo{}, fmt.Errorf("prepare snapshot dir: %w", err)
	}

	if _, err := srcDB.ExecContext(ctx, "VACUUM INTO ?", cleanDest); err != nil {
		_ = os.Remove(cleanDest)
		return DatabaseVerifyInfo{}, fmt.Errorf("sqlite vacuum into snapshot: %w", err)
	}
	if err := os.Chmod(cleanDest, 0o600); err != nil {
		// Best effort on non-POSIX filesystems; still enforce size and integrity.
	}

	// Sanitize ephemeral auth/session rows on the standalone snapshot copy only.
	if err := sanitizeSnapshotCopy(ctx, cleanDest); err != nil {
		_ = os.Remove(cleanDest)
		return DatabaseVerifyInfo{}, err
	}

	info, err := VerifyDatabaseFile(ctx, cleanDest)
	if err != nil {
		_ = os.Remove(cleanDest)
		return DatabaseVerifyInfo{}, err
	}
	if info.SizeBytes > maxBytes {
		_ = os.Remove(cleanDest)
		return DatabaseVerifyInfo{}, fmt.Errorf("database snapshot size %d exceeds limit %d", info.SizeBytes, maxBytes)
	}
	return info, nil
}

func sanitizeSnapshotCopy(ctx context.Context, snapPath string) error {
	db, err := sql.Open("sqlite", snapPath)
	if err != nil {
		return fmt.Errorf("open snapshot copy: %w", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = DELETE; PRAGMA foreign_keys = ON;"); err != nil {
		return fmt.Errorf("configure snapshot copy: %w", err)
	}
	// Ephemeral sessions, login challenges, step-up tokens and incomplete TOTP enrollments
	// are never restored across disaster recovery.
	for _, stmt := range []string{
		"DELETE FROM sessions",
		"DELETE FROM mfa_challenges",
		"DELETE FROM webauthn_action_tokens",
		"UPDATE users SET totp_pending_secret = NULL, totp_pending_expires_at = NULL WHERE totp_pending_secret IS NOT NULL",
	} {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sanitize snapshot (%s): %w", stmt, err)
		}
	}
	if _, err := db.ExecContext(ctx, "VACUUM"); err != nil {
		return fmt.Errorf("compact sanitized snapshot: %w", err)
	}
	return nil
}
