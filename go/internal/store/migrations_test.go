package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"testing"
)

func TestSchemaMigrationsFreshAndLegacyUpgrade(t *testing.T) {
	dir := t.TempDir()

	// 1. Fresh DB reaches CurrentSchemaVersion and creates all module tables.
	freshPath := filepath.Join(dir, "fresh.sqlite")
	st, err := Open(freshPath)
	if err != nil {
		t.Fatalf("open fresh store: %v", err)
	}
	ver, err := SchemaVersion(st.DB())
	if err != nil || ver != CurrentSchemaVersion {
		t.Fatalf("fresh schema version = %d err=%v, want %d", ver, err, CurrentSchemaVersion)
	}
	expectedTables := []string{
		"users", "sessions", "kv", "vault_secrets", "api_keys",
		"alerts_deliveries", "alerts_channels", "appearance_config", "appearance_assets",
		"backup_webdav_config", "client_history_intervals", "client_policies", "client_policy_state",
	}
	for _, table := range expectedTables {
		var name string
		if err := st.DB().QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Fatalf("missing expected table %s: %v", table, err)
		}
	}
	_ = st.Close()

	// 2. Legacy user_version=0 DB missing newer columns upgrades cleanly & preserves data.
	legacyPath := filepath.Join(dir, "legacy.sqlite")
	rawDB, err := sql.Open("sqlite", legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rawDB.Exec(`
		CREATE TABLE users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			display_name TEXT NOT NULL,
			role TEXT NOT NULL,
			created_at INTEGER NOT NULL
		);
		INSERT INTO users(username, password_hash, display_name, role, created_at)
		VALUES ('admin', 'hash', 'Admin', 'admin', 1000);
		CREATE TABLE sessions (
			token_hash TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			created_at INTEGER NOT NULL,
			expires_at INTEGER NOT NULL
		);
		CREATE TABLE backup_webdav_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			enabled INTEGER NOT NULL DEFAULT 0,
			url_enc TEXT NOT NULL,
			username_enc TEXT NOT NULL,
			password_enc TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		);
		INSERT INTO backup_webdav_config(id, enabled, url_enc, username_enc, password_enc, updated_at)
		VALUES (1, 1, 'enc-u', 'enc-n', 'enc-p', 2000);
	`)
	if err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}
	_ = rawDB.Close()

	upgraded, err := Open(legacyPath)
	if err != nil {
		t.Fatalf("upgrade legacy store: %v", err)
	}
	defer upgraded.Close()

	ver, err = SchemaVersion(upgraded.DB())
	if err != nil || ver != CurrentSchemaVersion {
		t.Fatalf("upgraded version = %d err=%v, want %d", ver, err, CurrentSchemaVersion)
	}
	var pin string
	if err := upgraded.DB().QueryRow("SELECT tls_pin FROM backup_webdav_config WHERE id = 1").Scan(&pin); err != nil {
		t.Fatalf("expected migrated tls_pin column: %v", err)
	}
	var lastSeen sql.NullInt64
	if err := upgraded.DB().QueryRow("SELECT COUNT(last_seen_at) FROM sessions").Scan(&lastSeen); err != nil {
		t.Fatalf("expected migrated sessions.last_seen_at column: %v", err)
	}
}

func TestSchemaMigrationsRejectNewerDatabase(t *testing.T) {
	dir := t.TempDir()
	futurePath := filepath.Join(dir, "future.sqlite")
	rawDB, err := sql.Open("sqlite", futurePath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rawDB.Exec("PRAGMA user_version = 99"); err != nil {
		t.Fatal(err)
	}
	_ = rawDB.Close()

	_, err = Open(futurePath)
	if err == nil || !strings.Contains(err.Error(), "newer than supported") {
		t.Fatalf("expected newer-schema rejection, got: %v", err)
	}
}

func TestSnapshotConsistentDBStripsEphemeralAndVerifies(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.sqlite")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.SetKv("test.key", "persistent-value"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(
		`INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled) VALUES ('admin', 'h', 'Admin', 'admin', 1, 1, 1)`,
	); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(
		`INSERT INTO sessions(token_hash, user_id, created_at, expires_at, last_seen_at) VALUES ('tok1', 1, 100, 999999, 100)`,
	); err != nil {
		t.Fatal(err)
	}

	snapPath := filepath.Join(dir, "snap", "vantage.sqlite")
	info, err := SnapshotConsistentDB(context.Background(), st.DB(), snapPath, DefaultMaxSnapshotBytes)
	if err != nil {
		t.Fatalf("SnapshotConsistentDB: %v", err)
	}
	if info.SchemaVersion != CurrentSchemaVersion || info.SizeBytes <= 0 {
		t.Fatalf("unexpected snapshot info: %+v", info)
	}

	snapDB, err := sql.Open("sqlite", snapPath)
	if err != nil {
		t.Fatal(err)
	}
	defer snapDB.Close()

	var val string
	if err := snapDB.QueryRow("SELECT value FROM kv WHERE key = 'test.key'").Scan(&val); err != nil || val != "persistent-value" {
		t.Fatalf("kv lost in snapshot: val=%q err=%v", val, err)
	}
	var sessCount int
	if err := snapDB.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&sessCount); err != nil || sessCount != 0 {
		t.Fatalf("expected 0 sessions in snapshot, got %d err=%v", sessCount, err)
	}
	// Live DB must still have its session intact.
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM sessions").Scan(&sessCount); err != nil || sessCount != 1 {
		t.Fatalf("live DB session should be untouched, got %d err=%v", sessCount, err)
	}
}
