package store

import (
	"database/sql"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vantage/internal/model"

	_ "modernc.org/sqlite"
)

func openTemp(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "vantage.sqlite"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestSchemaAndPragmas(t *testing.T) {
	st := openTemp(t)
	var mode string
	if err := st.DB().QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil {
		t.Fatalf("journal_mode: %v", err)
	}
	if strings.ToLower(mode) != "wal" {
		t.Fatalf("expected WAL, got %q", mode)
	}
	var fk int
	if err := st.DB().QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("foreign_keys on: fk=%d err=%v", fk, err)
	}
	for _, table := range []string{"users", "user_permissions", "sessions", "audit_log", "mfa_challenges", "mfa_recovery_codes", "webauthn_credentials", "webauthn_action_tokens", "vault_secrets", "oidc_identities", "kv", "changes", "settings", "flows", "client_metadata"} {
		var name string
		if err := st.DB().QueryRow("SELECT name FROM sqlite_master WHERE type='table' AND name=?", table).Scan(&name); err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
	}
	// Re-running EnsureSchema is idempotent.
	if err := st.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema twice: %v", err)
	}
	// Core column contract checks.
	for _, col := range []string{"token_hash", "user_id", "created_at", "expires_at", "ip", "user_agent"} {
		if !hasColumn(t, st.DB(), "sessions", col) {
			t.Fatalf("sessions.%s missing", col)
		}
	}
	for _, col := range []string{"id", "kind", "title", "summary", "risk", "diff_text", "operations_json", "action_json", "status", "actor_id", "actor_name", "created_at", "applied_at", "confirm_deadline", "confirmed_at", "resolved_at", "snapshot_json", "note"} {
		if !hasColumn(t, st.DB(), "changes", col) {
			t.Fatalf("changes.%s missing", col)
		}
	}
	for _, col := range []string{"id", "ts", "client_id", "client_name", "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "domain", "app", "category", "upload_bytes", "download_bytes", "packets", "duration_ms", "action", "risk", "risk_reason", "rule", "country", "asn"} {
		if !hasColumn(t, st.DB(), "flows", col) {
			t.Fatalf("flows.%s missing", col)
		}
	}
}

func hasColumn(t *testing.T, db *sql.DB, table, column string) bool {
	t.Helper()
	rows, err := db.Query("PRAGMA table_info(" + table + ")")
	if err != nil {
		t.Fatalf("table_info %s: %v", table, err)
	}
	defer rows.Close()
	for rows.Next() {
		var cid, notnull, pk int
		var name, ctype string
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			t.Fatalf("scan table_info: %v", err)
		}
		if name == column {
			return true
		}
	}
	return false
}

func TestPermissionsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions only")
	}
	dir := filepath.Join(t.TempDir(), "private")
	st, err := Open(filepath.Join(dir, "vantage.sqlite"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("stat dir: %v", err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("data dir mode = %o, want 700", info.Mode().Perm())
	}
	for _, file := range []string{filepath.Join(dir, "vantage.sqlite"), filepath.Join(dir, "vantage.sqlite-wal"), filepath.Join(dir, "vantage.sqlite-shm")} {
		fi, err := os.Stat(file)
		if err != nil {
			continue
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", file, fi.Mode().Perm())
		}
	}
}

func TestPrepareDatabaseMode(t *testing.T) {
	st := openTemp(t)
	db := st.DB()
	migrated, err := st.PrepareDatabaseMode(model.ModeDemo)
	if err != nil || migrated {
		t.Fatalf("fresh demo: migrated=%v err=%v", migrated, err)
	}
	if v, ok, _ := GetKv(db, "vantage.dbMode"); !ok || v != "demo" {
		t.Fatalf("kv mode = %q ok=%v", v, ok)
	}
	// A demo database with rows must not silently start live: first migrate purges simulated data.
	if _, err := db.Exec("INSERT INTO audit_log(ts, actor_name, action, target, result) VALUES(1,'a','x','y','success')"); err != nil {
		t.Fatalf("insert audit: %v", err)
	}
	if _, err := db.Exec("INSERT INTO flows(ts,client_name,src_ip,src_port,dst_ip,dst_port,protocol,app,category,upload_bytes,download_bytes,packets,duration_ms,action,risk) VALUES(1,'c','1.1.1.1',1,'2.2.2.2',2,'tcp','a','b',0,0,0,0,'allow','low')"); err != nil {
		t.Fatalf("insert flow: %v", err)
	}
	migrated, err = st.PrepareDatabaseMode(model.ModeLive)
	if err != nil || !migrated {
		t.Fatalf("demo->live: migrated=%v err=%v", migrated, err)
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&n)
	if n != 0 {
		t.Fatalf("audit not purged: %d", n)
	}
	_ = db.QueryRow("SELECT COUNT(*) FROM flows").Scan(&n)
	if n != 0 {
		t.Fatalf("flows not purged: %d", n)
	}
	// Normal live restart keeps data.
	if _, err := db.Exec("INSERT INTO audit_log(ts, actor_name, action, target, result) VALUES(1,'a','x','y','success')"); err != nil {
		t.Fatalf("insert audit: %v", err)
	}
	migrated, err = st.PrepareDatabaseMode(model.ModeLive)
	if err != nil || migrated {
		t.Fatalf("live restart: migrated=%v err=%v", migrated, err)
	}
	// A live database (with users/audit) refuses to start as demo.
	if _, err := db.Exec("INSERT INTO users(username,password_hash,display_name,role,created_at,enabled) VALUES('a','h','A','admin',1,1)"); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	if _, err := st.PrepareDatabaseMode(model.ModeDemo); err == nil || !strings.Contains(err.Error(), "拒绝在原地启动演示模式") {
		t.Fatalf("live->demo should fail: %v", err)
	}
}

func TestLegacyUserMigrationBackfillsPermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "legacy.sqlite")
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
		display_name TEXT NOT NULL, role TEXT NOT NULL, created_at INTEGER NOT NULL);
		INSERT INTO users(username,password_hash,display_name,role,created_at) VALUES('op','h','Op','operator',1),('adm','h','Adm','admin',1);`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open legacy: %v", err)
	}
	defer st.Close()
	for _, col := range []string{"enabled", "updated_at", "totp_secret", "totp_pending_secret", "totp_pending_expires_at", "totp_last_step", "totp_enabled"} {
		if !hasColumn(t, st.DB(), "users", col) {
			t.Fatalf("migrated users.%s missing", col)
		}
	}
	var count int
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM user_permissions WHERE user_id = 1 AND permission = 'containers.managed.operate'").Scan(&count); err != nil || count != 1 {
		t.Fatalf("expected operator default permission backfill, count=%d err=%v", count, err)
	}
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM user_permissions WHERE user_id = 2").Scan(&count); err != nil || count != 0 {
		t.Fatalf("admin should have no stored grants, count=%d err=%v", count, err)
	}
}

func TestKvSettingsAuditAndPrune(t *testing.T) {
	st := openTemp(t)
	db := st.DB()
	if err := SetKv(db, "k", "v"); err != nil {
		t.Fatal(err)
	}
	if err := SetKv(db, "k", "v2"); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := GetKv(db, "k"); !ok || v != "v2" {
		t.Fatalf("kv=%q ok=%v", v, ok)
	}
	if _, ok, _ := GetKv(db, "missing"); ok {
		t.Fatalf("missing kv should not be present")
	}
	if err := SetSetting(db, "s", "1"); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := GetSetting(db, "s"); !ok || v != "1" {
		t.Fatalf("setting=%q ok=%v", v, ok)
	}
	trail := NewAuditTrail(db)
	actor := int64(7)
	long := strings.Repeat("x", 700)
	if err := trail.Log(AuditEntry{ActorID: &actor, ActorName: "陈默", Action: "a", Target: "t", Detail: long, IP: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	if err := trail.Log(AuditEntry{ActorName: "anon", Action: "b", Target: "t2", Result: "failure"}); err != nil {
		t.Fatal(err)
	}
	page, err := trail.List(1, 30)
	if err != nil {
		t.Fatal(err)
	}
	if page.Total != 2 || len(page.Items) != 2 || page.TotalPages != 1 {
		t.Fatalf("unexpected page: %+v", page)
	}
	first := page.Items[0]
	if first.Action != "b" || first.Detail != nil || first.IP != nil || first.Result != "failure" {
		t.Fatalf("newest row wrong: %+v", first)
	}
	second := page.Items[1]
	if second.Detail == nil || len([]rune(*second.Detail)) != 500 || second.IP == nil || *second.IP != "127.0.0.1" {
		t.Fatalf("truncation/nulls wrong: %+v", second)
	}
	// Prune by max rows keeps newest.
	if _, err := PruneAuditLog(db, 180, 1); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = db.QueryRow("SELECT COUNT(*) FROM audit_log").Scan(&n)
	if n != 1 {
		t.Fatalf("prune maxRows left %d", n)
	}
	// Prune by age.
	if _, err := db.Exec("UPDATE audit_log SET ts = ?", time.Now().Add(-1000*24*time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	removed, err := PruneAuditLog(db, 1, 100)
	if err != nil || removed != 1 {
		t.Fatalf("prune age removed=%d err=%v", removed, err)
	}
	if page, _ := trail.List(1, 30); page.Total != 0 || page.TotalPages != 0 {
		t.Fatalf("expected empty page, got %+v", page)
	}
}
