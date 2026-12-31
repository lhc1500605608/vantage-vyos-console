package backup

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"vantage/internal/guard"
	"vantage/internal/store"
)

func TestArchiveV2ControlPlaneDBRoundTrip(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "live.sqlite")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.SetKv("backup.test.key", "encrypted-v2-ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled) VALUES ('admin', 'h', 'Admin', 'admin', 1, 1, 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB().Exec(`INSERT INTO sessions(token_hash, user_id, created_at, expires_at, last_seen_at) VALUES ('ephemeral-tok', 1, 100, 999999, 100)`); err != nil {
		t.Fatal(err)
	}

	gStore, err := guard.OpenStore(filepath.Join(dir, "guardd"))
	if err != nil {
		t.Fatal(err)
	}
	mustPromote(t, gStore, targetNative, fpOf("target-v2"), "tx-v2", testNowTime)

	outPath := filepath.Join(dir, "vantage-backup-20261231T000000Z-0123456789ab.tar.gz")
	pass := []byte(testPassphrase)

	res, err := CreateArchive(context.Background(), CreateOptions{
		Store:      gStore,
		Output:     outPath,
		Passphrase: pass,
		Hostname:   "vyos-lab",
		Now:        fixedNow,
		KDF:        fastKDF(),
		DB:         st.DB(),
	})
	if err != nil {
		t.Fatalf("CreateArchive v2: %v", err)
	}
	if res.Version != ArchiveVersionV2 || !res.DatabaseIncluded || res.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("unexpected v2 create result: %+v", res)
	}

	info, err := InspectFile(outPath)
	if err != nil {
		t.Fatalf("InspectFile v2: %v", err)
	}
	if info.Version != ArchiveVersionV2 || !info.DatabaseIncluded || info.SchemaVersion != store.CurrentSchemaVersion || len(info.Payloads) != 2 {
		t.Fatalf("unexpected v2 inspect info: %+v", info)
	}

	verified, err := VerifyFile(outPath, pass)
	if err != nil {
		t.Fatalf("VerifyFile v2: %v", err)
	}
	if !verified.Metadata.DatabaseIncluded || verified.Metadata.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("unexpected v2 verify metadata: %+v", verified.Metadata)
	}

	if _, err := VerifyFile(outPath, []byte(otherPassphrase)); err == nil {
		t.Fatalf("expected wrong passphrase to fail VerifyFile v2")
	}

	restoredPath := filepath.Join(dir, "restored", "vantage.sqlite")
	vInfo, err := ExtractVerifiedDatabase(context.Background(), outPath, pass, restoredPath)
	if err != nil {
		t.Fatalf("ExtractVerifiedDatabase: %v", err)
	}
	if vInfo.SchemaVersion != store.CurrentSchemaVersion {
		t.Fatalf("restored schemaVersion = %d, want %d", vInfo.SchemaVersion, store.CurrentSchemaVersion)
	}

	restoredDB, err := sql.Open("sqlite", restoredPath)
	if err != nil {
		t.Fatal(err)
	}
	defer restoredDB.Close()

	var val string
	if err := restoredDB.QueryRow("SELECT value FROM kv WHERE key = 'backup.test.key'").Scan(&val); err != nil || val != "encrypted-v2-ok" {
		t.Fatalf("restored kv mismatch: val=%q err=%v", val, err)
	}
	var sessions int
	if err := restoredDB.QueryRow("SELECT COUNT(*) FROM sessions").Scan(&sessions); err != nil || sessions != 0 {
		t.Fatalf("restored db should have 0 sessions, got %d err=%v", sessions, err)
	}
}
