package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	_ "modernc.org/sqlite"
)

func TestProfileSchemaMigrationIsIdempotent(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	if _, err := legacy.Exec(`CREATE TABLE users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL UNIQUE,
		password_hash TEXT NOT NULL,
		display_name TEXT NOT NULL,
		role TEXT NOT NULL,
		created_at INTEGER NOT NULL
	); INSERT INTO users(username,password_hash,display_name,role,created_at) VALUES('legacy','h','旧用户','admin',1);`); err != nil {
		_ = legacy.Close()
		t.Fatalf("seed legacy schema: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("close legacy db: %v", err)
	}

	// Opening the same legacy database twice must both migrate and remain idempotent.
	for round := 0; round < 2; round++ {
		st, err := Open(dbPath)
		if err != nil {
			t.Fatalf("open round %d: %v", round, err)
		}
		var email, displayName string
		if err := st.DB().QueryRow("SELECT email, display_name FROM users WHERE username = 'legacy'").Scan(&email, &displayName); err != nil {
			_ = st.Close()
			t.Fatalf("select migrated email round %d: %v", round, err)
		}
		if email != "" || displayName != "旧用户" {
			_ = st.Close()
			t.Fatalf("round %d legacy row = email %q display %q", round, email, displayName)
		}
		if _, err := st.DB().Exec(
			`INSERT INTO user_avatars(user_id, mime, data, updated_at)
			 SELECT id, 'image/png', X'89504E470D0A1A0A', 123 FROM users WHERE username = 'legacy'
			 ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		); err != nil {
			_ = st.Close()
			t.Fatalf("avatar upsert round %d: %v", round, err)
		}
		var n int
		if err := st.DB().QueryRow("SELECT COUNT(*) FROM user_avatars").Scan(&n); err != nil || n != 1 {
			_ = st.Close()
			t.Fatalf("round %d avatar count = %d err = %v", round, n, err)
		}
		if err := st.DB().QueryRow("SELECT email FROM users WHERE username = 'legacy'").Scan(&email); err != nil {
			_ = st.Close()
			t.Fatalf("re-read email round %d: %v", round, err)
		}
		if err := st.Close(); err != nil {
			t.Fatalf("close round %d: %v", round, err)
		}
	}
}
