package store

import (
	"testing"
)

func TestInMemoryDatabase(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open(:memory:): %v", err)
	}
	defer st.Close()
	var n int
	if err := st.DB().QueryRow("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='users'").Scan(&n); err != nil || n != 1 {
		t.Fatalf("memory schema missing: n=%d err=%v", n, err)
	}
	if err := SetKv(st.DB(), "k", "v"); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := GetKv(st.DB(), "k"); err != nil || !ok || v != "v" {
		t.Fatalf("memory kv: %q %v %v", v, ok, err)
	}
	var fk int
	if err := st.DB().QueryRow("PRAGMA foreign_keys").Scan(&fk); err != nil || fk != 1 {
		t.Fatalf("memory foreign_keys=%d err=%v", fk, err)
	}
}
