package store

import (
	"context"
	"path/filepath"
	"testing"
)

func TestClientMetadataSchemaIsIdempotentAndHasNoClientForeignKey(t *testing.T) {
	st := openTemp(t)
	db := st.DB()
	for _, col := range []string{"client_id", "group_name", "note", "updated_at"} {
		if !hasColumn(t, db, "client_metadata", col) {
			t.Fatalf("client_metadata.%s missing", col)
		}
	}
	rows, err := db.Query("PRAGMA foreign_key_list(client_metadata)")
	if err != nil {
		t.Fatalf("foreign_key_list: %v", err)
	}
	defer rows.Close()
	if rows.Next() {
		t.Fatal("client_metadata must not reference ephemeral client discovery tables")
	}
	var notNull int
	if err := db.QueryRow("SELECT \"notnull\" FROM pragma_table_info('client_metadata') WHERE name = 'updated_at'").Scan(&notNull); err != nil || notNull != 1 {
		t.Fatalf("updated_at notnull = %d, err = %v", notNull, err)
	}
	if _, err := db.Exec("INSERT INTO client_metadata(client_id) VALUES ('mac:aa:bb:cc:dd:ee:01')"); err == nil {
		t.Fatal("updated_at must be required")
	}
}

func TestClientMetadataPersistenceUpdateAndDelete(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vantage.sqlite")
	first, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	initial, err := first.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List empty: %v", err)
	}
	if initial == nil || len(initial) != 0 {
		t.Fatalf("empty list = %#v, want non-nil empty slice", initial)
	}

	rows := []ClientMetadata{
		{ClientID: "mac:aa:bb:cc:dd:ee:02", Group: "办公设备", Note: "会议室电视", UpdatedAt: 200},
		{ClientID: "ip:2001:db8::1", Group: "IPv6", Note: "", UpdatedAt: 300},
		{ClientID: "dev-lin-mbp", Group: "", Note: "演示终端备注", UpdatedAt: 400},
	}
	for _, row := range rows {
		if err := first.UpsertClientMetadata(ctx, row); err != nil {
			t.Fatalf("Upsert %s: %v", row.ClientID, err)
		}
	}
	// Upserting the same primary key updates in place and never duplicates rows.
	if err := first.UpsertClientMetadata(ctx, ClientMetadata{
		ClientID: "mac:aa:bb:cc:dd:ee:02", Group: "访客", Note: "已更新", UpdatedAt: 500,
	}); err != nil {
		t.Fatalf("Upsert update: %v", err)
	}

	// Re-running schema setup and reopening the database preserves labels even though no
	// discovery snapshot contains the tagged clients.
	if err := first.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema: %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	second, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()
	items, err := second.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("items = %#v, want 3 rows", items)
	}
	wantOrder := []string{"dev-lin-mbp", "ip:2001:db8::1", "mac:aa:bb:cc:dd:ee:02"}
	for i, want := range wantOrder {
		if items[i].ClientID != want {
			t.Fatalf("items[%d].ClientID = %q, want %q", i, items[i].ClientID, want)
		}
	}
	if got := items[2]; got.Group != "访客" || got.Note != "已更新" || got.UpdatedAt != 500 {
		t.Fatalf("updated row = %+v", got)
	}
	if got := items[1]; got.Group != "IPv6" || got.Note != "" || got.UpdatedAt != 300 {
		t.Fatalf("ip row = %+v", got)
	}
	if got := items[0]; got.Group != "" || got.Note != "演示终端备注" || got.UpdatedAt != 400 {
		t.Fatalf("demo row = %+v", got)
	}

	if err := second.DeleteClientMetadata(ctx, "mac:aa:bb:cc:dd:ee:02"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := second.DeleteClientMetadata(ctx, "mac:aa:bb:cc:dd:ee:02"); err != nil {
		t.Fatalf("Delete missing should be idempotent: %v", err)
	}
	items, err = second.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List after delete: %v", err)
	}
	if len(items) != 2 || items[0].ClientID != "dev-lin-mbp" || items[1].ClientID != "ip:2001:db8::1" {
		t.Fatalf("items after delete = %#v", items)
	}
}

func TestClientMetadataSchemaUpgradeOnExistingDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.sqlite")
	st, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	db := st.DB()
	if _, err := db.Exec("DROP TABLE client_metadata"); err != nil {
		t.Fatalf("drop: %v", err)
	}
	if err := st.EnsureSchema(); err != nil {
		t.Fatalf("EnsureSchema upgrade: %v", err)
	}
	var name string
	if err := db.QueryRow("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'client_metadata'").Scan(&name); err != nil {
		t.Fatalf("client_metadata not recreated: %v", err)
	}
	var count int
	if err := db.QueryRow("SELECT COUNT(*) FROM client_metadata").Scan(&count); err != nil || count != 0 {
		t.Fatalf("recreated table count = %d, err = %v", count, err)
	}
	_ = st.Close()
}
