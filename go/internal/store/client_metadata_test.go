package store

import (
	"context"
	"path/filepath"
	"reflect"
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

func TestBulkSetClientGroupAssignsAndPreservesNotes(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	for _, row := range []ClientMetadata{
		{ClientID: "mac:aa:bb:cc:dd:ee:01", Group: "旧分组", Note: "会议室电视", UpdatedAt: 100},
		{ClientID: "dev-already", Group: "目标分组", Note: "保持原备注", UpdatedAt: 200},
	} {
		if err := st.UpsertClientMetadata(ctx, row); err != nil {
			t.Fatalf("seed %s: %v", row.ClientID, err)
		}
	}

	const batchNow int64 = 1700000000000
	updated, items, err := st.BulkSetClientGroup(ctx, []string{
		"mac:aa:bb:cc:dd:ee:01", "dev-already", "mac:aa:bb:cc:dd:ee:01", "  ", "dev-new", "dev-new",
	}, "目标分组", batchNow)
	if err != nil {
		t.Fatalf("BulkSetClientGroup: %v", err)
	}
	if updated != 2 {
		t.Fatalf("updated = %d, want 2 (changed existing + new, deduped and unchanged skipped)", updated)
	}
	wantItems := []ClientMetadata{
		{ClientID: "mac:aa:bb:cc:dd:ee:01", Group: "目标分组", Note: "会议室电视", UpdatedAt: batchNow},
		{ClientID: "dev-new", Group: "目标分组", Note: "", UpdatedAt: batchNow},
	}
	if !reflect.DeepEqual(items, wantItems) {
		t.Fatalf("items = %#v, want %#v", items, wantItems)
	}

	all, err := st.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("stored rows = %#v, want 3", all)
	}
	byID := make(map[string]ClientMetadata, len(all))
	for _, row := range all {
		byID[row.ClientID] = row
	}
	if got := byID["mac:aa:bb:cc:dd:ee:01"]; !reflect.DeepEqual(got, wantItems[0]) {
		t.Fatalf("updated row = %+v, want %+v", got, wantItems[0])
	}
	if got := byID["dev-new"]; !reflect.DeepEqual(got, wantItems[1]) {
		t.Fatalf("inserted row = %+v, want %+v", got, wantItems[1])
	}
	if got := byID["dev-already"]; got.Group != "目标分组" || got.Note != "保持原备注" || got.UpdatedAt != 200 {
		t.Fatalf("unchanged row = %+v, want original timestamp preserved", got)
	}
}

func TestBulkSetClientGroupClearsOnlyGroupsAndDropsEmptyRows(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	for _, row := range []ClientMetadata{
		{ClientID: "dev-note-and-group", Group: "待清除", Note: "保留备注", UpdatedAt: 100},
		{ClientID: "dev-group-only", Group: "仅分组", Note: "", UpdatedAt: 200},
		{ClientID: "dev-note-only", Group: "", Note: "原本仅备注", UpdatedAt: 300},
	} {
		if err := st.UpsertClientMetadata(ctx, row); err != nil {
			t.Fatalf("seed %s: %v", row.ClientID, err)
		}
	}
	if _, err := st.DB().Exec(
		"INSERT INTO client_metadata (client_id, group_name, note, updated_at) VALUES ('dev-empty', '', '', 400)"); err != nil {
		t.Fatalf("seed empty row: %v", err)
	}

	const clearNow int64 = 1700000001000
	updated, items, err := st.BulkSetClientGroup(ctx, []string{
		"dev-note-and-group", "dev-group-only", "dev-note-only", "dev-empty", "dev-missing", "dev-group-only",
	}, "", clearNow)
	if err != nil {
		t.Fatalf("BulkSetClientGroup clear: %v", err)
	}
	if updated != 3 {
		t.Fatalf("updated = %d, want 3 (one group cleared, two empty rows deleted)", updated)
	}
	wantItems := []ClientMetadata{
		{ClientID: "dev-note-and-group", Group: "", Note: "保留备注", UpdatedAt: clearNow},
	}
	if !reflect.DeepEqual(items, wantItems) {
		t.Fatalf("cleared items = %#v, want %#v (deleted rows omitted)", items, wantItems)
	}

	all, err := st.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 2 {
		t.Fatalf("rows after clear = %#v, want only the two rows with notes", all)
	}
	byID := make(map[string]ClientMetadata, len(all))
	for _, row := range all {
		byID[row.ClientID] = row
	}
	if got := byID["dev-note-and-group"]; !reflect.DeepEqual(got, wantItems[0]) {
		t.Fatalf("cleared group row = %+v, want %+v", got, wantItems[0])
	}
	if got := byID["dev-note-only"]; got.Group != "" || got.Note != "原本仅备注" || got.UpdatedAt != 300 {
		t.Fatalf("already-cleared note row = %+v, want unchanged", got)
	}
	for _, removed := range []string{"dev-group-only", "dev-empty", "dev-missing"} {
		if _, exists := byID[removed]; exists {
			t.Fatalf("unexpected row for %q after clear: %#v", removed, all)
		}
	}

	updated, items, err = st.BulkSetClientGroup(ctx, []string{
		"dev-note-and-group", "dev-group-only", "dev-note-only", "dev-missing",
	}, "", clearNow+1)
	if err != nil {
		t.Fatalf("idempotent clear: %v", err)
	}
	if updated != 0 || items == nil || len(items) != 0 {
		t.Fatalf("idempotent clear = updated %d, items %#v; want 0 and empty non-nil slice", updated, items)
	}
	all, err = st.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List after idempotent clear: %v", err)
	}
	if len(all) != 2 || all[0].UpdatedAt != clearNow || all[1].UpdatedAt != 300 {
		t.Fatalf("idempotent clear changed rows = %#v", all)
	}
}

func TestBulkSetClientGroupRollsBackOnFailure(t *testing.T) {
	ctx := context.Background()
	st := openTemp(t)
	if err := st.UpsertClientMetadata(ctx, ClientMetadata{
		ClientID: "mac:aa:bb:cc:dd:ee:01", Group: "旧分组", Note: "原备注", UpdatedAt: 100,
	}); err != nil {
		t.Fatalf("seed: %v", err)
	}
	if _, err := st.DB().Exec(
		`CREATE TRIGGER reject_bulk_client BEFORE INSERT ON client_metadata
		 WHEN NEW.client_id = 'dev-reject'
		 BEGIN SELECT RAISE(ABORT, 'bulk rejected'); END`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}

	updated, items, err := st.BulkSetClientGroup(ctx, []string{
		"mac:aa:bb:cc:dd:ee:01", "dev-reject", "dev-after-reject",
	}, "新分组", 500)
	if err == nil {
		t.Fatal("BulkSetClientGroup succeeded despite rejecting trigger")
	}
	if updated != 0 || len(items) != 0 {
		t.Fatalf("failed batch = updated %d, items %#v; want no reported changes", updated, items)
	}
	all, err := st.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(all) != 1 || all[0].ClientID != "mac:aa:bb:cc:dd:ee:01" ||
		all[0].Group != "旧分组" || all[0].Note != "原备注" || all[0].UpdatedAt != 100 {
		t.Fatalf("rows after failed batch = %#v, want original row unchanged", all)
	}
}

func TestBulkSetClientGroupPersistsWithoutDiscoveryClients(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "vantage.sqlite")
	first, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const batchNow int64 = 1700000002000
	updated, items, err := first.BulkSetClientGroup(ctx, []string{
		"mac:00:11:22:33:44:55", "ip:2001:db8::9",
	}, "离线归档", batchNow)
	if err != nil {
		t.Fatalf("BulkSetClientGroup: %v", err)
	}
	if updated != 2 || len(items) != 2 {
		t.Fatalf("bulk insert = updated %d, items %#v", updated, items)
	}
	if err := first.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	second, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer second.Close()
	all, err := second.ListClientMetadata(ctx)
	if err != nil {
		t.Fatalf("List after reopen: %v", err)
	}
	want := []ClientMetadata{
		{ClientID: "ip:2001:db8::9", Group: "离线归档", Note: "", UpdatedAt: batchNow},
		{ClientID: "mac:00:11:22:33:44:55", Group: "离线归档", Note: "", UpdatedAt: batchNow},
	}
	if !reflect.DeepEqual(all, want) {
		t.Fatalf("rows after reopen = %#v, want %#v", all, want)
	}
}
