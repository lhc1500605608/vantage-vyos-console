package auth

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vantage/internal/model"
	"vantage/internal/store"
)

func newAPIKeyTestService(t *testing.T) (*APIKeyService, *model.SessionUser) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "apikeys.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now().UnixMilli()
	res, err := st.DB().Exec(
		`INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled) VALUES('admin', ?, '管理员', 'admin', ?, ?, 1)`,
		HashPassword("admin-password-123"), now, now,
	)
	if err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	id, _ := res.LastInsertId()
	svc, err := NewAPIKeyService(st)
	if err != nil {
		t.Fatalf("NewAPIKeyService: %v", err)
	}
	// Service construction is idempotent and safe on an existing database.
	if _, err := NewAPIKeyService(st); err != nil {
		t.Fatalf("NewAPIKeyService twice: %v", err)
	}
	return svc, &model.SessionUser{ID: id, Username: "admin", DisplayName: "管理员", Role: model.RoleAdmin, Enabled: true}
}

func apiKeyErrorCode(err error) string {
	var appErr *model.AppError
	if errors.As(err, &appErr) {
		return appErr.Code
	}
	return ""
}

func assertNoPlaintextInTable(t *testing.T, db *sql.DB, table, token string) {
	t.Helper()
	rows, err := db.Query("SELECT * FROM " + table)
	if err != nil {
		t.Fatalf("scan %s: %v", table, err)
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		t.Fatalf("columns %s: %v", table, err)
	}
	for rows.Next() {
		values := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatalf("scan row %s: %v", table, err)
		}
		for i, v := range values {
			var s string
			switch x := v.(type) {
			case string:
				s = x
			case []byte:
				s = string(x)
			default:
				continue
			}
			if strings.Contains(s, token) {
				t.Fatalf("%s.%s contains the plaintext API key", table, cols[i])
			}
		}
	}
}

func TestAPIKeyCreateStoresOnlyHashAndPrefix(t *testing.T) {
	svc, admin := newAPIKeyTestService(t)
	now := time.Now().UnixMilli()
	created, err := svc.Create(CreateAPIKeyInput{Name: "  备份脚本  "}, admin, now)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	token := created.Token
	if !strings.HasPrefix(token, APIKeyTokenPrefix) || len(token) != apiKeyTokenLen {
		t.Fatalf("token format = %q (len %d), want %s + 43 base64url chars", token, len(token), APIKeyTokenPrefix)
	}
	if created.APIKey.Prefix != token[:apiKeyPrefixLen] {
		t.Fatalf("prefix = %q, want %q", created.APIKey.Prefix, token[:apiKeyPrefixLen])
	}
	if created.APIKey.Name != "备份脚本" || created.APIKey.Role != model.RoleViewer {
		t.Fatalf("created metadata = %+v", created.APIKey)
	}
	if created.APIKey.Status != model.APIKeyStatusActive || len(created.APIKey.Permissions) != 0 {
		t.Fatalf("default viewer key must be active with no extra grants: %+v", created.APIKey)
	}
	if created.APIKey.CreatedBy == nil || *created.APIKey.CreatedBy != admin.ID || created.APIKey.CreatedAt != now {
		t.Fatalf("creator/createdAt not recorded: %+v", created.APIKey)
	}
	if created.APIKey.LastUsedAt != nil || created.APIKey.RevokedAt != nil || created.APIKey.ExpiresAt != nil {
		t.Fatalf("new key must not have usage/revocation/expiry values: %+v", created.APIKey)
	}

	var tokenHash, role, permsJSON string
	var createdBy int64
	var lastUsed, revokedAt sql.NullInt64
	if err := svc.DB.QueryRow("SELECT token_hash, role, permissions_json, created_by, last_used_at, revoked_at FROM api_keys WHERE id = ?", created.APIKey.ID).
		Scan(&tokenHash, &role, &permsJSON, &createdBy, &lastUsed, &revokedAt); err != nil {
		t.Fatalf("read api_keys row: %v", err)
	}
	if tokenHash != HashToken(token) || tokenHash == token || len(tokenHash) != 64 {
		t.Fatalf("stored token_hash must be the 64-char SHA-256 hex digest, got %q", tokenHash)
	}
	if role != "viewer" || permsJSON != "[]" || createdBy != admin.ID || lastUsed.Valid || revokedAt.Valid {
		t.Fatalf("stored row mismatch: role=%q perms=%q createdBy=%d lastUsed=%v revoked=%v", role, permsJSON, createdBy, lastUsed, revokedAt)
	}
	// The plaintext token must not appear in any api_keys or audit column; List must not leak it or the hash.
	assertNoPlaintextInTable(t, svc.DB, "api_keys", token)
	list, err := svc.List(now)
	if err != nil || len(list) != 1 {
		t.Fatalf("List: %v len=%d", err, len(list))
	}
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), token) || strings.Contains(string(raw), tokenHash) {
		t.Fatalf("list response leaked token or hash: %s", raw)
	}
	if !strings.Contains(string(raw), created.APIKey.Prefix) {
		t.Fatalf("list response is missing the non-secret prefix: %s", raw)
	}

	// Duplicate active names are rejected case-insensitively; a different name gets a distinct token.
	if _, err := svc.Create(CreateAPIKeyInput{Name: "备份脚本"}, admin, now); apiKeyErrorCode(err) != "API_KEY_NAME_EXISTS" {
		t.Fatalf("duplicate name error = %v, want API_KEY_NAME_EXISTS", err)
	}
	second, err := svc.Create(CreateAPIKeyInput{Name: "监控采集"}, admin, now)
	if err != nil {
		t.Fatalf("second Create: %v", err)
	}
	if second.Token == token || second.APIKey.Prefix == created.APIKey.Prefix {
		t.Fatalf("tokens/prefixes must be unique")
	}
	// A revoked key frees its name for reuse.
	if _, _, err := svc.Revoke(created.APIKey.ID, admin, now); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.Create(CreateAPIKeyInput{Name: "备份脚本"}, admin, now); err != nil {
		t.Fatalf("reusing a revoked key's name should succeed: %v", err)
	}
}

func TestAPIKeyAuthenticatePermissionsUsageAndLifecycle(t *testing.T) {
	svc, admin := newAPIKeyTestService(t)
	now := time.Now().UnixMilli()

	// Permission snapshots are validated against the role matrix and sorted/deduplicated.
	requested := []string{"changes.apply", "changes.apply"}
	operatorKey, err := svc.Create(CreateAPIKeyInput{Name: "变更自动化", Role: strPtr("operator"), Permissions: &requested}, admin, now)
	if err != nil {
		t.Fatalf("Create operator key: %v", err)
	}
	if operatorKey.APIKey.Role != model.RoleOperator || len(operatorKey.APIKey.Permissions) != 1 || operatorKey.APIKey.Permissions[0] != model.PermChangesApply {
		t.Fatalf("operator permissions snapshot = %+v", operatorKey.APIKey)
	}
	adminKey, err := svc.Create(CreateAPIKeyInput{Name: "管理员自动化", Role: strPtr("admin")}, admin, now)
	if err != nil {
		t.Fatalf("Create admin key: %v", err)
	}
	if len(adminKey.APIKey.Permissions) != 0 {
		t.Fatalf("admin key stores no explicit grants (admins hold all implicitly), got %v", adminKey.APIKey.Permissions)
	}
	viewerKey, err := svc.Create(CreateAPIKeyInput{Name: "只读监控"}, admin, now)
	if err != nil {
		t.Fatalf("Create viewer key: %v", err)
	}
	if len(viewerKey.APIKey.Permissions) != 0 {
		t.Fatalf("viewer default permissions = %v, want none", viewerKey.APIKey.Permissions)
	}

	authInfo, err := svc.Authenticate(operatorKey.Token, now)
	if err != nil {
		t.Fatalf("Authenticate operator: %v", err)
	}
	if authInfo.Key.ID != operatorKey.APIKey.ID || authInfo.Key.Role != model.RoleOperator || authInfo.CreatorID != admin.ID {
		t.Fatalf("auth principal = %+v", authInfo)
	}
	if len(authInfo.Key.Permissions) != 1 || authInfo.Key.Permissions[0] != model.PermChangesApply {
		t.Fatalf("authenticated permissions = %v", authInfo.Key.Permissions)
	}
	// last_used_at is persisted on first use and then throttled to one write per minute.
	readLastUsed := func() int64 {
		var v sql.NullInt64
		if err := svc.DB.QueryRow("SELECT last_used_at FROM api_keys WHERE id = ?", operatorKey.APIKey.ID).Scan(&v); err != nil {
			t.Fatalf("read last_used_at: %v", err)
		}
		if !v.Valid {
			return 0
		}
		return v.Int64
	}
	if got := readLastUsed(); got != now {
		t.Fatalf("last_used_at after first use = %d, want %d", got, now)
	}
	if _, err := svc.Authenticate(operatorKey.Token, now+5_000); err != nil {
		t.Fatalf("Authenticate +5s: %v", err)
	}
	if got := readLastUsed(); got != now {
		t.Fatalf("last_used_at must be throttled inside 60s, got %d want %d", got, now)
	}
	if _, err := svc.Authenticate(operatorKey.Token, now+61_000); err != nil {
		t.Fatalf("Authenticate +61s: %v", err)
	}
	if got := readLastUsed(); got != now+61_000 {
		t.Fatalf("last_used_at after 61s = %d, want %d", got, now+61_000)
	}
	if list, err := svc.List(now + 61_000); err != nil || len(list) == 0 {
		t.Fatalf("List after use: %v", err)
	} else {
		found := false
		for _, item := range list {
			if item.ID == operatorKey.APIKey.ID && item.LastUsedAt != nil && *item.LastUsedAt == now+61_000 {
				found = true
			}
		}
		if !found {
			t.Fatalf("List did not expose lastUsedAt for the used key: %+v", list)
		}
	}

	// Tampered, malformed, unknown and wrong-type tokens are indistinguishable.
	tampered := operatorKey.Token[:len(operatorKey.Token)-1] + "A"
	if tampered == operatorKey.Token {
		tampered = operatorKey.Token[:len(operatorKey.Token)-1] + "B"
	}
	for _, bad := range []string{
		tampered,
		"vnt_" + strings.Repeat("A", 43),
		strings.TrimPrefix(operatorKey.Token, "vnt_"),
		operatorKey.Token + "x",
		operatorKey.Token[:20],
		"vnt_" + strings.Repeat("!", 43),
		"",
	} {
		if _, err := svc.Authenticate(bad, now); !errors.Is(err, ErrAPIKeyInvalid) {
			t.Fatalf("Authenticate(%q) err = %v, want ErrAPIKeyInvalid", bad, err)
		}
	}

	// Expiry: an already-past timestamp is rejected, and a valid key expires immediately at its deadline.
	if _, err := svc.Create(CreateAPIKeyInput{Name: "过期", ExpiresAt: int64Ptr(now - 1)}, admin, now); apiKeyErrorCode(err) != "VALIDATION_ERROR" {
		t.Fatalf("past expiresAt error = %v, want VALIDATION_ERROR", err)
	}
	expiring, err := svc.Create(CreateAPIKeyInput{Name: "限时自动化", Role: strPtr("operator"), ExpiresAt: int64Ptr(now + 60_000)}, admin, now)
	if err != nil {
		t.Fatalf("Create expiring key: %v", err)
	}
	if expiring.APIKey.ExpiresAt == nil || *expiring.APIKey.ExpiresAt != now+60_000 {
		t.Fatalf("expiresAt not stored: %+v", expiring.APIKey)
	}
	if _, err := svc.Authenticate(expiring.Token, now+59_999); err != nil {
		t.Fatalf("key before expiry: %v", err)
	}
	if _, err := svc.Authenticate(expiring.Token, now+60_000); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("key at expiry err = %v, want ErrAPIKeyInvalid", err)
	}
	list, _ := svc.List(now + 60_000)
	for _, item := range list {
		if item.ID == expiring.APIKey.ID && item.Status != model.APIKeyStatusExpired {
			t.Fatalf("expired key status = %q, want expired", item.Status)
		}
	}

	// Revocation is immediate and idempotent.
	revoked, changed, err := svc.Revoke(viewerKey.APIKey.ID, admin, now+1000)
	if err != nil || !changed || revoked.Status != model.APIKeyStatusRevoked || revoked.RevokedAt == nil {
		t.Fatalf("Revoke: changed=%v meta=%+v err=%v", changed, revoked, err)
	}
	if _, err := svc.Authenticate(viewerKey.Token, now+2000); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("revoked key err = %v, want ErrAPIKeyInvalid", err)
	}
	if _, changed, err := svc.Revoke(viewerKey.APIKey.ID, admin, now+3000); err != nil || changed {
		t.Fatalf("second Revoke: changed=%v err=%v, want idempotent no-op", changed, err)
	}
	if _, _, err := svc.Revoke(999999, admin, now); apiKeyErrorCode(err) != "API_KEY_NOT_FOUND" {
		t.Fatalf("Revoke missing error = %v, want API_KEY_NOT_FOUND", err)
	}

	// Creator disabling invalidates keys they minted; re-enabling restores otherwise-valid keys.
	if _, err := svc.DB.Exec("UPDATE users SET enabled = 0 WHERE id = ?", admin.ID); err != nil {
		t.Fatalf("disable creator: %v", err)
	}
	if _, err := svc.Authenticate(adminKey.Token, now+5000); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("key of disabled creator err = %v, want ErrAPIKeyInvalid", err)
	}
	if _, err := svc.DB.Exec("UPDATE users SET enabled = 1 WHERE id = ?", admin.ID); err != nil {
		t.Fatalf("re-enable creator: %v", err)
	}
	if _, err := svc.Authenticate(adminKey.Token, now+6000); err != nil {
		t.Fatalf("key after creator re-enabled: %v", err)
	}
	// Demoting the creator from admin also invalidates keys they minted.
	if _, err := svc.DB.Exec("UPDATE users SET role = 'operator' WHERE id = ?", admin.ID); err != nil {
		t.Fatalf("demote creator: %v", err)
	}
	if _, err := svc.Authenticate(adminKey.Token, now+7000); !errors.Is(err, ErrAPIKeyInvalid) {
		t.Fatalf("key of demoted creator err = %v, want ErrAPIKeyInvalid", err)
	}
	if _, err := svc.DB.Exec("UPDATE users SET role = 'admin' WHERE id = ?", admin.ID); err != nil {
		t.Fatalf("restore creator: %v", err)
	}
	if _, err := svc.Authenticate(adminKey.Token, now+8000); err != nil {
		t.Fatalf("key after creator restored: %v", err)
	}
}

func TestAPIKeyValidationAndLimits(t *testing.T) {
	svc, admin := newAPIKeyTestService(t)
	now := time.Now().UnixMilli()

	badInputs := []struct {
		name  string
		input CreateAPIKeyInput
	}{
		{"empty name", CreateAPIKeyInput{Name: "   "}},
		{"long name", CreateAPIKeyInput{Name: strings.Repeat("键", 41)}},
		{"control char", CreateAPIKeyInput{Name: "bad\x01name"}},
		{"invalid role", CreateAPIKeyInput{Name: "角色", Role: strPtr("owner")}},
		{"empty role", CreateAPIKeyInput{Name: "角色", Role: strPtr("")}},
		{"viewer escalation", CreateAPIKeyInput{Name: "越权", Role: strPtr("viewer"), Permissions: &[]string{"changes.apply"}}},
		{"viewer unmanaged admin", CreateAPIKeyInput{Name: "越权2", Role: strPtr("viewer"), Permissions: &[]string{"containers.unmanaged.admin"}}},
		{"unknown permission", CreateAPIKeyInput{Name: "未知", Permissions: &[]string{"root.everything"}}},
		{"expiry too far", CreateAPIKeyInput{Name: "永久", ExpiresAt: int64Ptr(now + maxAPIKeyLifetimeMs + 1)}},
		{"expiry now", CreateAPIKeyInput{Name: "现在", ExpiresAt: int64Ptr(now)}},
	}
	for _, tc := range badInputs {
		if _, err := svc.Create(tc.input, admin, now); apiKeyErrorCode(err) != "VALIDATION_ERROR" {
			t.Fatalf("%s: err = %v, want VALIDATION_ERROR", tc.name, err)
		}
	}
	if _, err := svc.Create(CreateAPIKeyInput{Name: "无操作人"}, nil, now); apiKeyErrorCode(err) != "UNAUTHENTICATED" {
		t.Fatalf("nil actor error = %v, want UNAUTHENTICATED", err)
	}
	// Validation failures must not leave rows behind.
	var count int
	if err := svc.DB.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&count); err != nil || count != 0 {
		t.Fatalf("invalid creates persisted rows: count=%d err=%v", count, err)
	}

	// Active keys are capped at 50; revoking one makes room again.
	created := make([]model.APIKeyCreateResult, 0, MaxActiveAPIKeys)
	for i := 0; i < MaxActiveAPIKeys; i++ {
		res, err := svc.Create(CreateAPIKeyInput{Name: fmt.Sprintf("key-%02d", i)}, admin, now)
		if err != nil {
			t.Fatalf("create #%d: %v", i, err)
		}
		created = append(created, res)
	}
	if _, err := svc.Create(CreateAPIKeyInput{Name: "overflow"}, admin, now); apiKeyErrorCode(err) != "API_KEY_LIMIT_REACHED" {
		t.Fatalf("51st key error = %v, want API_KEY_LIMIT_REACHED", err)
	}
	if _, _, err := svc.Revoke(created[0].APIKey.ID, admin, now); err != nil {
		t.Fatalf("Revoke: %v", err)
	}
	if _, err := svc.Create(CreateAPIKeyInput{Name: "replacement"}, admin, now); err != nil {
		t.Fatalf("create after revoke: %v", err)
	}

	// Stored rows (including revoked tombstones) are bounded: pruning removes the oldest revoked rows.
	svc2, admin2 := newAPIKeyTestService(t)
	tx, err := svc2.DB.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	for i := 0; i < maxStoredAPIKeys; i++ {
		if _, err := tx.Exec(
			`INSERT INTO api_keys(name, prefix, token_hash, role, permissions_json, created_by, created_at, revoked_at) VALUES(?, ?, ?, 'viewer', '[]', ?, ?, ?)`,
			fmt.Sprintf("old-%03d", i), fmt.Sprintf("vnt_%08d", i), fmt.Sprintf("%064x", i+1), admin2.ID, now-int64(maxStoredAPIKeys-i), now,
		); err != nil {
			_ = tx.Rollback()
			t.Fatalf("seed revoked row %d: %v", i, err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatalf("commit seed: %v", err)
	}
	fresh, err := svc2.Create(CreateAPIKeyInput{Name: "fresh"}, admin2, now)
	if err != nil {
		t.Fatalf("create after pruning: %v", err)
	}
	if err := svc2.DB.QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&count); err != nil || count != maxStoredAPIKeys {
		t.Fatalf("stored row count after pruning = %d (err=%v), want %d", count, err, maxStoredAPIKeys)
	}
	var oldest int
	if err := svc2.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE name = 'old-000'").Scan(&oldest); err != nil || oldest != 0 {
		t.Fatalf("oldest revoked row should be pruned, count=%d err=%v", oldest, err)
	}
	var exists int
	if err := svc2.DB.QueryRow("SELECT COUNT(*) FROM api_keys WHERE id = ?", fresh.APIKey.ID).Scan(&exists); err != nil || exists != 1 {
		t.Fatalf("fresh key missing after prune: exists=%d err=%v", exists, err)
	}
}

func TestAPIKeyPersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "restart.sqlite")
	now := time.Now().UnixMilli()
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	res, err := st.DB().Exec(
		`INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled) VALUES('admin', ?, '管理员', 'admin', ?, ?, 1)`,
		HashPassword("admin-password-123"), now, now,
	)
	if err != nil {
		t.Fatalf("insert admin: %v", err)
	}
	adminID, _ := res.LastInsertId()
	svc, err := NewAPIKeyService(st)
	if err != nil {
		t.Fatalf("NewAPIKeyService: %v", err)
	}
	created, err := svc.Create(CreateAPIKeyInput{Name: "persisted", Role: strPtr("admin")}, &model.SessionUser{ID: adminID, Role: model.RoleAdmin}, now)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	reopened, err := store.Open(path)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })
	svc2, err := NewAPIKeyService(reopened)
	if err != nil {
		t.Fatalf("NewAPIKeyService after restart: %v", err)
	}
	info, err := svc2.Authenticate(created.Token, now+1000)
	if err != nil {
		t.Fatalf("Authenticate after restart: %v", err)
	}
	if info.Key.ID != created.APIKey.ID || info.Key.Prefix != created.APIKey.Prefix || info.Key.Role != model.RoleAdmin {
		t.Fatalf("restored key mismatch: %+v", info.Key)
	}
	list, err := svc2.List(now + 1000)
	if err != nil || len(list) != 1 || list[0].ID != created.APIKey.ID || list[0].Status != model.APIKeyStatusActive {
		t.Fatalf("List after restart: %+v err=%v", list, err)
	}
}

func int64Ptr(v int64) *int64 { return &v }
