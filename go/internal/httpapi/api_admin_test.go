package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
)

func jsonID(t *testing.T, obj map[string]any) int64 {
	t.Helper()
	v, ok := obj["id"].(float64)
	if !ok {
		t.Fatalf("missing numeric id in %v", obj)
	}
	return int64(v)
}

func TestUserAdministrationRBACAndAudit(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	adminAuth := e.mustLogin(admin, "admin", "admin")
	adminID := jsonID(t, adminAuth["user"].(map[string]any))

	create := func(body map[string]any) rawResponse {
		return e.do(admin, http.MethodPost, "/api/admin/users", body, nil)
	}
	resp := create(map[string]any{"username": "zoe", "displayName": "Zoe Viewer", "password": "zoe-long-password", "role": "viewer"})
	expectStatus(t, resp, 201)
	zoe := resp.JSON(t)
	zoeID := jsonID(t, zoe)
	expectField(t, zoe, "username", "zoe")
	expectField(t, zoe, "displayName", "Zoe Viewer")
	expectField(t, zoe, "role", "viewer")
	expectField(t, zoe, "enabled", true)
	expectField(t, zoe, "mfaEnabled", false)
	expectField(t, zoe, "totpEnabled", false)
	expectField(t, zoe, "passkeyCount", float64(0))
	expectField(t, zoe, "recoveryCodesRemaining", float64(0))
	expectField(t, zoe, "sessionCount", float64(0))
	if perms, ok := zoe["permissions"].([]any); !ok || len(perms) != 0 {
		t.Fatalf("viewer should default to no permissions, got %v", zoe["permissions"])
	}
	if _, ok := zoe["passwordHash"]; ok {
		t.Fatalf("managed user leaked password hash")
	}
	if _, ok := zoe["password_hash"]; ok {
		t.Fatalf("managed user leaked password_hash")
	}

	// Duplicate usernames are rejected case-insensitively.
	expectError(t, create(map[string]any{"username": "ZOE", "password": "another-long-password", "role": "viewer"}), 409, "USERNAME_EXISTS")
	// Schema validation (short password / username / unknown field / missing role).
	shortPw := create(map[string]any{"username": "shortpw", "password": "short", "role": "viewer"})
	expectError(t, shortPw, 400, "VALIDATION_ERROR")
	if !strings.Contains(string(shortPw.Body), "密码至少需要 12 个字符") {
		t.Fatalf("short password message: %s", shortPw.Body)
	}
	expectError(t, create(map[string]any{"username": "ab", "password": "valid-long-password", "role": "viewer"}), 400, "VALIDATION_ERROR")
	expectError(t, create(map[string]any{"username": "bad name", "password": "valid-long-password", "role": "viewer"}), 400, "VALIDATION_ERROR")
	expectError(t, create(map[string]any{"username": "extrafield", "password": "valid-long-password", "role": "viewer", "unknown": 1}), 400, "VALIDATION_ERROR")
	expectError(t, create(map[string]any{"username": "norole", "password": "valid-long-password"}), 400, "VALIDATION_ERROR")
	expectError(t, create(map[string]any{"username": "badrole", "password": "valid-long-password", "role": "owner"}), 400, "VALIDATION_ERROR")
	expectError(t, create(map[string]any{"username": "badctrl", "displayName": "bad\x01name", "password": "valid-long-password", "role": "viewer"}), 400, "VALIDATION_ERROR")
	// A viewer cannot be granted operator-only or admin-level permissions.
	forbidden := create(map[string]any{"username": "badgrant", "password": "valid-long-password", "role": "viewer", "permissions": []string{"changes.apply"}})
	expectError(t, forbidden, 400, "VALIDATION_ERROR")
	if !strings.Contains(string(forbidden.Body), "不能授予给 viewer 角色") {
		t.Fatalf("unexpected forbidden grant message: %s", forbidden.Body)
	}
	expectError(t, create(map[string]any{"username": "badgrant2", "password": "valid-long-password", "role": "viewer", "permissions": []string{"containers.unmanaged.admin"}}), 400, "VALIDATION_ERROR")

	// Explicit operator grants are sorted and deduplicated.
	opResp := create(map[string]any{"username": "oscar", "password": "oscar-long-password", "role": "operator", "permissions": []string{"containers.managed.operate", "changes.apply", "changes.apply"}})
	expectStatus(t, opResp, 201)
	op := opResp.JSON(t)
	opPerms, _ := op["permissions"].([]any)
	if len(opPerms) != 2 || opPerms[0] != "changes.apply" || opPerms[1] != "containers.managed.operate" {
		t.Fatalf("operator permissions = %v", opPerms)
	}
	expectField(t, op, "displayName", "oscar")

	// Viewer sessions: denied admin routes, audit records the denials.
	zoeClient := e.newClient()
	zoeAuth := e.mustLogin(zoeClient, "zoe", "zoe-long-password")
	if perms := permissionStrings(t, zoeAuth); len(perms) != 0 {
		t.Fatalf("zoe default perms = %v", perms)
	}
	expectError(t, e.do(zoeClient, http.MethodGet, "/api/admin/users", nil, nil), 403, "FORBIDDEN")
	expectError(t, e.do(zoeClient, http.MethodGet, "/api/admin/secrets", nil, nil), 403, "FORBIDDEN")
	expectError(t, e.do(zoeClient, http.MethodGet, "/api/admin/audit", nil, nil), 403, "FORBIDDEN")

	// Grant takes effect for the existing session immediately.
	grant := e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{"permissions": []string{"containers.managed.operate", "containers.managed.operate"}}, nil)
	expectStatus(t, grant, 200)
	granted := grant.JSON(t)
	grantedPerms, _ := granted["permissions"].([]any)
	if len(grantedPerms) != 1 || grantedPerms[0] != "containers.managed.operate" {
		t.Fatalf("granted permissions = %v", grantedPerms)
	}
	zoeMe := e.do(zoeClient, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	if perms := permissionStrings(t, zoeMe); !containsString(perms, "containers.managed.operate") {
		t.Fatalf("grant did not reach existing session: %v", perms)
	}
	// Viewer still cannot be escalated to operator-only permissions.
	expectError(t, e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{"permissions": []string{"containers.unmanaged.admin"}}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{"role": "owner"}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/users/not-a-number/permissions", map[string]any{"role": "viewer"}, nil), 404, "USER_NOT_FOUND")
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/users/999999/permissions", map[string]any{"role": "viewer"}, nil), 404, "USER_NOT_FOUND")

	// Changing role revokes the target's sessions and applies the explicit permission bundle.
	roleChange := e.do(admin, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", zoeID), map[string]any{"role": "operator", "permissions": []string{"changes.apply"}}, nil)
	expectStatus(t, roleChange, 200)
	updated := roleChange.JSON(t)
	expectField(t, updated, "role", "operator")
	rolePerms, _ := updated["permissions"].([]any)
	if len(rolePerms) != 1 || rolePerms[0] != "changes.apply" {
		t.Fatalf("explicit role permissions = %v", rolePerms)
	}
	if me := e.do(zoeClient, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("role change must revoke existing sessions")
	}
	zoeClient2 := e.newClient()
	zoeAuth2 := e.mustLogin(zoeClient2, "zoe", "zoe-long-password")
	expectField(t, zoeAuth2["user"].(map[string]any), "role", "operator")
	if perms := permissionStrings(t, zoeAuth2); len(perms) != 1 || perms[0] != "changes.apply" {
		t.Fatalf("zoe operator perms = %v", perms)
	}
	expectError(t, e.do(zoeClient2, http.MethodGet, "/api/admin/users", nil, nil), 403, "FORBIDDEN")

	// Second admin for self/last-admin guard tests.
	resp = create(map[string]any{"username": "root2", "displayName": "Root Two", "password": "root2-long-password", "role": "admin"})
	expectStatus(t, resp, 201)
	root2ID := jsonID(t, resp.JSON(t))
	root2 := e.newClient()
	root2Auth := e.mustLogin(root2, "root2", "root2-long-password")
	if perms := permissionStrings(t, root2Auth); len(perms) != 8 {
		t.Fatalf("second admin should hold all 8 permissions, got %v", perms)
	}
	expectError(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", root2ID), map[string]any{"role": "operator"}, nil), 409, "CANNOT_DEMOTE_SELF")
	expectError(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", root2ID), map[string]any{"enabled": false}, nil), 409, "CANNOT_DISABLE_SELF")
	// Disabling the other admin revokes their sessions and blocks login.
	disableAdmin := e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", adminID), map[string]any{"enabled": false}, nil)
	expectStatus(t, disableAdmin, 200)
	expectField(t, disableAdmin.JSON(t), "enabled", false)
	if me := e.do(admin, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("disabled admin session still resolves")
	}
	expectError(t, e.login(e.newClient(), "admin", "admin"), 401, "INVALID_CREDENTIALS")
	// The sole remaining admin cannot disable or demote itself.
	expectError(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", root2ID), map[string]any{"enabled": false}, nil), 409, "LAST_ADMIN")
	expectError(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/permissions", root2ID), map[string]any{"role": "operator"}, nil), 409, "LAST_ADMIN")
	// Invalid status payloads.
	expectError(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", zoeID), map[string]any{}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", zoeID), map[string]any{"enabled": "yes"}, nil), 400, "VALIDATION_ERROR")
	// Re-enable admin1 → old password still valid.
	expectStatus(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", adminID), map[string]any{"enabled": true}, nil), 200)
	adminAgain := e.newClient()
	expectStatus(t, e.login(adminAgain, "admin", "admin"), 200)

	// Password reset revokes the target's sessions.
	zoeLogin := e.newClient()
	e.mustLogin(zoeLogin, "zoe", "zoe-long-password")
	reset := e.do(root2, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/reset-password", zoeID), map[string]any{"password": "zoe-new-long-password"}, nil)
	expectStatus(t, reset, 200)
	expectField(t, reset.JSON(t), "ok", true)
	if me := e.do(zoeLogin, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("password reset must revoke sessions")
	}
	expectError(t, e.login(e.newClient(), "zoe", "zoe-long-password"), 401, "INVALID_CREDENTIALS")
	zoeClient3 := e.newClient()
	expectStatus(t, e.login(zoeClient3, "zoe", "zoe-new-long-password"), 200)
	expectError(t, e.do(root2, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/reset-password", zoeID), map[string]any{"password": "short"}, nil), 400, "VALIDATION_ERROR")

	// Disable/enable toggle revokes sessions only on disable.
	expectStatus(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", zoeID), map[string]any{"enabled": false}, nil), 200)
	if me := e.do(zoeClient3, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("disable must revoke sessions")
	}
	expectError(t, e.login(e.newClient(), "zoe", "zoe-new-long-password"), 401, "INVALID_CREDENTIALS")
	expectStatus(t, e.do(root2, http.MethodPut, fmt.Sprintf("/api/admin/users/%d/status", zoeID), map[string]any{"enabled": true}, nil), 200)
	zoeClient4 := e.newClient()
	expectStatus(t, e.login(zoeClient4, "zoe", "zoe-new-long-password"), 200)

	// Administrative MFA reset clears state and sessions.
	resetMFA := e.do(root2, http.MethodPost, fmt.Sprintf("/api/admin/users/%d/reset-mfa", zoeID), nil, nil)
	expectStatus(t, resetMFA, 200)
	resetBody := resetMFA.JSON(t)
	expectField(t, resetBody, "ok", true)
	if got := jsonID(t, resetBody); got != zoeID {
		t.Fatalf("reset-mfa id = %d, want %d", got, zoeID)
	}
	if me := e.do(zoeClient4, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("reset-mfa must revoke sessions")
	}
	expectError(t, e.do(root2, http.MethodPost, "/api/admin/users/999999/reset-mfa", nil, nil), 404, "USER_NOT_FOUND")

	// Audit trail: admin-only pagination, expected actions, no credentials.
	audit := e.do(root2, http.MethodGet, "/api/admin/audit?page=1&pageSize=100", nil, nil)
	expectStatus(t, audit, 200)
	page := audit.JSON(t)
	items, _ := page["items"].([]any)
	if len(items) == 0 || page["page"].(float64) != 1 {
		t.Fatalf("unexpected audit page: %v", page)
	}
	actions := map[string]bool{}
	for _, item := range items {
		entry := item.(map[string]any)
		actions[entry["action"].(string)] = true
		for _, forbiddenKey := range []string{"password", "passwordHash", "password_hash", "totpSecret", "matches"} {
			if _, ok := entry[forbiddenKey]; ok {
				t.Fatalf("audit item leaked field %s", forbiddenKey)
			}
		}
	}
	for _, want := range []string{"user.created", "user.role.updated", "user.permissions.updated", "user.password.reset", "user.enabled", "user.disabled", "user.mfa.reset", "auth.login.failure", "auth.login.success", "authz.denied"} {
		if !actions[want] {
			t.Fatalf("audit missing action %q; have %v", want, actions)
		}
	}
	raw := string(audit.Body)
	for _, secret := range []string{"zoe-long-password", "zoe-new-long-password", "root2-long-password", "scrypt$"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("audit leaked %q", secret)
		}
	}
	expectError(t, e.do(root2, http.MethodGet, "/api/admin/audit?page=0", nil, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(root2, http.MethodGet, "/api/admin/audit?page=abc", nil, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(root2, http.MethodGet, "/api/admin/audit?pageSize=-1", nil, nil), 400, "VALIDATION_ERROR")
	clamped := e.do(root2, http.MethodGet, "/api/admin/audit?pageSize=1000", nil, nil)
	expectStatus(t, clamped, 200)
	expectError(t, e.do(root2, http.MethodGet, "/api/admin/audit?page=1&pageSize=101abc", nil, nil), 400, "VALIDATION_ERROR")
}

func TestSecretsVaultAPI(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	viewer := e.newClient()
	e.mustLogin(viewer, "viewer", "view-demo")

	list := e.do(admin, http.MethodGet, "/api/admin/secrets", nil, nil)
	expectStatus(t, list, 200)
	listBody := list.JSON(t)
	expectField(t, listBody, "available", true)
	if secrets, ok := listBody["secrets"].([]any); !ok || len(secrets) != 0 {
		t.Fatalf("expected empty secrets array, got %v", listBody["secrets"])
	}
	expectError(t, e.do(viewer, http.MethodPut, "/api/admin/secrets/viewer_secret", map[string]any{"value": "nope"}, nil), 403, "FORBIDDEN")
	expectError(t, e.do(viewer, http.MethodGet, "/api/admin/secrets", nil, nil), 403, "FORBIDDEN")

	const vaultValue = "E2E-Only-Vault-Secret-2026!"
	create := e.do(admin, http.MethodPut, "/api/admin/secrets/e2e_db_password", map[string]any{"value": vaultValue}, nil)
	expectStatus(t, create, 201)
	created := create.JSON(t)
	expectField(t, created, "created", true)
	meta := created["secret"].(map[string]any)
	expectField(t, meta, "name", "e2e_db_password")
	expectField(t, meta, "createdBy", float64(1))
	expectField(t, meta, "updatedBy", float64(1))
	if _, ok := meta["value"]; ok {
		t.Fatalf("metadata leaked value")
	}
	var ciphertext string
	if err := e.srv.Store.DB().QueryRow("SELECT ciphertext FROM vault_secrets WHERE name = 'e2e_db_password'").Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ciphertext, "enc:v1:") || strings.Contains(ciphertext, vaultValue) {
		t.Fatalf("vault secret not encrypted at rest: %s", ciphertext)
	}
	// A Node-compatible enc:v1 vector decrypts under the vault context through the service.
	if _, err := e.srv.Vault.ResolveReferences("x=${SECRET:e2e_db_password}"); err != nil {
		t.Fatalf("resolve via vault service failed: %v", err)
	}
	if resolved, _ := e.srv.Vault.ResolveReferences("x=${SECRET:e2e_db_password}"); resolved != "x="+vaultValue {
		t.Fatalf("resolved value mismatch: %q", resolved)
	}

	// Metadata-only list never returns the secret value or ciphertext.
	list = e.do(admin, http.MethodGet, "/api/admin/secrets", nil, nil)
	expectStatus(t, list, 200)
	if strings.Contains(string(list.Body), vaultValue) || strings.Contains(string(list.Body), "enc:v1:") || strings.Contains(string(list.Body), "ciphertext") {
		t.Fatalf("vault list leaked secret material: %s", list.Body)
	}
	secrets := list.JSON(t)["secrets"].([]any)
	if len(secrets) != 1 || secrets[0].(map[string]any)["name"] != "e2e_db_password" {
		t.Fatalf("unexpected list: %v", secrets)
	}

	// Update returns created=false and bumps updatedAt monotonically.
	update := e.do(admin, http.MethodPut, "/api/admin/secrets/e2e_db_password", map[string]any{"value": "second-value"}, nil)
	expectStatus(t, update, 200)
	updated := update.JSON(t)
	expectField(t, updated, "created", false)
	updatedMeta := updated["secret"].(map[string]any)
	if updatedMeta["updatedAt"].(float64) <= meta["updatedAt"].(float64) {
		t.Fatalf("updatedAt not monotonic: %v <= %v", updatedMeta["updatedAt"], meta["updatedAt"])
	}
	expectField(t, updatedMeta, "createdBy", float64(1))
	expectField(t, updatedMeta, "updatedBy", float64(1))

	// Multiline PEM material round-trips through storage without appearing in metadata.
	pemValue := "-----BEGIN " + "PRIVATE KEY-----\nE2E-Only-Multiline-Body-2026\n-----END " + "PRIVATE KEY-----\n"
	expectStatus(t, e.do(admin, http.MethodPut, "/api/admin/secrets/e2e_tls_pem", map[string]any{"value": pemValue}, nil), 201)
	list = e.do(admin, http.MethodGet, "/api/admin/secrets", nil, nil)
	if strings.Contains(string(list.Body), "Multiline-Body") {
		t.Fatalf("multiline value leaked: %s", list.Body)
	}
	if resolved, err := e.srv.Vault.ResolveReferences("${SECRET:e2e_tls_pem}"); err != nil || resolved != pemValue {
		t.Fatalf("PEM did not round-trip: %q err=%v", resolved, err)
	}

	// Validation.
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/secrets/BadName", map[string]any{"value": "x"}, nil), 400, "SECRET_INVALID_NAME")
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/secrets/a", map[string]any{"value": "x"}, nil), 400, "SECRET_INVALID_NAME")
	emptyValue := e.do(admin, http.MethodPut, "/api/admin/secrets/good_name", map[string]any{"value": ""}, nil)
	expectError(t, emptyValue, 400, "VALIDATION_ERROR")
	if !strings.Contains(string(emptyValue.Body), "密钥值不能为空") {
		t.Fatalf("empty value message: %s", emptyValue.Body)
	}
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/secrets/good_name", map[string]any{"value": strings.Repeat("x", 16385)}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/secrets/good_name", map[string]any{"value": "a\x00b"}, nil), 400, "SECRET_INVALID_VALUE")
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/secrets/good_name", map[string]any{"value": "x", "extra": true}, nil), 400, "VALIDATION_ERROR")

	// Deletion-in-use hook.
	e.srv.SecretUsage = func(name string) []string {
		if name == "e2e_db_password" {
			return []string{"stack-a", "stack-b"}
		}
		return nil
	}
	inUse := e.do(admin, http.MethodDelete, "/api/admin/secrets/e2e_db_password", nil, nil)
	expectError(t, inUse, 409, "SECRET_IN_USE")
	if !strings.Contains(string(inUse.Body), "stack-a、stack-b") {
		t.Fatalf("in-use details missing: %s", inUse.Body)
	}
	e.srv.SecretUsage = nil
	del := e.do(admin, http.MethodDelete, "/api/admin/secrets/e2e_db_password", nil, nil)
	expectStatus(t, del, 200)
	expectField(t, del.JSON(t), "ok", true)
	expectField(t, del.JSON(t), "name", "e2e_db_password")
	// Deleting a missing secret is idempotent.
	expectStatus(t, e.do(admin, http.MethodDelete, "/api/admin/secrets/e2e_db_password", nil, nil), 200)

	// Audit rows never contain secret material.
	audit := e.do(admin, http.MethodGet, "/api/admin/audit?pageSize=100", nil, nil)
	expectStatus(t, audit, 200)
	raw := string(audit.Body)
	for _, action := range []string{"secret.created", "secret.updated", "secret.deleted"} {
		if !strings.Contains(raw, action) {
			t.Fatalf("audit missing %s", action)
		}
	}
	for _, secret := range []string{vaultValue, "second-value", "Multiline-Body", "BEGIN PRIVATE KEY", "enc:v1:"} {
		if strings.Contains(raw, secret) {
			t.Fatalf("audit leaked secret material %q", secret)
		}
	}
}

func TestSecretsVaultWithoutDataKey(t *testing.T) {
	e := newAPI(t, map[string]string{"VANTAGE_DATA_KEY": ""})
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	list := e.do(admin, http.MethodGet, "/api/admin/secrets", nil, nil)
	expectStatus(t, list, 200)
	expectField(t, list.JSON(t), "available", false)
	if secrets, ok := list.JSON(t)["secrets"].([]any); !ok || len(secrets) != 0 {
		t.Fatalf("expected empty available:false list, got %v", list.JSON(t)["secrets"])
	}
	put := e.do(admin, http.MethodPut, "/api/admin/secrets/db_password", map[string]any{"value": "value"}, nil)
	expectError(t, put, 503, "SECRET_VAULT_UNAVAILABLE")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/mfa/setup", map[string]any{}, nil), 503, "MFA_UNAVAILABLE")
	status := e.do(admin, http.MethodGet, "/api/auth/mfa", nil, nil)
	expectStatus(t, status, 200)
	expectField(t, status.JSON(t), "available", false)
}

// silence unused import if helpers change
var _ = fmt.Sprintf
