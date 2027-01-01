package httpapi

import (
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"vantage/internal/auth"
	"vantage/internal/model"
)

func createKeyViaAPI(t *testing.T, e *apiEnv, admin *http.Client, body map[string]any) (int64, string, string, map[string]any) {
	t.Helper()
	resp := e.do(admin, http.MethodPost, "/api/auth/api-keys", body, nil)
	expectStatus(t, resp, http.StatusCreated)
	parsed := resp.JSON(t)
	token, _ := parsed["token"].(string)
	meta, _ := parsed["apiKey"].(map[string]any)
	if token == "" || meta == nil {
		t.Fatalf("create response missing token/apiKey: %s", resp.Body)
	}
	return int64(meta["id"].(float64)), token, meta["prefix"].(string), meta
}

func TestAPIKeyManagementAndBearerAuth(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	// Management endpoints require an interactive admin session.
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/auth/api-keys", nil, nil), 401, "UNAUTHENTICATED")
	viewerSession := e.newClient()
	e.mustLogin(viewerSession, "viewer", "view-demo")
	expectError(t, e.do(viewerSession, http.MethodGet, "/api/auth/api-keys", nil, nil), 403, "FORBIDDEN")
	expectError(t, e.do(viewerSession, http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "nope"}, nil), 403, "FORBIDDEN")
	operatorSession := e.newClient()
	e.mustLogin(operatorSession, "operator", "ops-demo")
	expectError(t, e.do(operatorSession, http.MethodGet, "/api/auth/api-keys", nil, nil), 403, "FORBIDDEN")

	// Validation: strict schema, least-privilege default and role matrix.
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/api-keys", map[string]any{}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "x", "role": "owner"}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "x", "permissions": []string{"changes.apply"}}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "x", "unknown": true}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "x", "expiresAt": time.Now().UnixMilli() - 1000}, nil), 400, "VALIDATION_ERROR")

	// Creating with only a name yields an active read-only viewer key.
	createdResp := e.do(admin, http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "监控采集"}, nil)
	expectStatus(t, createdResp, http.StatusCreated)
	created := createdResp.JSON(t)
	token, _ := created["token"].(string)
	meta, _ := created["apiKey"].(map[string]any)
	if meta == nil || token == "" {
		t.Fatalf("create response missing fields: %s", createdResp.Body)
	}
	if !strings.HasPrefix(token, "vnt_") || len(token) != 47 {
		t.Fatalf("token = %q, want 47-char vnt_ token with 256-bit secret", token)
	}
	prefix, _ := meta["prefix"].(string)
	if prefix != token[:12] {
		t.Fatalf("prefix = %q, want %q", prefix, token[:12])
	}
	expectField(t, meta, "name", "监控采集")
	expectField(t, meta, "role", "viewer")
	expectField(t, meta, "status", "active")
	if perms, ok := meta["permissions"].([]any); !ok || len(perms) != 0 {
		t.Fatalf("viewer default permissions = %v, want []", meta["permissions"])
	}
	if meta["lastUsedAt"] != nil || meta["revokedAt"] != nil || meta["expiresAt"] != nil {
		t.Fatalf("new key must start unused/unrevoked/unexpired: %v", meta)
	}
	bodyText := string(createdResp.Body)
	if strings.Contains(bodyText, "tokenHash") || strings.Contains(bodyText, "token_hash") || strings.Contains(bodyText, auth.HashToken(token)) {
		t.Fatalf("create response leaked token hash: %s", bodyText)
	}
	viewerID := int64(meta["id"].(float64))

	// Storage: SHA-256 digest only, plaintext absent from api_keys and audit_log.
	var storedHash, role, permsJSON string
	if err := e.srv.Store.DB().QueryRow("SELECT token_hash, role, permissions_json FROM api_keys WHERE id = ?", viewerID).Scan(&storedHash, &role, &permsJSON); err != nil {
		t.Fatalf("read api_keys: %v", err)
	}
	if storedHash != auth.HashToken(token) || storedHash == token || len(storedHash) != 64 {
		t.Fatalf("stored hash = %q, want SHA-256 hex of token", storedHash)
	}
	if role != "viewer" || permsJSON != "[]" {
		t.Fatalf("stored role/perms = %q/%q", role, permsJSON)
	}
	var plaintextRows int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM api_keys WHERE name LIKE ? OR prefix LIKE ? OR token_hash LIKE ? OR permissions_json LIKE ?", "%"+token+"%", "%"+token+"%", "%"+token+"%", "%"+token+"%").Scan(&plaintextRows); err != nil || plaintextRows != 0 {
		t.Fatalf("plaintext token found in api_keys: count=%d err=%v", plaintextRows, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE detail LIKE ? OR target LIKE ? OR actor_name LIKE ?", "%"+token+"%", "%"+token+"%", "%"+token+"%").Scan(&plaintextRows); err != nil || plaintextRows != 0 {
		t.Fatalf("plaintext token found in audit_log: count=%d err=%v", plaintextRows, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE detail LIKE ? OR target LIKE ? OR actor_name LIKE ?", "%"+storedHash+"%", "%"+storedHash+"%", "%"+storedHash+"%").Scan(&plaintextRows); err != nil || plaintextRows != 0 {
		t.Fatalf("token hash found in audit_log: count=%d err=%v", plaintextRows, err)
	}
	var createdAudit int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'apikey.created' AND target = ?", "api-key:"+prefix).Scan(&createdAudit); err != nil || createdAudit != 1 {
		t.Fatalf("apikey.created audit rows = %d (err=%v), want 1 targeting api-key:%s", createdAudit, err, prefix)
	}

	// List is redacted: metadata and prefix only, never the token or hash.
	listResp := e.do(admin, http.MethodGet, "/api/auth/api-keys", nil, nil)
	expectStatus(t, listResp, http.StatusOK)
	listText := string(listResp.Body)
	if strings.Contains(listText, token) || strings.Contains(listText, storedHash) {
		t.Fatalf("list leaked token or hash: %s", listText)
	}
	list := listResp.JSON(t)
	if max, ok := list["maxActive"].(float64); !ok || int(max) != auth.MaxActiveAPIKeys {
		t.Fatalf("maxActive = %v, want %d", list["maxActive"], auth.MaxActiveAPIKeys)
	}
	if keys, ok := list["apiKeys"].([]any); !ok || len(keys) != 1 {
		t.Fatalf("apiKeys = %v, want one key", list["apiKeys"])
	}

	// /api/auth/me answers API-key identities without creating or reading a session cookie.
	meResp := e.do(e.newClient(), http.MethodGet, "/api/auth/me", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Del("X-Vantage-Client")
	})
	expectStatus(t, meResp, http.StatusOK)
	if cookies := meResp.Header.Values("Set-Cookie"); len(cookies) != 0 {
		t.Fatalf("API key auth must not issue cookies: %v", cookies)
	}
	me := meResp.JSON(t)
	keyUser, _ := me["user"].(map[string]any)
	if keyUser == nil {
		t.Fatalf("/api/auth/me with API key returned no identity: %s", meResp.Body)
	}
	expectField(t, keyUser, "username", "api-key:"+prefix)
	expectField(t, keyUser, "displayName", "API 密钥「监控采集」")
	expectField(t, keyUser, "role", "viewer")
	expectField(t, keyUser, "mfaEnabled", false)
	expectField(t, keyUser, "mfaEnrollmentRequired", false)

	// Viewer and operator keys keep their role boundary; admin keys pass admin-only routes.
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
	}), 403, "FORBIDDEN")

	operatorID, operatorToken, operatorPrefix, operatorMeta := createKeyViaAPI(t, e, admin, map[string]any{"name": "运维自动化", "role": "operator"})
	_ = operatorID
	_ = operatorPrefix
	expectField(t, operatorMeta, "status", "active")
	if perms, _ := operatorMeta["permissions"].([]any); len(perms) != 1 || perms[0] != "containers.managed.operate" {
		t.Fatalf("operator default permissions = %v, want [containers.managed.operate]", operatorMeta["permissions"])
	}
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", operatorToken)
	}), 403, "FORBIDDEN")

	adminID, adminToken, adminPrefix, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "管理员自动化", "role": "admin"})
	_ = adminPrefix
	bearerAudit := e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+adminToken)
	})
	expectStatus(t, bearerAudit, http.StatusOK)
	xKeyAudit := e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", adminToken)
		r.Header.Del("X-Vantage-Client")
	})
	expectStatus(t, xKeyAudit, http.StatusOK)

	// lastUsedAt is persisted and exposed (throttled writes still record the first use).
	listResp = e.do(admin, http.MethodGet, "/api/auth/api-keys", nil, nil)
	expectStatus(t, listResp, http.StatusOK)
	usedFound := false
	for _, raw := range listResp.JSON(t)["apiKeys"].([]any) {
		item := raw.(map[string]any)
		if int64(item["id"].(float64)) == adminID {
			usedFound = true
			if _, ok := item["lastUsedAt"].(float64); !ok {
				t.Fatalf("lastUsedAt not populated after key use: %v", item)
			}
		}
	}
	if !usedFound {
		t.Fatalf("admin key missing from list")
	}

	// Revocation is immediate, audited, redacted and idempotent.
	revokeResp := e.do(admin, http.MethodDelete, fmt.Sprintf("/api/auth/api-keys/%d", viewerID), nil, nil)
	expectStatus(t, revokeResp, http.StatusOK)
	revoked := revokeResp.JSON(t)
	expectField(t, revoked, "ok", true)
	revokedMeta, _ := revoked["apiKey"].(map[string]any)
	if revokedMeta == nil {
		t.Fatalf("revoke response missing apiKey: %s", revokeResp.Body)
	}
	expectField(t, revokedMeta, "status", "revoked")
	if _, ok := revokedMeta["revokedAt"].(float64); !ok {
		t.Fatalf("revokedAt missing after revoke: %v", revokedMeta)
	}
	afterRevoke := e.do(e.newClient(), http.MethodGet, "/api/auth/me", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+token)
	})
	expectError(t, afterRevoke, 401, "API_KEY_INVALID")
	if strings.Contains(string(afterRevoke.Body), token) || strings.Contains(string(afterRevoke.Body), storedHash) || strings.Contains(string(afterRevoke.Body), prefix) {
		t.Fatalf("invalid-key response leaked key details: %s", afterRevoke.Body)
	}
	if got := afterRevoke.Header.Get("WWW-Authenticate"); !strings.Contains(got, "Bearer") {
		t.Fatalf("401 missing WWW-Authenticate Bearer challenge: %q", got)
	}
	secondRevoke := e.do(admin, http.MethodDelete, fmt.Sprintf("/api/auth/api-keys/%d", viewerID), nil, nil)
	expectStatus(t, secondRevoke, http.StatusOK)
	expectField(t, secondRevoke.JSON(t)["apiKey"].(map[string]any), "status", "revoked")

	listResp = e.do(admin, http.MethodGet, "/api/auth/api-keys", nil, nil)
	expectStatus(t, listResp, http.StatusOK)
	revokedListed := false
	for _, raw := range listResp.JSON(t)["apiKeys"].([]any) {
		item := raw.(map[string]any)
		if int64(item["id"].(float64)) == viewerID {
			revokedListed = true
			expectField(t, item, "status", "revoked")
		}
	}
	if !revokedListed {
		t.Fatalf("revoked key disappeared from list")
	}
	for _, badID := range []string{"999999", "abc", "0", "-1"} {
		expectError(t, e.do(admin, http.MethodDelete, "/api/auth/api-keys/"+badID, nil, nil), 404, "API_KEY_NOT_FOUND")
	}
	var revokeAudit, leaked int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'apikey.revoked' AND target = ?", "api-key:"+prefix).Scan(&revokeAudit); err != nil || revokeAudit != 1 {
		t.Fatalf("apikey.revoked audit rows = %d (err=%v), want exactly 1", revokeAudit, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE detail LIKE ? OR target LIKE ? OR actor_name LIKE ?", "%"+token+"%", "%"+token+"%", "%"+token+"%").Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("audit leaked the raw key: count=%d err=%v", leaked, err)
	}
}

func TestAPIKeyHeadersCSRFAndCookieInteraction(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	_, adminToken, _, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "admin-writer", "role": "admin"})
	_, viewerToken, _, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "viewer-reader"})
	plainKey := func() *http.Client { return e.newClient() }

	// Existing cookie-session CSRF protection is unchanged.
	expectError(t, e.do(admin, http.MethodPut, "/api/admin/secrets/cookie_no_header", map[string]any{"value": "x"}, func(r *http.Request) {
		r.Header.Del("X-Vantage-Client")
	}), 403, "CSRF_FAILED")
	expectStatus(t, e.do(admin, http.MethodPut, "/api/admin/secrets/cookie_ok", map[string]any{"value": "cookie"}, nil), http.StatusCreated)

	// A valid key may POST/PUT/DELETE without X-Vantage-Client or a JSON Content-Type.
	keyWrite := e.do(plainKey(), http.MethodPut, "/api/admin/secrets/key_created", map[string]any{"value": "from-api-key"}, func(r *http.Request) {
		r.Header.Set("X-API-Key", adminToken)
		r.Header.Del("X-Vantage-Client")
		r.Header.Del("Content-Type")
	})
	expectStatus(t, keyWrite, http.StatusCreated)
	secrets := e.do(plainKey(), http.MethodGet, "/api/admin/secrets", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		r.Header.Del("X-Vantage-Client")
	})
	expectStatus(t, secrets, http.StatusOK)
	if !strings.Contains(string(secrets.Body), "key_created") {
		t.Fatalf("key-authenticated write did not persist: %s", secrets.Body)
	}
	keyDelete := e.do(plainKey(), http.MethodDelete, "/api/admin/secrets/key_created", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		r.Header.Del("X-Vantage-Client")
		r.Header.Del("Content-Type")
	})
	expectStatus(t, keyDelete, http.StatusOK)

	// A cross-site Origin header is still rejected for unsafe key-authenticated requests.
	expectError(t, e.do(plainKey(), http.MethodPut, "/api/admin/secrets/origin_blocked", map[string]any{"value": "evil"}, func(r *http.Request) {
		r.Header.Set("X-API-Key", adminToken)
		r.Header.Del("X-Vantage-Client")
		r.Header.Set("Origin", "http://evil.example")
	}), 403, "CSRF_FAILED")
	secrets = e.do(admin, http.MethodGet, "/api/admin/secrets", nil, nil)
	expectStatus(t, secrets, http.StatusOK)
	if strings.Contains(string(secrets.Body), "origin_blocked") {
		t.Fatalf("cross-origin key request must not reach the handler: %s", secrets.Body)
	}
	// A same-origin Origin header is accepted with a key (and without the browser client header).
	sameOrigin := e.do(plainKey(), http.MethodPut, "/api/admin/secrets/key_same_origin", map[string]any{"value": "ok"}, func(r *http.Request) {
		r.Header.Set("X-API-Key", adminToken)
		r.Header.Del("X-Vantage-Client")
		r.Header.Set("Origin", e.baseURL)
	})
	expectStatus(t, sameOrigin, http.StatusCreated)

	// Key headers take precedence over cookies: the key identity is used and the cookie ignored.
	viewerSession := e.newClient()
	e.mustLogin(viewerSession, "viewer", "view-demo")
	mixedOK := e.do(viewerSession, http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", adminToken)
	})
	expectStatus(t, mixedOK, http.StatusOK)
	// The reverse mix uses the viewer key (403), not the admin cookie.
	expectError(t, e.do(admin, http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+viewerToken)
	}), 403, "FORBIDDEN")
	// Invalid key headers never fall back to a valid cookie session.
	expectError(t, e.do(admin, http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", "vnt_not-a-real-key")
	}), 401, "API_KEY_INVALID")
	expectError(t, e.do(admin, http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+viewerToken+"tampered")
	}), 401, "API_KEY_INVALID")
	// Without a key header the cookie session keeps working normally.
	expectStatus(t, e.do(admin, http.MethodGet, "/api/admin/audit", nil, nil), http.StatusOK)

	// Both headers must agree when supplied together.
	expectStatus(t, e.do(plainKey(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		r.Header.Set("X-API-Key", adminToken)
	}), http.StatusOK)
	expectError(t, e.do(plainKey(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+adminToken)
		r.Header.Set("X-API-Key", viewerToken)
	}), 401, "API_KEY_INVALID")

	// Bearer/Basic handling: a malformed Vantage-style key attempt fails with API_KEY_INVALID,
	// while non-Bearer Authorization schemes fall through to the normal cookie pipeline.
	expectError(t, e.do(plainKey(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer not-a-vantage-key")
	}), 401, "API_KEY_INVALID")
	expectError(t, e.do(plainKey(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer")
	}), 401, "API_KEY_INVALID")
	expectError(t, e.do(plainKey(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", "")
	}), 401, "API_KEY_INVALID")
	expectError(t, e.do(plainKey(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Basic dXNlcjpwYXNz")
	}), 401, "UNAUTHENTICATED")

	// Public endpoints stay public: health ignores key headers, and the dedicated ingest
	// Bearer token is not mistaken for a Vantage API key.
	expectStatus(t, e.do(plainKey(), http.MethodGet, "/api/health", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer ingest-or-other-token")
	}), http.StatusOK)
	expectStatus(t, e.do(plainKey(), http.MethodGet, "/api/health", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", "garbage")
	}), http.StatusOK)
	e.srv.Mux().HandleFunc("POST /api/ingest/flows", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusAccepted, map[string]string{"authorization": r.Header.Get("Authorization")})
	})
	ingest := e.do(plainKey(), http.MethodPost, "/api/ingest/flows", map[string]any{"flows": []any{}}, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer ingest-token-not-a-vantage-key")
		r.Header.Del("X-Vantage-Client")
	})
	expectStatus(t, ingest, http.StatusAccepted)
	expectField(t, ingest.JSON(t), "authorization", "Bearer ingest-token-not-a-vantage-key")
}

func TestAPIKeyRBACScopeRestrictionsAndContextMarker(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	// Test-only routes exercise the shared RequireRole / RequirePermission middleware.
	e.srv.Mux().HandleFunc("POST /api/apikeytest/operator", WrapRole(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}, model.RoleAdmin, model.RoleOperator))
	e.srv.Mux().HandleFunc("POST /api/apikeytest/permission", WrapPermission(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}, model.PermContainersManagedOperate))
	e.srv.Mux().HandleFunc("GET /api/apikeytest/whoami", func(w http.ResponseWriter, r *http.Request) {
		key := APIKeyFromRequest(r)
		user := UserFromRequest(r)
		WriteJSON(w, http.StatusOK, map[string]any{"key": key, "user": user})
	})

	_, viewerToken, _, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "viewer-key"})
	operatorID, operatorToken, operatorPrefix, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "operator-key", "role": "operator"})
	_, operatorNoPermsToken, _, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "operator-no-perms", "role": "operator", "permissions": []string{}})
	_, operatorApplyOnlyToken, _, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "operator-apply-only", "role": "operator", "permissions": []string{"changes.apply"}})
	adminID, adminToken, _, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "admin-key", "role": "admin"})

	// Context marker and synthetic identity.
	who := e.do(e.newClient(), http.MethodGet, "/api/apikeytest/whoami", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", operatorToken)
		r.Header.Del("X-Vantage-Client")
	})
	expectStatus(t, who, http.StatusOK)
	whoBody := who.JSON(t)
	keyCtx, _ := whoBody["key"].(map[string]any)
	if keyCtx == nil || int64(keyCtx["id"].(float64)) != operatorID || keyCtx["name"] != "operator-key" || keyCtx["prefix"] != operatorPrefix {
		t.Fatalf("APIKeyFromRequest context = %v, want id=%d name=operator-key", whoBody["key"], operatorID)
	}
	whoUser, _ := whoBody["user"].(map[string]any)
	if whoUser == nil || whoUser["role"] != "operator" || whoUser["username"] != "api-key:"+operatorPrefix {
		t.Fatalf("UserFromRequest for key = %v", whoBody["user"])
	}
	cookieWho := e.do(admin, http.MethodGet, "/api/apikeytest/whoami", nil, nil)
	expectStatus(t, cookieWho, http.StatusOK)
	if cookieWho.JSON(t)["key"] != nil {
		t.Fatalf("cookie session must not carry an API key context: %s", cookieWho.Body)
	}

	// Role boundary (V1 hardening): scoped non-admin API keys never inherit implicit
	// role-level operator write endpoints; only admin full-access keys pass RequireRole.
	noCSRF := func(token string) func(*http.Request) {
		return func(r *http.Request) {
			r.Header.Set("X-API-Key", token)
			r.Header.Del("X-Vantage-Client")
			r.Header.Del("Content-Type")
		}
	}
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/operator", nil, noCSRF(operatorToken)), 403, "FORBIDDEN")
	expectStatus(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/operator", nil, noCSRF(adminToken)), http.StatusOK)
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/operator", nil, noCSRF(viewerToken)), 403, "FORBIDDEN")

	// Permission boundary uses the key's stored snapshot, not the role default.
	expectStatus(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/permission", nil, noCSRF(operatorToken)), http.StatusOK)
	expectStatus(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/permission", nil, noCSRF(adminToken)), http.StatusOK)
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/permission", nil, noCSRF(viewerToken)), 403, "FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/permission", nil, noCSRF(operatorNoPermsToken)), 403, "FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/apikeytest/permission", nil, noCSRF(operatorApplyOnlyToken)), 403, "FORBIDDEN")

	// Auth-sensitive and key-management paths are forbidden even to an admin-role key.
	keyHeaders := func(r *http.Request) {
		r.Header.Set("X-API-Key", adminToken)
		r.Header.Del("X-Vantage-Client")
	}
	for _, path := range []string{
		"/api/auth/api-keys",
		"/api/auth/mfa",
		"/api/auth/webauthn/credentials",
		"/api/admin/users",
	} {
		expectError(t, e.do(e.newClient(), http.MethodGet, path, nil, keyHeaders), 403, "API_KEY_FORBIDDEN")
	}
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/api-keys", map[string]any{"name": "stolen", "role": "admin"}, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodDelete, fmt.Sprintf("/api/auth/api-keys/%d", adminID), nil, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/mfa/setup", map[string]any{}, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/mfa/disable", map[string]any{"password": "admin", "code": "123456"}, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/webauthn/step-up/options", map[string]any{}, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPut, "/api/auth/profile", map[string]any{"displayName": "Hacked"}, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/admin/users", map[string]any{"username": "eviladmin", "password": "long-enough-password-123", "role": "admin"}, keyHeaders), 403, "API_KEY_FORBIDDEN")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/admin/users/1/reset-password", map[string]any{"password": "long-enough-password-123"}, keyHeaders), 403, "API_KEY_FORBIDDEN")

	var keyCount, evilCount, stolenAudit int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM api_keys").Scan(&keyCount); err != nil || keyCount != 5 {
		t.Fatalf("api_keys count = %d (err=%v), want 5; key management must not be reachable by keys", keyCount, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM users WHERE username = 'eviladmin'").Scan(&evilCount); err != nil || evilCount != 0 {
		t.Fatalf("admin user creation was reachable by an API key: count=%d err=%v", evilCount, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'apikey.created' AND detail LIKE '%stolen%'").Scan(&stolenAudit); err != nil || stolenAudit != 0 {
		t.Fatalf("forbidden key creation was audited as created: count=%d err=%v", stolenAudit, err)
	}
	var deniedAudit int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.apikey.denied'").Scan(&deniedAudit); err != nil || deniedAudit == 0 {
		t.Fatalf("expected bounded auth.apikey.denied audit rows, got %d err=%v", deniedAudit, err)
	}
	// The admin key remains usable for normal admin automation and is not revoked by denial.
	expectStatus(t, e.do(e.newClient(), http.MethodGet, "/api/admin/secrets", nil, keyHeaders), http.StatusOK)
	expectStatus(t, e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, keyHeaders), http.StatusOK)
	// API-key scope boundaries apply before role checks: /api/admin/users is forbidden to every key.
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/admin/users", nil, noCSRF(viewerToken)), 403, "API_KEY_FORBIDDEN")
	// Normal role checks still return FORBIDDEN for non-forbidden admin-only routes.
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, noCSRF(viewerToken)), 403, "FORBIDDEN")
}

func TestAPIKeyExpiryTamperingAndFailureThrottle(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	id, token, prefix, _ := createKeyViaAPI(t, e, admin, map[string]any{"name": "expiring", "role": "admin"})

	// Tampering with the secret while keeping a valid prefix and format fails.
	tampered := token[:len(token)-1] + "A"
	if tampered == token {
		tampered = token[:len(token)-1] + "B"
	}
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+tampered)
	}), 401, "API_KEY_INVALID")

	// Expiry is enforced at request time and reflected by list status.
	if _, err := e.srv.Store.DB().Exec("UPDATE api_keys SET expires_at = ? WHERE id = ?", time.Now().UnixMilli()-1000, id); err != nil {
		t.Fatalf("expire key: %v", err)
	}
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("X-API-Key", token)
	}), 401, "API_KEY_INVALID")
	listResp := e.do(admin, http.MethodGet, "/api/auth/api-keys", nil, nil)
	expectStatus(t, listResp, http.StatusOK)
	found := false
	for _, raw := range listResp.JSON(t)["apiKeys"].([]any) {
		item := raw.(map[string]any)
		if int64(item["id"].(float64)) == id {
			found = true
			expectField(t, item, "status", "expired")
		}
	}
	if !found || prefix == "" {
		t.Fatalf("expired key missing from list")
	}

	// Repeated invalid keys are rate limited per source IP, bounded independently of audit logging.
	e2 := newAPI(t, nil)
	admin2 := e2.newClient()
	e2.mustLogin(admin2, "admin", "admin")
	_, validToken, _, _ := createKeyViaAPI(t, e2, admin2, map[string]any{"name": "throttle-valid", "role": "admin"})
	bad := e2.newClient()
	for i := 0; i < 20; i++ {
		resp := e2.do(bad, http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
			r.Header.Set("X-API-Key", fmt.Sprintf("vnt_bad-%02d", i))
		})
		expectError(t, resp, 401, "API_KEY_INVALID")
	}
	blocked := e2.do(bad, http.MethodGet, "/api/admin/audit", nil, func(r *http.Request) {
		r.Header.Set("Authorization", "Bearer "+validToken)
	})
	expectError(t, blocked, 429, "API_KEY_RATE_LIMITED")
	if blocked.Header.Get("Retry-After") == "" {
		t.Fatalf("rate-limited response missing Retry-After header")
	}
	details, _ := blocked.JSON(t)["error"].(map[string]any)["details"].(map[string]any)
	if retry, ok := details["retryAfter"].(float64); !ok || retry < 1 {
		t.Fatalf("rate-limited response missing retryAfter details: %s", blocked.Body)
	}
	var rejectedAudit int
	if err := e2.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.apikey.rejected'").Scan(&rejectedAudit); err != nil || rejectedAudit == 0 {
		t.Fatalf("expected bounded auth.apikey.rejected audit rows, got %d err=%v", rejectedAudit, err)
	}
	if err := e2.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%vnt_bad-%' OR target LIKE '%vnt_bad-%'").Scan(&rejectedAudit); err != nil || rejectedAudit != 0 {
		t.Fatalf("rejected-attempt audit rows leaked supplied tokens: count=%d err=%v", rejectedAudit, err)
	}
}
