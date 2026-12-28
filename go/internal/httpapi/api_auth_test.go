package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestHealthMetaSecurityHeadersAndUnknownRoutes(t *testing.T) {
	e := newAPI(t, nil)
	anon := e.newClient()
	resp := e.do(anon, http.MethodGet, "/api/health", nil, func(r *http.Request) {
		r.Header.Del("X-Vantage-Client")
		r.Header.Del("Content-Type")
		r.Header.Set("Accept", "*/*")
	})
	expectStatus(t, resp, 200)
	body := resp.JSON(t)
	expectField(t, body, "status", "ok")
	expectField(t, body, "mode", "demo")
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := resp.Header.Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if got := resp.Header.Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("Referrer-Policy = %q", got)
	}
	if got := resp.Header.Get("Permissions-Policy"); got != "camera=(), microphone=(), geolocation=()" {
		t.Fatalf("Permissions-Policy = %q", got)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	for _, fragment := range []string{"default-src 'self'", "script-src 'self'", "style-src 'self' 'unsafe-inline'", "connect-src 'self'", "object-src 'none'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, fragment) {
			t.Fatalf("CSP missing %q: %s", fragment, csp)
		}
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("API Cache-Control = %q", got)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("plain HTTP should not set HSTS, got %q", got)
	}

	meta := e.do(anon, http.MethodGet, "/api/meta", nil, nil)
	expectStatus(t, meta, 200)
	m := meta.JSON(t)
	expectField(t, m, "product", "Vantage")
	expectField(t, m, "version", "0.1.0")
	features, _ := m["features"].(map[string]any)
	if enabled, ok := features["containers"].(bool); !ok || !enabled {
		t.Fatalf("demo metadata must advertise its simulated container capability, got %v", m["features"])
	}
	if enabled, ok := features["registry"].(bool); !ok || !enabled {
		t.Fatalf("demo metadata must advertise its registry browser capability, got %v", m["features"])
	}
	accounts, _ := m["demoAccounts"].([]any)
	if len(accounts) != 3 {
		t.Fatalf("expected 3 built-in demo accounts, got %v", accounts)
	}
	found := map[string]bool{}
	for _, a := range accounts {
		entry := a.(map[string]any)
		found[entry["username"].(string)] = true
		if _, ok := entry["password"].(string); !ok {
			t.Fatalf("demo account missing password: %v", entry)
		}
	}
	for _, name := range []string{"admin", "operator", "viewer"} {
		if !found[name] {
			t.Fatalf("demo account %s missing", name)
		}
	}

	me := e.do(anon, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	if me["user"] != nil {
		t.Fatalf("anonymous me.user = %v", me["user"])
	}
	expectField(t, me, "mode", "demo")

	// Unknown /api routes require auth first (Node mounts requireAuth before the API fallback).
	expectError(t, e.do(anon, http.MethodGet, "/api/does-not-exist", nil, nil), 401, "UNAUTHENTICATED")
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	expectError(t, e.do(admin, http.MethodGet, "/api/does-not-exist", nil, nil), 404, "NOT_FOUND")
	expectError(t, e.do(admin, http.MethodGet, "/api/admin/audit/extra", nil, nil), 404, "NOT_FOUND")

	// Custom demo passwords are never echoed by /api/meta.
	e2 := newAPI(t, map[string]string{"DEMO_ADMIN_PASSWORD": "custom-demo-admin-password"})
	meta2 := e2.do(e2.newClient(), http.MethodGet, "/api/meta", nil, nil)
	expectStatus(t, meta2, 200)
	if strings.Contains(string(meta2.Body), "custom-demo-admin-password") {
		t.Fatalf("/api/meta leaked a custom password")
	}
	accounts2, _ := meta2.JSON(t)["demoAccounts"].([]any)
	if len(accounts2) != 2 {
		t.Fatalf("customized admin should not be advertised; got %d accounts", len(accounts2))
	}
	// The custom password works for login.
	if resp := e2.login(e2.newClient(), "admin", "custom-demo-admin-password"); resp.Status != 200 {
		t.Fatalf("custom demo password login failed: %d %s", resp.Status, resp.Body)
	}
	if resp := e2.login(e2.newClient(), "admin", "admin"); resp.Status != 401 {
		t.Fatalf("default admin password should not work after override: %d", resp.Status)
	}
}

func TestInMemoryDatabaseHTTP(t *testing.T) {
	// Node tests use DB_PATH=:memory: heavily; the whole HTTP stack must work without a file.
	e := newAPI(t, map[string]string{"DB_PATH": ":memory:"})
	c := e.newClient()
	auth := e.mustLogin(c, "admin", "admin")
	expectField(t, auth["user"].(map[string]any), "username", "admin")
	expectStatus(t, e.do(c, http.MethodGet, "/api/admin/users", nil, nil), 200)
}

func TestLoginLogoutSessionCookieAndRoles(t *testing.T) {
	e := newAPI(t, nil)
	anon := e.newClient()
	expectError(t, e.login(anon, "admin", "wrong-password"), 401, "INVALID_CREDENTIALS")
	if me := e.do(anon, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("failed login created a session")
	}

	resp := e.login(anon, " admin ", "admin")
	expectStatus(t, resp, 200)
	body := resp.JSON(t)
	expectField(t, body, "mode", "demo")
	if body["mfaRequired"] != nil {
		t.Fatalf("unexpected mfaRequired on simple login: %v", body["mfaRequired"])
	}
	auth := body
	user := auth["user"].(map[string]any)
	expectField(t, user, "username", "admin")
	expectField(t, user, "role", "admin")
	expectField(t, user, "displayName", "陈默")
	expectField(t, user, "enabled", true)
	expectField(t, user, "mfaEnabled", false)
	expectField(t, user, "mfaEnrollmentRequired", false)
	if perms := permissionStrings(t, auth); len(perms) != 8 {
		t.Fatalf("admin should implicitly hold 8 permissions, got %v", perms)
	}
	cookies := resp.Header.Values("Set-Cookie")
	if len(cookies) != 1 {
		t.Fatalf("expected one Set-Cookie, got %v", cookies)
	}
	cookie := cookies[0]
	for _, fragment := range []string{"vantage_session=", "Path=/api", "HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(cookie, fragment) {
			t.Fatalf("session cookie missing %q: %s", fragment, cookie)
		}
	}
	if strings.Contains(cookie, "Secure") {
		t.Fatalf("cookie must not be Secure without COOKIE_SECURE: %s", cookie)
	}
	me := e.do(anon, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	if me["user"] == nil {
		t.Fatalf("/api/auth/me lost the session")
	}
	expectField(t, me, "mode", "demo")

	logout := e.do(anon, http.MethodPost, "/api/auth/logout", nil, nil)
	expectStatus(t, logout, 200)
	expectField(t, logout.JSON(t), "ok", true)
	if me := e.do(anon, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("logout did not clear the session")
	}
	// Logout is idempotent even without a session.
	expectStatus(t, e.do(anon, http.MethodPost, "/api/auth/logout", nil, nil), 200)

	op := e.newClient()
	opAuth := e.mustLogin(op, "operator", "ops-demo")
	opUser := opAuth["user"].(map[string]any)
	expectField(t, opUser, "role", "operator")
	expectField(t, opUser, "displayName", "周奕")
	if perms := permissionStrings(t, opAuth); len(perms) != 1 || perms[0] != "containers.managed.operate" {
		t.Fatalf("operator default permissions = %v", perms)
	}

	viewer := e.newClient()
	viewerAuth := e.mustLogin(viewer, "viewer", "view-demo")
	expectField(t, viewerAuth["user"].(map[string]any), "role", "viewer")
	if perms := permissionStrings(t, viewerAuth); len(perms) != 0 {
		t.Fatalf("viewer default permissions = %v", perms)
	}
}

func TestLoginThrottling(t *testing.T) {
	e := newAPI(t, nil)
	c := e.newClient()
	for i := 0; i < 5; i++ {
		expectError(t, e.login(c, "admin", "bad-password"), 401, "INVALID_CREDENTIALS")
	}
	blocked := e.login(c, "admin", "admin")
	expectError(t, blocked, 429, "LOGIN_THROTTLED")
	details, _ := blocked.JSON(t)["error"].(map[string]any)["details"].(map[string]any)
	if retry, ok := details["retryAfter"].(float64); !ok || retry < 1 {
		t.Fatalf("missing retryAfter details: %s", blocked.Body)
	}
	// The lockout is scoped to source+account: another account from the same source still works.
	other := e.newClient()
	expectStatus(t, e.login(other, "viewer", "view-demo"), 200)

	// Audit trail records login failures and the throttle without credentials.
	admin := e.newClient()
	e.mustLogin(admin, "operator", "ops-demo") // operator cannot read audit
	expectError(t, e.do(admin, http.MethodGet, "/api/admin/audit", nil, nil), 403, "FORBIDDEN")
	adm := e.newClient()
	e.mustLogin(adm, "viewer", "view-demo")
	_ = adm
	// Use a fresh server for an audit check so the admin isn't throttled: create a fresh admin session via cookie-less DB? Simpler: new env.
	e2 := newAPI(t, nil)
	c2 := e2.newClient()
	for i := 0; i < 5; i++ {
		e2.login(c2, "admin", "bad")
	}
	e2.login(c2, "admin", "admin")
	var failureRows, throttledRows, leaked int
	_ = e2.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login.failure'").Scan(&failureRows)
	_ = e2.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'auth.login.throttled'").Scan(&throttledRows)
	_ = e2.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE detail LIKE '%bad-password%' OR detail LIKE '%scrypt$%' OR target LIKE '%bad-password%'").Scan(&leaked)
	if failureRows == 0 || throttledRows == 0 {
		t.Fatalf("expected login failure/throttled audit rows, got failure=%d throttled=%d", failureRows, throttledRows)
	}
	if leaked != 0 {
		t.Fatalf("audit leaked credentials")
	}
}

func TestCSRFOriginContentTypeAndBodyLimits(t *testing.T) {
	e := newAPI(t, nil)
	anon := e.newClient()
	// Missing custom header.
	resp := e.do(anon, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "admin"}, func(r *http.Request) { r.Header.Del("X-Vantage-Client") })
	expectError(t, resp, 403, "CSRF_FAILED")
	// Wrong header value.
	resp = e.do(anon, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "admin"}, func(r *http.Request) { r.Header.Set("X-Vantage-Client", "evil") })
	expectError(t, resp, 403, "CSRF_FAILED")
	// Cross-site Origin even with the header.
	resp = e.do(anon, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "admin"}, func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") })
	expectError(t, resp, 403, "CSRF_FAILED")
	// Same-origin request passes.
	resp = e.do(anon, http.MethodPost, "/api/auth/login", map[string]string{"username": "admin", "password": "admin"}, func(r *http.Request) { r.Header.Set("Origin", e.baseURL) })
	expectStatus(t, resp, 200)
	// Non-JSON media type on unsafe requests is rejected before parsing.
	resp = e.do(e.newClient(), http.MethodPost, "/api/auth/login", `username=admin&password=admin`, func(r *http.Request) { r.Header.Set("Content-Type", "application/x-www-form-urlencoded") })
	expectError(t, resp, 415, "UNSUPPORTED_MEDIA_TYPE")
	// JSON with charset is accepted.
	resp = e.do(e.newClient(), http.MethodPost, "/api/auth/login", map[string]string{"username": "viewer", "password": "view-demo"}, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") })
	expectStatus(t, resp, 200)
	// DELETE without a Content-Type is allowed through the CSRF/content-type gate (anonymous -> 401).
	resp = e.do(e.newClient(), http.MethodDelete, "/api/admin/secrets/missing_secret", nil, func(r *http.Request) { r.Header.Del("Content-Type") })
	expectError(t, resp, 401, "UNAUTHENTICATED")
	// Malformed JSON.
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/login", `{"username":`, nil), 400, "INVALID_JSON")
	// Unknown fields are rejected by strict JSON schemas.
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/login", map[string]any{"username": "admin", "password": "admin", "extra": true}, nil), 400, "VALIDATION_ERROR")
	// Oversized bodies are rejected with 413.
	huge := `{"username":"` + strings.Repeat("a", 1<<20) + `","password":"x"}`
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/login", huge, nil), 413, "PAYLOAD_TOO_LARGE")

	// CSRF rejections are recorded as security audit entries (bounded).
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	audit := e.do(admin, http.MethodGet, "/api/admin/audit?pageSize=100", nil, nil)
	expectStatus(t, audit, 200)
	if !strings.Contains(string(audit.Body), "csrf.rejected") {
		t.Fatalf("expected csrf.rejected audit row: %s", audit.Body)
	}
	// Cookie with SameSite=Strict must be honored by the jar for authenticated reads.
	expectStatus(t, e.do(admin, http.MethodGet, "/api/admin/users", nil, nil), 200)
}

func TestCORSPreflightNotEnabled(t *testing.T) {
	e := newAPI(t, nil)
	anon := e.newClient()
	resp := e.do(anon, http.MethodOptions, "/api/auth/login", nil, func(r *http.Request) {
		r.Header.Set("Origin", "http://evil.example")
		r.Header.Set("Access-Control-Request-Method", "POST")
	})
	if resp.Status != 401 && resp.Status != 404 {
		t.Fatalf("OPTIONS preflight should not be accepted, got %d %s", resp.Status, resp.Body)
	}
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("unexpected CORS allow header: %q", got)
	}
}

// ensure json is referenced for helper usage in other files
var _ = json.Valid
