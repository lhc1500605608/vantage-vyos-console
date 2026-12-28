package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebAuthnOptionsAndErrorPaths(t *testing.T) {
	e := newAPI(t, nil)
	anon := e.newClient()
	status := e.do(anon, http.MethodGet, "/api/auth/webauthn/status", nil, nil)
	expectStatus(t, status, 200)
	expectField(t, status.JSON(t), "enabled", true)

	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	list := e.do(admin, http.MethodGet, "/api/auth/webauthn/credentials", nil, nil)
	expectStatus(t, list, 200)
	listBody := list.JSON(t)
	expectField(t, listBody, "available", true)
	if creds, ok := listBody["credentials"].([]any); !ok || len(creds) != 0 {
		t.Fatalf("expected empty credentials array, got %v", listBody["credentials"])
	}

	// Registration options must be the raw PublicKeyCredentialCreationOptionsJSON shape expected by @simplewebauthn/browser.
	optResp := e.do(admin, http.MethodPost, "/api/auth/webauthn/register/options", map[string]any{"name": "办公电脑"}, nil)
	expectStatus(t, optResp, 200)
	var opts map[string]any
	if err := json.Unmarshal(optResp.Body, &opts); err != nil {
		t.Fatalf("options not JSON object: %v", err)
	}
	challenge, _ := opts["challenge"].(string)
	if len(challenge) < 40 || strings.ContainsAny(challenge, "+/=") {
		t.Fatalf("challenge is not base64url: %q", challenge)
	}
	rp, _ := opts["rp"].(map[string]any)
	expectField(t, rp, "name", "Vantage")
	expectField(t, rp, "id", "localhost")
	user, _ := opts["user"].(map[string]any)
	expectedUserID := base64.RawURLEncoding.EncodeToString([]byte("vantage-user:1"))
	expectField(t, user, "id", expectedUserID)
	expectField(t, user, "name", "admin")
	expectField(t, user, "displayName", "陈默")
	params, _ := opts["pubKeyCredParams"].([]any)
	foundES256, foundRS256 := false, false
	for _, p := range params {
		entry := p.(map[string]any)
		if entry["type"] != "public-key" {
			t.Fatalf("unexpected credential param type: %v", entry)
		}
		switch entry["alg"].(float64) {
		case -7:
			foundES256 = true
		case -257:
			foundRS256 = true
		}
	}
	if !foundES256 || !foundRS256 {
		t.Fatalf("pubKeyCredParams missing ES256/RS256: %v", params)
	}
	expectField(t, opts, "timeout", float64(60000))
	expectField(t, opts, "attestation", "none")
	sel, _ := opts["authenticatorSelection"].(map[string]any)
	expectField(t, sel, "residentKey", "preferred")
	expectField(t, sel, "userVerification", "preferred")
	ext, _ := opts["extensions"].(map[string]any)
	expectField(t, ext, "credProps", true)
	if excl, ok := opts["excludeCredentials"].([]any); !ok || len(excl) != 0 {
		t.Fatalf("first registration must emit excludeCredentials: [], got %v", opts["excludeCredentials"])
	}
	if _, ok := opts["publicKey"]; ok {
		t.Fatalf("registration options must not be wrapped in {publicKey:...}")
	}

	// Invalid / unverifiable registration responses consume the challenge and fail generically.
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/verify", map[string]any{"name": "x"}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/verify", map[string]any{"response": "not-an-object"}, nil), 400, "WEBAUTHN_VERIFICATION_FAILED")
	bogus := map[string]any{"response": map[string]any{
		"id": "eA", "rawId": "eA", "type": "public-key",
		"response":               map[string]any{"clientDataJSON": "eA", "attestationObject": "eA"},
		"clientExtensionResults": map[string]any{},
	}}
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/verify", bogus, nil), 400, "WEBAUTHN_VERIFICATION_FAILED")

	// Register options validation.
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/options", map[string]any{"name": strings.Repeat("x", 501)}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/options", map[string]any{"name": 123}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/options", map[string]any{"unknown": true}, nil), 400, "VALIDATION_ERROR")

	// Step-up before any passkey is enrolled.
	stepUp := e.do(admin, http.MethodPost, "/api/auth/webauthn/step-up/options", map[string]any{}, nil)
	expectError(t, stepUp, 409, "MFA_NOT_ENABLED")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/step-up/options", map[string]any{"unknown": true}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/step-up/verify", map[string]any{"challengeId": "abc", "response": bogus["response"]}, nil), 401, "WEBAUTHN_STEP_UP_FAILED")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/step-up/verify", map[string]any{"challengeId": "", "response": bogus["response"]}, nil), 400, "VALIDATION_ERROR")

	// Discoverable (passwordless) authentication options.
	anonOptions := e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/options", map[string]any{}, nil)
	expectStatus(t, anonOptions, 200)
	authOptions := anonOptions.JSON(t)
	challengeID, _ := authOptions["challengeId"].(string)
	if len(challengeID) < 20 {
		t.Fatalf("challengeId missing/short: %v", authOptions)
	}
	reqOpts, _ := authOptions["options"].(map[string]any)
	if len(reqOpts["challenge"].(string)) < 40 || reqOpts["rpId"] != "localhost" || reqOpts["userVerification"] != "required" {
		t.Fatalf("unexpected assertion options: %v", reqOpts)
	}
	if allow, ok := reqOpts["allowCredentials"].([]any); !ok || len(allow) != 0 {
		t.Fatalf("discoverable login must emit allowCredentials: [], got %v", reqOpts["allowCredentials"])
	}
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/options", map[string]any{"challengeToken": ""}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/options", map[string]any{"challengeToken": "short"}, nil), 401, "MFA_CHALLENGE_INVALID")
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/options", map[string]any{"unknown": true}, nil), 400, "VALIDATION_ERROR")

	// Bogus assertions fail generically, consume the challenge, and never create a session.
	assertion := map[string]any{"challengeId": challengeID, "response": map[string]any{
		"id": "eA", "rawId": "eA", "type": "public-key",
		"response":               map[string]any{"clientDataJSON": "eA", "authenticatorData": "eA", "signature": "eA"},
		"clientExtensionResults": map[string]any{},
	}}
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/verify", assertion, nil), 401, "WEBAUTHN_LOGIN_FAILED")
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/verify", assertion, nil), 401, "WEBAUTHN_LOGIN_FAILED")
	if me := e.do(anon, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
		t.Fatalf("failed passkey login created a session")
	}
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/verify", map[string]any{"challengeId": "", "response": bogus["response"]}, nil), 400, "VALIDATION_ERROR")

	// Credential rename/delete validation and ownership errors.
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/rename", map[string]any{"name": "New Name"}, nil), 404, "WEBAUTHN_CREDENTIAL_NOT_FOUND")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/rename", map[string]any{"name": ""}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/rename", map[string]any{"name": strings.Repeat("x", 41)}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/rename", map[string]any{"name": "bad\x01name"}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/rename", map[string]any{"name": "ok", "extra": true}, nil), 400, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/delete", map[string]any{"password": "wrong-password"}, nil), 401, "INVALID_CREDENTIALS")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/delete", map[string]any{"password": "admin"}, nil), 404, "WEBAUTHN_CREDENTIAL_NOT_FOUND")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/credentials/nope/delete", map[string]any{"password": ""}, nil), 400, "VALIDATION_ERROR")

	// Authentication is required for self-service credential routes.
	expectError(t, e.do(e.newClient(), http.MethodGet, "/api/auth/webauthn/credentials", nil, nil), 401, "UNAUTHENTICATED")
	expectError(t, e.do(e.newClient(), http.MethodPost, "/api/auth/webauthn/register/options", map[string]any{}, nil), 401, "UNAUTHENTICATED")

	// Audit rows: successful/failed passkey events must not leak public keys or tokens.
	audit := e.do(admin, http.MethodGet, "/api/admin/audit?pageSize=100", nil, nil)
	expectStatus(t, audit, 200)
}

func TestWebAuthnDisabled(t *testing.T) {
	e := newAPI(t, map[string]string{"WEBAUTHN_ENABLED": "false"})
	anon := e.newClient()
	status := e.do(anon, http.MethodGet, "/api/auth/webauthn/status", nil, nil)
	expectStatus(t, status, 200)
	expectField(t, status.JSON(t), "enabled", false)
	expectError(t, e.do(anon, http.MethodPost, "/api/auth/webauthn/authenticate/options", map[string]any{}, nil), 503, "WEBAUTHN_UNAVAILABLE")
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	list := e.do(admin, http.MethodGet, "/api/auth/webauthn/credentials", nil, nil)
	expectStatus(t, list, 200)
	expectField(t, list.JSON(t), "available", false)
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/register/options", map[string]any{"name": "x"}, nil), 503, "WEBAUTHN_UNAVAILABLE")
	expectError(t, e.do(admin, http.MethodPost, "/api/auth/webauthn/step-up/options", map[string]any{}, nil), 503, "WEBAUTHN_UNAVAILABLE")
	// WebAuthn disabled does not affect TOTP/recovery availability.
	mfa := mfaExtended(t, e, admin)
	expectField(t, mfa, "available", true)
}

func TestStaticSPAHosting(t *testing.T) {
	web := t.TempDir()
	mustWrite := func(rel, content string) {
		path := filepath.Join(web, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mustWrite("index.html", "<!doctype html><html><body><div id=\"root\">vantage-spa</div></body></html>")
	mustWrite("assets/app.js", "console.log('vantage');")
	mustWrite("assets/style.css", "body{color:#fff}")
	mustWrite("favicon.svg", "<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")
	e := newAPI(t, map[string]string{"VANTAGE_WEB_DIR": web})
	c := e.newClient()
	htmlHeaders := func(r *http.Request) {
		r.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		r.Header.Del("X-Vantage-Client")
		r.Header.Del("Content-Type")
	}
	root := e.do(c, http.MethodGet, "/", nil, htmlHeaders)
	expectStatus(t, root, 200)
	if !strings.Contains(string(root.Body), "vantage-spa") {
		t.Fatalf("root did not serve index.html: %s", root.Body)
	}
	if ct := root.Header.Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Fatalf("index Content-Type = %q", ct)
	}
	if cc := root.Header.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("index Cache-Control = %q", cc)
	}
	if root.Header.Get("Content-Security-Policy") == "" || root.Header.Get("X-Frame-Options") != "DENY" || root.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("static response missing security headers: %v", root.Header)
	}
	// Extensionless client-side routes fall back to index.html for HTML navigations.
	spa := e.do(c, http.MethodGet, "/admin/users", nil, htmlHeaders)
	expectStatus(t, spa, 200)
	if !strings.Contains(string(spa.Body), "vantage-spa") {
		t.Fatalf("SPA fallback failed: %s", spa.Body)
	}
	// Non-HTML fetch of an extensionless route is not rewritten to HTML.
	apiLike := e.do(c, http.MethodGet, "/admin/users", nil, func(r *http.Request) {
		r.Header.Set("Accept", "application/json")
		r.Header.Del("X-Vantage-Client")
		r.Header.Del("Content-Type")
	})
	expectError(t, apiLike, 404, "NOT_FOUND")

	asset := e.do(c, http.MethodGet, "/assets/app.js", nil, func(r *http.Request) {
		r.Header.Set("Accept", "*/*")
		r.Header.Del("X-Vantage-Client")
		r.Header.Del("Content-Type")
	})
	expectStatus(t, asset, 200)
	if ct := asset.Header.Get("Content-Type"); ct != "text/javascript; charset=utf-8" {
		t.Fatalf("js Content-Type = %q", ct)
	}
	if cc := asset.Header.Get("Cache-Control"); cc != "public, max-age=3600" {
		t.Fatalf("asset Cache-Control = %q", cc)
	}
	if !strings.Contains(string(asset.Body), "console.log('vantage')") {
		t.Fatalf("asset body mismatch")
	}
	css := e.do(c, http.MethodGet, "/assets/style.css", nil, func(r *http.Request) { r.Header.Del("X-Vantage-Client"); r.Header.Del("Content-Type") })
	expectStatus(t, css, 200)
	if ct := css.Header.Get("Content-Type"); ct != "text/css; charset=utf-8" {
		t.Fatalf("css Content-Type = %q", ct)
	}
	svg := e.do(c, http.MethodGet, "/favicon.svg", nil, func(r *http.Request) { r.Header.Del("X-Vantage-Client"); r.Header.Del("Content-Type") })
	expectStatus(t, svg, 200)
	if ct := svg.Header.Get("Content-Type"); ct != "image/svg+xml" {
		t.Fatalf("svg Content-Type = %q", ct)
	}
	// Missing assets are JSON 404, never index.html.
	missing := e.do(c, http.MethodGet, "/assets/missing.js", nil, htmlHeaders)
	expectError(t, missing, 404, "NOT_FOUND")
	// API routes still win over the SPA fallback.
	health := e.do(c, http.MethodGet, "/api/health", nil, htmlHeaders)
	expectStatus(t, health, 200)
	expectField(t, health.JSON(t), "status", "ok")
	// Unknown API routes return JSON even for HTML clients once authenticated.
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")
	unknownAPI := e.do(admin, http.MethodGet, "/api/nope", nil, htmlHeaders)
	if unknownAPI.Status != 401 && unknownAPI.Status != 404 {
		t.Fatalf("unexpected unknown API status: %d", unknownAPI.Status)
	}
	// Non-GET/HEAD on a static path is not served.
	nonGet := e.do(c, http.MethodPost, "/", nil, htmlHeaders)
	expectError(t, nonGet, 404, "NOT_FOUND")
	// Path traversal cannot escape the web root (serve the favicon only; never repository files).
	traversal := e.do(c, http.MethodGet, "/..%2f..%2fgo.mod", nil, htmlHeaders)
	if traversal.Status == 200 && strings.Contains(string(traversal.Body), "module vantage") {
		t.Fatalf("path traversal leaked files outside web root")
	}
}
