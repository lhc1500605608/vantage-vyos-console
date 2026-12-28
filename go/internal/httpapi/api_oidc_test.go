package httpapi

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockIDP struct {
	t                 *testing.T
	server            *httptest.Server
	key               *rsa.PrivateKey
	signKey           *rsa.PrivateKey
	kid               string
	mu                sync.Mutex
	claims            map[string]any
	nonce             string
	tokenFail         bool
	discoveryOverride map[string]any
	tokenRequests     int
	lastBasic         string
	lastVerifier      string
	expectedChallenge string
}

func newMockIDP(t *testing.T) *mockIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	idp := &mockIDP{t: t, key: key, signKey: key, kid: "test-key-1", claims: map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		idp.mu.Lock()
		override := idp.discoveryOverride
		idp.mu.Unlock()
		doc := map[string]any{
			"issuer":                 idp.server.URL,
			"authorization_endpoint": idp.server.URL + "/authorize",
			"token_endpoint":         idp.server.URL + "/token",
			"jwks_uri":               idp.server.URL + "/jwks",
		}
		for k, v := range override {
			if v == nil {
				delete(doc, k)
			} else {
				doc[k] = v
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(idp.key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(idp.key.PublicKey.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "RSA", "kid": idp.kid, "use": "sig", "alg": "RS256", "n": n, "e": e,
		}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("mock authorize"))
	})
	mux.HandleFunc("/token", idp.handleToken)
	idp.server = httptest.NewServer(mux)
	t.Cleanup(idp.server.Close)
	return idp
}

func (idp *mockIDP) signToken(claims map[string]any) (string, error) {
	header := map[string]any{"alg": "RS256", "typ": "JWT", "kid": idp.kid}
	hb, _ := json.Marshal(header)
	pb, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	h := base64.RawURLEncoding.EncodeToString(hb)
	p := base64.RawURLEncoding.EncodeToString(pb)
	signingInput := h + "." + p
	digest := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, idp.signKey, crypto.SHA256, digest[:])
	if err != nil {
		return "", err
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func (idp *mockIDP) handleToken(w http.ResponseWriter, r *http.Request) {
	idp.mu.Lock()
	defer idp.mu.Unlock()
	idp.tokenRequests++
	if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		http.Error(w, `{"error":"bad_request"}`, 400)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, `{"error":"bad_form"}`, 400)
		return
	}
	idp.lastBasic = r.Header.Get("Authorization")
	idp.lastVerifier = r.Form.Get("code_verifier")
	if idp.tokenFail {
		http.Error(w, `{"error":"server_error"}`, 500)
		return
	}
	challenge := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
	if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "auth-code-1" ||
		r.Form.Get("redirect_uri") != "http://localhost:8799/api/auth/oidc/callback" || r.Form.Get("client_id") != "vantage-test" ||
		base64.RawURLEncoding.EncodeToString(challenge[:]) != idp.expectedChallenge {
		http.Error(w, `{"error":"invalid_grant"}`, 400)
		return
	}
	claims := map[string]any{"iss": idp.server.URL, "aud": "vantage-test", "nonce": idp.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(10 * time.Minute).Unix()}
	for k, v := range idp.claims {
		claims[k] = v
	}
	token, err := idp.signToken(claims)
	if err != nil {
		http.Error(w, `{"error":"sign_failed"}`, 500)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"token_type": "Bearer", "access_token": "opaque", "id_token": token})
}

// setOIDCEnv configures the process environment read by loadOIDCOptions (restored automatically).
func setOIDCEnv(t *testing.T, idp *mockIDP, extra map[string]string) {
	t.Helper()
	env := map[string]string{
		"OIDC_ENABLED":                "true",
		"OIDC_ALLOW_HTTP":             "true",
		"OIDC_ISSUER_URL":             idp.server.URL,
		"OIDC_REDIRECT_URI":           "http://localhost:8799/api/auth/oidc/callback",
		"OIDC_CLIENT_ID":              "vantage-test",
		"OIDC_CLIENT_SECRET":          "client-secret",
		"OIDC_SCOPES":                 "openid profile email",
		"OIDC_PROVIDER_LABEL":         "Test SSO",
		"OIDC_ALLOWED_EMAIL_DOMAINS":  "example.test",
		"OIDC_ADMIN_EMAILS":           "boss@example.test",
		"OIDC_ADMIN_GROUPS":           "ops-admins",
		"OIDC_GROUP_CLAIM":            "roles",
		"OIDC_DEFAULT_ROLE":           "viewer",
		"OIDC_AUTO_PROVISION":         "true",
		"OIDC_REQUIRE_EMAIL_VERIFIED": "true",
		"OIDC_POST_LOGIN_PATH":        "/dashboard",
	}
	for k, v := range extra {
		env[k] = v
	}
	for k, v := range env {
		t.Setenv(k, v)
	}
}

type noRedirectClient struct{ *http.Client }

func (e *apiEnv) newNoRedirectClient() *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatal(err)
	}
	return &http.Client{
		Jar:       jar,
		Transport: e.ts.Client().Transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func TestOIDCDisabledByDefault(t *testing.T) {
	t.Setenv("OIDC_ENABLED", "false")
	e := newAPI(t, nil)
	c := e.newClient()
	status := e.do(c, http.MethodGet, "/api/auth/oidc/status", nil, nil)
	expectStatus(t, status, 200)
	expectField(t, status.JSON(t), "enabled", false)
	expectField(t, status.JSON(t), "label", "企业 SSO")
	expectError(t, e.do(c, http.MethodGet, "/api/auth/oidc/start", nil, nil), 404, "OIDC_DISABLED")
	expectError(t, e.do(c, http.MethodGet, "/api/auth/oidc/callback?state=x&code=y", nil, nil), 404, "OIDC_DISABLED")
}

func TestOIDCOptionsValidation(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"OIDC_ENABLED": "true", "OIDC_ISSUER_URL": "https://idp.example.test", "OIDC_REDIRECT_URI": "https://vantage.example.test/api/auth/oidc/callback",
			"OIDC_CLIENT_ID": "vantage", "OIDC_CLIENT_SECRET": "  secret  ", "OIDC_ALLOW_HTTP": "false",
		}
	}
	clear := func() {
		for _, k := range []string{"OIDC_ENABLED", "OIDC_ISSUER_URL", "OIDC_REDIRECT_URI", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_ALLOW_HTTP", "OIDC_POST_LOGIN_PATH", "OIDC_DEFAULT_ROLE", "OIDC_SCOPES", "OIDC_GROUP_CLAIM", "OIDC_TIMEOUT_MS", "OIDC_PROVIDER_LABEL"} {
			t.Setenv(k, "")
		}
	}
	clear()
	for k, v := range base() {
		t.Setenv(k, v)
	}
	opts, err := loadOIDCOptions()
	if err != nil {
		t.Fatalf("valid options: %v", err)
	}
	if !opts.Enabled || opts.Issuer != "https://idp.example.test" || opts.ClientSecret != "secret" || opts.Label != "企业 SSO" || opts.DefaultRole != "viewer" || opts.PostLoginPath != "/" || opts.TimeoutMs != 8000 || opts.Scopes != "openid profile email" {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
	if len(opts.AllowedEmailDomains) != 0 || len(opts.AdminEmails) != 0 || len(opts.AdminGroups) != 0 {
		t.Fatalf("default lists should be empty: %+v", opts)
	}
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"missing issuer", map[string]string{"OIDC_ISSUER_URL": ""}, "必须设置 OIDC_ISSUER_URL"},
		{"missing redirect", map[string]string{"OIDC_REDIRECT_URI": ""}, "必须设置 OIDC_REDIRECT_URI"},
		{"missing client id", map[string]string{"OIDC_CLIENT_ID": ""}, "必须设置 OIDC_CLIENT_ID"},
		{"http issuer without allow", map[string]string{"OIDC_ISSUER_URL": "http://idp.example.test"}, "必须使用 https"},
		{"issuer credentials", map[string]string{"OIDC_ISSUER_URL": "https://user:pass@idp.example.test"}, "不能包含凭据"},
		{"issuer query", map[string]string{"OIDC_ISSUER_URL": "https://idp.example.test?x=1"}, "不能包含凭据、查询参数或片段"},
		{"issuer backslash", map[string]string{"OIDC_ISSUER_URL": `https://idp.example.test\evil`}, "包含无效字符"},
		{"redirect http non-loopback", map[string]string{"OIDC_REDIRECT_URI": "http://vantage.example.test/api/auth/oidc/callback"}, "必须使用 https"},
		{"redirect invalid scheme", map[string]string{"OIDC_REDIRECT_URI": "ftp://vantage.example.test/callback"}, "必须是绝对的 http(s) 地址"},
		{"redirect fragment", map[string]string{"OIDC_REDIRECT_URI": "https://vantage.example.test/cb#frag"}, "不能包含凭据或片段"},
		{"bad post login path", map[string]string{"OIDC_POST_LOGIN_PATH": "//evil.example"}, "以单个 / 开头"},
		{"bad post login backslash", map[string]string{"OIDC_POST_LOGIN_PATH": `/a\b`}, "反斜杠"},
		{"bad default role", map[string]string{"OIDC_DEFAULT_ROLE": "owner"}, "仅支持 viewer、operator 或 admin"},
		{"client id control", map[string]string{"OIDC_CLIENT_ID": "bad\x01id"}, "OIDC_CLIENT_ID 包含无效控制字符"},
		{"client secret too long", map[string]string{"OIDC_CLIENT_SECRET": strings.Repeat("s", 4097)}, "OIDC_CLIENT_SECRET 包含无效控制字符"},
		{"scopes control", map[string]string{"OIDC_SCOPES": "openid\x01profile"}, "OIDC_SCOPES 包含无效控制字符"},
		{"group claim control", map[string]string{"OIDC_GROUP_CLAIM": "groups\x7f"}, "OIDC_GROUP_CLAIM 包含无效控制字符"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clear()
			for k, v := range base() {
				t.Setenv(k, v)
			}
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			_, err := loadOIDCOptions()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
	// Loopback HTTP redirects are allowed without OIDC_ALLOW_HTTP; timeout is clamped; lists dedupe/lowercase.
	clear()
	for k, v := range base() {
		t.Setenv(k, v)
	}
	t.Setenv("OIDC_ISSUER_URL", "http://127.0.0.1:9999")
	t.Setenv("OIDC_ALLOW_HTTP", "true")
	t.Setenv("OIDC_REDIRECT_URI", "http://localhost:8787/api/auth/oidc/callback")
	t.Setenv("OIDC_DEFAULT_ROLE", " ADMIN ")
	t.Setenv("OIDC_ALLOWED_EMAIL_DOMAINS", " Example.Test,example.test ,, other.test ")
	t.Setenv("OIDC_ADMIN_EMAILS", "Boss@Example.Test,boss@example.test")
	t.Setenv("OIDC_ADMIN_GROUPS", " ops , ops ,dev")
	t.Setenv("OIDC_TIMEOUT_MS", "50")
	t.Setenv("OIDC_POST_LOGIN_PATH", "/home?tab=1")
	t.Setenv("OIDC_PROVIDER_LABEL", "  Corp Login  ")
	t.Setenv("OIDC_SCOPES", "  openid   profile  email  ")
	opts, err = loadOIDCOptions()
	if err != nil {
		t.Fatalf("loopback/options: %v", err)
	}
	if opts.DefaultRole != "admin" || opts.TimeoutMs != 1000 || opts.PostLoginPath != "/home?tab=1" || opts.Label != "Corp Login" || opts.Scopes != "openid profile email" {
		t.Fatalf("normalization wrong: %+v", opts)
	}
	if strings.Join(opts.AllowedEmailDomains, ",") != "example.test,other.test" || strings.Join(opts.AdminEmails, ",") != "boss@example.test" || strings.Join(opts.AdminGroups, ",") != "ops,dev" {
		t.Fatalf("csv lists wrong: %+v", opts)
	}
}

func TestOIDCFullFlowWithMockProvider(t *testing.T) {
	idp := newMockIDP(t)
	setOIDCEnv(t, idp, nil)
	e := newAPI(t, nil)
	c := e.newNoRedirectClient()

	status := e.do(c, http.MethodGet, "/api/auth/oidc/status", nil, nil)
	expectStatus(t, status, 200)
	expectField(t, status.JSON(t), "enabled", true)
	expectField(t, status.JSON(t), "label", "Test SSO")

	// ── start: redirect with state/nonce/PKCE and a Lax state cookie ────────
	start := e.do(c, http.MethodGet, "/api/auth/oidc/start", nil, nil)
	expectStatus(t, start, 302)
	location := start.Header.Get("Location")
	u, err := url.Parse(location)
	if err != nil {
		t.Fatalf("bad authorize location: %s", location)
	}
	if u.Scheme+"://"+u.Host+u.Path != idp.server.URL+"/authorize" {
		t.Fatalf("authorize endpoint = %s", location)
	}
	q := u.Query()
	if q.Get("response_type") != "code" || q.Get("client_id") != "vantage-test" || q.Get("redirect_uri") != "http://localhost:8799/api/auth/oidc/callback" || q.Get("scope") != "openid profile email" || q.Get("code_challenge_method") != "S256" {
		t.Fatalf("authorize params wrong: %s", location)
	}
	state, nonce, challenge := q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
	if len(state) < 40 || len(nonce) < 40 || len(challenge) < 40 {
		t.Fatalf("state/nonce/challenge too short: %s", location)
	}
	if sum := sha256.Sum256([]byte(nonce)); base64.RawURLEncoding.EncodeToString(sum[:]) == challenge {
		t.Fatalf("PKCE challenge must be derived from code_verifier, not nonce")
	}
	var stateCookie *http.Cookie
	for _, ck := range start.Header.Values("Set-Cookie") {
		if strings.HasPrefix(ck, "vantage_oidc_state=") {
			// Parse through http.Response.Cookies
		}
	}
	resp := &http.Response{Header: start.Header}
	for _, ck := range resp.Cookies() {
		if ck.Name == "vantage_oidc_state" {
			stateCookie = ck
		}
	}
	if stateCookie == nil || stateCookie.Value != state || stateCookie.Path != "/api/auth/oidc" || !stateCookie.HttpOnly || stateCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("state cookie wrong: %+v", stateCookie)
	}
	if stateCookie.Secure {
		t.Fatalf("http loopback state cookie should not be Secure")
	}

	// ── callback state validation ────────────────────────────────────────────
	fresh := e.newNoRedirectClient()
	bad := e.do(fresh, http.MethodGet, "/api/auth/oidc/callback?state="+state+"&code=auth-code-1", nil, nil)
	expectStatus(t, bad, 302)
	if got := bad.Header.Get("Location"); got != "/login?sso_error=oidc_failed&reason=state_invalid" {
		t.Fatalf("missing cookie state failure = %q", got)
	}
	// Tampered state is rejected before any provider call (separate browser so the good cookie survives).
	tamperedClient := e.newNoRedirectClient()
	bad = e.do(tamperedClient, http.MethodGet, "/api/auth/oidc/callback?state="+state+"x&code=auth-code-1", nil, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "vantage_oidc_state", Value: state})
	})
	if got := bad.Header.Get("Location"); got != "/login?sso_error=oidc_failed&reason=state_invalid" {
		t.Fatalf("tampered state failure = %q", got)
	}
	if cookies := tamperedClient.Jar.Cookies(mustParseURL(t, e.baseURL+"/api/auth/oidc/status")); len(cookies) != 0 {
		t.Fatalf("callback should clear state cookie even on failure: %v", cookies)
	}
	idp.mu.Lock()
	if idp.tokenRequests != 0 {
		idp.mu.Unlock()
		t.Fatalf("provider token endpoint called for invalid state")
	}
	idp.nonce = nonce
	idp.expectedChallenge = challenge
	idp.claims = map[string]any{
		"sub": "sub-alice", "email": "Alice@Example.Test", "email_verified": true, "name": "Alice OIDC",
	}
	idp.mu.Unlock()

	// ── successful callback: provision viewer, session cookie, post-login redirect ──
	callback := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+state+"&code=auth-code-1", nil, nil)
	expectStatus(t, callback, 302)
	if got := callback.Header.Get("Location"); got != "/dashboard" {
		t.Fatalf("post-login redirect = %q body=%s", got, callback.Body)
	}
	var sessionCookie *http.Cookie
	clearedState := false
	cbResp := &http.Response{Header: callback.Header}
	for _, ck := range cbResp.Cookies() {
		if ck.Name == authSessionCookieName && ck.Value != "" {
			sessionCookie = ck
		}
		if ck.Name == "vantage_oidc_state" && ck.MaxAge < 0 {
			clearedState = true
		}
	}
	if sessionCookie == nil || sessionCookie.Path != "/api" || !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("OIDC callback did not issue a proper session cookie: %+v", sessionCookie)
	}
	if !clearedState {
		t.Fatalf("OIDC callback did not clear the state cookie")
	}
	me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	user, ok := me["user"].(map[string]any)
	if !ok || user == nil {
		t.Fatalf("OIDC login created no session: %v", me)
	}
	username, _ := user["username"].(string)
	if !strings.HasPrefix(username, "oidc_") || len(username) != len("oidc_")+16 {
		t.Fatalf("derived username = %q", username)
	}
	expectField(t, user, "displayName", "Alice OIDC")
	expectField(t, user, "role", "viewer")
	expectField(t, user, "enabled", true)
	if perms, _ := user["permissions"].([]any); len(perms) != 0 {
		t.Fatalf("OIDC viewer should have no stored permissions: %v", perms)
	}
	firstUserID := int64(user["id"].(float64))
	// Token exchange request shape: client secret via HTTP Basic, PKCE verifier matched the challenge.
	idp.mu.Lock()
	basic, verifier, requests := idp.lastBasic, idp.lastVerifier, idp.tokenRequests
	idp.mu.Unlock()
	if requests != 1 || basic != "Basic "+base64.StdEncoding.EncodeToString([]byte("vantage-test:client-secret")) {
		t.Fatalf("token exchange auth header/write count wrong: requests=%d basic=%q", requests, basic)
	}
	if verifier == "" || len(verifier) < 40 {
		t.Fatalf("token exchange missing code_verifier: %q", verifier)
	}
	var identityEmail, passwordHash string
	if err := e.srv.Store.DB().QueryRow("SELECT email FROM oidc_identities WHERE issuer=? AND subject='sub-alice'", idp.server.URL).Scan(&identityEmail); err != nil || identityEmail != "alice@example.test" {
		t.Fatalf("identity email = %q err=%v", identityEmail, err)
	}
	if err := e.srv.Store.DB().QueryRow("SELECT password_hash FROM users WHERE id=?", firstUserID).Scan(&passwordHash); err != nil || !strings.HasPrefix(passwordHash, "oidc$") || len(passwordHash) != len("oidc$")+64 {
		t.Fatalf("OIDC users must get a non-password random marker hash: %q err=%v", passwordHash, err)
	}
	audit := e.do(c, http.MethodPost, "/api/auth/logout", nil, nil)
	expectStatus(t, audit, 200)
	// Attempting a password login for the OIDC-only account must fail.
	expectError(t, e.login(e.newClient(), username, "anything"), 401, "INVALID_CREDENTIALS")

	// ── state is single-use; replayed callback fails even with the state cookie header ──
	replayReq := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+state+"&code=auth-code-1", nil, func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: "vantage_oidc_state", Value: state})
	})
	if got := replayReq.Header.Get("Location"); got != "/login?sso_error=oidc_failed&reason=state_invalid" {
		t.Fatalf("state replay failure = %q", got)
	}

	// ── second login for the same subject relinks to the same local user ─────
	// Helper for subsequent explicit flows.
	begin := func() (state, nonce, challenge string) {
		start := e.do(c, http.MethodGet, "/api/auth/oidc/start", nil, nil)
		expectStatus(t, start, 302)
		u, _ := url.Parse(start.Header.Get("Location"))
		q := u.Query()
		return q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
	}
	state2, nonce2, challenge2 := begin()
	idp.mu.Lock()
	idp.nonce = nonce2
	idp.expectedChallenge = challenge2
	idp.claims = map[string]any{"sub": "sub-alice", "email": "new-address@example.test", "email_verified": true, "name": "Changed Name"}
	idp.mu.Unlock()
	cb2 := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+state2+"&code=auth-code-1", nil, nil)
	expectStatus(t, cb2, 302)
	if got := cb2.Header.Get("Location"); got != "/dashboard" {
		t.Fatalf("second login redirect = %q", got)
	}
	me2 := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	user2 := me2["user"].(map[string]any)
	if int64(user2["id"].(float64)) != firstUserID {
		t.Fatalf("same subject must relink to the same user id: %v vs %d", user2["id"], firstUserID)
	}
	expectField(t, user2, "displayName", "Alice OIDC") // existing users keep their local profile
	var userCount int
	_ = e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM users WHERE username=?", username).Scan(&userCount)
	if userCount != 1 {
		t.Fatalf("duplicate local users created: %d", userCount)
	}
	_ = e.do(c, http.MethodPost, "/api/auth/logout", nil, nil)

	// ── admin via email mapping and admin via group mapping ─────────────────
	stateA, nonceA, challengeA := begin()
	idp.mu.Lock()
	idp.nonce, idp.expectedChallenge = nonceA, challengeA
	idp.claims = map[string]any{"sub": "sub-boss", "email": "boss@example.test", "email_verified": true, "name": "Boss", "preferred_username": "bossy"}
	idp.mu.Unlock()
	cbA := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+stateA+"&code=auth-code-1", nil, nil)
	expectStatus(t, cbA, 302)
	if got := cbA.Header.Get("Location"); got != "/dashboard" {
		t.Fatalf("boss login redirect = %q", got)
	}
	meA := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)
	userA := meA["user"].(map[string]any)
	expectField(t, userA, "role", "admin")
	expectField(t, userA, "displayName", "Boss")
	if perms, _ := userA["permissions"].([]any); len(perms) != 8 {
		t.Fatalf("OIDC admin should implicitly hold all permissions: %v", perms)
	}
	_ = e.do(c, http.MethodPost, "/api/auth/logout", nil, nil)

	stateG, nonceG, challengeG := begin()
	idp.mu.Lock()
	idp.nonce, idp.expectedChallenge = nonceG, challengeG
	idp.claims = map[string]any{"sub": "sub-group", "email": "groupie@example.test", "email_verified": true, "roles": []string{"users", "ops-admins"}, "preferred_username": "  Group   User  "}
	idp.mu.Unlock()
	cbG := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+stateG+"&code=auth-code-1", nil, nil)
	expectStatus(t, cbG, 302)
	if got := cbG.Header.Get("Location"); got != "/dashboard" {
		t.Fatalf("group login redirect = %q", got)
	}
	userG := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t)["user"].(map[string]any)
	expectField(t, userG, "role", "admin")
	expectField(t, userG, "displayName", "Group User")
	_ = e.do(c, http.MethodPost, "/api/auth/logout", nil, nil)

	// ── rejection paths (all redirect to /login with a safe reason) ─────────
	expectRejected := func(reason string, claims map[string]any, mutate func(*mockIDP)) {
		t.Helper()
		st, no, ch := begin()
		idp.mu.Lock()
		idp.nonce, idp.expectedChallenge = no, ch
		idp.claims = claims
		idp.tokenFail = false
		idp.signKey = idp.key
		if mutate != nil {
			mutate(idp)
		}
		idp.mu.Unlock()
		resp := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+st+"&code=auth-code-1", nil, nil)
		expectStatus(t, resp, 302)
		if got := resp.Header.Get("Location"); got != "/login?sso_error=oidc_failed&reason="+reason {
			t.Fatalf("reason = %q, want %s (claims=%v)", got, reason, claims)
		}
		if me := e.do(c, http.MethodGet, "/api/auth/me", nil, nil).JSON(t); me["user"] != nil {
			t.Fatalf("rejected OIDC login created a session")
		}
		idp.mu.Lock()
		idp.signKey = idp.key
		idp.tokenFail = false
		idp.mu.Unlock()
	}
	expectRejected("email_not_allowed", map[string]any{"sub": "sub-outsider", "email": "user@other.test", "email_verified": true}, nil)
	expectRejected("email_not_allowed", map[string]any{"sub": "sub-unverified", "email": "unverified@example.test", "email_verified": false}, nil)
	expectRejected("email_not_allowed", map[string]any{"sub": "sub-verified-string", "email": "stringy@example.test", "email_verified": "true"}, nil)
	expectRejected("token_exchange_failed", map[string]any{"sub": "sub-fail", "email": "fail@example.test", "email_verified": true}, func(i *mockIDP) { i.tokenFail = true })
	wrongKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-badsig", "email": "badsig@example.test", "email_verified": true}, func(i *mockIDP) { i.signKey = wrongKey })
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-expired", "email": "expired@example.test", "email_verified": true, "exp": time.Now().Add(-10 * time.Minute).Unix()}, nil)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-wrongaud", "email": "aud@example.test", "email_verified": true, "aud": "another-client"}, nil)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-wrongiss", "email": "iss@example.test", "email_verified": true, "iss": "https://evil.example.test"}, nil)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-wrongnonce", "email": "nonce@example.test", "email_verified": true, "nonce": "not-the-right-nonce"}, nil)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-futureiat", "email": "iat@example.test", "email_verified": true, "iat": time.Now().Add(10 * time.Minute).Unix()}, nil)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-nbf", "email": "nbf@example.test", "email_verified": true, "nbf": time.Now().Add(10 * time.Minute).Unix()}, nil)
	expectRejected("id_token_invalid", map[string]any{"sub": "sub-multiaud", "email": "aud2@example.test", "email_verified": true, "aud": []string{"vantage-test", "other"}, "azp": "other"}, nil)

	// Provider error parameter with a valid transaction → provider_unavailable.
	stateE, _, _ := begin()
	errResp := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+stateE+"&error=access_denied", nil, nil)
	if got := errResp.Header.Get("Location"); got != "/login?sso_error=oidc_failed&reason=provider_unavailable" {
		t.Fatalf("provider error redirect = %q", got)
	}

	// ── disabled linked account is rejected ─────────────────────────────────
	if _, err := e.srv.Store.DB().Exec("UPDATE users SET enabled = 0 WHERE id = ?", firstUserID); err != nil {
		t.Fatal(err)
	}
	expectRejected("account_disabled", map[string]any{"sub": "sub-alice", "email": "alice@example.test", "email_verified": true}, nil)
	if _, err := e.srv.Store.DB().Exec("UPDATE users SET enabled = 1 WHERE id = ?", firstUserID); err != nil {
		t.Fatal(err)
	}

	// ── failure auditing is bounded and contains no tokens/codes ────────────
	var failureRows int
	_ = e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action='auth.oidc.login.failure'").Scan(&failureRows)
	if failureRows == 0 || failureRows > 100 {
		t.Fatalf("unexpected OIDC failure audit rows: %d", failureRows)
	}
	rows, err := e.srv.Store.DB().Query("SELECT COALESCE(detail,''), COALESCE(target,'') FROM audit_log WHERE action='auth.oidc.login.failure'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var detail, target string
		if err := rows.Scan(&detail, &target); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(detail, "auth-code-1") || strings.Contains(detail, "id_token") || strings.Contains(target, "eyJ") {
			t.Fatalf("OIDC failure audit leaked sensitive material: %q %q", detail, target)
		}
	}
	var successRows int
	_ = e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action='auth.oidc.login.success'").Scan(&successRows)
	if successRows < 4 {
		t.Fatalf("expected OIDC success audit rows, got %d", successRows)
	}
}

func TestOIDCProvisionDeniedAndProviderMisconfiguration(t *testing.T) {
	idp := newMockIDP(t)
	setOIDCEnv(t, idp, map[string]string{"OIDC_AUTO_PROVISION": "false"})
	e := newAPI(t, nil)
	c := e.newNoRedirectClient()
	begin := func() (state, nonce, challenge string) {
		start := e.do(c, http.MethodGet, "/api/auth/oidc/start", nil, nil)
		expectStatus(t, start, 302)
		u, _ := url.Parse(start.Header.Get("Location"))
		q := u.Query()
		return q.Get("state"), q.Get("nonce"), q.Get("code_challenge")
	}
	state, nonce, challenge := begin()
	idp.mu.Lock()
	idp.nonce, idp.expectedChallenge = nonce, challenge
	idp.claims = map[string]any{"sub": "sub-new", "email": "new@example.test", "email_verified": true}
	idp.mu.Unlock()
	resp := e.do(c, http.MethodGet, "/api/auth/oidc/callback?state="+state+"&code=auth-code-1", nil, nil)
	if got := resp.Header.Get("Location"); got != "/login?sso_error=oidc_failed&reason=provision_denied" {
		t.Fatalf("auto-provision disabled reason = %q", got)
	}
	var n int
	_ = e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM users WHERE username LIKE 'oidc_%'").Scan(&n)
	if n != 0 {
		t.Fatalf("provision_denied still created %d users", n)
	}

	// Discovery issuer mismatch → provider_unavailable on callback.
	idp.mu.Lock()
	idp.discoveryOverride = map[string]any{"issuer": "https://other-issuer.example.test"}
	idp.mu.Unlock()
	// A new server/runtime is needed to avoid the in-process discovery cache.
	t.Setenv("OIDC_AUTO_PROVISION", "true")
	e2 := newAPI(t, nil)
	c2 := e2.newNoRedirectClient()
	start := e2.do(c2, http.MethodGet, "/api/auth/oidc/start", nil, nil)
	expectStatus(t, start, 302)
	if got := start.Header.Get("Location"); !strings.Contains(got, "reason=provider_unavailable") {
		t.Fatalf("discovery issuer mismatch should fail start: %q", got)
	}
	// Cross-origin token endpoint is rejected.
	idp.mu.Lock()
	idp.discoveryOverride = map[string]any{"token_endpoint": "https://evil.example.test/token"}
	idp.mu.Unlock()
	e3 := newAPI(t, nil)
	c3 := e3.newNoRedirectClient()
	start = e3.do(c3, http.MethodGet, "/api/auth/oidc/start", nil, nil)
	expectStatus(t, start, 302)
	if got := start.Header.Get("Location"); !strings.Contains(got, "reason=provider_unavailable") {
		t.Fatalf("cross-origin token endpoint should fail start: %q", got)
	}
}

const authSessionCookieName = "vantage_session"

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

var _ = fmt.Sprintf
