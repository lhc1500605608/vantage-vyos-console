package httpapi

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"vantage/internal/auth"
	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	oidcStateCookie      = "vantage_oidc_state"
	oidcStateCookiePath  = "/api/auth/oidc"
	oidcMaxResponseBytes = 512 * 1024
	oidcDiscoveryTTLMs   = 60 * 60 * 1000
	oidcJWKSTTLMs        = 60 * 60 * 1000
	oidcTransactionTTLMs = 10 * 60 * 1000
	oidcMaxTransactions  = 5000
	oidcFailureWindowMs  = 60_000
	oidcFailureLimit     = 5
	oidcFailureMaxKeys   = 5000
	oidcAuthorizationTTL = 5 * 60
)

type oidcFlowError struct {
	Reason  string
	Message string
}

func (e *oidcFlowError) Error() string { return e.Message }

func oidcFail(reason, message string) error { return &oidcFlowError{Reason: reason, Message: message} }

func oidcSafeReason(err error) string {
	var flowErr *oidcFlowError
	if errors.As(err, &flowErr) && flowErr.Reason != "" {
		return flowErr.Reason
	}
	return "provider_unavailable"
}

type oidcDiscovery struct {
	AuthorizationEndpoint string
	TokenEndpoint         string
	JWKSURI               string
}

type oidcTransaction struct {
	nonce        string
	codeVerifier string
	expiresAt    int64
}

type oidcRateWindow struct {
	start int64
	count int
}

type oidcFailureGate struct {
	mu      sync.Mutex
	windows map[string]*oidcRateWindow
}

func newOIDCFailureGate() *oidcFailureGate {
	return &oidcFailureGate{windows: map[string]*oidcRateWindow{}}
}

// consume implements the bounded failure audit window (five rows per source per minute).
func (g *oidcFailureGate) consume(key string, now int64) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.windows) >= oidcFailureMaxKeys {
		for k, w := range g.windows {
			if now-w.start >= oidcFailureWindowMs {
				delete(g.windows, k)
			}
		}
	}
	w := g.windows[key]
	if w == nil || now-w.start >= oidcFailureWindowMs {
		if w == nil && len(g.windows) >= oidcFailureMaxKeys {
			return false
		}
		w = &oidcRateWindow{start: now}
		g.windows[key] = w
	}
	if w.count >= oidcFailureLimit {
		return false
	}
	w.count++
	return true
}

type oidcRuntime struct {
	server *Server
	opts   oidcOptions
	client *http.Client

	mu               sync.Mutex
	transactions     map[string]*oidcTransaction
	transactionOrder []string
	discoveryCache   *oidcDiscovery
	discoveryExpires int64
	jwksCache        []oidcJwk
	jwksExpires      int64

	failureGate *oidcFailureGate
}

func newOIDCRuntime(server *Server, opts oidcOptions) *oidcRuntime {
	// Never route provider traffic through ambient HTTP(S)_PROXY settings; discovery endpoints are
	// already constrained to the configured issuer origin.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	return &oidcRuntime{
		server:       server,
		opts:         opts,
		client:       &http.Client{Transport: transport, Timeout: time.Duration(opts.TimeoutMs) * time.Millisecond, CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }},
		transactions: map[string]*oidcTransaction{},
		failureGate:  newOIDCFailureGate(),
	}
}

func nowMillis() int64                   { return time.Now().UnixMilli() }
func nowTime() time.Time                 { return time.Now() }
func timeUnix(sec, nsec int64) time.Time { return time.Unix(sec, nsec) }
func oidcTransactionTTL() time.Duration  { return oidcTransactionTTLMs * time.Millisecond }

func oidcAuditEntry(actorID *int64, actorName, action, target, result, detail, ip string) store.AuditEntry {
	return store.AuditEntry{ActorID: actorID, ActorName: actorName, Action: action, Target: target, Result: result, Detail: detail, IP: ip}
}

func jsIntOIDC(raw string) int {
	s := strings.TrimSpace(raw)
	end := 0
	if end < len(s) && (s[end] == '+' || s[end] == '-') {
		end++
	}
	startDigits := end
	for end < len(s) && s[end] >= '0' && s[end] <= '9' {
		end++
	}
	if end == startDigits {
		return oidcDefaultTimeoutMs
	}
	v, err := strconv.Atoi(s[:end])
	if err != nil {
		return oidcDefaultTimeoutMs
	}
	return v
}

func oidcRandomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func (o *oidcRuntime) pruneTransactionsLocked(now int64) {
	for key, tx := range o.transactions {
		if tx.expiresAt <= now {
			delete(o.transactions, key)
			for i, id := range o.transactionOrder {
				if id == key {
					o.transactionOrder = append(o.transactionOrder[:i], o.transactionOrder[i+1:]...)
					break
				}
			}
		}
	}
}

func (o *oidcRuntime) takeTransaction(key string) *oidcTransaction {
	o.mu.Lock()
	defer o.mu.Unlock()
	tx := o.transactions[key]
	if tx != nil {
		delete(o.transactions, key)
		for i, id := range o.transactionOrder {
			if id == key {
				o.transactionOrder = append(o.transactionOrder[:i], o.transactionOrder[i+1:]...)
				break
			}
		}
	}
	return tx
}

func formEncodeOIDC(value string) string {
	return strings.ReplaceAll(url.QueryEscape(value), "+", "%20")
}

// beginAuthorization creates state/nonce/PKCE, stores the bounded in-memory transaction and
// returns the provider authorization URL plus the raw state for the browser cookie.
func (o *oidcRuntime) beginAuthorization(r *http.Request) (string, string, error) {
	discovery, err := o.getDiscovery()
	if err != nil {
		return "", "", err
	}
	now := nowMillis()
	state, err := oidcRandomToken(32)
	if err != nil {
		return "", "", err
	}
	nonce, err := oidcRandomToken(32)
	if err != nil {
		return "", "", err
	}
	codeVerifier, err := oidcRandomToken(48)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
	key := auth.HashToken(state)
	o.mu.Lock()
	o.pruneTransactionsLocked(now)
	for len(o.transactions) >= oidcMaxTransactions && len(o.transactionOrder) > 0 {
		oldest := o.transactionOrder[0]
		delete(o.transactions, oldest)
		o.transactionOrder = o.transactionOrder[1:]
	}
	o.transactions[key] = &oidcTransaction{nonce: nonce, codeVerifier: codeVerifier, expiresAt: now + oidcTransactionTTLMs}
	o.transactionOrder = append(o.transactionOrder, key)
	o.mu.Unlock()

	sep := "?"
	if strings.Contains(discovery.AuthorizationEndpoint, "?") {
		sep = "&"
	}
	params := []struct{ k, v string }{
		{"response_type", "code"},
		{"client_id", o.opts.ClientID},
		{"redirect_uri", o.opts.RedirectURI},
		{"scope", o.opts.Scopes},
		{"state", state},
		{"nonce", nonce},
		{"code_challenge", codeChallenge},
		{"code_challenge_method", "S256"},
	}
	parts := make([]string, 0, len(params))
	for _, p := range params {
		parts = append(parts, url.QueryEscape(p.k)+"="+url.QueryEscape(p.v))
	}
	return discovery.AuthorizationEndpoint + sep + strings.Join(parts, "&"), state, nil
}

// completeAuthorization validates state/cookie/PKCE transaction, exchanges the code and resolves the local identity.
func (o *oidcRuntime) completeAuthorization(r *http.Request) (*model.SessionUser, error) {
	q := r.URL.Query()
	state := q.Get("state")
	cookieState := ""
	if cookie, err := r.Cookie(oidcStateCookie); err == nil {
		cookieState = cookie.Value
	}
	if state == "" || cookieState == "" || len(state) > 512 || !oidcSecureEquals(state, cookieState) {
		return nil, oidcFail("state_invalid", "OIDC state is missing or does not match the initiating browser")
	}
	tx := o.takeTransaction(auth.HashToken(state))
	if tx == nil {
		return nil, oidcFail("state_invalid", "OIDC state is unknown or already used")
	}
	now := nowMillis()
	if tx.expiresAt <= now {
		return nil, oidcFail("state_invalid", "OIDC state has expired")
	}
	if q.Has("error") {
		return nil, oidcFail("provider_unavailable", "identity provider returned an authorization error")
	}
	code := q.Get("code")
	if code == "" || len(code) > 8192 || oidcControlCharsRe.MatchString(code) {
		return nil, oidcFail("token_exchange_failed", "authorization code is missing or invalid")
	}
	discovery, err := o.getDiscovery()
	if err != nil {
		return nil, err
	}
	idToken, err := o.exchangeCode(code, tx.codeVerifier, discovery)
	if err != nil {
		return nil, err
	}
	claims, err := o.verifyIDToken(idToken, tx.nonce, nowMillis())
	if err != nil {
		return nil, err
	}
	return o.resolveIdentity(claims)
}

func (o *oidcRuntime) getDiscovery() (*oidcDiscovery, error) {
	o.mu.Lock()
	if o.discoveryCache != nil && o.discoveryExpires > nowMillis() {
		cached := o.discoveryCache
		o.mu.Unlock()
		return cached, nil
	}
	o.mu.Unlock()
	value, err := o.fetchDiscovery()
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	o.discoveryCache = value
	o.discoveryExpires = nowMillis() + oidcDiscoveryTTLMs
	o.mu.Unlock()
	return value, nil
}

func (o *oidcRuntime) fetchDiscovery() (*oidcDiscovery, error) {
	issuerURL, err := url.Parse(o.opts.Issuer)
	if err != nil || issuerURL.Scheme == "" || issuerURL.Host == "" {
		return nil, oidcFail("provider_unavailable", "issuer configuration is invalid")
	}
	discoveryURL := strings.TrimRight(o.opts.Issuer, "/") + "/.well-known/openid-configuration"
	docAny, err := o.fetchJSON(http.MethodGet, discoveryURL, map[string]string{"Accept": "application/json"}, nil, "provider_unavailable")
	if err != nil {
		return nil, err
	}
	doc, ok := docAny.(map[string]any)
	if !ok {
		return nil, oidcFail("provider_unavailable", "discovery document is invalid")
	}
	if issuer, _ := doc["issuer"].(string); issuer != o.opts.Issuer {
		return nil, oidcFail("provider_unavailable", "discovery issuer does not match configuration")
	}
	authz, err := o.resolveEndpoint(doc["authorization_endpoint"], issuerURL)
	if err != nil {
		return nil, err
	}
	token, err := o.resolveEndpoint(doc["token_endpoint"], issuerURL)
	if err != nil {
		return nil, err
	}
	jwks, err := o.resolveEndpoint(doc["jwks_uri"], issuerURL)
	if err != nil {
		return nil, err
	}
	return &oidcDiscovery{AuthorizationEndpoint: authz, TokenEndpoint: token, JWKSURI: jwks}, nil
}

func (o *oidcRuntime) resolveEndpoint(value any, issuerURL *url.URL) (string, error) {
	fail := func(message string) (string, error) { return "", oidcFail("provider_unavailable", message) }
	raw, ok := value.(string)
	if !ok || raw == "" || len(raw) > 2048 {
		return fail("discovery endpoint is invalid")
	}
	if oidcHasWhitespaceOrControl(raw) || strings.Contains(raw, `\`) {
		return fail("discovery endpoint contains invalid characters")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fail("discovery endpoint is not a URL")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && !(scheme == "http" && o.opts.AllowHTTP) {
		return fail("discovery endpoint uses a disallowed scheme")
	}
	if u.User != nil || u.Fragment != "" || strings.Contains(raw, "#") {
		return fail("discovery endpoint contains credentials or a fragment")
	}
	// Authorization, token and JWKS endpoints must stay on the configured issuer's origin,
	// keeping client secrets and authorization codes away from unrelated hosts.
	if !strings.EqualFold(u.Scheme, issuerURL.Scheme) || !strings.EqualFold(u.Host, issuerURL.Host) {
		return fail("discovery endpoint is cross-origin")
	}
	// WHATWG URL.href normalizes an empty path to "/".
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String(), nil
}

func (o *oidcRuntime) fetchJSON(method, target string, headers map[string]string, body io.Reader, failureReason string) (any, error) {
	fail := func(message string) (any, error) { return nil, oidcFail(failureReason, message) }
	req, err := http.NewRequest(method, target, body)
	if err != nil {
		return fail("provider request failed")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return fail("provider request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fail("provider returned a non-200 response")
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, oidcMaxResponseBytes+1))
	if err != nil {
		return fail("provider response could not be read")
	}
	if len(data) > oidcMaxResponseBytes {
		return fail("provider response could not be read")
	}
	var out any
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return fail("provider returned invalid JSON")
	}
	return out, nil
}

func (o *oidcRuntime) exchangeCode(code, codeVerifier string, discovery *oidcDiscovery) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", o.opts.RedirectURI)
	form.Set("client_id", o.opts.ClientID)
	form.Set("code_verifier", codeVerifier)
	headers := map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}
	if o.opts.ClientSecret != "" {
		credentials := formEncodeOIDC(o.opts.ClientID) + ":" + formEncodeOIDC(o.opts.ClientSecret)
		headers["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(credentials))
	}
	body := strings.NewReader(form.Encode())
	respAny, err := o.fetchJSON(http.MethodPost, discovery.TokenEndpoint, headers, body, "token_exchange_failed")
	if err != nil {
		return "", err
	}
	resp, ok := respAny.(map[string]any)
	if !ok {
		return "", oidcFail("token_exchange_failed", "token response is not an object")
	}
	if rawType, present := resp["token_type"]; present {
		s, ok := rawType.(string)
		if !ok || strings.ToLower(strings.TrimSpace(s)) != "bearer" {
			return "", oidcFail("token_exchange_failed", "token response has an unsupported token_type")
		}
	}
	idToken, ok := resp["id_token"].(string)
	if !ok || idToken == "" {
		return "", oidcFail("token_exchange_failed", "token response did not include an ID token")
	}
	return idToken, nil
}

func (o *oidcRuntime) getJWKS(forceRefresh bool) ([]oidcJwk, error) {
	o.mu.Lock()
	if !forceRefresh && o.jwksCache != nil && o.jwksExpires > nowMillis() {
		cached := o.jwksCache
		o.mu.Unlock()
		return cached, nil
	}
	o.mu.Unlock()
	value, err := o.fetchJWKS()
	if err != nil {
		return nil, err
	}
	o.mu.Lock()
	o.jwksCache = value
	o.jwksExpires = nowMillis() + oidcJWKSTTLMs
	o.mu.Unlock()
	return value, nil
}

func (o *oidcRuntime) fetchJWKS() ([]oidcJwk, error) {
	discovery, err := o.getDiscovery()
	if err != nil {
		return nil, err
	}
	docAny, err := o.fetchJSON(http.MethodGet, discovery.JWKSURI, map[string]string{"Accept": "application/json"}, nil, "provider_unavailable")
	if err != nil {
		return nil, err
	}
	doc, ok := docAny.(map[string]any)
	if !ok {
		return nil, oidcFail("provider_unavailable", "JWKS document is invalid")
	}
	rawKeys, ok := doc["keys"].([]any)
	if !ok {
		return nil, oidcFail("provider_unavailable", "JWKS document is invalid")
	}
	keys := make([]oidcJwk, 0, len(rawKeys))
	for _, item := range rawKeys {
		if m, ok := item.(map[string]any); ok {
			keys = append(keys, oidcJwk(m))
		}
	}
	if keys == nil {
		keys = []oidcJwk{}
	}
	return keys, nil
}

// ── identity resolution / JIT provisioning ─────────────────────────────────

func normalizeEmailClaim(value any) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	normalized := strings.ToLower(strings.TrimSpace(s))
	if len(normalized) > 254 || oidcControlCharsRe.MatchString(normalized) {
		return ""
	}
	return normalized
}

func isValidOIDCEmail(email string) bool {
	if len(email) < 3 || len(email) > 254 || !oidcEmailPatternRe.MatchString(email) {
		return false
	}
	at := strings.LastIndexByte(email, '@')
	domain := email[at+1:]
	if len(domain) == 0 || len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if !oidcLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

func oidcEmailDomain(email string) string {
	return email[strings.LastIndexByte(email, '@')+1:]
}

func oidcNormalizedEmail(claims map[string]any) *string {
	normalized := normalizeEmailClaim(claims["email"])
	if normalized == "" || !isValidOIDCEmail(normalized) {
		return nil
	}
	return &normalized
}

func oidcExtractGroups(claims map[string]any, claimName string) []string {
	raw, present := claims[claimName]
	if !present {
		return nil
	}
	out := []string{}
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
	case string:
		for _, part := range strings.FieldsFunc(v, func(r rune) bool { return unicode.IsSpace(r) || r == ',' }) {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				out = append(out, trimmed)
			}
		}
	}
	return out
}

func oidcSanitizeDisplayText(value string) string {
	var b strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			b.WriteByte(' ')
		} else {
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func oidcPickDisplayName(claims map[string]any, email *string, subject string) string {
	for _, key := range []string{"name", "preferred_username"} {
		if candidate, ok := claims[key].(string); ok {
			cleaned := oidcSanitizeDisplayText(candidate)
			if cleaned != "" {
				return truncateRunes(cleaned, 80)
			}
		}
	}
	if email != nil && *email != "" {
		return truncateRunes(*email, 80)
	}
	if cleaned := truncateRunes(oidcSanitizeDisplayText(subject), 80); cleaned != "" {
		return cleaned
	}
	return "OIDC User"
}

func oidcInitialRole(opts oidcOptions, claims map[string]any, email *string) model.Role {
	if email != nil {
		for _, adminEmail := range opts.AdminEmails {
			if adminEmail == *email {
				return model.RoleAdmin
			}
		}
	}
	if len(opts.AdminGroups) > 0 {
		claimName := strings.TrimSpace(opts.GroupClaim)
		if claimName == "" {
			claimName = "groups"
		}
		groups := oidcExtractGroups(claims, claimName)
		for _, adminGroup := range opts.AdminGroups {
			for _, group := range groups {
				if group == adminGroup {
					return model.RoleAdmin
				}
			}
		}
	}
	if model.IsRole(string(opts.DefaultRole)) {
		return opts.DefaultRole
	}
	return model.RoleViewer
}

func oidcEmailAllowed(opts oidcOptions, email *string) bool {
	if len(opts.AllowedEmailDomains) == 0 {
		return true
	}
	if email == nil || !isValidOIDCEmail(*email) {
		return false
	}
	domain := oidcEmailDomain(*email)
	for _, allowed := range opts.AllowedEmailDomains {
		if allowed == domain {
			return true
		}
	}
	return false
}

func oidcDeriveUsername(q store.TxCapable, issuer, subject string) (string, error) {
	sum := sha256.Sum256([]byte(issuer + "\n" + subject))
	digest := hex.EncodeToString(sum[:])
	base := "oidc_" + digest[:16]
	candidate := base
	for suffix := 2; ; suffix++ {
		var present int
		err := q.QueryRow("SELECT 1 AS present FROM users WHERE username = ?", candidate).Scan(&present)
		if errors.Is(err, sql.ErrNoRows) {
			return candidate, nil
		}
		if err != nil {
			return "", err
		}
		if suffix > 1000 {
			return "", oidcFail("provider_unavailable", "unable to allocate a local username")
		}
		candidate = base + "_" + strconv.Itoa(suffix)
	}
}

func (o *oidcRuntime) resolveIdentity(claims map[string]any) (*model.SessionUser, error) {
	now := nowMillis()
	issuer := o.opts.Issuer
	subject, _ := claims["sub"].(string)
	validEmail := oidcNormalizedEmail(claims)
	db := o.server.Store.DB()

	var existingID int64
	var existingEnabled int
	err := db.QueryRow(
		`SELECT u.id, u.enabled FROM oidc_identities i JOIN users u ON u.id = i.user_id WHERE i.issuer = ? AND i.subject = ?`,
		issuer, subject,
	).Scan(&existingID, &existingEnabled)
	if err == nil {
		if existingEnabled != 1 {
			return nil, oidcFail("account_disabled", "linked local account is disabled")
		}
		// The linked subject is the authentication anchor; domain restrictions still apply every login.
		if !oidcEmailAllowed(o.opts, validEmail) {
			return nil, oidcFail("email_not_allowed", "email domain is not allowed")
		}
		var emailVal any
		if validEmail != nil {
			emailVal = *validEmail
		}
		if _, err := db.Exec("UPDATE oidc_identities SET last_login_at = ?, email = ? WHERE issuer = ? AND subject = ?", now, emailVal, issuer, subject); err != nil {
			return nil, oidcFail("provider_unavailable", "failed to update linked identity")
		}
		user, err := auth.BuildSessionUser(db, o.server.Config.MfaPolicy, existingID)
		if err != nil || user == nil || !user.Enabled {
			return nil, oidcFail("account_disabled", "linked local account is unavailable")
		}
		return user, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, oidcFail("provider_unavailable", "failed to look up linked identity")
	}
	if !o.opts.AutoProvision {
		return nil, oidcFail("provision_denied", "automatic provisioning is disabled")
	}
	if o.opts.RequireEmailVerified {
		verified, _ := claims["email_verified"].(bool)
		if validEmail == nil || !verified {
			return nil, oidcFail("email_not_allowed", "a verified email address is required for provisioning")
		}
	}
	if !oidcEmailAllowed(o.opts, validEmail) {
		return nil, oidcFail("email_not_allowed", "email domain is not allowed")
	}
	role := oidcInitialRole(o.opts, claims, validEmail)
	displayName := oidcPickDisplayName(claims, validEmail, subject)
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return nil, oidcFail("provider_unavailable", "failed to provision local account")
	}
	// Not a valid scrypt hash: OIDC accounts cannot use password login.
	passwordHash := "oidc$" + hex.EncodeToString(secretBytes)
	var userID int64
	err = store.Tx(db, func(tx *sql.Tx) error {
		username, err := oidcDeriveUsername(tx, issuer, subject)
		if err != nil {
			return err
		}
		res, err := tx.Exec(
			`INSERT INTO users(username, password_hash, display_name, role, created_at, updated_at, enabled) VALUES(?, ?, ?, ?, ?, ?, 1)`,
			username, passwordHash, displayName, string(role), now, now,
		)
		if err != nil {
			return err
		}
		newID, err := res.LastInsertId()
		if err != nil {
			return err
		}
		userID = newID
		if role != model.RoleAdmin {
			for _, permission := range model.DefaultPermissionsForRole(role) {
				if _, err := tx.Exec("INSERT OR IGNORE INTO user_permissions(user_id, permission, granted_by, granted_at) VALUES(?, ?, NULL, ?)", newID, string(permission), now); err != nil {
					return err
				}
			}
		}
		var emailVal any
		if validEmail != nil {
			emailVal = *validEmail
		}
		_, err = tx.Exec("INSERT INTO oidc_identities(subject, issuer, user_id, email, created_at, last_login_at) VALUES(?, ?, ?, ?, ?, ?)", subject, issuer, newID, emailVal, now, now)
		return err
	})
	if err != nil {
		var flowErr *oidcFlowError
		if errors.As(err, &flowErr) {
			return nil, err
		}
		return nil, oidcFail("provider_unavailable", "failed to provision local account")
	}
	user, err := auth.BuildSessionUser(db, o.server.Config.MfaPolicy, userID)
	if err != nil || user == nil {
		return nil, oidcFail("provider_unavailable", "provisioned user could not be loaded")
	}
	return user, nil
}

func oidcRuneLen(s string) int { return utf8.RuneCountInString(s) }
