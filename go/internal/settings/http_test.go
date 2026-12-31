package settings

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

type testApp struct {
	t       *testing.T
	server  *httpapi.Server
	http    *httptest.Server
	dataDir string
}

func newTestApp(t *testing.T, extra map[string]string) *testApp {
	t.Helper()
	dataDir := t.TempDir()
	env := map[string]string{
		"VYOS_MODE":        "demo",
		"DATA_DIR":         dataDir,
		"VANTAGE_DATA_KEY": testKeyHex,
		"DEMO_SEED_FLOWS":  "false",
	}
	for key, value := range extra {
		env[key] = value
	}
	cfg, err := config.LoadMap(env)
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	if err := Register(srv); err != nil {
		_ = srv.Close()
		t.Fatalf("settings.Register: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close()
	})
	return &testApp{t: t, server: srv, http: ts, dataDir: dataDir}
}

func (a *testApp) client() *http.Client {
	a.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		a.t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: 20 * time.Second}
}

type reqOptions struct {
	noCSRF      bool
	origin      string
	contentType string
}

func (a *testApp) do(c *http.Client, method, path string, payload any, opts reqOptions) (int, []byte, http.Header) {
	a.t.Helper()
	var body []byte
	switch v := payload.(type) {
	case nil:
	case string:
		body = []byte(v)
	case []byte:
		body = v
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			a.t.Fatalf("marshal: %v", err)
		}
		body = raw
	}
	req, err := http.NewRequest(method, a.http.URL+path, bytes.NewReader(body))
	if err != nil {
		a.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	if !opts.noCSRF {
		req.Header.Set("X-Vantage-Client", "web")
	}
	contentType := "application/json"
	if opts.contentType != "" {
		contentType = opts.contentType
	}
	req.Header.Set("Content-Type", contentType)
	if opts.origin != "" {
		req.Header.Set("Origin", opts.origin)
	}
	resp, err := c.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, raw, resp.Header.Clone()
}

func (a *testApp) login(username, password string) *http.Client {
	a.t.Helper()
	client := a.client()
	status, body, _ := a.do(client, http.MethodPost, "/api/auth/login", map[string]string{"username": username, "password": password}, reqOptions{})
	if status != http.StatusOK {
		a.t.Fatalf("login %s failed: %d %s", username, status, body)
	}
	return client
}

func decodeObject(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("invalid JSON: %v; body=%s", err, body)
	}
	return out
}

func expectStatus(t *testing.T, status int, body []byte, want int) {
	t.Helper()
	if status != want {
		t.Fatalf("status = %d, want %d; body=%s", status, want, body)
	}
}

func expectError(t *testing.T, status int, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	expectStatus(t, status, body, wantStatus)
	obj := decodeObject(t, body)
	envelope, _ := obj["error"].(map[string]any)
	if code, _ := envelope["code"].(string); code != wantCode {
		t.Fatalf("error code = %q, want %q; body=%s", code, wantCode, body)
	}
}

func validPayload() map[string]any {
	return map[string]any{
		"registry": map[string]any{"mode": "mirror", "custom": ""},
		"proxy": map[string]any{
			"httpProxy":        "http://proxy.example.com:8080",
			"httpsProxy":       "socks5://proxy.example.com:1080",
			"noProxy":          "localhost, 127.0.0.1, .local",
			"username":         "alice",
			"password":         "s3cret@pass",
			"clearCredentials": false,
		},
	}
}

func TestSystemSettingsHTTPAuthRBACCSRFAndPersistence(t *testing.T) {
	app := newTestApp(t, nil)
	anonymous := app.client()
	status, body, _ := app.do(anonymous, http.MethodGet, "/api/settings/system", nil, reqOptions{})
	expectError(t, status, body, http.StatusUnauthorized, "UNAUTHENTICATED")

	viewer := app.login("viewer", "view-demo")
	status, body, _ = app.do(viewer, http.MethodGet, "/api/settings/system", nil, reqOptions{})
	expectStatus(t, status, body, http.StatusOK)
	initial := decodeObject(t, body)
	registry, _ := initial["registry"].(map[string]any)
	if registry["mode"] != "official" || registry["presetMirror"] != PresetMirrorLocation {
		t.Fatalf("viewer GET registry = %v", registry)
	}
	proxy, _ := initial["proxy"].(map[string]any)
	if proxy["passwordConfigured"] != false || proxy["httpProxy"] != "" {
		t.Fatalf("viewer GET proxy = %v", proxy)
	}
	if initial["restartRequired"] != false || initial["credentialsAvailable"] != true || initial["updatedAt"] != nil {
		t.Fatalf("viewer GET metadata = %v", initial)
	}
	regsPath := filepath.Join(app.dataDir, ".config", "containers", "registries.conf")
	envPath := filepath.Join(app.dataDir, "podman-proxy.env")
	if _, err := os.Stat(regsPath); !os.IsNotExist(err) {
		t.Fatalf("GET must not create registries.conf: %v", err)
	}

	status, body, _ = app.do(viewer, http.MethodPut, "/api/settings/system", validPayload(), reqOptions{})
	expectError(t, status, body, http.StatusForbidden, "FORBIDDEN")
	operator := app.login("operator", "ops-demo")
	status, body, _ = app.do(operator, http.MethodPut, "/api/settings/system", validPayload(), reqOptions{})
	expectError(t, status, body, http.StatusForbidden, "FORBIDDEN")

	admin := app.login("admin", "admin")
	status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", validPayload(), reqOptions{noCSRF: true})
	expectError(t, status, body, http.StatusForbidden, "CSRF_FAILED")
	status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", validPayload(), reqOptions{origin: "http://evil.example"})
	expectError(t, status, body, http.StatusForbidden, "CSRF_FAILED")
	status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", validPayload(), reqOptions{contentType: "text/plain"})
	expectError(t, status, body, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE")

	status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", validPayload(), reqOptions{})
	expectStatus(t, status, body, http.StatusOK)
	saved := decodeObject(t, body)
	for _, forbidden := range []string{"s3cret@pass", "s3cret%40pass", "enc:v1:", "passwordEnc"} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("PUT response leaked %q: %s", forbidden, body)
		}
	}
	if saved["restartRequired"] != true || saved["updatedAt"] == nil || saved["credentialsAvailable"] != true {
		t.Fatalf("saved metadata = %v", saved)
	}
	savedProxy, _ := saved["proxy"].(map[string]any)
	if savedProxy["httpProxy"] != "http://proxy.example.com:8080" || savedProxy["httpsProxy"] != "socks5://proxy.example.com:1080" ||
		savedProxy["noProxy"] != "localhost,127.0.0.1,.local" || savedProxy["username"] != "alice" || savedProxy["passwordConfigured"] != true {
		t.Fatalf("saved proxy = %v", savedProxy)
	}
	savedRegistry, _ := saved["registry"].(map[string]any)
	if savedRegistry["mode"] != "mirror" || savedRegistry["custom"] != "" {
		t.Fatalf("saved registry = %v", savedRegistry)
	}

	regsData, err := os.ReadFile(regsPath)
	if err != nil {
		t.Fatalf("read registries.conf: %v", err)
	}
	wantRegs, _ := RenderRegistries(RegistryConfig{Mode: RegistryMirror})
	if string(regsData) != string(wantRegs) {
		t.Fatalf("registries.conf mismatch:\n%s", regsData)
	}
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read proxy env: %v", err)
	}
	for _, wantLine := range []string{
		"HTTP_PROXY=http://alice:s3cret%40pass@proxy.example.com:8080\n",
		"HTTPS_PROXY=socks5://alice:s3cret%40pass@proxy.example.com:1080\n",
		"NO_PROXY=localhost,127.0.0.1,.local\n",
	} {
		if !strings.Contains(string(envData), wantLine) {
			t.Fatalf("proxy env missing %q:\n%s", wantLine, envData)
		}
	}
	if strings.Contains(string(envData), "s3cret@pass") {
		t.Fatalf("raw password leaked into proxy env")
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{regsPath, envPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat %s: %v", path, err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s mode = %o, want 600", filepath.Base(path), perm)
			}
		}
	}

	// Non-admin reads stay redacted and reflect the saved values.
	status, body, _ = app.do(viewer, http.MethodGet, "/api/settings/system", nil, reqOptions{})
	expectStatus(t, status, body, http.StatusOK)
	viewerView := decodeObject(t, body)
	viewerProxy, _ := viewerView["proxy"].(map[string]any)
	if viewerProxy["passwordConfigured"] != true || viewerProxy["username"] != "alice" || viewerProxy["httpProxy"] != "http://proxy.example.com:8080" {
		t.Fatalf("viewer GET after save = %v", viewerView)
	}
	if strings.Contains(string(body), "s3cret") || strings.Contains(string(body), "enc:v1:") || strings.Contains(string(body), filepath.Base(app.dataDir)) {
		t.Fatalf("viewer GET leaked secret or server path: %s", body)
	}

	// Invalid payloads are rejected without touching the generated files.
	invalidCases := []struct {
		name    string
		payload any
	}{
		{"unknown field", map[string]any{"registry": map[string]any{"mode": "mirror"}, "proxy": map[string]any{}, "extra": true}},
		{"bad custom registry", map[string]any{"registry": map[string]any{"mode": "custom", "custom": "https://mirror.example.com"}, "proxy": map[string]any{}}},
		{"injected custom registry", map[string]any{"registry": map[string]any{"mode": "custom", "custom": "mirror.example.com\"\nlocation = \"evil\""}, "proxy": map[string]any{}}},
		{"embedded proxy credentials", map[string]any{"registry": map[string]any{"mode": "official"}, "proxy": map[string]any{"httpProxy": "http://alice:s3cret@proxy.example.com:8080"}}},
		{"bad proxy scheme", map[string]any{"registry": map[string]any{"mode": "official"}, "proxy": map[string]any{"httpProxy": "ftp://proxy.example.com:21"}}},
		{"proxy newline injection", map[string]any{"registry": map[string]any{"mode": "official"}, "proxy": map[string]any{"httpProxy": "http://proxy.example.com:8080\nLD_PRELOAD=/tmp/x"}}},
		{"username without password", map[string]any{"registry": map[string]any{"mode": "official"}, "proxy": map[string]any{"httpProxy": "http://proxy.example.com:8080", "username": "bob"}}},
		{"malformed JSON", "{"},
	}
	beforeRegs, _ := os.ReadFile(regsPath)
	beforeEnv, _ := os.ReadFile(envPath)
	for _, tc := range invalidCases {
		status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", tc.payload, reqOptions{})
		if status != http.StatusBadRequest {
			t.Fatalf("%s: status = %d, want 400; body=%s", tc.name, status, body)
		}
		if strings.Contains(string(body), "s3cret") {
			t.Fatalf("%s: error response echoed password: %s", tc.name, body)
		}
		afterRegs, _ := os.ReadFile(regsPath)
		afterEnv, _ := os.ReadFile(envPath)
		if !bytes.Equal(beforeRegs, afterRegs) || !bytes.Equal(beforeEnv, afterEnv) {
			t.Fatalf("%s: invalid update modified generated files", tc.name)
		}
	}

	// Acknowledging the restart reminder is admin-only and does not rewrite files.
	status, body, _ = app.do(viewer, http.MethodPost, "/api/settings/system/proxy/ack", nil, reqOptions{})
	expectError(t, status, body, http.StatusForbidden, "FORBIDDEN")
	status, body, _ = app.do(operator, http.MethodPost, "/api/settings/system/proxy/ack", nil, reqOptions{})
	expectError(t, status, body, http.StatusForbidden, "FORBIDDEN")
	status, body, _ = app.do(admin, http.MethodPost, "/api/settings/system/proxy/ack", nil, reqOptions{noCSRF: true})
	expectError(t, status, body, http.StatusForbidden, "CSRF_FAILED")
	status, body, _ = app.do(admin, http.MethodPost, "/api/settings/system/proxy/ack", nil, reqOptions{})
	expectStatus(t, status, body, http.StatusOK)
	acked := decodeObject(t, body)
	if acked["restartRequired"] != false {
		t.Fatalf("ack did not clear restartRequired: %v", acked)
	}
	ackedProxy, _ := acked["proxy"].(map[string]any)
	if ackedProxy["passwordConfigured"] != true || ackedProxy["httpProxy"] != "http://proxy.example.com:8080" {
		t.Fatalf("ack changed proxy settings: %v", ackedProxy)
	}
	afterRegs, _ := os.ReadFile(regsPath)
	afterEnv, _ := os.ReadFile(envPath)
	if !bytes.Equal(beforeRegs, afterRegs) || !bytes.Equal(beforeEnv, afterEnv) {
		t.Fatalf("ack must not modify generated files")
	}

	// Audit trails record success/failure without secrets or proxy URLs.
	rows, err := app.server.Store.DB().Query("SELECT action, COALESCE(detail, ''), result FROM audit_log WHERE action LIKE 'settings.system.%'")
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer rows.Close()
	updateSuccess, ackSuccess := 0, 0
	for rows.Next() {
		var action, detail, result string
		if err := rows.Scan(&action, &detail, &result); err != nil {
			t.Fatalf("scan audit: %v", err)
		}
		for _, forbidden := range []string{"s3cret", "alice", "http://", "socks5://", "enc:v1:"} {
			if strings.Contains(detail, forbidden) {
				t.Fatalf("audit detail leaked %q: %s", forbidden, detail)
			}
		}
		if result == "success" && action == "settings.system.update" {
			updateSuccess++
		}
		if result == "success" && action == "settings.system.restart_ack" {
			ackSuccess++
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("audit rows: %v", err)
	}
	if updateSuccess != 1 || ackSuccess != 1 {
		t.Fatalf("audit success counts update=%d ack=%d, want 1 and 1", updateSuccess, ackSuccess)
	}
}

func TestSystemSettingsHTTPWithoutDataKey(t *testing.T) {
	app := newTestApp(t, map[string]string{"VANTAGE_DATA_KEY": ""})
	admin := app.login("admin", "admin")

	status, body, _ := app.do(admin, http.MethodGet, "/api/settings/system", nil, reqOptions{})
	expectStatus(t, status, body, http.StatusOK)
	initial := decodeObject(t, body)
	if initial["credentialsAvailable"] != false {
		t.Fatalf("credentialsAvailable should be false without VANTAGE_DATA_KEY: %v", initial)
	}

	// URL-only proxy still works and contains no userinfo.
	payload := map[string]any{
		"registry": map[string]any{"mode": "custom", "custom": "mirror.example.com"},
		"proxy": map[string]any{
			"httpProxy":        "http://proxy.example.com:8080",
			"httpsProxy":       "",
			"noProxy":          "localhost",
			"username":         "",
			"password":         "",
			"clearCredentials": false,
		},
	}
	status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", payload, reqOptions{})
	expectStatus(t, status, body, http.StatusOK)
	saved := decodeObject(t, body)
	proxy, _ := saved["proxy"].(map[string]any)
	if proxy["httpProxy"] != "http://proxy.example.com:8080" || proxy["passwordConfigured"] != false || saved["credentialsAvailable"] != false {
		t.Fatalf("URL-only proxy without key = %v", saved)
	}
	envPath := filepath.Join(app.dataDir, "podman-proxy.env")
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read proxy env: %v", err)
	}
	if !strings.Contains(string(envData), "HTTP_PROXY=http://proxy.example.com:8080\n") || strings.Contains(string(envData), "@") {
		t.Fatalf("unexpected env without key:\n%s", envData)
	}
	regsPath := filepath.Join(app.dataDir, ".config", "containers", "registries.conf")
	regsData, _ := os.ReadFile(regsPath)
	wantRegs, _ := RenderRegistries(RegistryConfig{Mode: RegistryCustom, Custom: "mirror.example.com"})
	if string(regsData) != string(wantRegs) {
		t.Fatalf("custom registries.conf mismatch:\n%s", regsData)
	}

	// Credentials are rejected while the key is absent and the files stay unchanged.
	payload["proxy"] = map[string]any{
		"httpProxy":        "http://proxy.example.com:8080",
		"httpsProxy":       "",
		"noProxy":          "localhost",
		"username":         "alice",
		"password":         "s3cret@pass",
		"clearCredentials": false,
	}
	beforeEnv, _ := os.ReadFile(envPath)
	status, body, _ = app.do(admin, http.MethodPut, "/api/settings/system", payload, reqOptions{})
	expectError(t, status, body, http.StatusBadRequest, "VALIDATION_ERROR")
	if !strings.Contains(string(body), "VANTAGE_DATA_KEY") {
		t.Fatalf("missing-key error should mention VANTAGE_DATA_KEY: %s", body)
	}
	if strings.Contains(string(body), "s3cret") {
		t.Fatalf("missing-key error leaked password: %s", body)
	}
	afterEnv, _ := os.ReadFile(envPath)
	if !bytes.Equal(beforeEnv, afterEnv) {
		t.Fatalf("rejected credential update modified proxy env")
	}
}
