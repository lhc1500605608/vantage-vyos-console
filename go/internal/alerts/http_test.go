package alerts

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

type alertsApp struct {
	server *httpapi.Server
	http   *httptest.Server
	module *Module
}

func startAlertsApp(t *testing.T, env map[string]string) *alertsApp {
	t.Helper()
	values := map[string]string{
		"VYOS_MODE":          "demo",
		"DATA_DIR":           t.TempDir(),
		"HOST":               "127.0.0.1",
		"DEMO_SEED_FLOWS":    "false",
		"ALERT_GUARD_SOCKET": "off",
	}
	for k, v := range env {
		values[k] = v
	}
	cfg, err := config.LoadMap(values)
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	server, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	module, err := NewModule(ctx, server)
	if err != nil {
		cancel()
		_ = server.Close()
		t.Fatalf("NewModule: %v", err)
	}
	ts := httptest.NewServer(server)
	t.Cleanup(func() {
		ts.Close()
		cancel()
		module.Close()
		_ = server.Close()
	})
	return &alertsApp{server: server, http: ts, module: module}
}

func (a *alertsApp) login(t *testing.T, username, password string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	status, raw := a.do(t, client, http.MethodPost, "/api/auth/login", body, true)
	if status != http.StatusOK {
		t.Fatalf("login %s status=%d body=%s", username, status, raw)
	}
	return client
}

func (a *alertsApp) do(t *testing.T, client *http.Client, method, path, body string, csrf bool) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, a.http.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
		if csrf {
			req.Header.Set("X-Vantage-Client", "web")
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

type errorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func TestAlertsHTTPAdminRBACAndDelivery(t *testing.T) {
	recorder := &webhookRecorder{}
	webhook := httptest.NewServer(recorder.handler())
	defer webhook.Close()
	webhookURL := webhook.URL + "/hooks/secret-path-token?token=query-secret-value"
	app := startAlertsApp(t, map[string]string{
		"ALERT_WEBHOOK_URL":      webhookURL,
		"ALERT_WEBHOOK_SECRET":   "top-secret-signing-key",
		"ALERT_MEMORY_PERCENT":   "87",
		"ALERT_DISK_PERCENT":     "88",
		"ALERT_TEMP_C":           "77",
		"ALERT_MIN_SEVERITY":     "warning",
		"ALERT_COOLDOWN_SECONDS": "120",
		"ALERT_TIMEOUT_MS":       "2000",
		"ALERT_INSTANCE":         "edge-prod-test",
	})

	anonymous := &http.Client{Timeout: 10 * time.Second}
	if status, _ := app.do(t, anonymous, http.MethodGet, "/api/alerts/status", "", false); status != http.StatusUnauthorized && status != http.StatusForbidden {
		t.Fatalf("anonymous status = %d, want 401/403", status)
	}

	viewer := app.login(t, "viewer", "view-demo")
	operator := app.login(t, "operator", "ops-demo")
	admin := app.login(t, "admin", "admin")

	for name, client := range map[string]*http.Client{"viewer": viewer, "operator": operator} {
		if status, raw := app.do(t, client, http.MethodGet, "/api/alerts/status", "", false); status != http.StatusForbidden {
			t.Errorf("%s GET status = %d body=%s, want 403", name, status, raw)
		}
		if status, _ := app.do(t, client, http.MethodPost, "/api/alerts/test", `{}`, true); status != http.StatusForbidden {
			t.Errorf("%s POST test = %d, want 403", name, status)
		}
		if status, _ := app.do(t, client, http.MethodPost, "/api/alerts/check", `{}`, true); status != http.StatusForbidden {
			t.Errorf("%s POST check = %d, want 403", name, status)
		}
	}
	if recorder.count() != 0 {
		t.Fatalf("unauthorized requests reached webhook: %d", recorder.count())
	}

	// CSRF header is required by httpapi for writes.
	if status, raw := app.do(t, admin, http.MethodPost, "/api/alerts/test", `{}`, false); status != http.StatusForbidden || !strings.Contains(string(raw), "CSRF_FAILED") {
		t.Fatalf("missing CSRF header status=%d body=%s", status, raw)
	}
	if recorder.count() != 0 {
		t.Fatalf("CSRF-rejected request reached webhook")
	}

	status, raw := app.do(t, admin, http.MethodGet, "/api/alerts/status", "", false)
	if status != http.StatusOK {
		t.Fatalf("admin GET status = %d body=%s", status, raw)
	}
	var view StatusView
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatalf("decode status: %v (%s)", err, raw)
	}
	if !view.Enabled || !view.Configured || view.MinSeverity != "warning" || view.Thresholds.MemoryPercent != 87 || view.Thresholds.DiskPercent != 88 || view.Thresholds.TemperatureC != 77 ||
		view.CooldownSeconds != 120 || view.TimeoutMs != 2000 || view.Instance != "edge-prod-test" || view.Retry.MaxAttempts != 8 {
		t.Fatalf("status fields mismatch: %+v", view)
	}
	if !view.Channel.Signing || !view.Channel.HasQuery || view.Channel.Scheme != "http" || view.Channel.Host == "" || view.Channel.URL != webhook.URL+"/…" {
		t.Fatalf("channel summary mismatch: %+v", view.Channel)
	}
	for _, secret := range []string{"top-secret-signing-key", "secret-path-token", "query-secret-value"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("status response leaked %q: %s", secret, raw)
		}
	}
	if view.Signals.GuarddStatusReadable || view.Signals.GuarddSupported == nil || *view.Signals.GuarddSupported ||
		view.Signals.GuarddLastError == nil || *view.Signals.GuarddLastError != "disabled" || view.Signals.GuarddSource != "database_fallback" ||
		view.Signals.ObservedState != nil || len(view.Signals.Sources) != 3 || view.Signals.Note == "" {
		t.Errorf("signals info mismatch: %+v", view.Signals)
	}
	if strings.Contains(string(raw), "/run/vantage") || strings.Contains(string(raw), "guardd-api.sock") {
		t.Errorf("status leaked internal guardd socket path: %s", raw)
	}

	// POST /api/alerts/test performs the real delivery and returns its result.
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("POST test = %d body=%s", status, raw)
	}
	var result TestResult
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("decode test result: %v (%s)", err, raw)
	}
	if !result.OK || !result.Delivered || result.Status != StatusDelivered || result.Attempts != 1 || result.Event != "test" {
		t.Fatalf("test result mismatch: %+v", result)
	}
	if recorder.count() != 1 {
		t.Fatalf("webhook requests = %d, want 1", recorder.count())
	}
	// POST /api/alerts/check samples immediately and returns the status view.
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/check", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("POST check = %d body=%s", status, raw)
	}
	var afterCheck StatusView
	if err := json.Unmarshal(raw, &afterCheck); err != nil {
		t.Fatalf("decode check status: %v (%s)", err, raw)
	}
	if afterCheck.LastCheckAt == nil || len(afterCheck.RecentDeliveries) != 1 || afterCheck.RecentDeliveries[0].Event != "test" || afterCheck.RecentDeliveries[0].Status != StatusDelivered {
		t.Fatalf("check response mismatch: %+v", afterCheck)
	}
	if strings.Contains(string(raw), "top-secret-signing-key") || strings.Contains(string(raw), "query-secret-value") || strings.Contains(string(raw), "secret-path-token") {
		t.Errorf("check response leaked credentials")
	}
}

func TestAlertsHTTPDisabledReturnsClear503(t *testing.T) {
	app := startAlertsApp(t, map[string]string{})
	admin := app.login(t, "admin", "admin")
	status, raw := app.do(t, admin, http.MethodGet, "/api/alerts/status", "", false)
	if status != http.StatusOK {
		t.Fatalf("disabled GET status = %d body=%s", status, raw)
	}
	var view StatusView
	if err := json.Unmarshal(raw, &view); err != nil {
		t.Fatal(err)
	}
	if view.Enabled || view.Configured || view.Channel.URL != "" || view.WorkerRunning {
		t.Fatalf("disabled status mismatch: %+v", view)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/test", `{}`, true)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("disabled POST test = %d body=%s, want 503", status, raw)
	}
	var envelope errorEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode error: %v (%s)", err, raw)
	}
	if envelope.Error.Code != "ALERTS_NOT_CONFIGURED" || !strings.Contains(envelope.Error.Message, "ALERT_WEBHOOK_URL") {
		t.Fatalf("unexpected 503 error: %+v", envelope.Error)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/check", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("disabled POST check = %d body=%s", status, raw)
	}
	var after StatusView
	if err := json.Unmarshal(raw, &after); err != nil {
		t.Fatal(err)
	}
	if after.Enabled || after.LastCheckAt == nil {
		t.Fatalf("disabled check response mismatch: %+v", after)
	}
}

func TestModuleLifecycleStopsWorkerWithoutLeaks(t *testing.T) {
	recorder := &webhookRecorder{}
	webhook := httptest.NewServer(recorder.handler())
	defer webhook.Close()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":              "demo",
		"DATA_DIR":               t.TempDir(),
		"HOST":                   "127.0.0.1",
		"DEMO_SEED_FLOWS":        "false",
		"ALERT_WEBHOOK_URL":      webhook.URL,
		"ALERT_INTERVAL_SECONDS": "5",
		"ALERT_GUARD_SOCKET":     "off",
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	module, err := NewModule(ctx, server)
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	waitFor(t, 2*time.Second, func() bool { return module.Service().workerRunning.Load() })
	cancel()
	waitFor(t, 3*time.Second, func() bool {
		select {
		case <-module.done:
			return true
		default:
			return false
		}
	})
	module.Close() // must be idempotent and return immediately
	module.Close()
	if module.Service().workerRunning.Load() {
		t.Fatal("worker still marked running after cancel/close")
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if runtime.NumGoroutine() <= before+1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Errorf("goroutines after module close = %d, before = %d (possible leak)", after, before)
	}

	// Disabled module: the worker exits immediately and Close is safe.
	disabledCfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE": "demo", "DATA_DIR": t.TempDir(), "HOST": "127.0.0.1", "DEMO_SEED_FLOWS": "false", "ALERT_GUARD_SOCKET": "off",
	})
	if err != nil {
		t.Fatal(err)
	}
	disabledServer, err := httpapi.Open(&disabledCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = disabledServer.Close() }()
	disabledModule, err := NewModule(context.Background(), disabledServer)
	if err != nil {
		t.Fatalf("disabled NewModule: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if disabledModule.Service().workerRunning.Load() {
		t.Error("disabled channel must not keep a worker running")
	}
	disabledModule.Close()
	disabledModule.Close()
}

func TestWorkerDeliversPendingRowOnStart(t *testing.T) {
	recorder := &webhookRecorder{}
	recorder.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusInternalServerError) }
	webhook := httptest.NewServer(recorder.handler())
	defer webhook.Close()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":                "demo",
		"DATA_DIR":                 t.TempDir(),
		"HOST":                     "127.0.0.1",
		"DEMO_SEED_FLOWS":          "false",
		"ALERT_WEBHOOK_URL":        webhook.URL,
		"ALERT_RETRY_BASE_SECONDS": "1",
		"ALERT_GUARD_SOCKET":       "off",
	})
	if err != nil {
		t.Fatal(err)
	}
	server, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = server.Close() }()
	// Create a pending delivery with a manual service (no worker) while the
	// webhook fails, then make it due and let a fresh module worker retry it.
	manual := newTestService(t, cfg.Alerts, server.Store.DB(), newTestClock(), nil)
	if result, err := manual.SendTest(context.Background()); err != nil || result.Status != StatusPending {
		t.Fatalf("seed pending delivery: %+v err=%v", result, err)
	}
	if _, err := server.Store.DB().Exec(`UPDATE alerts_delivery_targets SET next_attempt_at = 0 WHERE status = 'pending'`); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Store.DB().Exec(`UPDATE alerts_deliveries SET next_attempt_at = 0 WHERE status = 'pending'`); err != nil {
		t.Fatal(err)
	}
	recorder.mu.Lock()
	recorder.respond = nil
	recorder.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	module, err := NewModule(ctx, server)
	if err != nil {
		t.Fatalf("NewModule: %v", err)
	}
	defer func() { cancel(); module.Close() }()
	waitFor(t, 4*time.Second, func() bool {
		status, err := module.Service().Status(context.Background())
		if err != nil || len(status.RecentDeliveries) == 0 {
			return false
		}
		return status.RecentDeliveries[0].Status == StatusDelivered
	})
	if recorder.count() < 2 {
		t.Fatalf("webhook requests = %d, want >= 2 (initial failure + worker retry)", recorder.count())
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("condition not met within %s", timeout)
}
