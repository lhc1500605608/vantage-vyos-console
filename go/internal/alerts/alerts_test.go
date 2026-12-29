package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/hostfacts"
	"vantage/internal/store"
)

type recordedRequest struct {
	Method string
	Path   string
	Header http.Header
	Body   []byte
}

type webhookRecorder struct {
	mu       sync.Mutex
	requests []recordedRequest
	respond  func(w http.ResponseWriter, r *http.Request)
}

func (w *webhookRecorder) handler() http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		body := make([]byte, 0)
		if r.Body != nil {
			buf := make([]byte, 64<<10)
			for {
				n, err := r.Body.Read(buf)
				if n > 0 {
					body = append(body, buf[:n]...)
				}
				if err != nil {
					break
				}
			}
		}
		w.mu.Lock()
		w.requests = append(w.requests, recordedRequest{Method: r.Method, Path: r.URL.RequestURI(), Header: r.Header.Clone(), Body: body})
		respond := w.respond
		w.mu.Unlock()
		if respond != nil {
			respond(rw, r)
			return
		}
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte(`{"ok":true}`))
	}
}

func (w *webhookRecorder) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.requests)
}

func (w *webhookRecorder) snapshot() []recordedRequest {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]recordedRequest, len(w.requests))
	copy(out, w.requests)
	return out
}

func newAlertsDB(t *testing.T) *sql.DB {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "alerts.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st.DB()
}

func testConfig(webhookURL string) config.AlertsConfig {
	cfg := config.DefaultAlertsConfig()
	cfg.WebhookURL = webhookURL
	cfg.CooldownSeconds = 900
	cfg.TimeoutMs = 3000
	cfg.IntervalSeconds = 60
	cfg.RetryBaseSeconds = 5
	cfg.RetryMaxSeconds = 20
	cfg.MaxAttempts = 5
	return cfg
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock() *testClock {
	return &testClock{now: time.Unix(1_800_000_000, 0).UTC()}
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func healthyHost() hostfacts.Health {
	return hostfacts.Health{}
}

func memoryHealth(used, total uint64) hostfacts.Health {
	return hostfacts.Health{Memory: &hostfacts.MemoryInfo{UsedBytes: &used, TotalBytes: &total}}
}

func u64(v uint64) *uint64   { return &v }
func f64(v float64) *float64 { return &v }

func newTestService(t *testing.T, cfg config.AlertsConfig, db *sql.DB, clock *testClock, health func(context.Context) hostfacts.Health) *Service {
	t.Helper()
	if health == nil {
		health = func(context.Context) hostfacts.Health { return healthyHost() }
	}
	opts := Options{Now: clock.Now, Health: health, Hostname: "edge-test", Instance: "edge-test"}
	if cfg.GuardSocket != "" {
		// Hermetic default: tests that do not exercise guardd get an
		// immediately unreachable sampler instead of touching a real socket.
		opts.GuardStatus = func(context.Context) (*GuardStatus, error) { return nil, ErrGuardUnreachable }
	}
	svc, err := NewService(cfg, db, opts)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func newGuardTestService(t *testing.T, cfg config.AlertsConfig, db *sql.DB, clock *testClock, guard func(context.Context) (*GuardStatus, error)) *Service {
	t.Helper()
	svc, err := NewService(cfg, db, Options{
		Now: clock.Now, Hostname: "edge-test", Instance: "edge-test",
		Health:      func(context.Context) hostfacts.Health { return healthyHost() },
		GuardStatus: guard,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc
}

func TestSendTestSignsPayloadAndRedactsStatus(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	cfg := testConfig(server.URL + "/hooks/secret-path-token?token=query-secret-value")
	cfg.WebhookSecret = "hmac-secret-value"
	svc := newTestService(t, cfg, newAlertsDB(t), newTestClock(), nil)

	result, err := svc.SendTest(context.Background())
	if err != nil {
		t.Fatalf("SendTest: %v", err)
	}
	if !result.OK || !result.Delivered || result.Status != StatusDelivered || result.Attempts != 1 || result.HTTPStatus == nil || *result.HTTPStatus != 200 {
		t.Fatalf("unexpected test result: %+v", result)
	}
	reqs := recorder.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodPost || req.Path != "/hooks/secret-path-token?token=query-secret-value" {
		t.Fatalf("unexpected request: %s %s", req.Method, req.Path)
	}
	timestamp := req.Header.Get("X-Vantage-Timestamp")
	if timestamp == "" || req.Header.Get("X-Vantage-Event") != result.EventID {
		t.Fatalf("missing event/timestamp headers: %v", req.Header)
	}
	mac := hmac.New(sha256.New, []byte(cfg.WebhookSecret))
	mac.Write([]byte(timestamp))
	mac.Write([]byte("."))
	mac.Write(req.Body)
	wantSignature := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if got := req.Header.Get("X-Vantage-Signature"); got != wantSignature {
		t.Fatalf("signature = %q, want %q", got, wantSignature)
	}
	var payload StoredEvent
	if err := json.Unmarshal(req.Body, &payload); err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	if payload.ID != result.EventID || payload.Event != "test" || payload.Severity != SeverityInfo || payload.Title == "" || payload.Message == "" ||
		payload.Instance != "edge-test" || payload.Hostname != "edge-test" || payload.Timestamp == 0 || payload.Metadata == nil {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if _, ok := payload.Metadata["source"]; !ok {
		t.Errorf("payload metadata missing source: %+v", payload.Metadata)
	}

	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !status.Enabled || !status.Configured || !status.Channel.Signing || !status.Channel.HasQuery || status.Channel.Scheme != "http" {
		t.Fatalf("unexpected channel status: %+v", status.Channel)
	}
	if strings.Contains(status.Channel.URL, "secret-path-token") || strings.Contains(status.Channel.URL, "query-secret-value") || status.Channel.URL != server.URL+"/…" {
		t.Errorf("channel URL must be redacted: %q", status.Channel.URL)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].EventID != result.EventID || status.RecentDeliveries[0].Status != StatusDelivered {
		t.Errorf("recent deliveries mismatch: %+v", status.RecentDeliveries)
	}
	if status.Queue.Pending != 0 || status.Queue.Failed != 0 {
		t.Errorf("queue mismatch: %+v", status.Queue)
	}
	if status.Signals.GuarddStatusReadable || len(status.Signals.Sources) != 3 {
		t.Errorf("signals mismatch: %+v", status.Signals)
	}
	raw, _ := json.Marshal(status)
	for _, secret := range []string{"hmac-secret-value", "secret-path-token", "query-secret-value"} {
		if strings.Contains(string(raw), secret) {
			t.Errorf("status JSON leaked %q: %s", secret, raw)
		}
	}
}

func TestDeliveryRetry429ThenSuccessWithBackoff(t *testing.T) {
	recorder := &webhookRecorder{}
	attempts := 0
	recorder.respond = func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	cfg := testConfig(server.URL)
	svc := newTestService(t, cfg, newAlertsDB(t), clock, nil)

	result, err := svc.SendTest(context.Background())
	if err != nil {
		t.Fatalf("SendTest: %v", err)
	}
	if result.OK || result.Delivered || result.Status != StatusPending || result.Attempts != 1 || result.LastError == nil || *result.LastError != "HTTP 429" {
		t.Fatalf("first attempt mismatch: %+v", result)
	}
	// base=5s dominates Retry-After=2s; the event is not due yet.
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 {
		t.Fatalf("ProcessDue before due = %d, %v", due, err)
	}
	clock.Advance(4 * time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 {
		t.Fatalf("ProcessDue at +4s = %d, %v", due, err)
	}
	clock.Advance(time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("ProcessDue at +5s = %d, %v", due, err)
	}
	if recorder.count() != 2 {
		t.Fatalf("request count = %d, want 2", recorder.count())
	}
	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("deliveries = %+v", status.RecentDeliveries)
	}
	d := status.RecentDeliveries[0]
	if d.Status != StatusDelivered || d.Attempts != 2 || d.LastError != nil || d.DeliveredAt == nil || d.HTTPStatus == nil || *d.HTTPStatus != 200 {
		t.Fatalf("delivered row mismatch: %+v", d)
	}
}

func TestDelivery5xxExponentialBackoffCappedAndPermanentFailure(t *testing.T) {
	recorder := &webhookRecorder{}
	recorder.respond = func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	cfg := testConfig(server.URL)
	cfg.RetryBaseSeconds = 5
	cfg.RetryMaxSeconds = 12
	cfg.MaxAttempts = 4
	svc := newTestService(t, cfg, newAlertsDB(t), clock, nil)

	result, err := svc.SendTest(context.Background())
	if err != nil || result.Status != StatusPending || result.Attempts != 1 || result.LastError == nil || *result.LastError != "HTTP 502" {
		t.Fatalf("attempt1: %+v err=%v", result, err)
	}
	// backoff after attempt 1 = 5s
	clock.Advance(5 * time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("attempt2 due: %d %v", due, err)
	}
	// backoff after attempt 2 = 10s
	clock.Advance(9 * time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 {
		t.Fatalf("attempt3 early: %d %v", due, err)
	}
	clock.Advance(time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("attempt3 due: %d %v", due, err)
	}
	// backoff after attempt 3 would be 20s but is capped at RetryMaxSeconds=12s.
	clock.Advance(11 * time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 {
		t.Fatalf("attempt4 early: %d %v", due, err)
	}
	clock.Advance(time.Second)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("attempt4 due: %d %v", due, err)
	}
	if recorder.count() != 4 {
		t.Fatalf("requests = %d, want 4", recorder.count())
	}
	status, _ := svc.Status(context.Background())
	d := status.RecentDeliveries[0]
	if d.Status != StatusFailed || d.Attempts != 4 || d.LastError == nil || *d.LastError != "HTTP 502" || d.DeliveredAt != nil || d.NextAttemptAt != nil {
		t.Fatalf("expected permanent failed row after max attempts: %+v", d)
	}
	if status.Queue.Pending != 0 || status.Queue.Failed != 1 {
		t.Fatalf("queue mismatch: %+v", status.Queue)
	}
	// Failed rows are terminal.
	clock.Advance(time.Hour)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 || recorder.count() != 4 {
		t.Fatalf("failed row retried: due=%d err=%v count=%d", due, err, recorder.count())
	}
}

func TestDeliveryPermanent4xxDoesNotRetry(t *testing.T) {
	recorder := &webhookRecorder{}
	recorder.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	svc := newTestService(t, testConfig(server.URL), newAlertsDB(t), clock, nil)
	result, err := svc.SendTest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != StatusFailed || result.Attempts != 1 || result.LastError == nil || *result.LastError != "HTTP 401 (permanent)" || result.HTTPStatus == nil || *result.HTTPStatus != 401 {
		t.Fatalf("unexpected permanent failure: %+v", result)
	}
	clock.Advance(time.Hour)
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 || recorder.count() != 1 {
		t.Fatalf("4xx retried: due=%d err=%v count=%d", due, err, recorder.count())
	}
}

func TestDeliveryTimeoutIsRetryable(t *testing.T) {
	recorder := &webhookRecorder{}
	recorder.respond = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	cfg := testConfig(server.URL)
	cfg.TimeoutMs = 500
	clock := newTestClock()
	svc := newTestService(t, cfg, newAlertsDB(t), clock, nil)
	start := time.Now()
	result, err := svc.SendTest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("timeout not bounded: %v", elapsed)
	}
	if result.Status != StatusPending || result.LastError == nil || !strings.Contains(*result.LastError, "timeout") || result.HTTPStatus != nil {
		t.Fatalf("timeout result mismatch: %+v", result)
	}
}

func TestDeliveryRedirectSafety(t *testing.T) {
	// Same-origin redirect is followed (bounded) and succeeds.
	sameOrigin := &webhookRecorder{}
	var finalHits int
	var mu sync.Mutex
	sameOrigin.respond = func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		mu.Lock()
		finalHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}
	server := httptest.NewServer(sameOrigin.handler())
	defer server.Close()
	clock := newTestClock()
	svc := newTestService(t, testConfig(server.URL+"/start"), newAlertsDB(t), clock, nil)
	if result, err := svc.SendTest(context.Background()); err != nil || !result.Delivered {
		t.Fatalf("same-origin redirect should deliver: %+v err=%v", result, err)
	}
	mu.Lock()
	hits := finalHits
	mu.Unlock()
	if hits != 1 {
		t.Errorf("final redirect target hits = %d, want 1", hits)
	}

	// Cross-origin redirect is rejected without contacting the other host.
	otherHits := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		otherHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	cross := &webhookRecorder{}
	cross.respond = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/steal", http.StatusFound)
	}
	crossServer := httptest.NewServer(cross.handler())
	defer crossServer.Close()
	svc2 := newTestService(t, testConfig(crossServer.URL), newAlertsDB(t), clock, nil)
	result, err := svc2.SendTest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != StatusFailed || result.LastError == nil || !strings.Contains(*result.LastError, "redirect rejected") {
		t.Fatalf("cross-origin redirect must fail permanently: %+v", result)
	}
	mu.Lock()
	hits = otherHits
	mu.Unlock()
	if hits != 0 {
		t.Fatalf("cross-origin redirect target was contacted %d times", hits)
	}
}

func TestDisabledChannel(t *testing.T) {
	cfg := testConfig("")
	svc := newTestService(t, cfg, newAlertsDB(t), newTestClock(), nil)
	if svc.Configured() {
		t.Fatal("empty URL must be disabled")
	}
	if _, err := svc.SendTest(context.Background()); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("SendTest err = %v, want ErrNotConfigured", err)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 {
		t.Fatalf("ProcessDue disabled = %d, %v", due, err)
	}
	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Enabled || status.Configured || status.Channel.URL != "" || status.Channel.Signing || len(status.RecentDeliveries) != 0 || len(status.ActiveConditions) != 0 {
		t.Fatalf("disabled status mismatch: %+v", status)
	}
	// Checks still update condition state without creating deliveries.
	clock := newTestClock()
	svc = newTestService(t, cfg, newAlertsDB(t), clock, func(context.Context) hostfacts.Health { return memoryHealth(95, 100) })
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.ActiveConditions) != 1 || status.ActiveConditions[0].Key != "health.memory" || status.ActiveConditions[0].Notified || len(status.RecentDeliveries) != 0 {
		t.Fatalf("disabled check mismatch: %+v", status)
	}
}

func TestRecentDeliveriesLimitedTo50(t *testing.T) {
	db := newAlertsDB(t)
	svc := newTestService(t, testConfig(""), db, newTestClock(), nil)
	for i := 0; i < 60; i++ {
		_, err := db.Exec(`INSERT INTO alerts_deliveries(event_id, event, severity, title, message, payload_json, status, attempts, created_at, delivered_at)
			VALUES(?, 'test', 'info', 't', 'm', '{}', 'delivered', 1, ?, ?)`, "bulk-"+strconv.Itoa(i), int64(1000+i), int64(2000+i))
		if err != nil {
			t.Fatalf("seed delivery %d: %v", i, err)
		}
	}
	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != recentDeliveryLimit {
		t.Fatalf("recent deliveries = %d, want %d", len(status.RecentDeliveries), recentDeliveryLimit)
	}
	if status.RecentDeliveries[0].EventID != "bulk-59" {
		t.Errorf("recent deliveries not newest first: %s", status.RecentDeliveries[0].EventID)
	}
}

func TestPendingDeliveryRetriesAfterRestart(t *testing.T) {
	recorder := &webhookRecorder{}
	recorder.respond = func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	cfg := testConfig(server.URL)
	svc1 := newTestService(t, cfg, db, clock, nil)
	result, err := svc1.SendTest(context.Background())
	if err != nil || result.Status != StatusPending {
		t.Fatalf("first service: %+v err=%v", result, err)
	}
	// New process/service on the same SQLite database; the webhook recovers.
	recorder.mu.Lock()
	recorder.respond = nil
	recorder.mu.Unlock()
	clock.Advance(5 * time.Second)
	svc2 := newTestService(t, cfg, db, clock, nil)
	if due, err := svc2.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("pending after restart not retried: due=%d err=%v", due, err)
	}
	if recorder.count() != 2 {
		t.Fatalf("requests = %d, want 2", recorder.count())
	}
	status, _ := svc2.Status(context.Background())
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Status != StatusDelivered || status.RecentDeliveries[0].Attempts != 2 {
		t.Fatalf("restart delivery row mismatch: %+v", status.RecentDeliveries)
	}
	if status.Queue.Pending != 0 {
		t.Errorf("pending queue = %d", status.Queue.Pending)
	}
}
