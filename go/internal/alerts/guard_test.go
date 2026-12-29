package alerts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/ipc"
)

type fakeGuardStatus struct {
	mu     sync.Mutex
	status *GuardStatus
	err    error
}

func (f *fakeGuardStatus) set(status *GuardStatus, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
	f.err = err
}

func (f *fakeGuardStatus) Status(context.Context) (*GuardStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	if f.status == nil {
		return nil, nil
	}
	copyStatus := *f.status
	return &copyStatus, nil
}

func guardState(state, txID string) *GuardStatus {
	return &GuardStatus{State: state, TxID: txID, Origin: "api", Active: state == "PROBATION" || state == "APPLIED", OperationSummary: "apply change", Deadline: nil}
}

func pipeDialer(handler func(net.Conn)) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			handler(server)
		}()
		return client, nil
	}
}

func TestSocketGuardClientProtocolSafety(t *testing.T) {
	ctx := context.Background()
	deadline := time.Unix(1_900_000_000, 0).UTC()

	t.Run("success", func(t *testing.T) {
		reqCh := make(chan string, 1)
		view := &ipc.GuardStatusView{
			State: "RESCUE_HOLD", TxID: "tx-1", Origin: "api", Active: false, OperationSummary: "summary", Error: "boom", Reason: "reason",
			Retries: 2, Deadline: &deadline, RemainingSeconds: 5, ConfirmMinutes: 2,
		}
		client := &socketGuardStatusClient{socket: "/fake/guardd-api.sock", timeout: time.Second, dial: pipeDialer(func(conn net.Conn) {
			reader := bufio.NewReader(conn)
			line, _ := reader.ReadString('\n')
			reqCh <- line
			encoded, _ := ipc.EncodeLine(ipc.Response{OK: true, TxID: "tx-1", State: "RESCUE_HOLD", GuardStatus: view})
			_, _ = conn.Write(encoded)
		})}
		got, err := client.Status(ctx)
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		if req := strings.TrimSpace(<-reqCh); req != `{"op":"status"}` {
			t.Errorf("request = %q, want only status op", req)
		}
		if got.State != "RESCUE_HOLD" || got.TxID != "tx-1" || got.Origin != "api" || got.Active || got.OperationSummary != "summary" || got.Error != "boom" ||
			got.Reason != "reason" || got.Retries != 2 || got.Deadline == nil || !got.Deadline.Equal(deadline) || got.RemainingSeconds != 5 || got.ConfirmMinutes != 2 {
			t.Fatalf("unexpected status: %+v", got)
		}
	})

	t.Run("old guardd rejects status", func(t *testing.T) {
		client := &socketGuardStatusClient{socket: "/fake.sock", timeout: time.Second, dial: pipeDialer(func(conn net.Conn) {
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_, _ = conn.Write([]byte(`{"ok":false,"code":"FORBIDDEN","error":"API socket only accepts apply, confirm and rollback"}` + "\n"))
		})}
		if _, err := client.Status(ctx); !errors.Is(err, ErrGuardUnsupported) {
			t.Fatalf("err = %v, want ErrGuardUnsupported", err)
		}
	})

	t.Run("malformed and missing view", func(t *testing.T) {
		for name, response := range map[string]string{
			"not json":     "{oops}\n",
			"missing view": `{"ok":true,"message":"ok"}` + "\n",
			"empty state":  `{"ok":true,"guardStatus":{"state":"","txId":"x"}}` + "\n",
			"empty line":   "\n",
		} {
			t.Run(name, func(t *testing.T) {
				client := &socketGuardStatusClient{socket: "/fake.sock", timeout: time.Second, dial: pipeDialer(func(conn net.Conn) {
					_, _ = bufio.NewReader(conn).ReadString('\n')
					_, _ = conn.Write([]byte(response))
				})}
				_, err := client.Status(ctx)
				if name == "missing view" {
					if !errors.Is(err, ErrGuardUnsupported) {
						t.Fatalf("err = %v, want ErrGuardUnsupported", err)
					}
					return
				}
				if !errors.Is(err, ErrGuardMalformed) {
					t.Fatalf("err = %v, want ErrGuardMalformed", err)
				}
			})
		}
	})

	t.Run("oversized response", func(t *testing.T) {
		client := &socketGuardStatusClient{socket: "/fake.sock", timeout: time.Second, dial: pipeDialer(func(conn net.Conn) {
			_, _ = bufio.NewReader(conn).ReadString('\n')
			_, _ = conn.Write(bytes.Repeat([]byte("x"), maxGuardResponseBytes+128))
		})}
		if _, err := client.Status(ctx); !errors.Is(err, ErrGuardOversized) {
			t.Fatalf("err = %v, want ErrGuardOversized", err)
		}
	})

	t.Run("timeout", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		client := &socketGuardStatusClient{socket: "/fake.sock", timeout: 80 * time.Millisecond, dial: pipeDialer(func(conn net.Conn) {
			_, _ = bufio.NewReader(conn).ReadString('\n')
			<-release
		})}
		start := time.Now()
		_, err := client.Status(ctx)
		if !errors.Is(err, ErrGuardTimeout) {
			t.Fatalf("err = %v, want ErrGuardTimeout", err)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("timeout not bounded: %v", elapsed)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		client := &socketGuardStatusClient{socket: "/fake.sock", timeout: time.Second, dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("dial /secret/path failed")
		}}
		_, err := client.Status(ctx)
		if !errors.Is(err, ErrGuardUnreachable) {
			t.Fatalf("err = %v, want ErrGuardUnreachable", err)
		}
		if strings.Contains(err.Error(), "/secret/path") {
			t.Fatalf("error leaked socket path: %v", err)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		client := &socketGuardStatusClient{socket: ""}
		if _, err := client.Status(ctx); !errors.Is(err, ErrGuardDisabled) {
			t.Fatalf("err = %v, want ErrGuardDisabled", err)
		}
	})
}

func guardDeliveryCounts(t *testing.T, svc *Service) map[string]int {
	t.Helper()
	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	out := map[string]int{}
	for _, d := range status.RecentDeliveries {
		out[d.Event]++
	}
	return out
}

func TestGuardStateSequenceDedupeAndRestart(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	cfg := testConfig(server.URL)
	cfg.MinSeverity = "warning"
	fake := &fakeGuardStatus{}
	fake.set(guardState("IDLE", ""), nil)
	svc := newGuardTestService(t, cfg, db, clock, fake.Status)

	// IDLE baseline: readable but no event.
	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !status.Signals.GuarddStatusReadable || status.Signals.GuarddSupported == nil || !*status.Signals.GuarddSupported || status.Signals.GuarddLastError != nil ||
		status.Signals.GuarddSource != "guardd_direct" || status.Signals.LastGuardCheckAt == nil || status.Signals.LastGuardSuccessAt == nil ||
		status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "IDLE" {
		t.Fatalf("IDLE signals mismatch: %+v", status.Signals)
	}
	if len(status.Signals.Sources) != 4 || status.Signals.Sources[0] != "guardd.status" || !strings.Contains(status.Signals.Note, "只读 status") {
		t.Fatalf("direct signals sources/note mismatch: %+v", status.Signals)
	}
	if len(status.RecentDeliveries) != 0 {
		t.Fatalf("IDLE must not alert: %+v", status.RecentDeliveries)
	}

	// IDLE -> PROBATION: observed but not alerted.
	fake.set(guardState("PROBATION", "tx-a"), nil)
	status, _ = svc.CheckNow(context.Background())
	if status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "PROBATION" || status.Signals.ObservedState.TxID != "tx-a" || !status.Signals.ObservedState.Active {
		t.Fatalf("PROBATION observation mismatch: %+v", status.Signals.ObservedState)
	}
	if len(status.RecentDeliveries) != 0 {
		t.Fatalf("PROBATION must not alert: %+v", status.RecentDeliveries)
	}

	// PROBATION -> ROLLED_BACK: one warning event.
	rolled := &GuardStatus{State: "ROLLED_BACK", TxID: "tx-a", Origin: "api", Active: false, OperationSummary: "apply change", Error: "probe failed", Retries: 1}
	fake.set(rolled, nil)
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("ROLLED_BACK deliveries = %+v", status.RecentDeliveries)
	}
	d := status.RecentDeliveries[0]
	if d.Event != "guard.rolled_back" || d.Severity != SeverityWarning || d.EventID != "guard:tx-a:ROLLED_BACK" || d.Status != StatusPending {
		t.Fatalf("ROLLED_BACK delivery mismatch: %+v", d)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("ProcessDue rolled: due=%d err=%v", due, err)
	}

	// Same (txId,state) repeated while holding must not duplicate.
	for i := 0; i < 3; i++ {
		status, _ = svc.CheckNow(context.Background())
	}
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("repeated ROLLED_BACK duplicated: %+v", status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 || recorder.count() != 1 {
		t.Fatalf("unexpected retry: due=%d err=%v count=%d", due, err, recorder.count())
	}

	// ROLLED_BACK -> IDLE: observed state returns to IDLE, but no fake recovery.
	fake.set(guardState("IDLE", ""), nil)
	status, _ = svc.CheckNow(context.Background())
	if status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "IDLE" {
		t.Fatalf("IDLE observation after rollback mismatch: %+v", status.Signals.ObservedState)
	}
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("IDLE after ROLLED_BACK fabricated an event: %+v", status.RecentDeliveries)
	}
	for event := range guardDeliveryCounts(t, svc) {
		if strings.HasSuffix(event, ".recovered") {
			t.Fatalf("guard status must not emit recovery events: %s", event)
		}
	}

	// IDLE -> RESCUE_HOLD (new tx): one critical event.
	hold := &GuardStatus{State: "RESCUE_HOLD", TxID: "tx-b", Origin: "api", Active: false, OperationSummary: "apply change", Error: "confirm rejected: rollback confirm failed", Retries: 2}
	fake.set(hold, nil)
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("RESCUE_HOLD deliveries = %+v", status.RecentDeliveries)
	}
	counts := guardDeliveryCounts(t, svc)
	if counts["guard.rescue_hold"] != 1 || counts["guard.rolled_back"] != 1 {
		t.Fatalf("guard event counts = %+v", counts)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("ProcessDue hold: due=%d err=%v", due, err)
	}
	if recorder.count() != 2 {
		t.Fatalf("webhook requests = %d, want 2", recorder.count())
	}
	// Payload/metadata check for the delivered direct events.
	reqs := recorder.snapshot()
	payloads := map[string]StoredEvent{}
	for _, req := range reqs {
		var payload StoredEvent
		if err := json.Unmarshal(req.Body, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		payloads[payload.Event] = payload
	}
	if p := payloads["guard.rolled_back"]; p.Severity != SeverityWarning || p.ID != "guard:tx-a:ROLLED_BACK" || p.Metadata["source"] != "guardd" || p.Metadata["state"] != "ROLLED_BACK" ||
		p.Metadata["txId"] != "tx-a" || p.Metadata["origin"] != "api" || p.Metadata["error"] != "probe failed" || p.Metadata["retries"] != float64(1) {
		t.Errorf("rolled_back payload mismatch: %+v", p)
	}
	if p := payloads["guard.rescue_hold"]; p.Severity != SeverityCritical || p.ID != "guard:tx-b:RESCUE_HOLD" || !strings.Contains(p.Message, "tx-b") || !strings.Contains(p.Message, "RESCUE_HOLD") {
		t.Errorf("rescue_hold payload mismatch: %+v", p)
	}

	// Repeated RESCUE_HOLD does not duplicate.
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("repeated RESCUE_HOLD duplicated: %+v", status.RecentDeliveries)
	}

	// Restart: persisted seen keys and observed state survive. The same
	// RESCUE_HOLD tx and the earlier ROLLED_BACK tx must not re-alert.
	clock.Advance(time.Minute)
	restarted := newGuardTestService(t, cfg, db, clock, fake.Status)
	status, err = restarted.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "RESCUE_HOLD" || status.Signals.ObservedState.TxID != "tx-b" {
		t.Fatalf("observed state not persisted across restart: %+v", status.Signals.ObservedState)
	}
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("restart re-emitted guard events: %+v", status.RecentDeliveries)
	}
	fake.set(rolled, nil)
	status, _ = restarted.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("restart re-emitted previously seen ROLLED_BACK: %+v", status.RecentDeliveries)
	}
	if due, err := restarted.ProcessDue(context.Background()); err != nil || due != 0 || recorder.count() != 2 {
		t.Fatalf("unexpected post-restart delivery: due=%d err=%v count=%d", due, err, recorder.count())
	}
}

func TestGuardCommittedInfoRespectsMinSeverity(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	fake := &fakeGuardStatus{}
	committed := &GuardStatus{State: "COMMITTED", TxID: "tx-c", Origin: "api", Active: false, OperationSummary: "apply change"}
	fake.set(committed, nil)

	// Default min severity warning: COMMITTED (info) is observed but not sent
	// and not marked seen.
	cfg := testConfig(server.URL)
	cfg.MinSeverity = "warning"
	svc := newGuardTestService(t, cfg, db, clock, fake.Status)
	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 0 {
		t.Fatalf("COMMITTED info must be filtered at min=warning: %+v", status.RecentDeliveries)
	}
	if status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "COMMITTED" {
		t.Fatalf("COMMITTED not observed: %+v", status.Signals.ObservedState)
	}

	// With min=info the same committed tx is delivered once.
	infoCfg := cfg
	infoCfg.MinSeverity = "info"
	infoSvc := newGuardTestService(t, infoCfg, db, clock, fake.Status)
	status, err = infoSvc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Event != "guard.committed" || status.RecentDeliveries[0].Severity != SeverityInfo {
		t.Fatalf("COMMITTED info delivery mismatch: %+v", status.RecentDeliveries)
	}
	if due, err := infoSvc.ProcessDue(context.Background()); err != nil || due != 1 || recorder.count() != 1 {
		t.Fatalf("deliver committed: due=%d err=%v count=%d", due, err, recorder.count())
	}
	// Repeated / restarted with min=info does not duplicate.
	status, _ = infoSvc.CheckNow(context.Background())
	restarted := newGuardTestService(t, infoCfg, db, clock, fake.Status)
	status, _ = restarted.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("COMMITTED duplicated: %+v", status.RecentDeliveries)
	}

	// A warning ROLLED_BACK is filtered at min=critical and not marked seen, so
	// a later min=warning service still reports it once.
	db2 := newAlertsDB(t)
	fake2 := &fakeGuardStatus{}
	fake2.set(&GuardStatus{State: "ROLLED_BACK", TxID: "tx-r", Origin: "api"}, nil)
	criticalCfg := testConfig(server.URL)
	criticalCfg.MinSeverity = "critical"
	criticalSvc := newGuardTestService(t, criticalCfg, db2, clock, fake2.Status)
	status, _ = criticalSvc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 0 {
		t.Fatalf("ROLLED_BACK warning must be filtered at min=critical: %+v", status.RecentDeliveries)
	}
	warnSvc := newGuardTestService(t, cfg, db2, clock, fake2.Status)
	status, _ = warnSvc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Event != "guard.rolled_back" {
		t.Fatalf("ROLLED_BACK not delivered after min lowered: %+v", status.RecentDeliveries)
	}
}

func TestGuardReadFailuresDegradeToDBSignals(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		category  string
		supported *bool
		checked   bool
	}{
		{"unsupported old guardd", ErrGuardUnsupported, "unsupported_status", boolPtr(false), true},
		{"unreachable", ErrGuardUnreachable, "unreachable", nil, true},
		{"timeout", ErrGuardTimeout, "timeout", nil, true},
		{"oversized", ErrGuardOversized, "oversized_response", nil, true},
		{"malformed", ErrGuardMalformed, "malformed_response", nil, true},
		{"remote error", ErrGuardRemote, "remote_error", nil, true},
		{"disabled", ErrGuardDisabled, "disabled", boolPtr(false), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
			defer server.Close()
			db := newAlertsDB(t)
			clock := newTestClock()
			cfg := testConfig(server.URL)
			fake := &fakeGuardStatus{}
			fake.set(nil, tc.err)
			svc := newGuardTestService(t, cfg, db, clock, fake.Status)
			status, err := svc.CheckNow(context.Background())
			if err != nil {
				t.Fatalf("CheckNow must not fail on guard read error: %v", err)
			}
			sig := status.Signals
			if sig.GuarddStatusReadable || sig.GuarddSource != "database_fallback" || len(sig.Sources) != 3 || sig.Note == "" {
				t.Fatalf("degraded signals mismatch: %+v", sig)
			}
			if sig.GuarddLastError == nil || *sig.GuarddLastError != tc.category {
				t.Fatalf("lastError = %v, want %q", sig.GuarddLastError, tc.category)
			}
			if tc.supported == nil {
				if sig.GuarddSupported != nil {
					t.Fatalf("guarddSupported = %v, want nil (unknown)", *sig.GuarddSupported)
				}
			} else if sig.GuarddSupported == nil || *sig.GuarddSupported != *tc.supported {
				t.Fatalf("guarddSupported = %v, want %v", sig.GuarddSupported, *tc.supported)
			}
			if tc.checked && sig.LastGuardCheckAt == nil {
				t.Errorf("lastGuardCheckAt missing after failed attempt")
			}
			if !tc.checked && sig.LastGuardCheckAt != nil {
				t.Errorf("disabled sampler should not record lastGuardCheckAt")
			}
			if sig.LastGuardSuccessAt != nil || sig.ObservedState != nil {
				t.Errorf("failed read must not fake success/observed state: %+v", sig)
			}
			if len(status.RecentDeliveries) != 0 {
				t.Errorf("failed read produced deliveries: %+v", status.RecentDeliveries)
			}

			// DB fallback signals still work while guardd status is unreadable.
			if _, err := db.Exec(`INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '陈默', 'change.apply_failed', '失败变更', 'failure', 'boom')`, clock.Now().UnixMilli()); err != nil {
				t.Fatal(err)
			}
			status, err = svc.CheckNow(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Event != "change.apply_failed" {
				t.Fatalf("DB fallback signal missing: %+v", status.RecentDeliveries)
			}
		})
	}

	// After a failure a later success restores readable/supported and clears lastError.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer server.Close()
	clock := newTestClock()
	fake := &fakeGuardStatus{}
	fake.set(nil, ErrGuardUnreachable)
	svc := newGuardTestService(t, testConfig(server.URL), newAlertsDB(t), clock, fake.Status)
	status, _ := svc.CheckNow(context.Background())
	if status.Signals.GuarddStatusReadable || status.Signals.GuarddLastError == nil {
		t.Fatalf("expected failure signals: %+v", status.Signals)
	}
	fake.set(guardState("IDLE", ""), nil)
	status, _ = svc.CheckNow(context.Background())
	if !status.Signals.GuarddStatusReadable || status.Signals.GuarddLastError != nil || status.Signals.GuarddSupported == nil || !*status.Signals.GuarddSupported ||
		status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "IDLE" {
		t.Fatalf("recovered guard read signals mismatch: %+v", status.Signals)
	}
}

func TestGuardDirectAndDBSignalsDedupe(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	cfg := testConfig(server.URL)
	cfg.MinSeverity = "warning"
	fake := &fakeGuardStatus{}
	fake.set(guardState("IDLE", ""), nil)
	svc := newGuardTestService(t, cfg, db, clock, fake.Status)
	if _, err := svc.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Same pass: direct ROLLED_BACK plus DB audit/changes rollback rows. The
	// direct warning is sent; rollback DB rows in the window are suppressed;
	// change.apply_failed is never suppressed.
	nowMs := clock.Now().UnixMilli()
	fake.set(&GuardStatus{State: "ROLLED_BACK", TxID: "tx-d", Origin: "api", OperationSummary: "apply change"}, nil)
	mustExec(t, db, `INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '陈默', 'change.apply_failed', '失败变更', 'failure', 'apply denied')`, nowMs)
	mustExec(t, db, `INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '系统', 'change.reverted', '回滚变更', 'failure', '自动回滚异常')`, nowMs)
	insertChangeRow(t, db, "change-dup-1", "回滚变更", "reverted", nowMs, "超过确认时限，已自动回滚到应用前配置")
	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	events := map[string]int{}
	for _, d := range status.RecentDeliveries {
		events[d.Event]++
	}
	if len(status.RecentDeliveries) != 2 || events["guard.rolled_back"] != 1 || events["change.apply_failed"] != 1 || events["change.rolled_back"] != 0 || events["change.rollback_failed"] != 0 {
		t.Fatalf("direct/DB dedupe mismatch: %+v", status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 2 {
		t.Fatalf("deliver dedupe events: due=%d err=%v", due, err)
	}
	// After the dedupe window the suppressed rows must not be replayed.
	clock.Advance(time.Duration(cfg.CooldownSeconds+1) * time.Second)
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("suppressed DB rollback rows replayed later: %+v", status.RecentDeliveries)
	}

	// Reverse order: DB rollback alert emitted first (guard unreadable); a
	// later ROLLED_BACK observation within the window must not duplicate the
	// warning, while RESCUE_HOLD remains a critical escalation.
	db2 := newAlertsDB(t)
	clock2 := newTestClock()
	fake2 := &fakeGuardStatus{}
	fake2.set(nil, ErrGuardUnreachable)
	svc2 := newGuardTestService(t, cfg, db2, clock2, fake2.Status)
	if _, err := svc2.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	now2 := clock2.Now().UnixMilli()
	insertChangeRow(t, db2, "change-first-1", "先到的回滚", "reverted", now2, "超过确认时限，已自动回滚到应用前配置")
	status, err = svc2.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Event != "change.rolled_back" {
		t.Fatalf("DB rollback first mismatch: %+v", status.RecentDeliveries)
	}
	fake2.set(&GuardStatus{State: "ROLLED_BACK", TxID: "tx-e", Origin: "api"}, nil)
	status, err = svc2.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("reverse dedupe failed (duplicate guard.rolled_back): %+v", status.RecentDeliveries)
	}
	if status.Signals.ObservedState == nil || status.Signals.ObservedState.State != "ROLLED_BACK" || status.Signals.ObservedState.TxID != "tx-e" {
		t.Fatalf("skipped duplicate should still record observed state: %+v", status.Signals.ObservedState)
	}
	fake2.set(&GuardStatus{State: "RESCUE_HOLD", TxID: "tx-f", Origin: "api", Error: "rollback confirm failed"}, nil)
	status, err = svc2.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	events = map[string]int{}
	for _, d := range status.RecentDeliveries {
		events[d.Event]++
	}
	if len(status.RecentDeliveries) != 2 || events["change.rolled_back"] != 1 || events["guard.rescue_hold"] != 1 {
		t.Fatalf("RESCUE_HOLD escalation suppressed or duplicated: %+v", status.RecentDeliveries)
	}
}
