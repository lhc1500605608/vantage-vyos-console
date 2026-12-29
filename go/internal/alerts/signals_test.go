package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/hostfacts"
)

type deliveryLookup struct {
	byEvent map[string]DeliveryView
	all     []DeliveryView
}

func lookupDeliveries(t *testing.T, svc *Service) deliveryLookup {
	t.Helper()
	status, err := svc.Status(context.Background())
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	out := deliveryLookup{byEvent: map[string]DeliveryView{}}
	for _, d := range status.RecentDeliveries {
		out.byEvent[d.Event] = d
		out.all = append(out.all, d)
	}
	return out
}

func TestHostThresholdCrossingCooldownRecovery(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	var mu sync.Mutex
	health := memoryHealth(40, 100)
	healthFn := func(context.Context) hostfacts.Health {
		mu.Lock()
		defer mu.Unlock()
		return health
	}
	cfg := testConfig(server.URL)
	cfg.MemoryPercent = 90
	cfg.CooldownSeconds = 900
	svc := newTestService(t, cfg, newAlertsDB(t), clock, healthFn)

	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("CheckNow: %v", err)
	}
	if len(status.ActiveConditions) != 0 || len(status.RecentDeliveries) != 0 {
		t.Fatalf("healthy host must not alert: %+v", status)
	}

	// Crossing the threshold creates one warning delivery.
	mu.Lock()
	health = memoryHealth(95, 100)
	mu.Unlock()
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 || len(status.ActiveConditions) != 1 {
		t.Fatalf("crossing not recorded: %+v", status)
	}
	high := status.RecentDeliveries[0]
	if high.Event != "health.memory.high" || high.Severity != SeverityWarning || high.Status != StatusPending || high.Attempts != 0 {
		t.Fatalf("unexpected high delivery: %+v", high)
	}
	cond := status.ActiveConditions[0]
	if cond.Key != "health.memory" || cond.Severity != SeverityWarning || !cond.Notified || cond.LastEventID == nil || *cond.LastEventID != high.EventID {
		t.Fatalf("unexpected active condition: %+v", cond)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("deliver high: due=%d err=%v", due, err)
	}
	if recorder.count() != 1 {
		t.Fatalf("requests = %d, want 1", recorder.count())
	}

	// Same condition inside the cooldown window: no new delivery.
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("cooldown violated: %+v", status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 {
		t.Fatalf("ProcessDue in cooldown = %d, %v", due, err)
	}
	clock.Advance(899 * time.Second)
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 1 {
		t.Fatalf("cooldown violated at 899s: %+v", status.RecentDeliveries)
	}

	// After cooldown expires the still-active condition sends one reminder.
	clock.Advance(2 * time.Second)
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("cooldown reminder not sent: %+v", status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("deliver reminder: due=%d err=%v", due, err)
	}
	if recorder.count() != 2 {
		t.Fatalf("requests = %d, want 2", recorder.count())
	}
	// A single check creates at most one reminder.
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("duplicate reminder created: %+v", status.RecentDeliveries)
	}

	// Unknown data (no memory reading) must not be treated as recovery.
	mu.Lock()
	health = healthyHost()
	mu.Unlock()
	status, _ = svc.CheckNow(context.Background())
	if len(status.ActiveConditions) != 1 || len(status.RecentDeliveries) != 2 {
		t.Fatalf("unknown metric caused state change: %+v", status)
	}

	// Falling below the threshold emits an info recovery even though min
	// severity is warning.
	clock.Advance(time.Second)
	mu.Lock()
	health = memoryHealth(40, 100)
	mu.Unlock()
	status, _ = svc.CheckNow(context.Background())
	if len(status.ActiveConditions) != 0 {
		t.Fatalf("condition not cleared: %+v", status.ActiveConditions)
	}
	found := lookupDeliveries(t, svc)
	recovery, ok := found.byEvent["health.memory.recovered"]
	if !ok || recovery.Severity != SeverityInfo || recovery.Status != StatusPending {
		t.Fatalf("recovery delivery missing: %+v", found.all)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("deliver recovery: due=%d err=%v", due, err)
	}
	if recorder.count() != 3 {
		t.Fatalf("requests = %d, want 3", recorder.count())
	}
	// One more check after recovery stays quiet.
	clock.Advance(time.Second)
	status, _ = svc.CheckNow(context.Background())
	if len(status.RecentDeliveries) != 3 || len(status.ActiveConditions) != 0 {
		t.Fatalf("post-recovery state unexpected: %+v", status)
	}

	// Verify payloads for high and recovery, including metadata.
	reqs := recorder.snapshot()
	payloads := map[string]StoredEvent{}
	for _, req := range reqs {
		var payload StoredEvent
		if err := json.Unmarshal(req.Body, &payload); err != nil {
			t.Fatalf("decode webhook payload: %v", err)
		}
		payloads[payload.Event] = payload
	}
	highPayload := payloads["health.memory.high"]
	if highPayload.Severity != SeverityWarning || highPayload.Metadata["metric"] != "memory" || highPayload.Metadata["condition"] != "health.memory" || highPayload.Metadata["state"] != "active" {
		t.Errorf("high payload metadata mismatch: %+v", highPayload)
	}
	if percent, _ := highPayload.Metadata["percent"].(float64); percent != 95 {
		t.Errorf("high payload percent = %v", highPayload.Metadata["percent"])
	}
	recoveryPayload := payloads["health.memory.recovered"]
	if recoveryPayload.Severity != SeverityInfo || recoveryPayload.Metadata["state"] != "recovered" || recoveryPayload.Metadata["condition"] != "health.memory" {
		t.Errorf("recovery payload mismatch: %+v", recoveryPayload)
	}
}

func TestHostAllThresholdsAndRecovery(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	var mu sync.Mutex
	health := hostfacts.Health{
		Memory: &hostfacts.MemoryInfo{UsedBytes: u64(95), TotalBytes: u64(100)},
		Disks: hostfacts.DisksInfo{
			Root:   &hostfacts.DiskUsage{Path: "/", UsedPercent: f64(91)},
			Config: &hostfacts.DiskUsage{Path: "/config", UsedPercent: f64(95)},
		},
		Temperatures:          []hostfacts.TemperatureReading{{Source: "hwmon/hwmon0/temp1_input", Kind: "hwmon", Celsius: 85}, {Source: "thermal/thermal_zone0", Kind: "thermal", Celsius: 60}},
		MaxTemperatureCelsius: f64(85),
		EDAC:                  &hostfacts.EDACInfo{Controllers: []hostfacts.EDACController{{Name: "mc0", UncorrectableErrors: u64(3), CorrectableErrors: u64(5)}}, CorrectableErrors: u64(5), UncorrectableErrors: u64(3)},
	}
	healthFn := func(context.Context) hostfacts.Health {
		mu.Lock()
		defer mu.Unlock()
		return health
	}
	cfg := testConfig(server.URL)
	cfg.MemoryPercent = 90
	cfg.DiskPercent = 90
	cfg.TemperatureC = 80
	cfg.MinSeverity = "warning"
	svc := newTestService(t, cfg, newAlertsDB(t), clock, healthFn)

	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.ActiveConditions) != 5 {
		t.Fatalf("active conditions = %d, want 5: %+v", len(status.ActiveConditions), status.ActiveConditions)
	}
	if len(status.RecentDeliveries) != 5 {
		t.Fatalf("deliveries = %d, want 5: %+v", len(status.RecentDeliveries), status.RecentDeliveries)
	}
	byEvent := map[string]DeliveryView{}
	for _, d := range status.RecentDeliveries {
		byEvent[d.Event] = d
	}
	want := map[string]string{
		"health.memory.high":      SeverityWarning,
		"health.disk.high":        SeverityWarning,
		"health.temperature.high": SeverityWarning,
		"health.edac.high":        SeverityCritical,
	}
	for event, severity := range want {
		if byEvent[event].Event != event || byEvent[event].Severity != severity {
			t.Errorf("event %s mismatch: %+v", event, byEvent[event])
		}
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 5 {
		t.Fatalf("deliver all: due=%d err=%v", due, err)
	}
	if recorder.count() != 5 {
		t.Fatalf("requests = %d, want 5", recorder.count())
	}
	// Verify the two disk conditions were both alerted with distinct ids.
	diskIDs := map[string]bool{}
	for _, d := range status.RecentDeliveries {
		if d.Event == "health.disk.high" {
			diskIDs[d.EventID] = true
		}
	}
	if len(diskIDs) != 2 {
		t.Errorf("disk conditions = %d, want 2 distinct events", len(diskIDs))
	}

	// Everything recovers.
	clock.Advance(time.Minute)
	mu.Lock()
	health = hostfacts.Health{
		Memory: &hostfacts.MemoryInfo{UsedBytes: u64(20), TotalBytes: u64(100)},
		Disks: hostfacts.DisksInfo{
			Root:   &hostfacts.DiskUsage{Path: "/", UsedPercent: f64(20)},
			Config: &hostfacts.DiskUsage{Path: "/config", UsedPercent: f64(20)},
		},
		MaxTemperatureCelsius: f64(40),
		EDAC:                  &hostfacts.EDACInfo{Controllers: []hostfacts.EDACController{{Name: "mc0", UncorrectableErrors: u64(0), CorrectableErrors: u64(5)}}, UncorrectableErrors: u64(0)},
	}
	mu.Unlock()
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.ActiveConditions) != 0 {
		t.Fatalf("conditions not cleared: %+v", status.ActiveConditions)
	}
	recoveryCount := 0
	for _, d := range status.RecentDeliveries {
		if strings.HasSuffix(d.Event, ".recovered") {
			recoveryCount++
			if d.Severity != SeverityInfo {
				t.Errorf("recovery severity = %s", d.Severity)
			}
		}
	}
	if recoveryCount != 5 {
		t.Fatalf("recovery events = %d, want 5: %+v", recoveryCount, status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 5 {
		t.Fatalf("deliver recoveries: due=%d err=%v", due, err)
	}
	if recorder.count() != 10 {
		t.Fatalf("requests = %d, want 10", recorder.count())
	}
}

func TestMinSeverityFiltersNonCriticalButKeepsRecovery(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	var mu sync.Mutex
	health := hostfacts.Health{
		Memory: &hostfacts.MemoryInfo{UsedBytes: u64(95), TotalBytes: u64(100)},
		EDAC:   &hostfacts.EDACInfo{Controllers: []hostfacts.EDACController{{Name: "mc0", UncorrectableErrors: u64(3)}}, UncorrectableErrors: u64(3)},
	}
	healthFn := func(context.Context) hostfacts.Health {
		mu.Lock()
		defer mu.Unlock()
		return health
	}
	cfg := testConfig(server.URL)
	cfg.MemoryPercent = 90
	cfg.MinSeverity = "critical"
	svc := newTestService(t, cfg, newAlertsDB(t), clock, healthFn)
	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.ActiveConditions) != 2 {
		t.Fatalf("both conditions must be tracked: %+v", status.ActiveConditions)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Event != "health.edac.high" || status.RecentDeliveries[0].Severity != SeverityCritical {
		t.Fatalf("min severity filter mismatch: %+v", status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("deliver: due=%d err=%v", due, err)
	}
	// Memory recovers without ever being notified -> no recovery spam. EDAC
	// recovers -> recovery notification is emitted even below min severity.
	clock.Advance(time.Minute)
	mu.Lock()
	health = hostfacts.Health{
		Memory: &hostfacts.MemoryInfo{UsedBytes: u64(20), TotalBytes: u64(100)},
		EDAC:   &hostfacts.EDACInfo{Controllers: []hostfacts.EDACController{{Name: "mc0", UncorrectableErrors: u64(0)}}, UncorrectableErrors: u64(0)},
	}
	mu.Unlock()
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.ActiveConditions) != 0 {
		t.Fatalf("conditions not cleared: %+v", status.ActiveConditions)
	}
	if len(status.RecentDeliveries) != 2 {
		t.Fatalf("deliveries = %d, want 2 (edaс high + edac recovery): %+v", len(status.RecentDeliveries), status.RecentDeliveries)
	}
	events := map[string]bool{}
	for _, d := range status.RecentDeliveries {
		events[d.Event] = true
	}
	if !events["health.edac.recovered"] || events["health.memory.recovered"] || events["health.memory.high"] {
		t.Errorf("unexpected event set: %+v", events)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 1 {
		t.Fatalf("deliver recovery: due=%d err=%v", due, err)
	}
	if recorder.count() != 2 {
		t.Fatalf("requests = %d, want 2", recorder.count())
	}
}

func TestChangeSignalsFromAuditAndChangesTable(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	cfg := testConfig(server.URL)
	cfg.MinSeverity = "warning"
	svc := newTestService(t, cfg, db, clock, nil)

	// Pre-existing history before the watermark baseline must not be replayed.
	mustExec(t, db, `INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '系统', 'change.apply_failed', '旧事件', 'failure', 'old detail')`, clock.Now().UnixMilli()-1000)
	mustExec(t, db, `INSERT INTO audit_log(id, ts, actor_name, action, target, result, detail) VALUES(900, ?, '系统', 'change.reverted', '旧回滚', 'success', '超过确认时限，已自动回滚到应用前配置')`, clock.Now().UnixMilli()-1000)
	insertChangeRow(t, db, "old-change", "旧变更", "reverted", clock.Now().UnixMilli()-1000, "超过确认时限，已自动回滚到应用前配置")

	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("baseline CheckNow: %v", err)
	}
	if len(status.RecentDeliveries) != 0 {
		t.Fatalf("old history must not alert on baseline: %+v", status.RecentDeliveries)
	}

	nowMs := clock.Now().UnixMilli()
	// Audit signals: one apply failure, one rollback/recovery failure, plus
	// unrelated/other-result rows that must not alert.
	applyResult, err := db.Exec(`INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '陈默', 'change.apply_failed', '办公网规则调整', 'failure', 'router rejected')`, nowMs)
	if err != nil {
		t.Fatalf("insert apply audit: %v", err)
	}
	applyAuditID, _ := applyResult.LastInsertId()
	rollbackResult, err := db.Exec(`INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '系统', 'change.reverted', '办公网规则调整', 'failure', '自动回滚异常：连接失败')`, nowMs)
	if err != nil {
		t.Fatalf("insert rollback audit: %v", err)
	}
	rollbackAuditID, _ := rollbackResult.LastInsertId()
	mustExec(t, db, `INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '系统', 'change.reverted', '正常回滚', 'success', '已自动回滚')`, nowMs)
	mustExec(t, db, `INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '陈默', 'change.staged', '暂存变更', 'success', '')`, nowMs)

	// changes table signals: one normal reverted row -> warning rolled_back;
	// one failure-annotated reverted row -> covered by audit failure (skipped).
	insertChangeRow(t, db, "change-auto-1", "未确认的防火墙变更", "reverted", nowMs, "超过确认时限，已自动回滚到应用前配置")
	insertChangeRow(t, db, "change-fail-1", "回滚异常变更", "reverted", nowMs+1, "超过确认时限，自动回滚时出现异常：super-secret-detail")
	insertChangeRow(t, db, "change-applied-1", "已确认变更", "applied", nowMs+2, "更改已确认并保存")

	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatalf("signal CheckNow: %v", err)
	}
	if len(status.RecentDeliveries) != 3 {
		t.Fatalf("deliveries = %d, want 3: %+v", len(status.RecentDeliveries), status.RecentDeliveries)
	}
	byEvent := map[string]DeliveryView{}
	for _, d := range status.RecentDeliveries {
		byEvent[d.Event] = d
	}
	if d := byEvent["change.apply_failed"]; d.Severity != SeverityCritical || d.EventID != "audit:"+itoa64(applyAuditID) {
		t.Errorf("apply_failed delivery mismatch: %+v", d)
	}
	if d := byEvent["change.rollback_failed"]; d.Severity != SeverityCritical || d.EventID != "audit:"+itoa64(rollbackAuditID) {
		t.Errorf("rollback_failed delivery mismatch: %+v", d)
	}
	if d := byEvent["change.rolled_back"]; d.Severity != SeverityWarning || d.EventID != "change:change-auto-1:reverted" {
		t.Errorf("rolled_back delivery mismatch: %+v", d)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 3 {
		t.Fatalf("deliver signals: due=%d err=%v", due, err)
	}
	if recorder.count() != 3 {
		t.Fatalf("requests = %d, want 3", recorder.count())
	}
	// Repeated polling must not duplicate alerts.
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 3 {
		t.Fatalf("duplicate change alerts: %+v", status.RecentDeliveries)
	}
	if due, err := svc.ProcessDue(context.Background()); err != nil || due != 0 || recorder.count() != 3 {
		t.Fatalf("unexpected retry: due=%d err=%v count=%d", due, err, recorder.count())
	}

	// Verify metadata and that failure-note changes rows are not double sent.
	reqs := recorder.snapshot()
	payloads := map[string]StoredEvent{}
	for _, req := range reqs {
		var payload StoredEvent
		if err := json.Unmarshal(req.Body, &payload); err != nil {
			t.Fatalf("decode payload: %v", err)
		}
		payloads[payload.Event] = payload
	}
	if p := payloads["change.apply_failed"]; p.Metadata["auditId"] == nil || p.Metadata["source"] != "audit_log" || p.Metadata["result"] != "failure" {
		t.Errorf("apply_failed payload metadata: %+v", p.Metadata)
	}
	if p := payloads["change.rollback_failed"]; p.Metadata["target"] != "办公网规则调整" || !strings.Contains(p.Message, "回滚或恢复时出现异常") {
		t.Errorf("rollback_failed payload: %+v", p)
	}
	if p := payloads["change.rolled_back"]; p.Metadata["changeId"] != "change-auto-1" || p.Metadata["status"] != "reverted" || !strings.Contains(p.Message, "未确认或已回滚") {
		t.Errorf("rolled_back payload: %+v", p)
	}
	for _, payload := range payloads {
		if strings.Contains(payload.Message, "super-secret-detail") || strings.Contains(payload.Title, "旧") {
			t.Errorf("unexpected payload content: %+v", payload)
		}
	}

	// A later rollback row is picked up incrementally.
	clock.Advance(time.Minute)
	later := clock.Now().UnixMilli()
	insertChangeRow(t, db, "change-auto-2", "第二次回滚", "reverted", later, "服务重启时未确认，已自动回滚到应用前配置")
	status, err = svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 4 {
		t.Fatalf("later rollback not detected: %+v", status.RecentDeliveries)
	}
	latest := status.RecentDeliveries[0]
	if latest.EventID != "change:change-auto-2:reverted" || latest.Event != "change.rolled_back" {
		t.Errorf("later delivery mismatch: %+v", latest)
	}
}

func TestChangeSignalsRespectMinSeverity(t *testing.T) {
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db := newAlertsDB(t)
	clock := newTestClock()
	cfg := testConfig(server.URL)
	cfg.MinSeverity = "critical"
	svc := newTestService(t, cfg, db, clock, nil)
	if _, err := svc.CheckNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	nowMs := clock.Now().UnixMilli()
	mustExec(t, db, `INSERT INTO audit_log(ts, actor_name, action, target, result, detail) VALUES(?, '陈默', 'change.apply_failed', '失败变更', 'failure', 'boom')`, nowMs)
	insertChangeRow(t, db, "change-warn-1", "警告回滚", "reverted", nowMs, "超过确认时限，已自动回滚到应用前配置")
	status, err := svc.CheckNow(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Event != "change.apply_failed" || status.RecentDeliveries[0].Severity != SeverityCritical {
		t.Fatalf("min severity filter mismatch: %+v", status.RecentDeliveries)
	}
}

func itoa64(v int64) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func mustExec(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Exec(query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

func insertChangeRow(t *testing.T, db *sql.DB, id, title, status string, resolvedAt int64, note string) {
	t.Helper()
	_, err := db.Exec(`INSERT INTO changes(id, kind, title, summary, risk, diff_text, operations_json, action_json, status, actor_name, created_at, resolved_at, note)
		VALUES(?, 'firewall.rule.add', ?, 'summary', 'low', '', '[]', '{}', ?, '系统', ?, ?, ?)`,
		id, title, status, resolvedAt, resolvedAt, note)
	if err != nil {
		t.Fatalf("insert change row %s: %v", id, err)
	}
}
