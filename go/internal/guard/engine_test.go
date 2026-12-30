package guard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vantage/internal/vyos"
)

func TestApplyConfirmHappyPathPromotesLKG(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	ctx := context.Background()
	j, err := h.engine.Apply(ctx, "allow office HTTP", validChange())
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if j.State != StateProbation || !j.IsActive() {
		t.Fatalf("expected active PROBATION, got %s", j.State)
	}
	if j.TxID == "" || j.BootID != "boot-1" || j.PreFingerprint != "fp-pre" || j.PostFingerprint != "fp-post" {
		t.Fatalf("unexpected transaction identity: %+v", j)
	}
	if j.OperationSummary != "allow office HTTP" || j.Origin != "api" || j.ConfirmMinutes != 2 {
		t.Fatalf("unexpected operation metadata: %+v", j)
	}
	wantDeadline := h.clock.Now().Add(40 * time.Second)
	if !j.Deadline.Equal(wantDeadline) {
		t.Fatalf("deadline = %s, want %s", j.Deadline, wantDeadline)
	}
	if j.Retries != 0 || j.Error != "" {
		t.Fatalf("unexpected retries/error: %+v", j)
	}
	apply, load, confirm, save := h.backend.calls()
	if apply != 1 || load != 0 || confirm != 0 || save != 0 {
		t.Fatalf("unexpected calls after apply: apply=%d load=%d confirm=%d save=%d", apply, load, confirm, save)
	}
	if h.backend.lastConfirmMin != 2 {
		t.Fatalf("native confirm window = %d, want 2", h.backend.lastConfirmMin)
	}
	if len(h.backend.lastChanges) != 2 || h.backend.lastChanges[1].Value != "" || h.backend.lastChanges[1].Action != vyos.ActionSet {
		t.Fatalf("changes were not forwarded intact: %+v", h.backend.lastChanges)
	}
	onDisk, exists, err := h.store.LoadJournal()
	if err != nil || !exists || onDisk.State != StateProbation || onDisk.TxID != j.TxID {
		t.Fatalf("WAL not persisted as PROBATION: %+v exists=%t err=%v", onDisk, exists, err)
	}
	if _, err := os.Stat(filepath.Join(h.store.SnapshotsDir, j.PreSnapshot)); err != nil {
		t.Fatalf("immutable pre snapshot missing: %v", err)
	}

	h.clock.Advance(5 * time.Second)
	committed, err := h.engine.Confirm(ctx, j.TxID)
	if err != nil {
		t.Fatalf("Confirm: %v", err)
	}
	if committed.State != StateCommitted || committed.IsActive() || !committed.Deadline.IsZero() || committed.ResolvedAt == nil {
		t.Fatalf("unexpected committed journal: %+v", committed)
	}
	events := h.backend.eventSnapshot()
	confirmAt := eventIndex(events, "confirm@fp-post")
	saveAt := eventIndex(events, "save@fp-post")
	if confirmAt < 0 || saveAt < 0 || confirmAt >= saveAt {
		t.Fatalf("expected verified confirm before save, events=%v", events)
	}
	apply, load, confirmCalls, save := h.backend.calls()
	if apply != 1 || load != 0 || confirmCalls != 1 || save != 1 {
		t.Fatalf("unexpected final calls apply=%d load=%d confirm=%d save=%d", apply, load, confirmCalls, save)
	}
	info, data, err := h.store.Latest()
	if err != nil {
		t.Fatalf("Latest: %v", err)
	}
	if info.Fingerprint != "fp-post" || info.TxID != j.TxID || !strings.Contains(string(data), "fp-post") {
		t.Fatalf("LKG was not promoted to post config: %+v data=%q", info, data)
	}
	snaps, _ := h.store.List()
	if len(snaps) != 2 || snaps[0].Name != info.Name || snaps[0].Fingerprint != "fp-post" {
		t.Fatalf("expected baseline + committed snapshots newest first, got %+v", snaps)
	}
}

func TestApplyRejectsAllowlistViolationBeforeJournalingOrBackend(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	before := h.engine.Journal()
	_, err := h.engine.Apply(context.Background(), "escalate", []vyos.Change{{Action: "set", Path: []string{"system", "host-name"}, Value: "pwn"}})
	if CodeOf(err) != "INVALID_CHANGE" {
		t.Fatalf("expected INVALID_CHANGE, got %v", err)
	}
	apply, _, _, _ := h.backend.calls()
	if apply != 0 {
		t.Fatal("invalid change reached backend")
	}
	after := h.engine.Journal()
	if after.State != before.State || after.TxID != before.TxID {
		t.Fatalf("invalid change changed WAL: %+v -> %+v", before, after)
	}
}

func TestHealthThresholdAutoRollbackConfirmsOnlyAfterVerifiedRestore(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	h.probe.push(failedResult("management listener missing on port(s): 443"), failedResult("management listener missing on port(s): 443"), failedResult("management address missing"), failedResult("management interface eth0 link is down"), failedResult("management gateway is unreachable"))
	ctx := context.Background()
	for i := 1; i <= 4; i++ {
		h.clock.Advance(3 * time.Second)
		h.engine.Tick(ctx)
		j := h.engine.Journal()
		if j.State != StateProbation || j.ConsecutiveFailures != i {
			t.Fatalf("after failure %d: state=%s failures=%d", i, j.State, j.ConsecutiveFailures)
		}
		_, load, confirm, _ := h.backend.calls()
		if load != 0 || confirm != 0 {
			t.Fatalf("rollback started before threshold at failure %d", i)
		}
	}
	h.clock.Advance(3 * time.Second)
	h.engine.Tick(ctx)
	j := h.engine.Journal()
	if j.State != StateRolledBack || j.IsActive() || j.Retries != 1 || j.Error != "" {
		t.Fatalf("expected clean ROLLED_BACK after threshold, got %+v", j)
	}
	if j.ConsecutiveFailures != 0 || j.LastProbeError != "" {
		t.Fatalf("failure counters were not cleared: %+v", j)
	}
	_, load, confirmCalls, save := h.backend.calls()
	if load != 1 || confirmCalls != 1 || save != 0 {
		t.Fatalf("calls after rollback: load=%d confirm=%d save=%d", load, confirmCalls, save)
	}
	events := h.backend.eventSnapshot()
	loadAt := eventIndex(events, "load@fp-post")
	confirmAt := eventIndex(events, "confirm@fp-pre")
	if loadAt < 0 || confirmAt < 0 || loadAt >= confirmAt {
		t.Fatalf("native confirm must follow verified load; events=%v", events)
	}
	info, _, err := h.store.Latest()
	if err != nil || info.Fingerprint != "fp-pre" {
		t.Fatalf("rollback must not promote failed config as LKG: %+v err=%v", info, err)
	}
	onDisk, _, _ := h.store.LoadJournal()
	if onDisk.State != StateRolledBack {
		t.Fatalf("ROLLED_BACK not durable: %+v", onDisk)
	}
}

func TestHealthSuccessResetsConsecutiveFailures(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		h.probe.push(failedResult("management listener missing on port(s): 22"))
	}
	h.probe.push(healthyResult())
	h.probe.push(failedResult("transient 1"), failedResult("transient 2"), failedResult("transient 3"), failedResult("transient 4"))
	for i := 0; i < 9; i++ {
		h.clock.Advance(3 * time.Second)
		h.engine.Tick(ctx)
	}
	j := h.engine.Journal()
	if j.State != StateProbation || j.ConsecutiveFailures != 4 {
		t.Fatalf("expected success reset then four failures, got state=%s failures=%d", j.State, j.ConsecutiveFailures)
	}
	_, load, confirm, _ := h.backend.calls()
	if load != 0 || confirm != 0 {
		t.Fatal("non-consecutive failures must not trigger rollback")
	}
}

func TestDeadlineAutoRollbackWithoutConfirm(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	ctx := context.Background()
	h.clock.Advance(39 * time.Second)
	h.engine.Tick(ctx)
	if j := h.engine.Journal(); j.State != StateProbation {
		t.Fatalf("rolled back before local deadline: %+v", j)
	}
	h.clock.Advance(2 * time.Second)
	h.engine.Tick(ctx)
	j := h.engine.Journal()
	if j.State != StateRolledBack || !strings.Contains(j.Reason, "deadline expired") {
		t.Fatalf("expected deadline rollback, got %+v", j)
	}
	_, load, confirm, save := h.backend.calls()
	if load != 1 || confirm != 1 || save != 0 {
		t.Fatalf("deadline rollback calls load=%d confirm=%d save=%d", load, confirm, save)
	}
	if events := h.backend.eventSnapshot(); eventIndex(events, "confirm@fp-pre") < 0 {
		t.Fatalf("confirm was not issued against restored fingerprint: %v", events)
	}
}

func TestConfirmAfterDeadlineRollsBackInsteadOfCommitting(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	j := h.apply(t)
	h.clock.Advance(41 * time.Second)
	got, err := h.engine.Confirm(context.Background(), j.TxID)
	if CodeOf(err) != "CONFIRM_EXPIRED" {
		t.Fatalf("expected CONFIRM_EXPIRED, got %v", err)
	}
	if got.State != StateRolledBack {
		t.Fatalf("expired confirm must roll back, got %+v", got)
	}
	_, load, confirm, save := h.backend.calls()
	if load != 1 || confirm != 1 || save != 0 {
		t.Fatalf("late confirm calls load=%d confirm=%d save=%d", load, confirm, save)
	}
}

func TestRollbackFailureTwiceHoldsWithoutConfirm(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	h.backend.mu.Lock()
	h.backend.loadFailures = 999
	h.backend.loadErr = errors.New("simulated load failure")
	h.backend.restoreOnLoad = false
	h.backend.mu.Unlock()
	ctx := context.Background()
	h.clock.Advance(40 * time.Second)
	h.engine.Tick(ctx)
	j := h.engine.Journal()
	if j.State != StateRescueHold || j.IsActive() {
		t.Fatalf("expected RESCUE_HOLD after two failed attempts, got %+v", j)
	}
	if j.Retries != 2 || !strings.Contains(j.Error, "native commit-confirm") {
		t.Fatalf("expected retries=2 and native fallback note, got %+v", j)
	}
	_, load, confirm, save := h.backend.calls()
	if load != 2 || confirm != 0 || save != 0 {
		t.Fatalf("FAILED rollback must never call confirm/save: load=%d confirm=%d save=%d", load, confirm, save)
	}
	onDisk, _, _ := h.store.LoadJournal()
	if onDisk.State != StateRescueHold || onDisk.Retries != 2 {
		t.Fatalf("RESCUE_HOLD not durable: %+v", onDisk)
	}
	h.clock.Advance(60 * time.Second)
	h.engine.Tick(ctx)
	h.engine.Tick(ctx)
	_, loadAgain, confirmAgain, _ := h.backend.calls()
	if loadAgain != 2 || confirmAgain != 0 {
		t.Fatalf("RESCUE_HOLD must stop automatic loops: load=%d confirm=%d", loadAgain, confirmAgain)
	}
}

func TestRollbackRetriesOnceThenSucceeds(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	h.backend.mu.Lock()
	h.backend.loadFailures = 1
	h.backend.loadErr = errors.New("first load rejected")
	h.backend.mu.Unlock()
	h.clock.Advance(40 * time.Second)
	h.engine.Tick(context.Background())
	j := h.engine.Journal()
	if j.State != StateRolledBack || j.Retries != 2 {
		t.Fatalf("expected second rollback attempt to succeed, got %+v", j)
	}
	_, load, confirm, _ := h.backend.calls()
	if load != 2 || confirm != 1 {
		t.Fatalf("expected load=2 confirm=1, got load=%d confirm=%d", load, confirm)
	}
}

func TestRollbackConfirmFailureAfterVerifiedRestoreHoldsWithoutLoop(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	h.backend.mu.Lock()
	h.backend.confirmFailures = 999
	h.backend.confirmErr = errors.New("systemd timer cancellation failed")
	h.backend.mu.Unlock()
	h.clock.Advance(40 * time.Second)
	h.engine.Tick(context.Background())
	j := h.engine.Journal()
	if j.State != StateRescueHold || j.Retries != 1 {
		t.Fatalf("expected RESCUE_HOLD after confirm failure, got %+v", j)
	}
	if !strings.Contains(j.Error, "native confirm failed") {
		t.Fatalf("hold reason should mention confirm failure: %q", j.Error)
	}
	_, load, confirm, save := h.backend.calls()
	if load != 1 || confirm != 2 || save != 0 {
		t.Fatalf("expected one load and bounded confirm retries, got load=%d confirm=%d save=%d", load, confirm, save)
	}
	h.clock.Advance(10 * time.Second)
	h.engine.Tick(context.Background())
	_, load2, confirm2, _ := h.backend.calls()
	if load2 != 1 || confirm2 != 2 {
		t.Fatal("RESCUE_HOLD must not retry rollback/confirm automatically")
	}
}

func TestConfirmChecksTransactionAndDetectsDrift(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	j := h.apply(t)
	ctx := context.Background()
	_, err := h.engine.Confirm(ctx, "tx-wrong")
	if CodeOf(err) != "TX_MISMATCH" {
		t.Fatalf("expected TX_MISMATCH, got %v", err)
	}
	_, _, confirmCalls, _ := h.backend.calls()
	if confirmCalls != 0 {
		t.Fatal("stale-confirm tx mismatch still called backend confirm")
	}
	h.backend.setCurrent("fp-manual-serial-edit")
	_, err = h.engine.Confirm(ctx, j.TxID)
	if CodeOf(err) != "ROLLBACK_FAILED" {
		t.Fatalf("expected hold error for drift, got %v", err)
	}
	held := h.engine.Journal()
	if held.State != StateRescueHold || held.TxID != j.TxID {
		t.Fatalf("drift must hold transaction, got %+v", held)
	}
	_, load, confirmCalls, save := h.backend.calls()
	if load != 0 || confirmCalls != 0 || save != 0 {
		t.Fatalf("drift must not confirm, save or overwrite: load=%d confirm=%d save=%d", load, confirmCalls, save)
	}
	info, _, _ := h.store.Latest()
	if info.Fingerprint != "fp-pre" {
		t.Fatalf("drifted config was promoted to LKG: %+v", info)
	}
}

func TestConfirmSaveFailureDoesNotPromoteAndHolds(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	h.backend.mu.Lock()
	h.backend.saveFailures = 999
	h.backend.saveErr = errors.New("simulated save failure")
	h.backend.mu.Unlock()
	_, err := h.engine.Confirm(context.Background(), "")
	if CodeOf(err) != "ROLLBACK_FAILED" {
		t.Fatalf("expected hold after repeated save failure, got %v", err)
	}
	j := h.engine.Journal()
	if j.State != StateRescueHold || !strings.Contains(j.Error, "save failed") {
		t.Fatalf("expected RESCUE_HOLD for save failure, got %+v", j)
	}
	_, _, confirmCalls, saveCalls := h.backend.calls()
	if confirmCalls != 1 || saveCalls != 3 {
		t.Fatalf("expected one confirm and three save attempts, got confirm=%d save=%d", confirmCalls, saveCalls)
	}
	info, _, _ := h.store.Latest()
	if info.Fingerprint != "fp-pre" {
		t.Fatalf("unsaved config must not be promoted as LKG: %+v", info)
	}
}

func TestBootChangedReconciliationNeverOverwritesManualConfig(t *testing.T) {
	t.Run("pre fingerprint marks rolled back", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.apply(t)
		h.backend.setCurrent("fp-pre")
		restarted, err := NewEngine(h.cfg, h.backend, h.store, h.probe, Options{Clock: h.clock.Now, BootID: "boot-2"})
		if err != nil {
			t.Fatal(err)
		}
		if err := restarted.Initialize(context.Background()); err != nil {
			t.Fatalf("reconcile Initialize: %v", err)
		}
		j := restarted.Journal()
		if j.State != StateRolledBack || j.IsActive() {
			t.Fatalf("expected ROLLED_BACK, got %+v", j)
		}
		_, load, confirm, save := h.backend.calls()
		if load != 0 || confirm != 0 || save != 0 {
			t.Fatalf("boot reconciliation must not write or confirm: load=%d confirm=%d save=%d", load, confirm, save)
		}
	})
	t.Run("manual config holds without overwrite", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.apply(t)
		h.backend.setCurrent("fp-serial-manual-rescue")
		restarted, err := NewEngine(h.cfg, h.backend, h.store, h.probe, Options{Clock: h.clock.Now, BootID: "boot-2"})
		if err != nil {
			t.Fatal(err)
		}
		if err := restarted.Initialize(context.Background()); err != nil {
			t.Fatalf("RESCUE_HOLD should still allow daemon to become ready: %v", err)
		}
		j := restarted.Journal()
		if j.State != StateRescueHold || j.IsActive() {
			t.Fatalf("expected RESCUE_HOLD, got %+v", j)
		}
		if !strings.Contains(j.Error, "different from pre-apply fingerprint") {
			t.Fatalf("hold error should describe mismatch: %q", j.Error)
		}
		if h.backend.current != "fp-serial-manual-rescue" {
			t.Fatal("manual serial configuration was overwritten")
		}
		_, load, confirm, save := h.backend.calls()
		if load != 0 || confirm != 0 || save != 0 {
			t.Fatalf("must not touch backend during mismatch hold: load=%d confirm=%d save=%d", load, confirm, save)
		}
		restarted.Tick(context.Background())
		_, load2, confirm2, _ := h.backend.calls()
		if load2 != 0 || confirm2 != 0 {
			t.Fatal("tick on RESCUE_HOLD must not perform rollback")
		}
	})
}

func TestSameBootRestartResumesProbationAndDeadline(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	j := h.apply(t)
	h.clock.Advance(5 * time.Second)
	restarted, err := NewEngine(h.cfg, h.backend, h.store, h.probe, Options{Clock: h.clock.Now, BootID: "boot-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Initialize(context.Background()); err != nil {
		t.Fatalf("resume Initialize: %v", err)
	}
	resumed := restarted.Journal()
	if resumed.State != StateProbation || resumed.TxID != j.TxID || !resumed.Deadline.Equal(j.Deadline) || resumed.PostFingerprint != "fp-post" {
		t.Fatalf("probation was not resumed faithfully: %+v", resumed)
	}
	_, load, confirm, save := h.backend.calls()
	if load != 0 || confirm != 0 || save != 0 {
		t.Fatal("resuming probation must not confirm or reload")
	}
	h.probe.push(failedResult("link down"), failedResult("link down"), failedResult("link down"), failedResult("link down"), failedResult("link down"))
	for i := 0; i < 5; i++ {
		h.clock.Advance(3 * time.Second)
		restarted.Tick(context.Background())
	}
	if final := restarted.Journal(); final.State != StateRolledBack {
		t.Fatalf("resumed guard did not enforce health threshold: %+v", final)
	}
	_, load, confirm, _ = h.backend.calls()
	if load != 1 || confirm != 1 {
		t.Fatalf("expected resumed auto rollback load=1 confirm=1, got %d/%d", load, confirm)
	}
}

func TestSameBootRestartNoticesNativeTimerAlreadyRestored(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.apply(t)
	h.backend.setCurrent("fp-pre")
	restarted, err := NewEngine(h.cfg, h.backend, h.store, h.probe, Options{Clock: h.clock.Now, BootID: "boot-1"})
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.Initialize(context.Background()); err != nil {
		t.Fatal(err)
	}
	j := restarted.Journal()
	if j.State != StateRolledBack {
		t.Fatalf("expected ROLLED_BACK after detecting pre fingerprint, got %+v", j)
	}
	_, load, confirm, _ := h.backend.calls()
	if load != 0 || confirm != 1 {
		t.Fatalf("already-restored config should only best-effort cancel timer, got load=%d confirm=%d", load, confirm)
	}
}

func TestPreparedReconciliation(t *testing.T) {
	setup := func(t *testing.T, current string) (*harness, *Engine) {
		t.Helper()
		h := newHarness(t, nil)
		txID := "tx-recover"
		preName, err := h.store.SavePreSnapshot(txID, []byte("set system host-name 'pre'\n"))
		if err != nil {
			t.Fatal(err)
		}
		now := h.clock.Now()
		baseline := &ProbeBaseline{Interface: "eth0", RequiredIPs: []string{"192.0.2.2"}, Ports: []int{22, 443}, Healthy: true, LinkUp: true, AddressesOK: true, PortsOK: true}
		j := Journal{
			Version: JournalVersion, TxID: txID, Origin: "api", BootID: "boot-1", State: StatePrepared,
			PreFingerprint: "fp-pre", OperationSummary: "crash during apply", CreatedAt: now,
			Deadline: now.Add(40 * time.Second), UpdatedAt: now, PreSnapshot: preName, ConfirmMinutes: 2, Baseline: baseline,
		}
		if err := h.store.SaveJournal(j); err != nil {
			t.Fatal(err)
		}
		h.backend.setCurrent(current)
		restarted, err := NewEngine(h.cfg, h.backend, h.store, h.probe, Options{Clock: h.clock.Now, BootID: "boot-1"})
		if err != nil {
			t.Fatal(err)
		}
		if err := restarted.Initialize(context.Background()); err != nil {
			t.Fatal(err)
		}
		return h, restarted
	}
	t.Run("unchanged pre config cancels and rolls back", func(t *testing.T) {
		h, restarted := setup(t, "fp-pre")
		j := restarted.Journal()
		if j.State != StateRolledBack {
			t.Fatalf("expected ROLLED_BACK, got %+v", j)
		}
		_, load, confirm, save := h.backend.calls()
		if load != 0 || confirm != 1 || save != 0 {
			t.Fatalf("unexpected calls load=%d confirm=%d save=%d", load, confirm, save)
		}
	})
	t.Run("changed config resumes probation", func(t *testing.T) {
		h, restarted := setup(t, "fp-partial-post")
		j := restarted.Journal()
		if j.State != StateProbation || !j.IsActive() || j.PostFingerprint != "fp-partial-post" {
			t.Fatalf("expected resumed PROBATION, got %+v", j)
		}
		if !j.Deadline.Equal(h.clock.Now().Add(40 * time.Second)) {
			t.Fatalf("deadline not preserved during reconciliation: %s", j.Deadline)
		}
		h.clock.Advance(41 * time.Second)
		restarted.Tick(context.Background())
		if final := restarted.Journal(); final.State != StateRolledBack {
			t.Fatalf("reconciled transaction did not enforce deadline: %+v", final)
		}
	})
}

func TestRestoreLKGVerificationOrderingAndFailure(t *testing.T) {
	ctx := context.Background()
	t.Run("verify then confirm then save", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.apply(t)
		if _, err := h.engine.Confirm(ctx, ""); err != nil {
			t.Fatal(err)
		}
		h.backend.mu.Lock()
		h.backend.events = nil
		h.backend.current = "fp-broken-config"
		h.backend.loadFingerprint = "fp-post"
		h.backend.restoreOnLoad = true
		h.backend.mu.Unlock()
		result, err := h.engine.RestoreLKG(ctx)
		if err != nil {
			t.Fatalf("RestoreLKG: %v", err)
		}
		if !result.Saved || result.Fingerprint != "fp-post" {
			t.Fatalf("unexpected restore result: %+v", result)
		}
		events := h.backend.eventSnapshot()
		loadAt := eventIndex(events, "load@fp-broken-config")
		confirmAt := eventIndex(events, "confirm@fp-post")
		saveAt := eventIndex(events, "save@fp-post")
		if loadAt < 0 || confirmAt < 0 || saveAt < 0 || !(loadAt < confirmAt && confirmAt < saveAt) {
			t.Fatalf("restore order must be load -> verified confirm -> save, events=%v", events)
		}
		if j := h.engine.Journal(); j.State != StateRolledBack || !strings.Contains(j.Reason, "restore-lkg") {
			t.Fatalf("unexpected journal after restore: %+v", j)
		}
	})
	t.Run("mismatch never confirms", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.backend.setCurrent("fp-broken-config")
		h.backend.setLoadFingerprint("fp-unexpected-result")
		_, err := h.engine.RestoreLKG(ctx)
		if CodeOf(err) != "RESTORE_VERIFY_FAILED" {
			t.Fatalf("expected verification hold failure, got %v", err)
		}
		_, load, confirm, save := h.backend.calls()
		if load != 1 || confirm != 0 || save != 0 {
			t.Fatalf("unverified restore must not confirm/save: load=%d confirm=%d save=%d", load, confirm, save)
		}
		if j := h.engine.Journal(); j.State != StateRescueHold {
			t.Fatalf("expected RESCUE_HOLD, got %+v", j)
		}
	})
	t.Run("active transaction rejected", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.apply(t)
		_, err := h.engine.RestoreLKG(ctx)
		if CodeOf(err) != "RESTORE_BUSY" {
			t.Fatalf("expected RESTORE_BUSY, got %v", err)
		}
		_, load, confirm, save := h.backend.calls()
		if load != 0 || confirm != 0 || save != 0 {
			t.Fatal("restore-lkg touched backend while probation active")
		}
	})
}

func TestAdoptBaselineAndActiveRejection(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, nil)
	h.initialize(t)
	active := h.apply(t)
	if _, err := h.engine.AdoptBaseline(ctx); CodeOf(err) != "ACTIVE_TRANSACTION" {
		t.Fatalf("active transaction must block adopt, got %v", err)
	}
	if _, err := h.engine.Confirm(ctx, active.TxID); err != nil {
		t.Fatal(err)
	}
	h.backend.setCurrent("fp-adopted-good")
	info, err := h.engine.AdoptBaseline(ctx)
	if err != nil {
		t.Fatalf("AdoptBaseline: %v", err)
	}
	if info.Fingerprint != "fp-adopted-good" {
		t.Fatalf("unexpected adopted baseline: %+v", info)
	}
	current, data, err := h.store.Latest()
	if err != nil || current.Fingerprint != "fp-adopted-good" || !strings.Contains(string(data), "fp-adopted-good") {
		t.Fatalf("adopt did not update LKG: %+v err=%v", current, err)
	}
	if j := h.engine.Journal(); j.State != StateIdle || j.Error != "" {
		t.Fatalf("adopt should reset terminal state to IDLE, got %+v", j)
	}
}

func TestJournalContainsNoConfigValuesOrSecrets(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	secret := "S3cr3t-WireGuard-Key-DO-NOT-LOG"
	changes := []vyos.Change{{Action: vyos.ActionSet, Path: []string{"firewall", "ipv4", "forward", "filter", "rule", "70", "description"}, Value: secret}}
	if _, err := h.engine.Apply(context.Background(), "update rule description", changes); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(h.store.JournalPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), secret) || strings.Contains(string(raw), "WireGuard-Key") {
		t.Fatalf("secret leaked into WAL: %s", raw)
	}
	if strings.Contains(string(raw), `"changes"`) {
		t.Fatalf("raw change list must not be persisted: %s", raw)
	}
	if !strings.Contains(string(raw), `"operationSummary": "update rule description"`) {
		t.Fatalf("safe summary missing from WAL: %s", raw)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(h.store.JournalPath)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("journal mode = %o, want 0600", info.Mode().Perm())
		}
		dirInfo, _ := os.Stat(h.store.StateDir)
		snapInfo, _ := os.Stat(h.store.SnapshotsDir)
		if dirInfo.Mode().Perm() != 0o700 || snapInfo.Mode().Perm() != 0o700 {
			t.Fatalf("state/snapshot directory modes = %o/%o, want 0700", dirInfo.Mode().Perm(), snapInfo.Mode().Perm())
		}
		entries, _ := os.ReadDir(h.store.StateDir)
		for _, entry := range entries {
			if strings.Contains(entry.Name(), ".tmp-") {
				t.Fatalf("temporary WAL file left behind: %s", entry.Name())
			}
		}
	}
}

func TestApplyRejectsMaskedCommitWhenFingerprintUnchanged(t *testing.T) {
	h := newHarness(t, nil)
	h.initialize(t)
	h.backend.mu.Lock()
	h.backend.applyFingerprint = "" // backend returns nil while VyOS commit script rejects the change
	h.backend.mu.Unlock()
	_, err := h.engine.Apply(context.Background(), "masked commit rejection", validChange())
	if CodeOf(err) != "APPLY_FAILED" {
		t.Fatalf("masked commit rejection must return APPLY_FAILED, got %v", err)
	}
	j := h.engine.Journal()
	if j.State != StateRolledBack || j.IsActive() || j.PostFingerprint != "" {
		t.Fatalf("unchanged masked commit must not enter probation: %+v", j)
	}
	if !strings.Contains(j.Error, "apply failed") || j.AppliedAt != nil || !j.ResolvedAt.Equal(h.clock.Now()) {
		t.Fatalf("unexpected journal for rejected no-op: %+v", j)
	}
	apply, load, confirm, save := h.backend.calls()
	if apply != 1 || load != 0 || confirm != 1 || save != 0 {
		t.Fatalf("unexpected side effects after masked rejection: apply=%d load=%d confirm=%d save=%d", apply, load, confirm, save)
	}
	onDisk, exists, loadErr := h.store.LoadJournal()
	if loadErr != nil || !exists || onDisk.State != StateRolledBack || onDisk.IsActive() {
		t.Fatalf("WAL must persist non-active rolled-back state: %+v exists=%t err=%v", onDisk, exists, loadErr)
	}
}

func TestApplyErrorReconciliation(t *testing.T) {
	ctx := context.Background()
	t.Run("unchanged pre config becomes rolled back", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.backend.mu.Lock()
		h.backend.applyErr = errors.New("rejected by validator")
		h.backend.mu.Unlock()
		_, err := h.engine.Apply(ctx, "bad change", validChange())
		if CodeOf(err) != "APPLY_FAILED" {
			t.Fatalf("expected APPLY_FAILED, got %v", err)
		}
		j := h.engine.Journal()
		if j.State != StateRolledBack || !strings.Contains(j.Error, "apply failed") {
			t.Fatalf("expected ROLLED_BACK after unchanged apply error, got %+v", j)
		}
		_, _, confirm, save := h.backend.calls()
		if confirm != 1 || save != 0 {
			t.Fatalf("unchanged failed apply should best-effort cancel timer only: confirm=%d save=%d", confirm, save)
		}
	})
	t.Run("partial configuration enters probation", func(t *testing.T) {
		h := newHarness(t, nil)
		h.initialize(t)
		h.backend.mu.Lock()
		h.backend.applyErr = errors.New("command masked failure")
		h.backend.applyErrSetsState = true
		h.backend.mu.Unlock()
		_, err := h.engine.Apply(ctx, "uncertain change", validChange())
		if CodeOf(err) != "APPLY_UNCERTAIN" {
			t.Fatalf("expected APPLY_UNCERTAIN, got %v", err)
		}
		j := h.engine.Journal()
		if j.State != StateProbation || j.PostFingerprint != "fp-post" || !j.IsActive() {
			t.Fatalf("partial apply must stay tracked as probation, got %+v", j)
		}
	})
}
