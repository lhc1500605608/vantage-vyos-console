package guard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"vantage/internal/vyos"
)

type Options struct {
	Clock  func() time.Time
	BootID string
	Logf   func(format string, args ...any)
}

type Engine struct {
	cfg     Config
	backend vyos.Backend
	store   *Store
	probe   HealthProbe
	clock   func() time.Time
	bootID  string
	logf    func(format string, args ...any)

	controlMu           sync.Mutex
	mu                  sync.RWMutex
	journal             Journal
	lastProbe           time.Time
	lastBaselineAttempt time.Time
}

type GuardError struct {
	Code    string
	Message string
	State   State
	TxID    string
}

func (e *GuardError) Error() string { return e.Message }

func CodeOf(err error) string {
	var guardErr *GuardError
	if errors.As(err, &guardErr) {
		return guardErr.Code
	}
	return "INTERNAL"
}

func guardErr(code, message string, journal Journal) *GuardError {
	return &GuardError{Code: code, Message: message, State: journal.State, TxID: journal.TxID}
}

func NewEngine(cfg Config, backend vyos.Backend, store *Store, probe HealthProbe, opts Options) (*Engine, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if backend == nil || store == nil || probe == nil {
		return nil, errors.New("backend, snapshot store and health probe are required")
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	if opts.BootID == "" {
		return nil, errors.New("boot id is required")
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	engine := &Engine{
		cfg: cfg, backend: backend, store: store, probe: probe,
		clock: opts.Clock, bootID: opts.BootID, logf: opts.Logf,
	}
	journal, exists, err := store.LoadJournal()
	if err != nil {
		return nil, err
	}
	if !exists {
		now := engine.now().UTC()
		journal = Journal{
			Version: JournalVersion, BootID: opts.BootID, State: StateIdle,
			CreatedAt: now, UpdatedAt: now,
		}
		if err := store.SaveJournal(journal); err != nil {
			return nil, err
		}
	}
	engine.journal = journal
	return engine, nil
}

func (e *Engine) now() time.Time { return e.clock() }

func (e *Engine) journalSnapshot() Journal {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.journal
}

// Journal returns the last durably persisted WAL entry.
func (e *Engine) Journal() Journal { return e.journalSnapshot() }

// Config returns a copy of the effective guard configuration.
func (e *Engine) Config() Config { return e.cfg }

func (e *Engine) persistLocked(journal Journal) error {
	if err := e.store.SaveJournal(journal); err != nil {
		return err
	}
	e.mu.Lock()
	e.journal = journal
	e.mu.Unlock()
	return nil
}

func sanitizeText(raw string, max int) string {
	raw = strings.TrimSpace(raw)
	var b strings.Builder
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
		if b.Len() >= max {
			break
		}
	}
	out := strings.TrimSpace(b.String())
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (e *Engine) ensureBaselineLocked(ctx context.Context) error {
	if e.store.HasLKG() {
		return nil
	}
	snapshot, err := e.backend.Capture(ctx)
	if err != nil {
		return err
	}
	if len(snapshot.Loadable()) == 0 {
		return errors.New("running configuration snapshot is empty")
	}
	_, err = e.store.Promote(snapshot, "baseline", e.now().UTC())
	return err
}

// Initialize reconciles the durable WAL with the router before the daemon
// reports readiness. It never overwrites a configuration that differs from the
// pre-transaction fingerprint after a reboot.
func (e *Engine) Initialize(ctx context.Context) error {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	now := e.now().UTC()
	if !j.IsActive() {
		if j.BootID != e.bootID {
			e.logf("event=boot_changed previous_boot=%s boot=%s state=%s", sanitizeText(j.BootID, 80), sanitizeText(e.bootID, 80), j.State)
			if j.State != StateRescueHold {
				j.BootID = e.bootID
			}
			j.UpdatedAt = now
			if err := e.persistLocked(j); err != nil {
				return err
			}
		}
		if err := e.ensureBaselineLocked(ctx); err != nil {
			e.logf("event=baseline_capture_deferred error=%q", sanitizeText(err.Error(), 240))
		}
		return nil
	}
	snapshot, err := e.backend.Capture(ctx)
	if err != nil {
		return fmt.Errorf("startup reconciliation requires running configuration: %w", err)
	}
	current := snapshot.Fingerprint
	if j.BootID != e.bootID {
		e.logf("event=boot_changed_during_transaction tx=%s previous_boot=%s boot=%s pre_match=%t", j.TxID, sanitizeText(j.BootID, 80), sanitizeText(e.bootID, 80), current == j.PreFingerprint)
		if current == j.PreFingerprint {
			resolved := now
			j.State = StateRolledBack
			j.Error = ""
			j.Reason = "startup reconciliation after reboot: running configuration matches pre-apply fingerprint"
			j.Deadline = time.Time{}
			j.ResolvedAt = &resolved
			j.UpdatedAt = now
			j.ConsecutiveFailures = 0
			j.LastProbeError = ""
			if err := e.persistLocked(j); err != nil {
				return err
			}
			e.logf("event=reconciled tx=%s result=ROLLED_BACK boot_changed=true", j.TxID)
			return nil
		}
		_, holdErr := e.holdLocked(j, "boot changed during an active transaction and running configuration differs from the pre-apply snapshot; manual inspection required", "startup reconciliation after reboot found configuration different from pre-apply fingerprint")
		return startupHoldResult(holdErr)
	}
	switch j.State {
	case StatePrepared:
		if current == j.PreFingerprint {
			if err := e.backend.Confirm(ctx); err != nil {
				e.logf("event=startup_confirm_cancel_error tx=%s error=%q", j.TxID, sanitizeText(err.Error(), 200))
			}
			resolved := now
			j.State = StateRolledBack
			j.Error = ""
			j.Reason = "startup reconciliation: running configuration matches pre-apply fingerprint"
			j.Deadline = time.Time{}
			j.ResolvedAt = &resolved
			j.UpdatedAt = now
			if err := e.persistLocked(j); err != nil {
				return err
			}
			e.logf("event=reconciled tx=%s result=ROLLED_BACK reason=prepared_pre_unchanged", j.TxID)
			return nil
		}
		if j.Retries >= e.cfg.RollbackMaxAttempts {
			_, holdErr := e.holdLocked(j, "previous rollback attempts are exhausted; manual inspection required", "startup reconciliation found rollback attempts exhausted")
			return startupHoldResult(holdErr)
		}
		appliedAt := now
		j.PostFingerprint = current
		j.State = StateProbation
		j.AppliedAt = &appliedAt
		if j.Deadline.IsZero() {
			j.Deadline = appliedAt.Add(e.cfg.Probation)
		}
		j.UpdatedAt = now
		if err := e.persistLocked(j); err != nil {
			return err
		}
		e.logf("event=reconciled tx=%s result=PROBATION reason=prepared_change_detected", j.TxID)
	case StateApplied, StateProbation:
		if current == j.PreFingerprint {
			if err := e.backend.Confirm(ctx); err != nil {
				e.logf("event=startup_confirm_cancel_error tx=%s error=%q", j.TxID, sanitizeText(err.Error(), 200))
			}
			resolved := now
			j.State = StateRolledBack
			j.Error = ""
			j.Reason = "startup reconciliation: running configuration already matches pre-apply fingerprint"
			j.Deadline = time.Time{}
			j.ResolvedAt = &resolved
			j.UpdatedAt = now
			j.ConsecutiveFailures = 0
			j.LastProbeError = ""
			if err := e.persistLocked(j); err != nil {
				return err
			}
			e.logf("event=reconciled tx=%s result=ROLLED_BACK reason=already_restored", j.TxID)
			return nil
		}
		if j.PostFingerprint != "" && current != j.PostFingerprint {
			_, holdErr := e.holdLocked(j, "running configuration changed during probation and matches neither pre nor post fingerprint; manual inspection required", "startup reconciliation detected configuration drift")
			return startupHoldResult(holdErr)
		}
		if j.Retries >= e.cfg.RollbackMaxAttempts {
			_, holdErr := e.holdLocked(j, "rollback attempts are exhausted; manual inspection required", "startup reconciliation found rollback attempts exhausted")
			return startupHoldResult(holdErr)
		}
		if j.PostFingerprint == "" {
			j.PostFingerprint = current
		}
		j.State = StateProbation
		j.UpdatedAt = now
		if err := e.persistLocked(j); err != nil {
			return err
		}
		e.lastProbe = time.Time{}
		e.logf("event=reconciled tx=%s result=PROBATION resumed=true retries=%d", j.TxID, j.Retries)
	}
	return nil
}

// startupHoldResult keeps the daemon serving status after a safe RESCUE_HOLD
// is durably recorded; only a failed WAL write should abort startup.
func startupHoldResult(err error) error {
	if err != nil && CodeOf(err) == "JOURNAL_WRITE_FAILED" {
		return err
	}
	return nil
}

func (e *Engine) holdLocked(j Journal, publicMessage, walReason string) (Journal, error) {
	now := e.now().UTC()
	j.State = StateRescueHold
	j.Deadline = time.Time{}
	j.ResolvedAt = &now
	j.UpdatedAt = now
	j.Error = sanitizeText(walReason, 280)
	if err := e.persistLocked(j); err != nil {
		return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "failed to persist RESCUE_HOLD journal: " + err.Error(), State: j.State, TxID: j.TxID}
	}
	e.logf("event=rescue_hold tx=%s error=%q", j.TxID, j.Error)
	return j, &GuardError{Code: "ROLLBACK_FAILED", Message: publicMessage, State: j.State, TxID: j.TxID}
}

// Apply validates and journals a transaction before touching VyOS.
func (e *Engine) Apply(ctx context.Context, summary string, changes []vyos.Change) (Journal, error) {
	safeSummary, err := vyos.NormalizeSummary(summary)
	if err != nil {
		return Journal{}, &GuardError{Code: "INVALID_CHANGE", Message: err.Error()}
	}
	if err := vyos.ValidateChanges(changes); err != nil {
		return Journal{}, &GuardError{Code: "INVALID_CHANGE", Message: err.Error()}
	}
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	current := e.journalSnapshot()
	if current.IsActive() {
		return current, &GuardError{Code: "ACTIVE_TRANSACTION", Message: "another transaction is already in progress", State: current.State, TxID: current.TxID}
	}
	txID, err := NewTxID()
	if err != nil {
		return current, &GuardError{Code: "INTERNAL", Message: "failed to allocate transaction id", State: current.State}
	}
	now := e.now().UTC()
	pre, err := e.backend.Capture(ctx)
	if err != nil {
		return current, &GuardError{Code: "CAPTURE_FAILED", Message: "cannot capture running configuration before apply: " + sanitizeText(err.Error(), 260), State: current.State}
	}
	if len(pre.Loadable()) == 0 || pre.Fingerprint == "" {
		return current, &GuardError{Code: "CAPTURE_FAILED", Message: "running configuration capture was empty", State: current.State}
	}
	preName, err := e.store.SavePreSnapshot(txID, pre.Loadable())
	if err != nil {
		return current, &GuardError{Code: "SNAPSHOT_FAILED", Message: sanitizeText(err.Error(), 260), State: current.State}
	}
	if !e.store.HasLKG() {
		if _, err := e.store.Promote(pre, txID, now); err != nil {
			return current, &GuardError{Code: "SNAPSHOT_FAILED", Message: "failed to create initial LKG baseline: " + sanitizeText(err.Error(), 220), State: current.State}
		}
	}
	baseline, probeErr := e.probe.Capture(ctx, e.cfg)
	if probeErr != nil {
		if ctx.Err() != nil {
			return current, ctx.Err()
		}
		e.logf("event=preflight_probe_error tx=%s error=%q", txID, sanitizeText(probeErr.Error(), 200))
		baseline = ProbeBaseline{Interface: e.cfg.Interface, Ports: append([]int(nil), e.cfg.ManagementPorts...), Healthy: false, CapturedAt: now}
	}
	deadline := now.Add(e.cfg.Probation)
	j := Journal{
		Version: JournalVersion, TxID: txID, Origin: "api", BootID: e.bootID, State: StatePrepared,
		PreFingerprint: pre.Fingerprint, PostFingerprint: "", OperationSummary: safeSummary,
		CreatedAt: now, Deadline: deadline, UpdatedAt: now, Retries: 0, Error: "",
		PreSnapshot: preName, ConfirmMinutes: e.cfg.ConfirmMinutes, Baseline: &baseline,
	}
	if err := e.persistLocked(j); err != nil {
		return current, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "refusing to modify VyOS because the PREPARED WAL entry could not be persisted", State: current.State}
	}
	applyErr := e.backend.Apply(ctx, changes, e.cfg.ConfirmMinutes)
	if applyErr != nil {
		return e.handleApplyFailureLocked(ctx, j, applyErr)
	}
	post, captureErr := e.backend.Capture(ctx)
	if captureErr != nil {
		e.logf("event=post_capture_error tx=%s error=%q", txID, sanitizeText(captureErr.Error(), 200))
		return e.handleApplyFailureLocked(ctx, j, fmt.Errorf("post-apply configuration capture failed: %w", captureErr))
	}
	if post.Fingerprint == j.PreFingerprint {
		// VyOS' commit-confirm helper can return success even when commit scripts
		// reject the change (ERROR_COMMIT); the authoritative postcondition is
		// the running-config fingerprint. Never enter PROBATION for a no-op.
		return e.handleApplyFailureLocked(ctx, j, errors.New("no effective configuration change after commit-confirm; VyOS may have rejected the commit"))
	}
	appliedAt := e.now().UTC()
	postFingerprint := post.Fingerprint
	j.State = StateApplied
	j.PostFingerprint = postFingerprint
	j.AppliedAt = &appliedAt
	j.Deadline = appliedAt.Add(e.cfg.Probation)
	j.UpdatedAt = appliedAt
	if err := e.persistLocked(j); err != nil {
		// The native timer is armed, so the safest response to losing WAL
		// durability is an immediate local rollback, not an untracked change.
		e.logf("event=journal_applied_error tx=%s error=%q", txID, sanitizeText(err.Error(), 200))
		rolled, rollbackErr := e.rollbackLocked(ctx, j, "journal persistence failed immediately after apply")
		if rollbackErr != nil {
			return rolled, rollbackErr
		}
		return rolled, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "could not journal APPLIED; local rollback completed", State: rolled.State, TxID: txID}
	}
	j.State = StateProbation
	j.UpdatedAt = e.now().UTC()
	if err := e.persistLocked(j); err != nil {
		return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "configuration applied and journaled as APPLIED, but PROBATION transition was not durable", State: StateProbation, TxID: txID}
	}
	e.lastProbe = e.now()
	e.logf("event=applied tx=%s state=PROBATION deadline=%s changes=%d", txID, j.Deadline.Format(time.RFC3339Nano), len(changes))
	return j, nil
}

func (e *Engine) handleApplyFailureLocked(ctx context.Context, j Journal, applyErr error) (Journal, error) {
	e.logf("event=apply_error tx=%s error=%q", j.TxID, sanitizeText(applyErr.Error(), 240))
	if ctx.Err() != nil {
		// Shutdown/cancellation leaves PREPARED on disk for startup reconciliation.
		return j, &GuardError{Code: "APPLY_UNCERTAIN", Message: "apply was cancelled before its result could be verified; journal remains PREPARED", State: StatePrepared, TxID: j.TxID}
	}
	current, err := e.backend.Capture(ctx)
	if err != nil {
		return j, &GuardError{Code: "APPLY_UNCERTAIN", Message: "apply reported an error and the resulting configuration could not be inspected; journal remains PREPARED", State: StatePrepared, TxID: j.TxID}
	}
	if current.Fingerprint == j.PreFingerprint {
		if confirmErr := e.backend.Confirm(ctx); confirmErr != nil {
			e.logf("event=apply_failure_confirm_error tx=%s error=%q", j.TxID, sanitizeText(confirmErr.Error(), 200))
		}
		now := e.now().UTC()
		j.State = StateRolledBack
		j.Error = "commit-confirm apply failed; running configuration is unchanged"
		j.Reason = "apply failed before a configuration change was observed"
		j.Deadline = time.Time{}
		j.ResolvedAt = &now
		j.UpdatedAt = now
		if persistErr := e.persistLocked(j); persistErr != nil {
			return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "apply failed and WAL update also failed", State: j.State, TxID: j.TxID}
		}
		return j, &GuardError{Code: "APPLY_FAILED", Message: "VyOS did not apply the change: " + sanitizeText(applyErr.Error(), 240), State: j.State, TxID: j.TxID}
	}
	// The command failed part-way but the running tree differs from pre. Track
	// it as an active probation so it is rolled back rather than abandoning it.
	appliedAt := e.now().UTC()
	j.State = StateProbation
	j.PostFingerprint = current.Fingerprint
	j.AppliedAt = &appliedAt
	j.Deadline = appliedAt.Add(e.cfg.Probation)
	j.UpdatedAt = appliedAt
	j.Error = "apply returned an error after a configuration change was detected"
	if persistErr := e.persistLocked(j); persistErr != nil {
		return j, &GuardError{Code: "APPLY_UNCERTAIN", Message: "apply failed after changing configuration and WAL update failed", State: StatePrepared, TxID: j.TxID}
	}
	e.lastProbe = e.now()
	return j, &GuardError{Code: "APPLY_UNCERTAIN", Message: "apply reported an error after a configuration change was detected; transaction is in PROBATION and can be confirmed or rolled back", State: StateProbation, TxID: j.TxID}
}

// Confirm verifies the post-change config, cancels the native timer, saves the
// startup config and only then promotes the LKG snapshot.
func (e *Engine) Confirm(ctx context.Context, expectedTxID string) (Journal, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	if !j.IsActive() {
		return j, &GuardError{Code: "NO_ACTIVE_TRANSACTION", Message: "there is no active transaction to confirm", State: j.State, TxID: j.TxID}
	}
	if j.State == StatePrepared {
		return j, &GuardError{Code: "NOT_APPLIED", Message: "transaction has not been applied yet", State: j.State, TxID: j.TxID}
	}
	if expectedTxID != "" && expectedTxID != j.TxID {
		return j, &GuardError{Code: "TX_MISMATCH", Message: "the active transaction id does not match", State: j.State, TxID: j.TxID}
	}
	if !j.Deadline.IsZero() && !e.now().Before(j.Deadline) {
		rolled, rollbackErr := e.rollbackLocked(ctx, j, "confirmation deadline expired before confirm")
		if rollbackErr != nil {
			return rolled, rollbackErr
		}
		return rolled, &GuardError{Code: "CONFIRM_EXPIRED", Message: "the confirmation window expired; the transaction was rolled back", State: rolled.State, TxID: rolled.TxID}
	}
	snapshot, err := e.backend.Capture(ctx)
	if err != nil {
		return j, &GuardError{Code: "CAPTURE_FAILED", Message: "cannot verify running configuration before confirm: " + sanitizeText(err.Error(), 220), State: j.State, TxID: j.TxID}
	}
	if j.PostFingerprint == "" {
		j.PostFingerprint = snapshot.Fingerprint
	}
	if snapshot.Fingerprint != j.PostFingerprint {
		if snapshot.Fingerprint == j.PreFingerprint {
			if confirmErr := e.backend.Confirm(ctx); confirmErr != nil {
				e.logf("event=already_reverted_confirm_error tx=%s error=%q", j.TxID, sanitizeText(confirmErr.Error(), 200))
			}
			now := e.now().UTC()
			resolved := now
			j.State = StateRolledBack
			j.Error = ""
			j.Reason = "confirm observed running configuration already reverted to pre-apply fingerprint"
			j.Deadline = time.Time{}
			j.ResolvedAt = &resolved
			j.UpdatedAt = now
			j.ConsecutiveFailures = 0
			j.LastProbeError = ""
			if persistErr := e.persistLocked(j); persistErr != nil {
				return j, persistErr
			}
			return j, &GuardError{Code: "CONFIG_ALREADY_REVERTED", Message: "running configuration already matches the pre-apply baseline; nothing was confirmed", State: j.State, TxID: j.TxID}
		}
		held, holdErr := e.holdLocked(j, "running configuration differs from the applied post-change fingerprint; refusing to confirm or promote it", "confirm detected configuration drift; neither confirm nor rollback was attempted")
		return held, holdErr
	}
	if err := e.backend.Confirm(ctx); err != nil {
		return j, &GuardError{Code: "CONFIRM_FAILED", Message: "VyOS did not accept confirm; transaction remains in PROBATION: " + sanitizeText(err.Error(), 220), State: j.State, TxID: j.TxID}
	}
	var saveErr error
	for attempt := 0; attempt < 3; attempt++ {
		if saveErr = e.backend.Save(ctx); saveErr == nil {
			break
		}
		if attempt < 2 {
			if err := sleepContext(ctx, e.cfg.RetryDelay); err != nil {
				return j, &GuardError{Code: "SAVE_FAILED", Message: "save interrupted after native confirm; transaction remains PROBATION in the WAL", State: j.State, TxID: j.TxID}
			}
		}
	}
	if saveErr != nil {
		j.Error = "native confirm succeeded but startup config save failed"
		j.State = StateProbation
		held, heldErr := e.holdLocked(j, "commit was confirmed but saving the startup configuration failed; running config is active but not persisted", "commit confirmed and native timer cancelled, but startup config save failed")
		return held, heldErr
	}
	now := e.now().UTC()
	info, err := e.store.Promote(snapshot, j.TxID, now)
	if err != nil {
		e.logf("event=lkg_promote_error tx=%s error=%q", j.TxID, sanitizeText(err.Error(), 200))
		held, heldErr := e.holdLocked(j, "configuration was confirmed and saved but the LKG snapshot could not be promoted; manual inspection required", "commit confirmed and saved, but LKG promotion failed")
		return held, heldErr
	}
	j.State = StateCommitted
	j.PostFingerprint = snapshot.Fingerprint
	j.UpdatedAt = now
	j.ResolvedAt = &now
	j.Deadline = time.Time{}
	j.Error = ""
	j.Reason = "confirmed"
	j.ConsecutiveFailures = 0
	j.LastProbeError = ""
	if err := e.persistLocked(j); err != nil {
		e.logf("event=committed_journal_error tx=%s error=%q promoted=%s", j.TxID, sanitizeText(err.Error(), 200), info.Name)
		return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "configuration and LKG snapshot were committed, but the COMMITTED journal update failed", State: StateProbation, TxID: j.TxID}
	}
	e.store.PrunePreSnapshots(10, "")
	e.logf("event=committed tx=%s lkg=%s", j.TxID, info.Name)
	return j, nil
}

func (e *Engine) verifyFingerprintLocked(ctx context.Context, expected string) (bool, error) {
	var lastErr error
	deadline := time.Now().Add(e.cfg.VerifyTimeout)
	fpCapturer, hasFastFP := e.backend.(vyos.FingerprintCapturer)
	for attempt := 0; attempt < 4; attempt++ {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		var fp string
		var err error
		if hasFastFP {
			fp, err = fpCapturer.CaptureFingerprint(ctx)
		} else {
			var snapshot vyos.Snapshot
			snapshot, err = e.backend.Capture(ctx)
			fp = snapshot.Fingerprint
		}
		if err == nil && fp == expected {
			return true, nil
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = errors.New("fingerprint mismatch")
		}
		if attempt == 3 || !time.Now().Before(deadline) {
			break
		}
		delay := e.cfg.RetryDelay
		if delay > 250*time.Millisecond {
			delay = 250 * time.Millisecond
		}
		if err := sleepContext(ctx, delay); err != nil {
			return false, err
		}
	}
	return false, lastErr
}

func (e *Engine) rollbackLocked(ctx context.Context, j Journal, reason string) (Journal, error) {
	if !j.IsActive() {
		return j, &GuardError{Code: "NO_ACTIVE_TRANSACTION", Message: "there is no active transaction to roll back", State: j.State, TxID: j.TxID}
	}
	path, err := e.store.PreSnapshotPath(j.PreSnapshot)
	if err != nil {
		j.Error = "pre-apply snapshot is unavailable"
		held, _ := e.holdLocked(j, "cannot roll back because the immutable pre-apply snapshot is unavailable; native fallback left armed", "pre-apply snapshot unavailable: "+sanitizeText(err.Error(), 180))
		return held, &GuardError{Code: "ROLLBACK_FAILED", Message: "cannot roll back because the pre-apply snapshot is unavailable; native commit-confirm fallback was left armed", State: held.State, TxID: j.TxID}
	}
	safeReason := sanitizeText(reason, 220)
	for j.Retries < e.cfg.RollbackMaxAttempts {
		if ctx.Err() != nil {
			return j, &GuardError{Code: "ROLLBACK_FAILED", Message: "rollback was interrupted before an attempt could start", State: j.State, TxID: j.TxID}
		}
		j.Retries++
		j.Error = fmt.Sprintf("rollback attempt %d in progress", j.Retries)
		j.UpdatedAt = e.now().UTC()
		if err := e.persistLocked(j); err != nil {
			return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "cannot persist rollback attempt to WAL", State: j.State, TxID: j.TxID}
		}
		loadErr := e.backend.LoadCommit(ctx, path)
		verified, verifyErr := e.verifyFingerprintLocked(ctx, j.PreFingerprint)
		if !verified {
			detail := "fingerprint mismatch"
			if loadErr != nil {
				detail = sanitizeText(loadErr.Error(), 180)
			} else if verifyErr != nil {
				detail = sanitizeText(verifyErr.Error(), 180)
			}
			e.logf("event=rollback_attempt_failed tx=%s attempt=%d detail=%q", j.TxID, j.Retries, detail)
			j.Error = fmt.Sprintf("rollback attempt %d failed to restore pre-apply fingerprint", j.Retries)
			j.UpdatedAt = e.now().UTC()
			if persistErr := e.persistLocked(j); persistErr != nil {
				return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "rollback failed and WAL update failed", State: j.State, TxID: j.TxID}
			}
			if ctx.Err() != nil {
				return j, &GuardError{Code: "ROLLBACK_FAILED", Message: "rollback was interrupted; attempt recorded in WAL", State: j.State, TxID: j.TxID}
			}
			if j.Retries < e.cfg.RollbackMaxAttempts {
				if err := sleepContext(ctx, e.cfg.RetryDelay); err != nil {
					return j, &GuardError{Code: "ROLLBACK_FAILED", Message: "rollback retry interrupted", State: j.State, TxID: j.TxID}
				}
				continue
			}
			break
		}
		// The running fingerprint matches pre. Cancel the native commit-confirm
		// timer now; never issue confirm unless that verification succeeded.
		confirmed := false
		var confirmErr error
		for attempt := 0; attempt < 2; attempt++ {
			confirmErr = e.backend.Confirm(ctx)
			if confirmErr == nil {
				confirmed = true
				break
			}
			if ctx.Err() != nil {
				break
			}
			if attempt == 0 {
				if err := sleepContext(ctx, e.cfg.RetryDelay); err != nil {
					break
				}
			}
		}
		if !confirmed {
			now := e.now().UTC()
			j.State = StateRescueHold
			j.Deadline = time.Time{}
			j.ResolvedAt = &now
			j.UpdatedAt = now
			j.Error = "rollback verified pre-apply fingerprint but native confirm failed: " + sanitizeText(confirmErr.Error(), 140)
			if err := e.persistLocked(j); err != nil {
				return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "confirm failure and WAL write failure", State: StateRescueHold, TxID: j.TxID}
			}
			e.logf("event=rollback_confirm_failed tx=%s state=RESCUE_HOLD error=%q", j.TxID, sanitizeText(confirmErr.Error(), 160))
			return j, &GuardError{Code: "ROLLBACK_CONFIRM_FAILED", Message: "configuration was restored but the native timer could not be cancelled; RESCUE_HOLD recorded", State: StateRescueHold, TxID: j.TxID}
		}
		now := e.now().UTC()
		resolved := now
		j.State = StateRolledBack
		j.Error = ""
		j.Reason = safeReason
		j.Deadline = time.Time{}
		j.ResolvedAt = &resolved
		j.UpdatedAt = now
		j.ConsecutiveFailures = 0
		j.LastProbeError = ""
		if err := e.persistLocked(j); err != nil {
			return j, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "rollback finished and native timer cancelled, but ROLLED_BACK WAL update failed", State: StateRolledBack, TxID: j.TxID}
		}
		e.store.PrunePreSnapshots(10, "")
		e.logf("event=rolled_back tx=%s attempts=%d native_confirm=cancelled reason=%q", j.TxID, j.Retries, safeReason)
		return j, nil
	}
	held, _ := e.holdLocked(j, fmt.Sprintf("local rollback failed after %d attempt(s); native commit-confirm fallback was deliberately left armed", j.Retries), fmt.Sprintf("rollback failed after %d attempt(s); native commit-confirm left armed without confirm", j.Retries))
	return held, &GuardError{Code: "ROLLBACK_FAILED", Message: fmt.Sprintf("local rollback failed after %d attempt(s); native commit-confirm fallback was left armed", j.Retries), State: held.State, TxID: j.TxID}
}

// RollbackNow performs an explicit operator rollback of the active transaction.
// An optional expected transaction id prevents a stale client from rolling back
// a newer transaction.
func (e *Engine) RollbackNow(ctx context.Context, expectedTxID string) (Journal, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	if !j.IsActive() {
		return j, &GuardError{Code: "NO_ACTIVE_TRANSACTION", Message: "there is no active transaction to roll back", State: j.State, TxID: j.TxID}
	}
	if expectedTxID != "" && expectedTxID != j.TxID {
		return j, &GuardError{Code: "TX_MISMATCH", Message: "the active transaction id does not match", State: j.State, TxID: j.TxID}
	}
	return e.rollbackLocked(ctx, j, "manual rollback requested by administrator")
}

func (e *Engine) reconcilePreparedLocked(ctx context.Context, j Journal) {
	snapshot, err := e.backend.Capture(ctx)
	if err != nil {
		return
	}
	now := e.now().UTC()
	if snapshot.Fingerprint == j.PreFingerprint {
		if confirmErr := e.backend.Confirm(ctx); confirmErr != nil {
			e.logf("event=prepared_reconcile_confirm_error tx=%s error=%q", j.TxID, sanitizeText(confirmErr.Error(), 180))
		}
		resolved := now
		j.State = StateRolledBack
		j.Error = ""
		j.Reason = "reconciliation found pre-apply configuration unchanged"
		j.Deadline = time.Time{}
		j.ResolvedAt = &resolved
		j.UpdatedAt = now
		if persistErr := e.persistLocked(j); persistErr != nil {
			e.logf("event=journal_error tx=%s error=%q", j.TxID, sanitizeText(persistErr.Error(), 180))
		}
		return
	}
	if j.Retries >= e.cfg.RollbackMaxAttempts {
		_, _ = e.holdLocked(j, "rollback attempts exhausted while reconciling PREPARED transaction", "reconciliation found rollback attempts exhausted")
		return
	}
	j.State = StateProbation
	j.PostFingerprint = snapshot.Fingerprint
	j.AppliedAt = &now
	j.Deadline = now.Add(e.cfg.Probation)
	j.UpdatedAt = now
	j.Error = ""
	if persistErr := e.persistLocked(j); persistErr != nil {
		e.logf("event=journal_error tx=%s error=%q", j.TxID, sanitizeText(persistErr.Error(), 180))
		return
	}
	e.lastProbe = e.now()
	e.logf("event=reconciled_prepared tx=%s result=PROBATION", j.TxID)
}

// Tick advances deadlines and health probes. It must never be invoked for a
// terminal state other than the lazy initial-baseline capture.
func (e *Engine) Tick(ctx context.Context) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	now := e.now()
	if !j.IsActive() {
		if !e.store.HasLKG() {
			if e.lastBaselineAttempt.IsZero() || now.Sub(e.lastBaselineAttempt) >= 10*time.Second {
				e.lastBaselineAttempt = now
				if err := e.ensureBaselineLocked(ctx); err != nil {
					e.logf("event=baseline_capture_deferred error=%q", sanitizeText(err.Error(), 200))
				}
			}
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	if j.State == StatePrepared {
		e.reconcilePreparedLocked(ctx, j)
		return
	}
	if !j.Deadline.IsZero() && !now.Before(j.Deadline) {
		if _, err := e.rollbackLocked(ctx, j, "confirmation deadline expired unconfirmed"); err != nil {
			e.logf("event=auto_rollback_deadline_error tx=%s code=%s", j.TxID, CodeOf(err))
		}
		return
	}
	if j.State == StateApplied {
		j.State = StateProbation
		j.UpdatedAt = now.UTC()
		if err := e.persistLocked(j); err != nil {
			e.logf("event=journal_error tx=%s error=%q", j.TxID, sanitizeText(err.Error(), 180))
			return
		}
	}
	if j.Baseline == nil || !j.Baseline.Healthy {
		return
	}
	if !e.lastProbe.IsZero() && now.Sub(e.lastProbe) < e.cfg.ProbeInterval {
		return
	}
	e.lastProbe = now
	result := e.probe.Check(ctx, *j.Baseline, e.cfg)
	if ctx.Err() != nil {
		return
	}
	checkedAt := e.now().UTC()
	j.LastProbeAt = &checkedAt
	j.UpdatedAt = checkedAt
	if result.Healthy {
		j.ConsecutiveFailures = 0
		j.LastProbeError = ""
		if err := e.persistLocked(j); err != nil {
			e.logf("event=journal_error tx=%s error=%q", j.TxID, sanitizeText(err.Error(), 180))
		}
		return
	}
	j.ConsecutiveFailures++
	j.LastProbeError = sanitizeText(result.Detail, 200)
	if j.ConsecutiveFailures >= e.cfg.FailThreshold {
		e.logf("event=health_threshold tx=%s failures=%d detail=%q", j.TxID, j.ConsecutiveFailures, j.LastProbeError)
		j.Error = "health probe threshold reached"
		if _, err := e.rollbackLocked(ctx, j, "health probe failures: "+j.LastProbeError); err != nil {
			e.logf("event=auto_rollback_health_error tx=%s code=%s", j.TxID, CodeOf(err))
		}
		return
	}
	if err := e.persistLocked(j); err != nil {
		e.logf("event=journal_error tx=%s error=%q", j.TxID, sanitizeText(err.Error(), 180))
	}
}

// RestoreResult describes a verified offline/online restore of the LKG snapshot.
type RestoreResult struct {
	SnapshotName string `json:"snapshotName"`
	Fingerprint  string `json:"fingerprint"`
	Saved        bool   `json:"saved"`
	State        State  `json:"state"`
}

// RestoreLKG restores and verifies the last-known-good snapshot. It is an
// explicit administrator action and is refused while a transaction is active.
func (e *Engine) RestoreLKG(ctx context.Context, requested ...string) (RestoreResult, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	if j.IsActive() {
		return RestoreResult{}, &GuardError{Code: "RESTORE_BUSY", Message: "rollback or confirm the active transaction before restoring LKG", State: j.State, TxID: j.TxID}
	}
	latest, _, err := e.store.Latest()
	if err != nil {
		return RestoreResult{}, &GuardError{Code: "SNAPSHOT_MISSING", Message: "no LKG snapshot is available", State: j.State, TxID: j.TxID}
	}
	info := latest
	if len(requested) > 0 && requested[0] != "" && requested[0] != "lkg.boot" {
		wanted := filepath.Base(requested[0])
		found := false
		if list, listErr := e.store.List(); listErr == nil {
			for _, candidate := range list {
				if candidate.Name == wanted {
					info = candidate
					found = true
					break
				}
			}
		}
		if !found {
			return RestoreResult{}, &GuardError{Code: "SNAPSHOT_MISSING", Message: "requested LKG snapshot is not in the retained snapshot list", State: j.State, TxID: j.TxID}
		}
	}
	if info.Fingerprint == "" {
		return RestoreResult{}, &GuardError{Code: "SNAPSHOT_METADATA_MISSING", Message: "LKG snapshot has no recorded fingerprint and cannot be verified", State: j.State, TxID: j.TxID}
	}
	path := filepath.Join(e.store.SnapshotsDir, info.Name)
	loadErr := e.backend.LoadCommit(ctx, path)
	verified, verifyErr := e.verifyFingerprintLocked(ctx, info.Fingerprint)
	if !verified {
		detail := "running configuration fingerprint mismatch"
		if loadErr != nil {
			detail = sanitizeText(loadErr.Error(), 200)
		} else if verifyErr != nil {
			detail = sanitizeText(verifyErr.Error(), 200)
		}
		_, _ = e.holdLocked(j, "LKG restore could not be verified; native confirm was not sent: "+detail, "restore-lkg verification failed: "+detail)
		return RestoreResult{}, &GuardError{Code: "RESTORE_VERIFY_FAILED", Message: "LKG restore could not be verified; native confirm was not sent: " + detail, State: StateRescueHold, TxID: j.TxID}
	}
	if err := e.backend.Confirm(ctx); err != nil {
		held, _ := e.holdLocked(j, "LKG was loaded and verified but native confirm failed; startup config was not saved", "restore-lkg: native confirm failed after verified restore")
		return RestoreResult{}, &GuardError{Code: "RESTORE_CONFIRM_FAILED", Message: "LKG was restored but the pending timer could not be cancelled: " + sanitizeText(err.Error(), 180), State: held.State, TxID: j.TxID}
	}
	if err := e.backend.Save(ctx); err != nil {
		held, _ := e.holdLocked(j, "LKG was restored and verified but saving startup configuration failed", "restore-lkg: save failed after verified restore")
		return RestoreResult{}, &GuardError{Code: "RESTORE_SAVE_FAILED", Message: "LKG was restored but startup configuration could not be saved: " + sanitizeText(err.Error(), 180), State: held.State, TxID: j.TxID}
	}
	now := e.now().UTC()
	resolved := now
	j.State = StateRolledBack
	j.Error = ""
	j.Reason = "restore-lkg verified snapshot " + info.Name
	j.Deadline = time.Time{}
	j.ResolvedAt = &resolved
	j.UpdatedAt = now
	j.ConsecutiveFailures = 0
	j.LastProbeError = ""
	if err := e.persistLocked(j); err != nil {
		return RestoreResult{}, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "LKG restore succeeded but journal update failed", State: j.State, TxID: j.TxID}
	}
	e.logf("event=restore_lkg snapshot=%s fingerprint=%s state=%s", info.Name, info.Fingerprint, j.State)
	return RestoreResult{SnapshotName: info.Name, Fingerprint: info.Fingerprint, Saved: true, State: j.State}, nil
}

// AdoptBaseline captures the current running configuration as the new LKG.
func (e *Engine) AdoptBaseline(ctx context.Context) (SnapshotInfo, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	j := e.journalSnapshot()
	if j.IsActive() {
		return SnapshotInfo{}, &GuardError{Code: "ACTIVE_TRANSACTION", Message: "cannot adopt a baseline while a transaction is active", State: j.State, TxID: j.TxID}
	}
	snapshot, err := e.backend.Capture(ctx)
	if err != nil {
		return SnapshotInfo{}, &GuardError{Code: "CAPTURE_FAILED", Message: "cannot capture running configuration: " + sanitizeText(err.Error(), 220), State: j.State, TxID: j.TxID}
	}
	if len(snapshot.Loadable()) == 0 || snapshot.Fingerprint == "" {
		return SnapshotInfo{}, &GuardError{Code: "CAPTURE_FAILED", Message: "running configuration capture was empty", State: j.State, TxID: j.TxID}
	}
	hexPart, err := randomHex(6)
	if err != nil {
		return SnapshotInfo{}, err
	}
	now := e.now().UTC()
	info, err := e.store.Promote(snapshot, "adopt-"+hexPart, now)
	if err != nil {
		return SnapshotInfo{}, &GuardError{Code: "SNAPSHOT_FAILED", Message: "cannot promote baseline: " + sanitizeText(err.Error(), 220), State: j.State, TxID: j.TxID}
	}
	resolved := now
	j.State = StateIdle
	j.Error = ""
	j.Reason = "baseline adopted: " + info.Name
	j.Deadline = time.Time{}
	j.ResolvedAt = &resolved
	j.UpdatedAt = now
	j.BootID = e.bootID
	j.ConsecutiveFailures = 0
	j.LastProbeError = ""
	if err := e.persistLocked(j); err != nil {
		return SnapshotInfo{}, &GuardError{Code: "JOURNAL_WRITE_FAILED", Message: "baseline snapshot promoted but journal update failed", State: j.State, TxID: j.TxID}
	}
	e.logf("event=baseline_adopted snapshot=%s fingerprint=%s", info.Name, info.Fingerprint)
	return info, nil
}

func (e *Engine) Snapshots() ([]SnapshotInfo, error) {
	return e.store.List()
}

// Diff describes the target snapshot relative to the current running config.
type DiffResult struct {
	SnapshotName       string `json:"snapshotName"`
	TargetFingerprint  string `json:"targetFingerprint"`
	CurrentFingerprint string `json:"currentFingerprint"`
	Text               string `json:"text"`
	Truncated          bool   `json:"truncated"`
}

func splitConfigLines(raw []byte) []string {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

func RedactedSetDiff(currentBytes, targetBytes []byte) ([]string, bool) {
	currentLines := splitConfigLines(currentBytes)
	targetLines := splitConfigLines(targetBytes)
	targetCounts := map[string]int{}
	for _, line := range targetLines {
		targetCounts[line]++
	}
	removed := []string{}
	for _, line := range currentLines {
		if targetCounts[line] > 0 {
			targetCounts[line]--
		} else {
			removed = append(removed, "- "+vyos.RedactCommandLine(line))
		}
	}
	remainingCurrent := map[string]int{}
	for _, line := range currentLines {
		remainingCurrent[line]++
	}
	added := []string{}
	for _, line := range targetLines {
		if remainingCurrent[line] > 0 {
			remainingCurrent[line]--
		} else {
			added = append(added, "+ "+vyos.RedactCommandLine(line))
		}
	}
	const maxLines = 300
	all := append(removed, added...)
	truncated := false
	if len(all) > maxLines {
		all = all[:maxLines]
		truncated = true
	}
	return all, truncated
}

func (e *Engine) Diff(ctx context.Context, name string) (DiffResult, error) {
	e.controlMu.Lock()
	defer e.controlMu.Unlock()
	if name == "" {
		info, _, err := e.store.Latest()
		if err != nil {
			return DiffResult{}, &GuardError{Code: "SNAPSHOT_MISSING", Message: "no LKG snapshot is available"}
		}
		name = info.Name
	}
	target, err := e.store.ReadLKGCommands(name)
	if err != nil {
		return DiffResult{}, &GuardError{Code: "SNAPSHOT_MISSING", Message: "snapshot diff preview is unavailable: " + sanitizeText(err.Error(), 160)}
	}
	current, err := e.backend.Capture(ctx)
	if err != nil {
		return DiffResult{}, &GuardError{Code: "CAPTURE_FAILED", Message: "cannot capture current running configuration: " + sanitizeText(err.Error(), 200)}
	}
	lines, truncated := RedactedSetDiff(current.Commands, target)
	text := "(no configuration differences)"
	if len(lines) > 0 {
		text = strings.Join(lines, "\n")
	}
	if truncated {
		text += "\n... diff truncated at 300 lines ..."
	}
	return DiffResult{SnapshotName: filepath.Base(name), TargetFingerprint: e.store.FingerprintFor(name), CurrentFingerprint: current.Fingerprint, Text: text, Truncated: truncated}, nil
}

type Status struct {
	State               State          `json:"state"`
	Active              bool           `json:"active"`
	TxID                string         `json:"txId"`
	OperationSummary    string         `json:"operationSummary"`
	PreFingerprint      string         `json:"preFingerprint"`
	PostFingerprint     string         `json:"postFingerprint"`
	CreatedAt           time.Time      `json:"createdAt"`
	AppliedAt           *time.Time     `json:"appliedAt,omitempty"`
	Deadline            time.Time      `json:"deadline"`
	RemainingSeconds    int64          `json:"remainingSeconds"`
	Retries             int            `json:"retries"`
	Error               string         `json:"error"`
	Reason              string         `json:"reason"`
	ConfirmMinutes      int            `json:"confirmMinutes"`
	ConsecutiveFailures int            `json:"consecutiveFailures"`
	FailThreshold       int            `json:"failThreshold"`
	ProbeInterval       time.Duration  `json:"probeInterval"`
	LastProbeAt         *time.Time     `json:"lastProbeAt,omitempty"`
	LastProbeError      string         `json:"lastProbeError"`
	HealthBaseline      *ProbeBaseline `json:"healthBaseline,omitempty"`
	Baseline            *SnapshotInfo  `json:"baseline,omitempty"`
	BootID              string         `json:"bootId"`
	RescueRuleID        int            `json:"rescueRuleId,omitempty"`
	Now                 time.Time      `json:"now"`
}

func (e *Engine) Status() Status {
	j := e.journalSnapshot()
	now := e.now().UTC()
	status := Status{
		State: j.State, Active: j.IsActive(), TxID: j.TxID, OperationSummary: j.OperationSummary,
		PreFingerprint: j.PreFingerprint, PostFingerprint: j.PostFingerprint,
		CreatedAt: j.CreatedAt, AppliedAt: j.AppliedAt, Deadline: j.Deadline,
		Retries: j.Retries, Error: j.Error, Reason: j.Reason, ConfirmMinutes: j.ConfirmMinutes,
		ConsecutiveFailures: j.ConsecutiveFailures, FailThreshold: e.cfg.FailThreshold,
		ProbeInterval: e.cfg.ProbeInterval, LastProbeAt: j.LastProbeAt, LastProbeError: j.LastProbeError,
		HealthBaseline: j.Baseline, BootID: j.BootID, RescueRuleID: j.RescueRuleID, Now: now,
	}
	if j.IsActive() && !j.Deadline.IsZero() {
		remaining := j.Deadline.Sub(e.now())
		if remaining > 0 {
			status.RemainingSeconds = int64((remaining + time.Second - 1) / time.Second)
		}
	}
	if info, ok := e.store.CurrentInfo(); ok {
		copyInfo := info
		status.Baseline = &copyInfo
	}
	return status
}

// BootID reads /proc/sys/kernel/random/boot_id on Linux.
func ReadBootID() (string, error) {
	raw, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", fmt.Errorf("read kernel boot id: %w", err)
	}
	id := strings.TrimSpace(string(raw))
	if id == "" || len(id) > 128 || strings.ContainsAny(id, "\r\n\t ") {
		return "", errors.New("kernel boot id is malformed")
	}
	return id, nil
}
