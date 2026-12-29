package backup

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/guard"
	"vantage/internal/vyos"
)

var (
	fpTargetConfig  = fpOf("target-config")
	fpCurrentConfig = fpOf("current-config")
	fpWrongConfig   = fpOf("wrong-config")

	currentNative = "system {\n    host-name current-running\n}\n"
	wrongNative   = "system {\n    host-name wrong-config\n}\n"
)

func backendLabel(fp string) string {
	switch fp {
	case fpTargetConfig:
		return "target"
	case fpCurrentConfig:
		return "current"
	case fpWrongConfig:
		return "wrong"
	}
	return "other"
}

// fakeBackend simulates vyos.Backend for Restore without vbash. LoadCommit
// reads the real staging file and maps its content to a fingerprint.
type fakeBackend struct {
	mu                     sync.Mutex
	current                string
	configs                map[string]string
	contentOverride        map[string]string // native content -> fingerprint to pretend was loaded
	forcedFingerprint      string
	loadErr                error
	mutateOnLoadErr        bool
	confirmErr             error
	saveErr                error
	captureErr             error
	staleCapturesAfterLoad int
	staleLeft              int
	stalePrevious          string

	events         []string
	loads          []string
	loadedContents []string
	confirmCalls   int
	saveCalls      int
	applyCalls     int
	captureCalls   int
}

func newFakeBackend(current string, configs map[string]string) *fakeBackend {
	return &fakeBackend{current: current, configs: configs}
}

func (f *fakeBackend) Capture(ctx context.Context) (vyos.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.captureCalls++
	if err := ctx.Err(); err != nil {
		return vyos.Snapshot{}, err
	}
	if f.captureErr != nil {
		f.events = append(f.events, "capture-error")
		return vyos.Snapshot{}, f.captureErr
	}
	fp := f.current
	if f.staleLeft > 0 {
		f.staleLeft--
		fp = f.stalePrevious
	}
	f.events = append(f.events, "capture:"+backendLabel(fp))
	return vyos.Snapshot{
		Fingerprint:  fp,
		Commands:     []byte("# commands for " + backendLabel(fp) + "\n"),
		ConfigNative: []byte(f.configs[fp]),
	}, nil
}

func (f *fakeBackend) Apply(ctx context.Context, changes []vyos.Change, confirmMinutes int) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applyCalls++
	f.events = append(f.events, "apply")
	return errors.New("apply must not be called by backup restore")
}

func (f *fakeBackend) LoadCommit(ctx context.Context, snapshotPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	f.loads = append(f.loads, snapshotPath)
	data, err := os.ReadFile(snapshotPath)
	if err != nil {
		f.events = append(f.events, "load-read-error")
		return err
	}
	content := string(data)
	f.loadedContents = append(f.loadedContents, content)
	if f.loadErr != nil && !f.mutateOnLoadErr {
		f.events = append(f.events, "load-error")
		return f.loadErr
	}
	fp := ""
	switch {
	case f.forcedFingerprint != "":
		fp = f.forcedFingerprint
	case f.contentOverride != nil:
		if overridden, ok := f.contentOverride[content]; ok {
			fp = overridden
		}
	}
	if fp == "" {
		for candidate, cfg := range f.configs {
			if cfg == content {
				fp = candidate
				break
			}
		}
	}
	if fp == "" {
		fp = fpOf("unknown-config")
	}
	f.stalePrevious = f.current
	f.staleLeft = f.staleCapturesAfterLoad
	f.current = fp
	f.events = append(f.events, "load:"+backendLabel(fp))
	return f.loadErr
}

func (f *fakeBackend) Confirm(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmCalls++
	f.events = append(f.events, "confirm")
	return f.confirmErr
}

func (f *fakeBackend) Save(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saveCalls++
	f.events = append(f.events, "save")
	return f.saveErr
}

func (f *fakeBackend) callEvents() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func (f *fakeBackend) calls() (confirm, save int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.confirmCalls, f.saveCalls
}

// newRestoreFixture promotes targetNative with fingerprint fpTargetConfig into
// a real guard store and creates an encrypted backup of it. The fake backend
// starts with currentNative/fpCurrentConfig as the running configuration.
func newRestoreFixture(t *testing.T) (output string, store *guard.Store, backend *fakeBackend) {
	t.Helper()
	var err error
	store, err = guard.OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("open guard store: %v", err)
	}
	mustPromote(t, store, targetNative, fpTargetConfig, "restore-fixture", testNowTime)
	output, _ = createTestBackup(t, store, "", testPassphrase)
	backend = newFakeBackend(fpCurrentConfig, map[string]string{
		fpCurrentConfig: currentNative,
		fpTargetConfig:  targetNative,
		fpWrongConfig:   wrongNative,
	})
	return output, store, backend
}

func testRestoreOptions(t *testing.T, output string, store *guard.Store, backend *fakeBackend) RestoreOptions {
	t.Helper()
	return RestoreOptions{
		File:           output,
		Passphrase:     []byte(testPassphrase),
		Backend:        backend,
		Store:          store,
		RequireRoot:    func() error { return nil },
		GuardRunning:   func(context.Context) (bool, string, error) { return false, "", nil },
		TempDir:        t.TempDir(),
		EmergencyDir:   filepath.Join(t.TempDir(), "emergency"),
		VerifyAttempts: 2,
		VerifyDelay:    time.Millisecond,
	}
}

func TestRestoreSuccessOrderAndEmergency(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	opts := testRestoreOptions(t, output, store, backend)
	backupBefore := mustReadFile(t, output)

	result, err := Restore(context.Background(), opts)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	wantEvents := []string{"capture:current", "load:target", "capture:target", "confirm", "save"}
	if got := backend.callEvents(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("backend events = %v, want %v", got, wantEvents)
	}
	if !result.Confirmed || !result.Saved {
		t.Fatalf("result Confirmed=%v Saved=%v, want true/true", result.Confirmed, result.Saved)
	}
	if result.Fingerprint != fpTargetConfig || result.Version != FormatVersion || result.ConfigBytes != len(targetNative) {
		t.Fatalf("unexpected result: %+v", result)
	}
	if backend.applyCalls != 0 {
		t.Fatalf("Apply must not be used by backup restore")
	}
	confirm, save := backend.calls()
	if confirm != 1 || save != 1 {
		t.Fatalf("confirm=%d save=%d, want 1/1", confirm, save)
	}
	// LoadCommit must have received the decrypted target from a staging path,
	// not the encrypted backup file, and the staging file must be gone now.
	if len(backend.loads) != 1 || backend.loads[0] == output {
		t.Fatalf("unexpected LoadCommit path(s): %v", backend.loads)
	}
	if len(backend.loadedContents) != 1 || backend.loadedContents[0] != targetNative {
		t.Fatalf("LoadCommit did not receive the decrypted target native config")
	}
	if entries := dirEntries(t, opts.TempDir); len(entries) != 0 {
		t.Fatalf("decrypted staging file was not removed: %v", entries)
	}
	// Backup file is untouched and the emergency snapshot holds the previous
	// running config in the guardd store.
	if !bytes.Equal(backupBefore, mustReadFile(t, output)) {
		t.Fatal("restore modified the backup file")
	}
	if result.Emergency.Location != "guardd-store" {
		t.Fatalf("emergency location = %q, want guardd-store", result.Emergency.Location)
	}
	if result.Emergency.Fingerprint != fpCurrentConfig || !strings.HasPrefix(result.Emergency.Name, "tx-pre-restore-") {
		t.Fatalf("unexpected emergency metadata: %+v", result.Emergency)
	}
	if got := string(mustReadFile(t, result.Emergency.Path)); got != currentNative {
		t.Fatalf("emergency snapshot content = %q, want previous native config", got)
	}
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, result.Emergency.Path); mode != 0o600 {
			t.Fatalf("emergency snapshot mode = %04o, want 0600", mode)
		}
	}
	// The guardd LKG snapshot remains the source snapshot (restore does not
	// promote or rewrite the LKG manifest).
	info, data, err := store.Latest()
	if err != nil {
		t.Fatalf("store.Latest: %v", err)
	}
	if info.Fingerprint != fpTargetConfig || string(data) != targetNative {
		t.Fatalf("LKG store changed by restore: %+v", info)
	}
	if _, statErr := os.Stat(opts.EmergencyDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("emergency file directory should not be created when the store works: %v", statErr)
	}
}

func TestRestoreWithoutStoreUsesRootOnlyEmergencyFile(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	opts := testRestoreOptions(t, output, store, backend)
	opts.Store = nil

	result, err := Restore(context.Background(), opts)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !result.Confirmed || !result.Saved {
		t.Fatalf("result not confirmed/saved: %+v", result)
	}
	if result.Emergency.Location != "file" {
		t.Fatalf("emergency location = %q, want file", result.Emergency.Location)
	}
	if filepath.Dir(result.Emergency.Path) != opts.EmergencyDir {
		t.Fatalf("emergency path %q not under EmergencyDir %q", result.Emergency.Path, opts.EmergencyDir)
	}
	if got := string(mustReadFile(t, result.Emergency.Path)); got != currentNative {
		t.Fatalf("emergency file content = %q", got)
	}
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, result.Emergency.Path); mode != 0o600 {
			t.Fatalf("emergency file mode = %04o, want 0600", mode)
		}
		if dirMode := fileMode(t, opts.EmergencyDir); dirMode != 0o700 {
			t.Fatalf("emergency directory mode = %04o, want 0700", dirMode)
		}
	}
	wantEvents := []string{"capture:current", "load:target", "capture:target", "confirm", "save"}
	if got := backend.callEvents(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("backend events = %v, want %v", got, wantEvents)
	}
}

func TestRestoreRefusesNonRoot(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	opts := testRestoreOptions(t, output, store, backend)
	opts.RequireRoot = func() error { return errors.New("backup restore requires root privileges") }
	_, err := Restore(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "root privileges") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("non-root error = %v", err)
	}
	if events := backend.callEvents(); len(events) != 0 {
		t.Fatalf("backend was called before root check: %v", events)
	}
	if _, statErr := os.Stat(opts.EmergencyDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("emergency snapshot was written despite non-root refusal")
	}

	// The default root policy refuses on Windows and for non-root Linux users.
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		opts.RequireRoot = nil
		if _, err := Restore(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "nothing was changed") {
			t.Fatalf("default root policy error = %v", err)
		}
		if events := backend.callEvents(); len(events) != 0 {
			t.Fatalf("backend was called despite default root refusal: %v", events)
		}
	}
}

func TestRestoreRefusesActiveGuarddWAL(t *testing.T) {
	states := []guard.State{guard.StatePrepared, guard.StateApplied, guard.StateProbation}
	for _, state := range states {
		t.Run(string(state), func(t *testing.T) {
			output, store, backend := newRestoreFixture(t)
			now := testNowTime
			txID := "tx-active-" + strings.ToLower(string(state))
			journal := guard.Journal{
				Version:          guard.JournalVersion,
				TxID:             txID,
				BootID:           "boot-test",
				State:            state,
				PreFingerprint:   fpCurrentConfig,
				PostFingerprint:  fpTargetConfig,
				OperationSummary: "active test transaction",
				CreatedAt:        now,
				AppliedAt:        &now,
				Deadline:         now.Add(time.Minute),
				UpdatedAt:        now,
				PreSnapshot:      "tx-pre-" + txID + ".boot",
			}
			if err := store.SaveJournal(journal); err != nil {
				t.Fatalf("SaveJournal: %v", err)
			}
			opts := testRestoreOptions(t, output, store, backend)
			_, err := Restore(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), "active transaction") || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("active WAL error = %v", err)
			}
			if events := backend.callEvents(); len(events) != 0 {
				t.Fatalf("backend was called with active WAL: %v", events)
			}
			if _, statErr := os.Stat(opts.EmergencyDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("emergency snapshot was written with active WAL")
			}
		})
	}
}

func TestRestoreRefusesRunningOrUnknownGuardd(t *testing.T) {
	output, store, backend := newRestoreFixture(t)

	opts := testRestoreOptions(t, output, store, backend)
	opts.GuardRunning = func(context.Context) (bool, string, error) {
		return true, "admin socket /run/vantage/guardd-admin.sock answered", nil
	}
	_, err := Restore(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "guardd appears to be running") || !strings.Contains(err.Error(), "stop guardd") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("running guardd error = %v", err)
	}
	if events := backend.callEvents(); len(events) != 0 {
		t.Fatalf("backend was called while guardd running: %v", events)
	}

	opts = testRestoreOptions(t, output, store, backend)
	opts.GuardRunning = func(context.Context) (bool, string, error) {
		return false, "", errors.New("permission denied on admin socket")
	}
	_, err = Restore(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "cannot confirm guardd is inactive") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("unknown guardd state error = %v", err)
	}
	if events := backend.callEvents(); len(events) != 0 {
		t.Fatalf("backend was called when guardd state was unknown: %v", events)
	}
}

func TestRestoreRejectsBadBackupBeforeTouchingBackend(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	original := mustReadFile(t, output)
	tamperedPath := filepath.Join(t.TempDir(), "tampered.vngbk")
	tampered := append([]byte(nil), original...)
	tampered[len(tampered)-1] ^= 0x01
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	garbagePath := filepath.Join(t.TempDir(), "garbage.vngbk")
	if err := os.WriteFile(garbagePath, []byte("not a backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		file       string
		passphrase []byte
		want       string
	}{
		{"wrong passphrase", output, []byte(otherPassphrase), "decryption failed"},
		{"tampered", tamperedPath, []byte(testPassphrase), "decryption failed"},
		{"garbage", garbagePath, []byte(testPassphrase), "bad magic"},
		{"missing", filepath.Join(t.TempDir(), "missing.vngbk"), []byte(testPassphrase), "open backup file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := testRestoreOptions(t, output, store, backend)
			opts.File = tc.file
			opts.Passphrase = tc.passphrase
			_, err := Restore(context.Background(), opts)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "nothing was changed") {
				t.Fatalf("error = %v, want %q and nothing-changed", err, tc.want)
			}
			if events := backend.callEvents(); len(events) != 0 {
				t.Fatalf("backend was called for invalid backup: %v", events)
			}
			if _, statErr := os.Stat(opts.EmergencyDir); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatal("emergency snapshot was written for invalid backup")
			}
			if entries := dirEntries(t, opts.TempDir); len(entries) != 0 {
				t.Fatalf("staging files written for invalid backup: %v", entries)
			}
		})
	}
}

func TestRestoreCaptureFailureDoesNotChangeConfig(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.captureErr = errors.New("running config capture failed")
	opts := testRestoreOptions(t, output, store, backend)
	_, err := Restore(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "capture the current running configuration") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("capture failure error = %v", err)
	}
	if got := backend.callEvents(); strings.Join(got, ",") != "capture-error" {
		t.Fatalf("events = %v, want only the failed capture", got)
	}
	if confirm, save := backend.calls(); confirm != 0 || save != 0 {
		t.Fatalf("confirm=%d save=%d, want 0/0", confirm, save)
	}
}

func TestRestoreFingerprintMismatchNeverConfirms(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.forcedFingerprint = fpWrongConfig
	opts := testRestoreOptions(t, output, store, backend)

	result, err := Restore(context.Background(), opts)
	if err == nil {
		t.Fatal("Restore succeeded despite fingerprint mismatch")
	}
	for _, want := range []string{"could not be verified", "native confirm was NOT sent", "automatic recovery could not be verified", "must be restored manually"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
	if result.Confirmed || result.Saved {
		t.Fatalf("result must not be confirmed/saved on mismatch: %+v", result)
	}
	if confirm, save := backend.calls(); confirm != 0 || save != 0 {
		t.Fatalf("confirm=%d save=%d, want 0/0 after fingerprint mismatch", confirm, save)
	}
	events := backend.callEvents()
	if len(events) < 2 || events[0] != "capture:current" || events[1] != "load:wrong" {
		t.Fatalf("unexpected event start: %v", events)
	}
	for _, event := range events {
		if event == "confirm" || event == "save" {
			t.Fatalf("confirm/save was called after fingerprint mismatch: %v", events)
		}
	}
	// Emergency snapshot is preserved and reported even on failure.
	if result.Emergency.Location != "guardd-store" || result.Emergency.Fingerprint != fpCurrentConfig {
		t.Fatalf("unexpected emergency metadata: %+v", result.Emergency)
	}
	if got := string(mustReadFile(t, result.Emergency.Path)); got != currentNative {
		t.Fatalf("emergency snapshot content = %q", got)
	}
	if !strings.Contains(err.Error(), result.Emergency.Path) {
		t.Errorf("error does not mention emergency snapshot path %q: %v", result.Emergency.Path, err)
	}
	if entries := dirEntries(t, opts.TempDir); len(entries) != 0 {
		t.Fatalf("staging file not cleaned up: %v", entries)
	}
}

func TestRestoreLoadErrorWithUnchangedConfigDoesNotConfirm(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.loadErr = errors.New("vbash: load failed")
	opts := testRestoreOptions(t, output, store, backend)

	result, err := Restore(context.Background(), opts)
	if err == nil {
		t.Fatal("Restore succeeded despite load error")
	}
	for _, want := range []string{"could not be verified", "native confirm was NOT sent", "still the previous configuration", "nothing was changed"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
	if result.Confirmed || result.Saved {
		t.Fatalf("result must not be confirmed/saved: %+v", result)
	}
	if confirm, save := backend.calls(); confirm != 0 || save != 0 {
		t.Fatalf("confirm=%d save=%d, want 0/0 when previous config stayed", confirm, save)
	}
	events := backend.callEvents()
	if len(events) < 2 || events[0] != "capture:current" || events[1] != "load-error" {
		t.Fatalf("unexpected events: %v", events)
	}
	// No recovery load was needed because the running config never changed.
	backend.mu.Lock()
	loads := len(backend.loads)
	backend.mu.Unlock()
	if loads != 1 {
		t.Fatalf("LoadCommit called %d times, want 1 (target only)", loads)
	}
}

func TestRestoreFingerprintMismatchRecoversPreviousAutomatically(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.contentOverride = map[string]string{targetNative: fpWrongConfig}
	opts := testRestoreOptions(t, output, store, backend)

	result, err := Restore(context.Background(), opts)
	if err == nil {
		t.Fatal("Restore succeeded despite fingerprint mismatch")
	}
	for _, want := range []string{"could not be verified", "native confirm was NOT sent for the backup", "previous configuration was restored automatically"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
	if result.Confirmed || result.Saved {
		t.Fatalf("target result must not be confirmed/saved: %+v", result)
	}
	// Confirm and save were called exactly once, for the verified recovery.
	if confirm, save := backend.calls(); confirm != 1 || save != 1 {
		t.Fatalf("confirm=%d save=%d, want 1/1 (recovery only)", confirm, save)
	}
	// Two target verification captures, then one recovery capture before the
	// emergency snapshot is reloaded.
	wantEvents := []string{"capture:current", "load:wrong", "capture:wrong", "capture:wrong", "capture:wrong", "load:current", "capture:current", "confirm", "save"}
	if got := backend.callEvents(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("events = %v, want %v", got, wantEvents)
	}
	// The recovery loaded the emergency snapshot, not the backup target.
	backend.mu.Lock()
	loads := append([]string(nil), backend.loads...)
	contents := append([]string(nil), backend.loadedContents...)
	backend.mu.Unlock()
	if len(loads) != 2 || len(contents) != 2 || contents[0] != targetNative || contents[1] != currentNative {
		t.Fatalf("recovery loads unexpected: loads=%d contents=%d", len(loads), len(contents))
	}
	if backend.current != fpCurrentConfig {
		t.Fatalf("running configuration after recovery = %s, want previous", backendLabel(backend.current))
	}
	if entries := dirEntries(t, opts.TempDir); len(entries) != 0 {
		t.Fatalf("staging file not cleaned up: %v", entries)
	}
}

func TestRestoreConfirmFailureDoesNotSave(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.confirmErr = errors.New("confirm rejected by vbash")
	opts := testRestoreOptions(t, output, store, backend)

	result, err := Restore(context.Background(), opts)
	if err == nil {
		t.Fatal("Restore succeeded despite confirm failure")
	}
	for _, want := range []string{"loaded and verified", "native confirm failed", "startup configuration was not saved", "emergency snapshot"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
	if result.Confirmed || result.Saved {
		t.Fatalf("result Confirmed=%v Saved=%v, want false/false", result.Confirmed, result.Saved)
	}
	if confirm, save := backend.calls(); confirm != 1 || save != 0 {
		t.Fatalf("confirm=%d save=%d, want 1/0", confirm, save)
	}
	events := backend.callEvents()
	if strings.Join(events, ",") != "capture:current,load:target,capture:target,confirm" {
		t.Fatalf("events = %v", events)
	}
	if result.Emergency.Path == "" {
		t.Fatal("emergency path missing from result")
	}
	if !strings.Contains(err.Error(), result.Emergency.Path) {
		t.Errorf("error does not include emergency path %q", result.Emergency.Path)
	}
}

func TestRestoreSaveFailureReportsConfirmedButNotSaved(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.saveErr = errors.New("save rejected by vbash")
	opts := testRestoreOptions(t, output, store, backend)

	result, err := Restore(context.Background(), opts)
	if err == nil {
		t.Fatal("Restore succeeded despite save failure")
	}
	for _, want := range []string{"verified and confirmed", "saving the startup configuration failed", "emergency snapshot"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q: %v", want, err)
		}
	}
	if !result.Confirmed || result.Saved {
		t.Fatalf("result Confirmed=%v Saved=%v, want true/false", result.Confirmed, result.Saved)
	}
	if confirm, save := backend.calls(); confirm != 1 || save != 1 {
		t.Fatalf("confirm=%d save=%d, want 1/1", confirm, save)
	}
	if events := backend.callEvents(); strings.Join(events, ",") != "capture:current,load:target,capture:target,confirm,save" {
		t.Fatalf("events = %v", events)
	}
}

func TestRestoreRetriesVerificationAfterLoad(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	backend.staleCapturesAfterLoad = 1
	opts := testRestoreOptions(t, output, store, backend)
	opts.VerifyAttempts = 4

	result, err := Restore(context.Background(), opts)
	if err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if !result.Confirmed || !result.Saved {
		t.Fatalf("result not confirmed/saved: %+v", result)
	}
	wantEvents := []string{"capture:current", "load:target", "capture:current", "capture:target", "confirm", "save"}
	if got := backend.callEvents(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("events = %v, want %v", got, wantEvents)
	}
	if confirm, save := backend.calls(); confirm != 1 || save != 1 {
		t.Fatalf("confirm=%d save=%d, want 1/1", confirm, save)
	}
}

func TestRestoreAbortsWhenEmergencyCannotBePreserved(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	opts := testRestoreOptions(t, output, store, backend)
	opts.Store = nil
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.EmergencyDir = filepath.Join(blocker, "sub")

	_, err := Restore(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "cannot preserve the current configuration") || !strings.Contains(err.Error(), "nothing was changed") {
		t.Fatalf("emergency failure error = %v", err)
	}
	if got := backend.callEvents(); strings.Join(got, ",") != "capture:current" {
		t.Fatalf("events = %v, want only the initial capture", got)
	}
	if confirm, save := backend.calls(); confirm != 0 || save != 0 {
		t.Fatalf("confirm=%d save=%d, want 0/0", confirm, save)
	}
	if entries := dirEntries(t, opts.TempDir); len(entries) != 0 {
		t.Fatalf("staging file was written despite emergency failure: %v", entries)
	}
}

func TestRestoreRejectsInvalidPassphraseAndMissingBackend(t *testing.T) {
	output, store, backend := newRestoreFixture(t)
	opts := testRestoreOptions(t, output, store, backend)
	opts.Passphrase = []byte("short")
	if _, err := Restore(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "at least 12") {
		t.Fatalf("short passphrase error = %v", err)
	}
	if events := backend.callEvents(); len(events) != 0 {
		t.Fatalf("backend called with invalid passphrase: %v", events)
	}
	opts = testRestoreOptions(t, output, store, backend)
	opts.Backend = nil
	if _, err := Restore(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "requires a VyOS backend") {
		t.Fatalf("missing backend error = %v", err)
	}
}
