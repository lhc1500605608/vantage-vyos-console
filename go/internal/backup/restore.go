package backup

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"vantage/internal/guard"
	"vantage/internal/vyos"
)

const (
	// DefaultVerifyAttempts and DefaultVerifyDelay control how often Restore
	// re-captures the running configuration after LoadCommit while waiting for
	// the native load/commit to become visible.
	DefaultVerifyAttempts = 4
	DefaultVerifyDelay    = 250 * time.Millisecond

	defaultEmergencyDir   = "/config/vantage/backup-emergency"
	defaultRestoreTempDir = "/run/vantage/backup-restore"
)

// EmergencyInfo describes the native snapshot taken from the running
// configuration before a restore is attempted.
type EmergencyInfo struct {
	Fingerprint string `json:"fingerprint"`
	Name        string `json:"name"`
	Path        string `json:"path"`
	// Location is "guardd-store" when the snapshot was written through the
	// guardd Store (snapshots/tx-pre-restore-*.boot) or "file" when it was
	// written as a root-only emergency file because the Store was unavailable.
	Location string `json:"location"`
}

// RestoreResult is returned by Restore. Confirmed and Saved are only true
// after the running configuration matched the backup fingerprint and the
// native confirm/save sequence succeeded.
type RestoreResult struct {
	File             string        `json:"file"`
	Container        string        `json:"container"`
	Version          int           `json:"version"`
	Snapshot         string        `json:"snapshot"`
	Fingerprint      string        `json:"fingerprint"`
	Hostname         string        `json:"hostname"`
	CreatedAt        time.Time     `json:"createdAt"`
	ConfigBytes      int           `json:"configBytes"`
	Confirmed        bool          `json:"confirmed"`
	Saved            bool          `json:"saved"`
	Emergency        EmergencyInfo `json:"emergency"`
	DatabaseIncluded bool          `json:"databaseIncluded"`
	Payloads         []string      `json:"payloads"`
}

// RestoreOptions configures Restore. Backend, passphrase and file are
// required. Store is optional: when nil (or when writing to it fails) the
// pre-restore configuration is preserved as a root-only emergency file in
// EmergencyDir.
type RestoreOptions struct {
	File       string
	Passphrase []byte
	Backend    vyos.Backend
	Store      *guard.Store
	// RequireRoot defaults to "must be root on Linux". Tests inject a stub.
	RequireRoot func() error
	// GuardRunning reports whether guardd currently appears to be running.
	// A non-nil error also refuses the restore (fail closed).
	GuardRunning func(ctx context.Context) (running bool, detail string, err error)
	Now          func() time.Time
	// TempDir is where the decrypted native configuration is staged (mode
	// 0600, removed immediately afterwards) for vyos.Backend.LoadCommit.
	TempDir string
	// EmergencyDir defaults to /config/vantage/backup-emergency and is only
	// used when the guardd Store cannot hold the emergency snapshot.
	EmergencyDir   string
	VerifyAttempts int
	VerifyDelay    time.Duration
}

type restoreRun struct {
	opts                 RestoreOptions
	meta                 Metadata
	emergency            EmergencyInfo
	emergencyFingerprint string
	attempts             int
	delay                time.Duration
}

func defaultRequireRoot() error {
	if runtime.GOOS != "linux" {
		return errors.New("backup restore is supported on Linux only and requires root privileges")
	}
	if os.Geteuid() != 0 {
		return errors.New("backup restore requires root privileges (run as root, for example with sudo)")
	}
	return nil
}

// Restore decrypts and validates a backup, refuses when root is missing or
// guardd is active, preserves the current running configuration as a native
// emergency snapshot, stages the decrypted backup in a root-only temporary
// file and calls the existing backend sequence:
//
//	LoadCommit(target) -> Capture/fingerprint verify -> Confirm -> Save
//
// Confirm is never called unless the live running configuration matches the
// backup fingerprint. If the target cannot be verified, the previous
// configuration is reloaded from the emergency snapshot and only confirmed
// after its own fingerprint matches again. Every failure message reports the
// emergency snapshot path.
func Restore(ctx context.Context, opts RestoreOptions) (RestoreResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Backend == nil {
		return RestoreResult{}, errors.New("backup restore requires a VyOS backend; nothing was changed")
	}
	requireRoot := opts.RequireRoot
	if requireRoot == nil {
		requireRoot = defaultRequireRoot
	}
	if err := requireRoot(); err != nil {
		return RestoreResult{}, fmt.Errorf("restore refused: %s; nothing was changed", sanitizeLine(err.Error(), 200))
	}
	if err := ValidatePassphrase(opts.Passphrase); err != nil {
		return RestoreResult{}, fmt.Errorf("%s; nothing was changed", err)
	}

	// Guardd must not be writing concurrently. The durable WAL is authoritative
	// when the store is available; the CLI additionally probes the daemon.
	if opts.Store != nil {
		journal, exists, err := opts.Store.LoadJournal()
		if err != nil {
			return RestoreResult{}, fmt.Errorf("cannot read the guardd journal: %s; refusing to restore; nothing was changed", sanitizeLine(err.Error(), 180))
		}
		if exists && journal.IsActive() {
			return RestoreResult{}, fmt.Errorf("guardd WAL shows an active transaction (state=%s tx=%s); confirm or roll it back before restoring a backup; nothing was changed", journal.State, journal.TxID)
		}
	}
	if opts.GuardRunning != nil {
		running, detail, err := opts.GuardRunning(ctx)
		if err != nil {
			return RestoreResult{}, fmt.Errorf("cannot confirm guardd is inactive: %s; refusing to restore; nothing was changed", sanitizeLine(err.Error(), 180))
		}
		if running {
			message := "guardd appears to be running"
			if safeDetail := sanitizeLine(detail, 160); safeDetail != "" {
				message += " (" + safeDetail + ")"
			}
			return RestoreResult{}, fmt.Errorf("%s; stop guardd before restoring a backup; nothing was changed", message)
		}
	}
	if err := ctx.Err(); err != nil {
		return RestoreResult{}, fmt.Errorf("restore cancelled: %v; nothing was changed", err)
	}

	data, err := readBackupFile(opts.File)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("%w; nothing was changed", err)
	}
	if err := checkBackupContainerExtension(opts.File, data); err != nil {
		return RestoreResult{}, fmt.Errorf("%w; nothing was changed", err)
	}
	opened, err := openBackupData(data, opts.Passphrase)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("%w; nothing was changed", err)
	}
	defer zeroBytes(opened.Config)

	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	run := &restoreRun{
		opts:     opts,
		meta:     metadataFromOpened(opened),
		attempts: opts.VerifyAttempts,
		delay:    opts.VerifyDelay,
	}
	if run.attempts <= 0 {
		run.attempts = DefaultVerifyAttempts
	}
	if run.delay < 0 {
		run.delay = 0
	}

	// 1. Capture the current running configuration and persist it BEFORE any
	// change is made. Without a preserved emergency snapshot we do not load.
	current, err := opts.Backend.Capture(ctx)
	if err != nil {
		return RestoreResult{}, fmt.Errorf("capture the current running configuration before restore: %s; nothing was changed", sanitizeLine(err.Error(), 200))
	}
	currentNative := current.Loadable()
	if len(currentNative) == 0 || strings.TrimSpace(current.Fingerprint) == "" {
		return RestoreResult{}, errors.New("cannot preserve the current configuration: capture returned no native configuration or fingerprint; nothing was changed")
	}
	emergency, err := run.saveEmergency(current, now())
	if err != nil {
		return RestoreResult{}, fmt.Errorf("cannot preserve the current configuration before restore: %s; nothing was changed", sanitizeLine(err.Error(), 240))
	}
	run.emergency = emergency
	run.emergencyFingerprint = current.Fingerprint

	// 2. Stage the decrypted target in a root-only 0600 file inside a 0700
	// directory for vbash `load`. The file is removed by defer.
	tempDir, cleanupRoot, err := prepareTempDir(opts.TempDir)
	if err != nil {
		return run.result(false, false), fmt.Errorf("prepare a secure staging directory: %s; nothing was changed; emergency snapshot: %s", sanitizeLine(err.Error(), 180), emergency.Path)
	}
	if cleanupRoot != "" {
		defer os.RemoveAll(cleanupRoot)
	}
	targetPath, err := writeSecureTempFile(tempDir, opened.Config)
	if err != nil {
		return run.result(false, false), fmt.Errorf("stage the decrypted configuration for load: %s; nothing was changed; emergency snapshot: %s", sanitizeLine(err.Error(), 180), emergency.Path)
	}
	defer os.Remove(targetPath)
	if err := ctx.Err(); err != nil {
		return run.result(false, false), fmt.Errorf("restore cancelled before load: %v; nothing was changed; emergency snapshot: %s", err, emergency.Path)
	}

	// 3. Load and verify the live running configuration before confirming.
	loadErr := opts.Backend.LoadCommit(ctx, targetPath)
	if !run.verifyFingerprint(ctx, opts.Backend, opened.Meta.Fingerprint) {
		detail := "running configuration fingerprint mismatch"
		if loadErr != nil {
			detail = sanitizeLine(loadErr.Error(), 220)
		}
		return run.failTargetVerification(ctx, detail)
	}
	if err := ctx.Err(); err != nil {
		return run.failTargetVerification(ctx, "restore was cancelled before confirm: "+err.Error())
	}

	// 4. Only after the live fingerprint matched: confirm, then save.
	if err := opts.Backend.Confirm(ctx); err != nil {
		return run.result(false, false), fmt.Errorf("backup was loaded and verified but native confirm failed: %s; startup configuration was not saved; emergency snapshot: %s", sanitizeLine(err.Error(), 200), emergency.Path)
	}
	if err := opts.Backend.Save(ctx); err != nil {
		return run.result(true, false), fmt.Errorf("backup was loaded, verified and confirmed but saving the startup configuration failed: %s; emergency snapshot: %s", sanitizeLine(err.Error(), 200), emergency.Path)
	}
	return run.result(true, true), nil
}

func (r *restoreRun) result(confirmed, saved bool) RestoreResult {
	return RestoreResult{
		File:             r.opts.File,
		Container:        r.meta.Container,
		Version:          r.meta.Version,
		Snapshot:         r.meta.Snapshot,
		Fingerprint:      r.meta.Fingerprint,
		Hostname:         r.meta.Hostname,
		CreatedAt:        r.meta.CreatedAt,
		ConfigBytes:      r.meta.ConfigBytes,
		Confirmed:        confirmed,
		Saved:            saved,
		Emergency:        r.emergency,
		DatabaseIncluded: r.meta.DatabaseIncluded,
		Payloads:         r.meta.Payloads,
	}
}

// saveEmergency stores the current native configuration through the guardd
// Store when possible (SavePreSnapshot writes snapshots/tx-pre-restore-*.boot
// with mode 0600). If the Store is unavailable or fails, a root-only 0600 file
// is written in EmergencyDir instead. Failure of both is fatal for the restore.
func (r *restoreRun) saveEmergency(current vyos.Snapshot, now time.Time) (EmergencyInfo, error) {
	native := append([]byte(nil), current.Loadable()...)
	info := EmergencyInfo{Fingerprint: current.Fingerprint}
	storeErr := error(errors.New("guardd snapshot store unavailable"))
	if r.opts.Store != nil {
		if nonce, err := randomHex(6); err != nil {
			storeErr = err
		} else if name, err := r.opts.Store.SavePreSnapshot("restore-"+nonce, native); err == nil {
			info.Name = name
			info.Path = filepath.Join(r.opts.Store.SnapshotsDir, name)
			info.Location = "guardd-store"
			return info, nil
		} else {
			storeErr = err
		}
	}
	dir := strings.TrimSpace(r.opts.EmergencyDir)
	if dir == "" {
		dir = defaultEmergencyDir
	}
	suffix, err := randomHex(6)
	if err != nil {
		return EmergencyInfo{}, fmt.Errorf("guardd store: %v; emergency file name: %v", storeErr, err)
	}
	name := fmt.Sprintf("pre-restore-%s-%s.boot", now.UTC().Format("20060102T150405Z"), suffix)
	path := filepath.Join(dir, name)
	if err := writeFileAtomic(path, native, 0o600); err != nil {
		return EmergencyInfo{}, fmt.Errorf("guardd store: %v; emergency file: %v", storeErr, err)
	}
	info.Name = name
	info.Path = path
	info.Location = "file"
	return info, nil
}

// prepareTempDir returns a 0700 directory for staging decoded config. If the
// configured/default location cannot be created it falls back to a private
// os.MkdirTemp directory, which the caller removes afterwards.
func prepareTempDir(configured string) (dir string, cleanupRoot string, err error) {
	dir = strings.TrimSpace(configured)
	if dir == "" {
		dir = defaultRestoreTempDir
	}
	if mkErr := os.MkdirAll(dir, 0o700); mkErr != nil {
		fallback, fallbackErr := os.MkdirTemp("", "vantage-backup-restore-")
		if fallbackErr != nil {
			return "", "", fmt.Errorf("create staging directory: %v (fallback: %v)", mkErr, fallbackErr)
		}
		return fallback, fallback, nil
	}
	_ = os.Chmod(dir, 0o700)
	return dir, "", nil
}

// writeSecureTempFile writes data to a new 0600 file in dir and returns its
// path. Callers must remove the path as soon as the backend has loaded it.
func writeSecureTempFile(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, ".vantage-restore-*.boot")
	if err != nil {
		return "", err
	}
	name := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(name)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		return "", err
	}
	if err := f.Sync(); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	cleanup = false
	return name, nil
}

// verifyFingerprint captures the running configuration up to r.attempts times
// and reports whether it matched expected.
func (r *restoreRun) verifyFingerprint(ctx context.Context, backend vyos.Backend, expected string) bool {
	for attempt := 0; attempt < r.attempts; attempt++ {
		if ctx.Err() != nil {
			return false
		}
		snapshot, err := backend.Capture(ctx)
		if err == nil && snapshot.Fingerprint == expected {
			return true
		}
		if attempt == r.attempts-1 {
			break
		}
		if r.delay > 0 {
			timer := time.NewTimer(r.delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
		}
	}
	return false
}

// failTargetVerification is called when the backup fingerprint could not be
// verified after LoadCommit. It never confirms the unverified target. It tries
// to reload and verify the preserved emergency snapshot, confirming only if
// the previous fingerprint is observed again.
func (r *restoreRun) failTargetVerification(ctx context.Context, detail string) (RestoreResult, error) {
	detail = sanitizeLine(detail, 220)
	// Recovery must run even when the original context was cancelled.
	recoveryCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 60*time.Second)
	defer cancel()
	backend := r.opts.Backend
	result := r.result(false, false)

	after, capErr := backend.Capture(recoveryCtx)
	if capErr == nil && after.Fingerprint == r.emergencyFingerprint {
		return result, fmt.Errorf("backup restore could not be verified (%s); native confirm was NOT sent for the backup and the running configuration is still the previous configuration; nothing was changed; emergency snapshot: %s", detail, r.emergency.Path)
	}

	emergencyLoadErr := backend.LoadCommit(recoveryCtx, r.emergency.Path)
	if r.verifyFingerprint(recoveryCtx, backend, r.emergencyFingerprint) {
		if err := backend.Confirm(recoveryCtx); err != nil {
			return result, fmt.Errorf("backup restore could not be verified (%s); native confirm was NOT sent for the backup; the previous configuration was reloaded and verified but native confirm failed (%s); restore it manually from the emergency snapshot: %s", detail, sanitizeLine(err.Error(), 180), r.emergency.Path)
		}
		if err := backend.Save(recoveryCtx); err != nil {
			return result, fmt.Errorf("backup restore could not be verified (%s); native confirm was NOT sent for the backup; the previous configuration was reloaded, verified and confirmed but saving the startup configuration failed (%s); emergency snapshot: %s", detail, sanitizeLine(err.Error(), 180), r.emergency.Path)
		}
		return result, fmt.Errorf("backup restore could not be verified (%s); native confirm was NOT sent for the backup; the previous configuration was restored automatically; emergency snapshot: %s", detail, r.emergency.Path)
	}
	recoveryDetail := "running configuration does not match the previous fingerprint"
	if emergencyLoadErr != nil {
		recoveryDetail = sanitizeLine(emergencyLoadErr.Error(), 200)
	}
	return result, fmt.Errorf("backup restore could not be verified (%s); native confirm was NOT sent for the backup; automatic recovery could not be verified (%s); the previous configuration snapshot is preserved at %s and must be restored manually", detail, recoveryDetail, r.emergency.Path)
}
