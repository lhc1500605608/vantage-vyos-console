package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/backup"
	"vantage/internal/guard"
	"vantage/internal/vyos"
)

const (
	cliPassphrase      = "vantage-cli-backup-passphrase"
	cliOtherPassphrase = "another-cli-passphrase-value"
	cliNativeCanary    = "CLI-NATIVE-CANARY-DO-NOT-LEAK"
)

func cliNative() string {
	return "interfaces {\n    ethernet eth0 {\n        address dhcp\n    }\n}\nsystem {\n    host-name cli-vyos\n    login {\n        user admin {\n            authentication {\n                plaintext-password '" + cliNativeCanary + "'\n            }\n        }\n    }\n}\n"
}

func cliFP(label string) string {
	sum := sha256.Sum256([]byte(label))
	return hex.EncodeToString(sum[:])
}

func withBackupDeps(t *testing.T, deps *backupCLIDeps) {
	t.Helper()
	old := backupDeps
	backupDeps = deps
	t.Cleanup(func() { backupDeps = old })
}

func writeCLIPassFile(t *testing.T, pass string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backup.pass")
	if err := os.WriteFile(path, []byte(pass+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func newCLIStore(t *testing.T, natives ...string) (*guard.Store, []guard.SnapshotInfo) {
	t.Helper()
	stateDir := t.TempDir()
	store, err := guard.OpenStore(stateDir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	infos := make([]guard.SnapshotInfo, 0, len(natives))
	for i, native := range natives {
		info, err := store.Promote(vyos.Snapshot{
			Fingerprint:  cliFP("cli-snapshot-" + native),
			Commands:     []byte("# commands\n"),
			ConfigNative: []byte(native),
		}, "tx-cli-"+string(rune('a'+i)), base.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatalf("Promote: %v", err)
		}
		infos = append(infos, info)
	}
	return store, infos
}

func assertPureASCII(t *testing.T, label, text string) {
	t.Helper()
	for i := 0; i < len(text); i++ {
		if (text[i] < 0x20 && text[i] != '\n') || text[i] > 0x7e {
			t.Fatalf("%s contains non-ASCII/control byte 0x%02x", label, text[i])
		}
	}
}

func TestBackupHelpFlagsAndGuards(t *testing.T) {
	ctx := context.Background()
	var out, errOut bytes.Buffer

	if code := run(ctx, []string{"backup"}, &out, &errOut); code != 2 {
		t.Fatalf("bare backup exit = %d, want 2", code)
	}
	assertPureASCII(t, "backup usage", errOut.String())
	if !strings.Contains(errOut.String(), "backup create") || !strings.Contains(errOut.String(), "backup restore") {
		t.Fatalf("backup usage missing commands: %q", errOut.String())
	}

	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "help"}, &out, &errOut); code != 0 {
		t.Fatalf("backup help exit = %d", code)
	}
	help := out.String()
	assertPureASCII(t, "backup help", help)
	for _, want := range []string{
		"backup create --output FILE", "backup verify FILE", "backup restore FILE --yes",
		"--passphrase-file", "VANTAGE_BACKUP_PASSPHRASE", "AES-256-GCM", "Offsite",
	} {
		if !strings.Contains(strings.ToLower(help), strings.ToLower(want)) && !strings.Contains(help, want) {
			t.Errorf("backup help missing %q", want)
		}
	}

	// Main usage mentions the backup commands and stays pure ASCII.
	mainHelp := usageText()
	assertPureASCII(t, "main usage", mainHelp)
	for _, want := range []string{"backup create", "backup verify", "backup restore", "--passphrase-file"} {
		if !strings.Contains(mainHelp, want) {
			t.Errorf("usageText missing %q", want)
		}
	}

	// Unknown subcommand / missing operands.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "nope"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown backup subcommand") {
		t.Fatalf("unknown subcommand code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: vantage-ctl backup verify FILE") {
		t.Fatalf("verify without file code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "create", "--passphrase-file", "/tmp/x"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--output FILE") {
		t.Fatalf("create without output code=%d stderr=%q", code, errOut.String())
	}

	// Plaintext passphrase arguments are rejected and never echoed.
	for _, flag := range []string{"--passphrase", "--password", "--pass", "--backup-passphrase"} {
		args := []string{"backup", "create", "--output", "x", flag, "SuperSecretValue123"}
		if _, err := parseCLI(args); err == nil || !strings.Contains(err.Error(), "--passphrase-file") || !strings.Contains(err.Error(), "not accepted") {
			t.Errorf("%s parse error = %v", flag, err)
		} else if strings.Contains(err.Error(), "SuperSecretValue123") {
			t.Errorf("%s error echoed the passphrase value", flag)
		}
		withValue := []string{"backup", "verify", "file", flag + "=SuperSecretValue123"}
		if _, err := parseCLI(withValue); err == nil || strings.Contains(err.Error(), "SuperSecretValue123") {
			t.Errorf("%s=value parse error = %v", flag, err)
		}
	}

	// New backup flags parse alongside the existing ones.
	opts, err := parseCLI([]string{"backup", "create", "--output=/tmp/b.vngbk", "--snapshot", "lkg-x.boot", "--passphrase-file", "/tmp/p", "--force", "--state-dir", "/tmp/state"})
	if err != nil {
		t.Fatalf("parseCLI backup flags: %v", err)
	}
	if opts.output != "/tmp/b.vngbk" || opts.snapshot != "lkg-x.boot" || opts.passphraseFile != "/tmp/p" || !opts.force || opts.stateDir != "/tmp/state" {
		t.Fatalf("unexpected backup options: %+v", opts)
	}
	if len(opts.positional) != 2 || opts.positional[0] != "backup" || opts.positional[1] != "create" {
		t.Fatalf("unexpected positionals: %v", opts.positional)
	}

	// Restore always requires explicit --yes and says nothing was changed.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "restore", "some.vngbk", "--passphrase-file", "/nonexistent"}, &out, &errOut); code != 2 {
		t.Fatalf("restore without --yes exit = %d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "--yes") || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Fatalf("restore without --yes stderr = %q", errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "restore", "--yes"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "usage: vantage-ctl backup restore FILE") {
		t.Fatalf("restore without file code=%d stderr=%q", code, errOut.String())
	}
}

func TestBackupCreateVerifyThroughCLI(t *testing.T) {
	t.Setenv(backupPassphraseEnv, "")
	store, infos := newCLIStore(t, cliNative())
	latest := infos[0]
	stateDir := store.StateDir
	passFile := writeCLIPassFile(t, cliPassphrase)
	dir := t.TempDir()
	output := filepath.Join(dir, "vyos-cli.vngbk")
	ctx := context.Background()

	var out, errOut bytes.Buffer
	code := run(ctx, []string{"backup", "create", "--output", output, "--passphrase-file", passFile, "--state-dir", stateDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("backup create exit=%d stderr=%s", code, errOut.String())
	}
	stdout := out.String()
	assertPureASCII(t, "create output", stdout)
	for _, want := range []string{"Backup created: ", latest.Name, latest.Fingerprint, "hostname: ", "config bytes: ", "format: version 1", "AES-256-GCM", "scrypt"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("create output missing %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) || strings.Contains(stdout, cliNative()) {
		t.Fatal("create output leaked the passphrase or configuration plaintext")
	}
	data, err := os.ReadFile(output)
	if err != nil {
		t.Fatalf("read created backup: %v", err)
	}
	if !bytes.HasPrefix(data, []byte(backup.FileMagic)) {
		t.Fatal("created backup lacks the file magic")
	}
	if bytes.Contains(data, []byte(cliNativeCanary)) || bytes.Contains(data, []byte(cliPassphrase)) {
		t.Fatal("created backup contains plaintext or passphrase")
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(output); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("backup file mode = %v err=%v, want 0600", info.Mode().Perm(), err)
		}
	}

	// Verify with the passphrase file.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output, "--passphrase-file", passFile}, &out, &errOut); code != 0 {
		t.Fatalf("backup verify exit=%d stderr=%s", code, errOut.String())
	}
	stdout = out.String()
	assertPureASCII(t, "verify output", stdout)
	for _, want := range []string{"Backup verified: ", latest.Name, latest.Fingerprint, "nothing was written or changed"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("verify output missing %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) {
		t.Fatal("verify output leaked secret material")
	}

	// Wrong passphrase fails with a generic decryption error.
	wrongFile := writeCLIPassFile(t, cliOtherPassphrase)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output, "--passphrase-file", wrongFile}, &out, &errOut); code != 1 {
		t.Fatalf("verify with wrong passphrase exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "decryption failed") || strings.Contains(errOut.String(), cliOtherPassphrase) || strings.Contains(errOut.String(), cliPassphrase) {
		t.Fatalf("wrong passphrase stderr unexpected: %q", errOut.String())
	}
	if strings.Contains(out.String(), cliNativeCanary) {
		t.Fatal("failed verify wrote plaintext to stdout")
	}

	// Environment passphrase works when no file flag is given; an explicit
	// passphrase file takes precedence over the environment.
	t.Setenv(backupPassphraseEnv, cliPassphrase)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output}, &out, &errOut); code != 0 {
		t.Fatalf("verify with env passphrase exit=%d stderr=%s", code, errOut.String())
	}
	t.Setenv(backupPassphraseEnv, cliOtherPassphrase)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output, "--passphrase-file", passFile}, &out, &errOut); code != 0 {
		t.Fatalf("passphrase file should take precedence over env: exit=%d stderr=%s", code, errOut.String())
	}
	// Reversed: wrong file + correct env must still use the file and fail.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output, "--passphrase-file", wrongFile}, &out, &errOut); code != 1 {
		t.Fatalf("wrong passphrase file must fail even with correct env: exit=%d", code)
	}
	t.Setenv(backupPassphraseEnv, "")

	// "--passphrase-file -" reads one line from stdin.
	deps := defaultBackupCLIDeps()
	deps.stdin = strings.NewReader(cliPassphrase + "\nignored-second-line\n")
	withBackupDeps(t, deps)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output, "--passphrase-file", "-"}, &out, &errOut); code != 0 {
		t.Fatalf("verify with stdin passphrase exit=%d stderr=%s", code, errOut.String())
	}

	// No passphrase and no terminal: refused without touching the backup.
	old := backupDeps
	backupDeps = &backupCLIDeps{
		getenv:          func(string) string { return "" },
		stdinIsTerminal: func() bool { return false },
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output}, &out, &errOut); code != 2 {
		backupDeps = old
		t.Fatalf("verify without passphrase exit=%d, want 2", code)
	}
	backupDeps = old
	if !strings.Contains(errOut.String(), "backup passphrase required") || !strings.Contains(errOut.String(), "--passphrase-file") {
		t.Fatalf("missing passphrase stderr = %q", errOut.String())
	}

	// Existing output is not overwritten without --force.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "create", "--output", output, "--passphrase-file", passFile, "--state-dir", stateDir}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "already exists") {
		t.Fatalf("create over existing output code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "create", "--output", output, "--passphrase-file", passFile, "--state-dir", stateDir, "--force"}, &out, &errOut); code != 0 {
		t.Fatalf("create --force exit=%d stderr=%s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", output, "--passphrase-file", passFile}, &out, &errOut); code != 0 {
		t.Fatalf("verify after --force exit=%d stderr=%s", code, errOut.String())
	}
}

func TestBackupCreateSelectsRetainedSnapshotThroughCLI(t *testing.T) {
	t.Setenv(backupPassphraseEnv, "")
	older := "system {\n    host-name cli-older\n}\n"
	store, infos := newCLIStore(t, older, cliNative())
	passFile := writeCLIPassFile(t, cliPassphrase)
	output := filepath.Join(t.TempDir(), "older.vngbk")

	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"backup", "create", "--output", output, "--snapshot", infos[0].Name, "--passphrase-file", passFile, "--state-dir", store.StateDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("create --snapshot exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), infos[0].Name) || !strings.Contains(out.String(), infos[0].Fingerprint) {
		t.Fatalf("create output does not report the selected snapshot: %s", out.String())
	}
	if strings.Contains(out.String(), infos[1].Name) {
		t.Fatalf("create output reports the wrong snapshot: %s", out.String())
	}
	// A retained snapshot that does not exist is refused.
	out.Reset()
	errOut.Reset()
	code = run(context.Background(), []string{"backup", "create", "--output", filepath.Join(t.TempDir(), "x.vngbk"), "--snapshot", "lkg-20990101T000000.000000000Z-nope.boot", "--passphrase-file", passFile, "--state-dir", store.StateDir}, &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "not in the retained snapshot list") {
		t.Fatalf("missing snapshot code=%d stderr=%q", code, errOut.String())
	}
}

// cliFakeBackend implements vyos.Backend for restore CLI tests without vbash.
type cliFakeBackend struct {
	mu          sync.Mutex
	current     string
	configs     map[string]string
	events      []string
	confirmErr  error
	saveErr     error
	loadErr     error
	mutateOnErr bool
	confirmN    int
	saveN       int
}

func (f *cliFakeBackend) label(fp string) string {
	switch fp {
	case cliFP("cli-current"):
		return "current"
	case cliFP("cli-target"):
		return "target"
	}
	return "other"
}

func (f *cliFakeBackend) Capture(ctx context.Context) (vyos.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.events = append(f.events, "capture:"+f.label(f.current))
	return vyos.Snapshot{Fingerprint: f.current, ConfigNative: []byte(f.configs[f.current])}, nil
}

func (f *cliFakeBackend) Apply(context.Context, []vyos.Change, int) error {
	return errors.New("Apply must not be called")
}

func (f *cliFakeBackend) LoadCommit(ctx context.Context, snapshotPath string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := os.ReadFile(snapshotPath)
	if err != nil {
		f.events = append(f.events, "load-read-error")
		return err
	}
	if f.loadErr != nil && !f.mutateOnErr {
		f.events = append(f.events, "load-error")
		return f.loadErr
	}
	fp := ""
	for candidate, cfg := range f.configs {
		if cfg == string(data) {
			fp = candidate
			break
		}
	}
	if fp == "" {
		fp = "other"
	}
	f.current = fp
	f.events = append(f.events, "load:"+f.label(fp))
	return f.loadErr
}

func (f *cliFakeBackend) Confirm(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.confirmN++
	f.events = append(f.events, "confirm")
	return f.confirmErr
}

func (f *cliFakeBackend) Save(context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.saveN++
	f.events = append(f.events, "save")
	return f.saveErr
}

func (f *cliFakeBackend) eventList() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.events...)
}

func newCLIRestoreFixture(t *testing.T) (stateDir, output, passFile string, backend *cliFakeBackend, infos []guard.SnapshotInfo) {
	t.Helper()
	stateDir = t.TempDir()
	store, err := guard.OpenStore(stateDir)
	if err != nil {
		t.Fatalf("OpenStore: %v", err)
	}
	// The snapshot fingerprint must be the one the fake backend reports for
	// the target native configuration.
	info, err := store.Promote(vyos.Snapshot{
		Fingerprint:  cliFP("cli-target"),
		Commands:     []byte("# commands\n"),
		ConfigNative: []byte(cliNative()),
	}, "tx-cli-restore", time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("Promote: %v", err)
	}
	infos = []guard.SnapshotInfo{info}
	passFile = writeCLIPassFile(t, cliPassphrase)
	output = filepath.Join(t.TempDir(), "restore-cli.vngbk")
	if _, err := backup.Create(context.Background(), backup.CreateOptions{
		Store:      store,
		Output:     output,
		Passphrase: []byte(cliPassphrase),
		Hostname:   "cli-vyos",
		KDF:        &backup.KDFParams{N: 16384, R: 8, P: 1, KeyLen: 32},
	}); err != nil {
		t.Fatalf("backup.Create fixture: %v", err)
	}
	backend = &cliFakeBackend{
		current: cliFP("cli-current"),
		configs: map[string]string{
			cliFP("cli-current"): "system {\n    host-name cli-current\n}\n",
			cliFP("cli-target"):  cliNative(),
		},
	}
	return stateDir, output, passFile, backend, infos
}

func cliRestoreDeps(backend *cliFakeBackend, tempDir string) *backupCLIDeps {
	return &backupCLIDeps{
		requireRoot:     func() error { return nil },
		openStore:       guard.OpenStoreExisting,
		newBackend:      func() vyos.Backend { return backend },
		guardRunning:    func(context.Context, string) (bool, string, error) { return false, "", nil },
		now:             time.Now,
		getenv:          func(string) string { return "" },
		stdinIsTerminal: func() bool { return false },
		tempDir:         tempDir,
		emergencyDir:    filepath.Join(tempDir, "emergency-unused"),
		verifyAttempts:  2,
		verifyDelay:     time.Millisecond,
	}
}

func TestBackupRestoreCLIWithFakeDeps(t *testing.T) {
	stateDir, output, passFile, backend, _ := newCLIRestoreFixture(t)
	tempDir := t.TempDir()
	withBackupDeps(t, cliRestoreDeps(backend, tempDir))
	ctx := context.Background()
	var out, errOut bytes.Buffer

	code := run(ctx, []string{"backup", "restore", output, "--yes", "--passphrase-file", passFile, "--state-dir", stateDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("backup restore exit=%d stderr=%s", code, errOut.String())
	}
	stdout := out.String()
	assertPureASCII(t, "restore output", stdout)
	for _, want := range []string{
		"Backup restore complete: ", "fingerprint: ", "loaded and verified: yes",
		"confirmed: true  saved: true", "previous config emergency snapshot: ", "(guardd-store)",
		"outcome: RESTORED",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("restore output missing %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) || strings.Contains(stdout, cliNative()) {
		t.Fatal("restore output leaked the passphrase or configuration plaintext")
	}
	wantEvents := []string{"capture:current", "load:target", "capture:target", "confirm", "save"}
	if got := backend.eventList(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("backend events = %v, want %v", got, wantEvents)
	}
	if backend.current != cliFP("cli-target") {
		t.Fatalf("fake backend did not end on the target configuration")
	}
	if entries, err := os.ReadDir(tempDir); err != nil || len(entries) != 0 {
		t.Fatalf("staging directory not cleaned: entries=%v err=%v", entries, err)
	}
}

func TestBackupRestoreCLIGuards(t *testing.T) {
	stateDir, output, passFile, backend, _ := newCLIRestoreFixture(t)
	ctx := context.Background()
	var out, errOut bytes.Buffer

	// Without --yes: refused before passphrase or backend work.
	withBackupDeps(t, cliRestoreDeps(backend, t.TempDir()))
	if code := run(ctx, []string{"backup", "restore", output, "--state-dir", stateDir, "--passphrase-file", passFile}, &out, &errOut); code != 2 {
		t.Fatalf("restore without --yes exit=%d, want 2", code)
	}
	if !strings.Contains(errOut.String(), "--yes") || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Fatalf("restore without --yes stderr=%q", errOut.String())
	}
	if events := backend.eventList(); len(events) != 0 {
		t.Fatalf("backend called without --yes: %v", events)
	}

	// Missing passphrase with non-TTY stdin: refused before backend work.
	out.Reset()
	errOut.Reset()
	withBackupDeps(t, cliRestoreDeps(backend, t.TempDir()))
	if code := run(ctx, []string{"backup", "restore", output, "--yes", "--state-dir", stateDir}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "backup passphrase required") {
		t.Fatalf("restore without passphrase code=%d stderr=%q", code, errOut.String())
	}
	if events := backend.eventList(); len(events) != 0 {
		t.Fatalf("backend called without passphrase: %v", events)
	}

	// Non-root is refused before the backend is touched.
	out.Reset()
	errOut.Reset()
	deps := cliRestoreDeps(backend, t.TempDir())
	deps.requireRoot = func() error { return errors.New("backup restore requires root privileges") }
	withBackupDeps(t, deps)
	if code := run(ctx, []string{"backup", "restore", output, "--yes", "--state-dir", stateDir, "--passphrase-file", passFile}, &out, &errOut); code != 1 {
		t.Fatalf("non-root restore exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "root privileges") || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Fatalf("non-root stderr=%q", errOut.String())
	}
	if events := backend.eventList(); len(events) != 0 {
		t.Fatalf("backend called as non-root: %v", events)
	}

	// guardd answering the admin socket: refused before backend work.
	out.Reset()
	errOut.Reset()
	deps = cliRestoreDeps(backend, t.TempDir())
	deps.guardRunning = func(context.Context, string) (bool, string, error) {
		return true, "admin socket answered", nil
	}
	withBackupDeps(t, deps)
	if code := run(ctx, []string{"backup", "restore", output, "--yes", "--state-dir", stateDir, "--passphrase-file", passFile}, &out, &errOut); code != 1 {
		t.Fatalf("running guardd restore exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "guardd appears to be running") || !strings.Contains(errOut.String(), "stop guardd") {
		t.Fatalf("running guardd stderr=%q", errOut.String())
	}
	if events := backend.eventList(); len(events) != 0 {
		t.Fatalf("backend called while guardd running: %v", events)
	}

	// Environment passphrase succeeds for restore as well.
	out.Reset()
	errOut.Reset()
	deps = cliRestoreDeps(backend, t.TempDir())
	deps.getenv = func(key string) string {
		if key == backupPassphraseEnv {
			return cliPassphrase
		}
		return ""
	}
	withBackupDeps(t, deps)
	if code := run(ctx, []string{"backup", "restore", output, "--yes", "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("restore with env passphrase exit=%d stderr=%s", code, errOut.String())
	}
}

func TestBackupRestoreCLIFailureNeverClaimsSuccess(t *testing.T) {
	stateDir, output, passFile, backend, _ := newCLIRestoreFixture(t)
	tempDir := t.TempDir()
	withBackupDeps(t, cliRestoreDeps(backend, tempDir))
	backend.confirmErr = errors.New("confirm rejected")
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"backup", "restore", output, "--yes", "--passphrase-file", passFile, "--state-dir", stateDir}, &out, &errOut)
	if code != 1 {
		t.Fatalf("restore with confirm failure exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "native confirm failed") || !strings.Contains(errOut.String(), "emergency snapshot") {
		t.Fatalf("confirm failure stderr = %q", errOut.String())
	}
	if strings.Contains(out.String(), "outcome: RESTORED") {
		t.Fatalf("confirm failure printed success: %q", out.String())
	}
	if backend.saveN != 0 {
		t.Fatalf("Save called %d times after failed confirm, want 0", backend.saveN)
	}
	if backend.confirmN != 1 {
		t.Fatalf("Confirm called %d times, want 1", backend.confirmN)
	}
}
