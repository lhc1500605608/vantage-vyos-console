package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupRotationHelpAndFlags(t *testing.T) {
	ctx := context.Background()
	var out, errOut bytes.Buffer
	if code := run(ctx, []string{"backup", "help"}, &out, &errOut); code != 0 {
		t.Fatalf("backup help exit = %d", code)
	}
	help := out.String()
	assertPureASCII(t, "backup help", help)
	for _, want := range []string{
		"backup run --output-dir DIR --keep N", "backup list --output-dir DIR",
		"backup verify-all --output-dir DIR", "backup prune --output-dir DIR --keep N",
		"--prune", "--prefix", "systemd", "verify-all: ok=N failed=M",
	} {
		if !strings.Contains(help, want) {
			t.Errorf("backup help missing %q", want)
		}
	}
	mainHelp := usageText()
	assertPureASCII(t, "main usage", mainHelp)
	for _, want := range []string{"backup run --output-dir", "backup list --output-dir", "backup verify-all", "backup prune", "--output-dir DIR", "--keep N", "--prune", "--prefix NAME"} {
		if !strings.Contains(mainHelp, want) {
			t.Errorf("main usage missing %q", want)
		}
	}

	opts, err := parseCLI([]string{"backup", "run", "--output-dir", "/tmp/backups", "--keep", "3", "--prune", "--prefix", "daily", "--passphrase-file", "/tmp/pass", "--snapshot", "lkg-x.boot", "--state-dir", "/tmp/state"})
	if err != nil {
		t.Fatalf("parseCLI backup run: %v", err)
	}
	if opts.outputDir != "/tmp/backups" || opts.keep != 3 || !opts.prune || opts.prefix != "daily" || opts.passphraseFile != "/tmp/pass" || opts.snapshot != "lkg-x.boot" || opts.stateDir != "/tmp/state" {
		t.Fatalf("unexpected backup run options: %+v", opts)
	}
	if len(opts.positional) != 2 || opts.positional[0] != "backup" || opts.positional[1] != "run" {
		t.Fatalf("unexpected positionals: %v", opts.positional)
	}
	opts, err = parseCLI([]string{"backup", "prune", "--output-dir=/tmp/b", "--keep=5"})
	if err != nil || opts.outputDir != "/tmp/b" || opts.keep != 5 {
		t.Fatalf("parseCLI backup prune: %+v err=%v", opts, err)
	}
	opts, err = parseCLI([]string{"backup", "run", "--output-dir", "/tmp/b", "--keep", "2", "--prune=false"})
	if err != nil || opts.prune {
		t.Fatalf("--prune=false should disable pruning: %+v err=%v", opts, err)
	}
	for _, args := range [][]string{
		{"backup", "run", "--output-dir", "/tmp/b", "--keep", "0"},
		{"backup", "run", "--output-dir", "/tmp/b", "--keep", "1001"},
		{"backup", "run", "--output-dir", "/tmp/b", "--keep", "abc"},
		{"backup", "prune", "--output-dir", "/tmp/b", "--keep=-1"},
	} {
		if _, err := parseCLI(args); err == nil || !strings.Contains(err.Error(), "--keep") {
			t.Errorf("parseCLI(%v) error = %v, want --keep validation", args, err)
		}
	}

	// Missing required operands are usage errors (exit 2).
	dir := t.TempDir()
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"backup", "run", "--passphrase-file", "/tmp/none"}, "requires --output-dir"},
		{[]string{"backup", "run", "--output-dir", dir}, "requires --keep N"},
		{[]string{"backup", "prune", "--output-dir", dir}, "requires --keep N"},
		{[]string{"backup", "list"}, "requires --output-dir"},
		{[]string{"backup", "list", "--output-dir", dir, "extra"}, "no positional arguments"},
		{[]string{"backup", "verify-all"}, "requires --output-dir"},
		{[]string{"backup", "verify-all", "--output-dir", dir, "extra"}, "no positional arguments"},
		{[]string{"backup", "prune", "--output-dir", dir, "--keep", "1", "extra"}, "no positional arguments"},
		{[]string{"backup", "run", "--output-dir", dir, "--keep", "1", "--prefix", "bad/prefix", "--passphrase-file", "/tmp/none"}, "invalid --prefix"},
	}
	for _, tc := range cases {
		out.Reset()
		errOut.Reset()
		if code := run(ctx, tc.args, &out, &errOut); code != 2 {
			t.Errorf("run(%v) exit = %d, want 2 (stderr=%q)", tc.args, code, errOut.String())
			continue
		}
		if !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("run(%v) stderr = %q, want %q", tc.args, errOut.String(), tc.want)
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatalf("usage errors created files in the output directory: entries=%v err=%v", entries, err)
	}

	// No passphrase, no terminal: run refuses before creating a directory.
	old := backupDeps
	backupDeps = &backupCLIDeps{
		getenv:          func(string) string { return "" },
		stdinIsTerminal: func() bool { return false },
	}
	out.Reset()
	errOut.Reset()
	missingDir := filepath.Join(t.TempDir(), "never-created")
	code := run(ctx, []string{"backup", "run", "--output-dir", missingDir, "--keep", "1"}, &out, &errOut)
	backupDeps = old
	if code != 2 || !strings.Contains(errOut.String(), "backup passphrase required") {
		t.Fatalf("run without passphrase code=%d stderr=%q", code, errOut.String())
	}
	if _, err := os.Lstat(missingDir); !os.IsNotExist(err) {
		t.Fatalf("run without passphrase created the output directory: %v", err)
	}
}

func TestBackupRotationCLIEndToEnd(t *testing.T) {
	t.Setenv(backupPassphraseEnv, "")
	store, infos := newCLIStore(t, cliNative())
	stateDir := store.StateDir
	latest := infos[0]
	passFile := writeCLIPassFile(t, cliPassphrase)
	ctx := context.Background()
	dir := filepath.Join(t.TempDir(), "managed")
	var out, errOut bytes.Buffer

	runOnce := func(extra ...string) int {
		out.Reset()
		errOut.Reset()
		args := append([]string{"backup", "run", "--output-dir", dir, "--passphrase-file", passFile, "--state-dir", stateDir}, extra...)
		code := run(ctx, args, &out, &errOut)
		assertPureASCII(t, "run stdout", out.String())
		assertPureASCII(t, "run stderr", errOut.String())
		return code
	}

	// First two runs with --keep 2 --prune.
	for i := 0; i < 2; i++ {
		if code := runOnce("--keep", "2", "--prune"); code != 0 {
			t.Fatalf("backup run %d exit=%d stderr=%s", i+1, code, errOut.String())
		}
		stdout := out.String()
		for _, want := range []string{"Backup run complete: ", "snapshot: " + latest.Name, "fingerprint: " + latest.Fingerprint, "manifest: ", "retention: keep=2 tracked="} {
			if !strings.Contains(stdout, want) {
				t.Errorf("run %d stdout missing %q: %s", i+1, want, stdout)
			}
		}
		if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) || strings.Contains(stdout, cliNative()) {
			t.Fatalf("run %d output leaked passphrase/plaintext", i+1)
		}
		if strings.Contains(stdout, "pruned: ") {
			t.Fatalf("run %d should not prune with only %d tracked backups: %s", i+1, i+1, stdout)
		}
	}
	if code := runOnce("--keep", "2", "--prune"); code != 0 {
		t.Fatalf("third backup run exit=%d stderr=%s", code, errOut.String())
	}
	thirdOut := out.String()
	for _, want := range []string{"pruned=1", "pruned: vantage-backup-", "tracked=2"} {
		if !strings.Contains(thirdOut, want) {
			t.Errorf("third run stdout missing %q: %s", want, thirdOut)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	backupCount := 0
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasSuffix(name, ".tar.gz") {
			backupCount++
		}
		if name == ".vantage-backup.lock" {
			t.Fatalf("lock file left behind after successful runs")
		}
	}
	if backupCount != 2 {
		t.Fatalf("expected 2 retained .tar.gz archives with --keep 2 --prune, got %d (%v)", backupCount, entries)
	}
	if _, err := os.Stat(filepath.Join(dir, ".vantage-backup-manifest.json")); err != nil {
		t.Fatalf("manifest missing: %v", err)
	}

	// Foreign file must not be listed, verified or deleted.
	foreign := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(foreign, []byte("user notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// list without any passphrase (env is empty, no flag).
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "list", "--output-dir", dir}, &out, &errOut); code != 0 {
		t.Fatalf("backup list exit=%d stderr=%s", code, errOut.String())
	}
	listOut := out.String()
	assertPureASCII(t, "list stdout", listOut)
	for _, want := range []string{"OK vantage-backup-", "fingerprint=" + latest.Fingerprint, "snapshot=" + latest.Name, "backup list: valid=2 invalid=0 skipped=0", "unauthenticated"} {
		if !strings.Contains(listOut, want) {
			t.Errorf("list output missing %q: %s", want, listOut)
		}
	}
	if strings.Contains(listOut, "notes.txt") || strings.Contains(listOut, cliPassphrase) || strings.Contains(listOut, cliNativeCanary) {
		t.Fatalf("list output leaked or listed foreign data: %s", listOut)
	}

	// verify-all with the correct passphrase: all OK.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify-all", "--output-dir", dir, "--passphrase-file", passFile}, &out, &errOut); code != 0 {
		t.Fatalf("backup verify-all exit=%d stdout=%s stderr=%s", code, out.String(), errOut.String())
	}
	verifyOut := out.String()
	assertPureASCII(t, "verify-all stdout", verifyOut)
	for _, want := range []string{"OK vantage-backup-", "verify-all: ok=2 failed=0 skipped=0"} {
		if !strings.Contains(verifyOut, want) {
			t.Errorf("verify-all output missing %q: %s", want, verifyOut)
		}
	}
	if strings.Contains(verifyOut, cliPassphrase) || strings.Contains(verifyOut, cliNativeCanary) || strings.Contains(verifyOut, "notes.txt") {
		t.Fatalf("verify-all output leaked secret/foreign data: %s", verifyOut)
	}

	// verify-all with a wrong passphrase: exit 1, every file failed with the
	// generic decryption error (never the passphrase).
	wrongFile := writeCLIPassFile(t, cliOtherPassphrase)
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify-all", "--output-dir", dir, "--passphrase-file", wrongFile}, &out, &errOut); code != 1 {
		t.Fatalf("verify-all wrong passphrase exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), "verify-all: ok=0 failed=2 skipped=0") || !strings.Contains(out.String(), "FAILED vantage-backup-") || strings.Contains(out.String(), cliPassphrase) || strings.Contains(out.String(), cliOtherPassphrase) {
		t.Fatalf("wrong-passphrase verify-all output unexpected: %s", out.String())
	}

	// Corrupt one ciphertext byte: verify-all reports 1 ok / 1 failed, exit 1.
	var tamperedPath string
	entries, _ = os.ReadDir(dir)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tar.gz") {
			tamperedPath = filepath.Join(dir, entry.Name())
			break
		}
	}
	data, err := os.ReadFile(tamperedPath)
	if err != nil {
		t.Fatal(err)
	}
	originalData := append([]byte(nil), data...)
	data[len(data)-1] ^= 0x01
	if err := os.WriteFile(tamperedPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify-all", "--output-dir", dir, "--passphrase-file", passFile}, &out, &errOut); code != 1 {
		t.Fatalf("verify-all tampered exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), "verify-all: ok=1 failed=1 skipped=0") || !strings.Contains(out.String(), "FAILED ") {
		t.Fatalf("tampered verify-all output unexpected: %s", out.String())
	}
	if strings.Contains(out.String(), cliPassphrase) || strings.Contains(out.String(), cliNativeCanary) || strings.Contains(out.String(), cliNative()) {
		t.Fatalf("tampered verify-all output leaked secrets: %s", out.String())
	}
	// Restore the archive so the following list/verify-all counts stay focused
	// on the intentionally added candidates.
	if err := os.WriteFile(tamperedPath, originalData, 0o600); err != nil {
		t.Fatal(err)
	}

	// A managed-name garbage file is INVALID for list (exit 1) and FAILED for
	// verify-all, while the foreign notes.txt remains ignored.
	garbagePath := filepath.Join(dir, "vantage-backup-20200101T000000Z-dddddddddddd.vngbak")
	if err := os.WriteFile(garbagePath, []byte("not a backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "list", "--output-dir", dir}, &out, &errOut); code != 1 {
		t.Fatalf("list with corrupt candidate exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), "INVALID vantage-backup-20200101T000000Z-dddddddddddd.vngbak") || !strings.Contains(out.String(), "backup list: valid=2 invalid=1 skipped=0") {
		t.Fatalf("list with corrupt candidate unexpected: %s", out.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify-all", "--output-dir", dir, "--passphrase-file", passFile}, &out, &errOut); code != 1 {
		t.Fatalf("verify-all with garbage exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), "verify-all: ok=2 failed=1 skipped=0") {
		t.Fatalf("verify-all with garbage unexpected: %s", out.String())
	}
	if err := os.Remove(garbagePath); err != nil {
		t.Fatal(err)
	}

	// standalone prune to keep 1: removes only the tracked older backup,
	// leaves foreign files untouched.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "prune", "--output-dir", dir, "--keep", "1"}, &out, &errOut); code != 0 {
		t.Fatalf("backup prune exit=%d stderr=%s", code, errOut.String())
	}
	pruneOut := out.String()
	assertPureASCII(t, "prune stdout", pruneOut)
	if !strings.Contains(pruneOut, "Prune complete: removed=1 kept=1 skipped=0") || !strings.Contains(pruneOut, "removed: vantage-backup-") {
		t.Fatalf("prune output unexpected: %s", pruneOut)
	}
	if _, err := os.Stat(foreign); err != nil {
		t.Fatalf("prune removed the foreign file: %v", err)
	}
	remaining := 0
	entries, _ = os.ReadDir(dir)
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".tar.gz") {
			remaining++
		}
	}
	if remaining != 1 {
		t.Fatalf("expected 1 remaining backup after prune, got %d", remaining)
	}

	// prune without a manifest refuses to touch anything.
	emptyDir := t.TempDir()
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "prune", "--output-dir", emptyDir, "--keep", "1"}, &out, &errOut); code != 1 {
		t.Fatalf("prune without manifest exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "no managed-backup manifest") {
		t.Fatalf("prune without manifest stderr=%q", errOut.String())
	}
	if entries, _ := os.ReadDir(emptyDir); len(entries) != 0 {
		t.Fatalf("prune without manifest left files: %v", entries)
	}

	// list/verify-all missing dir and empty dir behavior.
	missing := filepath.Join(t.TempDir(), "missing")
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "list", "--output-dir", missing}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "open backup output directory") {
		t.Fatalf("list missing dir code=%d stderr=%q", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify-all", "--output-dir", emptyDir, "--passphrase-file", passFile}, &out, &errOut); code != 1 {
		t.Fatalf("verify-all empty dir exit=%d, want 1", code)
	}
	if !strings.Contains(out.String(), "verify-all: ok=0 failed=0 skipped=0") || !strings.Contains(errOut.String(), "no managed backups were found") {
		t.Fatalf("verify-all empty dir output/stdout=%q stderr=%q", out.String(), errOut.String())
	}

	// run without --prune keeps all backups even when --keep is exceeded and
	// says pruning was not requested. Custom --prefix is honored.
	unprunedDir := filepath.Join(t.TempDir(), "unpruned")
	for i := 0; i < 2; i++ {
		out.Reset()
		errOut.Reset()
		code := run(ctx, []string{"backup", "run", "--output-dir", unprunedDir, "--keep", "1", "--prefix", "daily", "--passphrase-file", passFile, "--state-dir", stateDir}, &out, &errOut)
		if code != 0 {
			t.Fatalf("unpruned run %d exit=%d stderr=%s", i+1, code, errOut.String())
		}
		if !strings.Contains(out.String(), "prune not requested") || !strings.Contains(out.String(), "daily-") {
			t.Fatalf("unpruned run output unexpected: %s", out.String())
		}
	}
	entries, _ = os.ReadDir(unprunedDir)
	count := 0
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "daily-") && strings.HasSuffix(entry.Name(), ".tar.gz") {
			count++
		}
	}
	if count != 2 {
		t.Fatalf("run without --prune deleted backups: found %d daily backups", count)
	}
}
