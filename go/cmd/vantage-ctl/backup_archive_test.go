package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vantage/internal/backup"
	"vantage/internal/guard"
)

func cliFastKDF() *backup.KDFParams {
	return &backup.KDFParams{N: 16384, R: 8, P: 1, KeyLen: 32}
}

func TestBackupCreateArchiveVerifyAndImportCLI(t *testing.T) {
	t.Setenv(backupPassphraseEnv, "")
	store, infos := newCLIStore(t, cliNative())
	latest := infos[0]
	passFile := writeCLIPassFile(t, cliPassphrase)
	dir := t.TempDir()
	archive := filepath.Join(dir, "vyos-cli.tar.gz")
	ctx := context.Background()
	var out, errOut bytes.Buffer

	code := run(ctx, []string{"backup", "create", "--output", archive, "--passphrase-file", passFile, "--state-dir", store.StateDir}, &out, &errOut)
	if code != 0 {
		t.Fatalf("backup create archive exit=%d stderr=%s", code, errOut.String())
	}
	stdout := out.String()
	assertPureASCII(t, "create archive output", stdout)
	for _, want := range []string{"container: tar.gz", "payloads: router-config", "Vantage database is NOT included", latest.Name, latest.Fingerprint} {
		if !strings.Contains(stdout, want) {
			t.Errorf("create archive output missing %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) || strings.Contains(stdout, cliNative()) {
		t.Fatal("create archive output leaked secret material")
	}
	data := mustReadTestFile(t, archive)
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		t.Fatal("create --output .tar.gz did not write a gzip archive")
	}
	if bytes.Contains(data, []byte(cliNativeCanary)) || bytes.Contains(data, []byte(cliPassphrase)) {
		t.Fatal("archive contains plaintext or passphrase")
	}
	info, err := backup.InspectFile(archive)
	if err != nil || info.Container != backup.ContainerArchive || info.DatabaseIncluded || len(info.Payloads) != 1 {
		t.Fatalf("InspectFile archive: %+v err=%v", info, err)
	}

	// verify accepts the .tar.gz archive.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", archive, "--passphrase-file", passFile}, &out, &errOut); code != 0 {
		t.Fatalf("backup verify archive exit=%d stderr=%s", code, errOut.String())
	}
	stdout = out.String()
	assertPureASCII(t, "verify archive output", stdout)
	for _, want := range []string{"Backup verified: ", "container: tar.gz", "payloads: router-config", "Vantage database NOT included", latest.Fingerprint, "nothing was written or changed"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("verify archive output missing %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) {
		t.Fatal("verify archive output leaked secret material")
	}
	// A legacy .vngbak export keeps working and reports its container.
	legacyOut := filepath.Join(dir, "legacy.vngbak")
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "create", "--output", legacyOut, "--passphrase-file", passFile, "--state-dir", store.StateDir}, &out, &errOut); code != 0 {
		t.Fatalf("backup create legacy exit=%d stderr=%s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "container: vngbak") {
		t.Fatalf("legacy create output = %s", out.String())
	}

	// 'backup import' is an explicit --yes alias of restore and drives the
	// same offline restore pipeline with the archive fixture.
	stateDir, _, passFile2, backend, _ := newCLIRestoreFixture(t)
	restoreStore, err := guard.OpenStoreExisting(stateDir)
	if err != nil {
		t.Fatalf("open restore store: %v", err)
	}
	importArchive := filepath.Join(t.TempDir(), "cli-import.tar.gz")
	if _, err := backup.CreateArchive(ctx, backup.CreateOptions{
		Store: restoreStore, Output: importArchive, Passphrase: []byte(cliPassphrase),
		Hostname: "cli-vyos", KDF: cliFastKDF(),
	}); err != nil {
		t.Fatalf("CreateArchive fixture: %v", err)
	}
	tempDir := t.TempDir()
	withBackupDeps(t, cliRestoreDeps(backend, tempDir))
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "import", importArchive, "--yes", "--passphrase-file", passFile2, "--state-dir", stateDir}, &out, &errOut); code != 0 {
		t.Fatalf("backup import exit=%d stderr=%s", code, errOut.String())
	}
	stdout = out.String()
	assertPureASCII(t, "import output", stdout)
	for _, want := range []string{"Backup restore complete: ", "container: tar.gz", "payloads: router-config", "Vantage database NOT included or restored", "loaded and verified: yes", "confirmed: true  saved: true", "outcome: RESTORED"} {
		if !strings.Contains(stdout, want) {
			t.Errorf("import output missing %q: %s", want, stdout)
		}
	}
	if strings.Contains(stdout, cliPassphrase) || strings.Contains(stdout, cliNativeCanary) || strings.Contains(stdout, cliNative()) {
		t.Fatal("import output leaked secret material")
	}
	wantEvents := []string{"capture:current", "load:target", "capture:target", "confirm", "save"}
	if got := backend.eventList(); strings.Join(got, ",") != strings.Join(wantEvents, ",") {
		t.Fatalf("backend events = %v, want %v", got, wantEvents)
	}
	if entries, err := os.ReadDir(tempDir); err != nil || len(entries) != 0 {
		t.Fatalf("staging directory not cleaned after import: entries=%v err=%v", entries, err)
	}

	// 'import' without --yes is refused before any work.
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "import", importArchive, "--passphrase-file", passFile2}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--yes") || !strings.Contains(errOut.String(), "nothing was changed") {
		t.Fatalf("import without --yes code=%d stderr=%q", code, errOut.String())
	}

	// A tampered archive is rejected before the backend is touched.
	tampered := mustReadTestFile(t, importArchive)
	tampered[len(tampered)-1] ^= 0x01
	tamperedPath := filepath.Join(t.TempDir(), "tampered.tar.gz")
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	backend2 := &cliFakeBackend{
		current: cliFP("cli-current"),
		configs: map[string]string{
			cliFP("cli-current"): "system {\n    host-name cli-current\n}\n",
			cliFP("cli-target"):  cliNative(),
		},
	}
	withBackupDeps(t, cliRestoreDeps(backend2, t.TempDir()))
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "import", tamperedPath, "--yes", "--passphrase-file", passFile2, "--state-dir", stateDir}, &out, &errOut); code != 1 {
		t.Fatalf("tampered import exit=%d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "nothing was changed") || strings.Contains(errOut.String(), cliNativeCanary) || strings.Contains(errOut.String(), cliPassphrase) {
		t.Fatalf("tampered import stderr unexpected: %q", errOut.String())
	}
	if events := backend2.eventList(); len(events) != 0 {
		t.Fatalf("tampered import touched the backend: %v", events)
	}
	// A legacy backup renamed to .tar.gz is refused by extension/magic check.
	mismatch := filepath.Join(t.TempDir(), "mismatch.tar.gz")
	if err := os.WriteFile(mismatch, mustReadTestFile(t, legacyOut), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run(ctx, []string{"backup", "verify", mismatch, "--passphrase-file", passFile}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), ".tar.gz") {
		t.Fatalf("extension mismatch verify code=%d stderr=%q", code, errOut.String())
	}
}

func mustReadTestFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func runCLIRunWithWebDAV(t *testing.T, stateDir, dir, passFile string, env map[string]string) (int, string, string) {
	t.Helper()
	deps := defaultBackupCLIDeps()
	deps.getenv = func(key string) string { return env[key] }
	deps.stdinIsTerminal = func() bool { return false }
	withBackupDeps(t, deps)
	var out, errOut bytes.Buffer
	code := run(context.Background(), []string{"backup", "run", "--output-dir", dir, "--keep", "2", "--prune", "--passphrase-file", passFile, "--state-dir", stateDir}, &out, &errOut)
	assertPureASCII(t, "run stdout", out.String())
	assertPureASCII(t, "run stderr", errOut.String())
	return code, out.String(), errOut.String()
}

func TestBackupRunWithWebDAVDestinationCLI(t *testing.T) {
	t.Setenv(backupPassphraseEnv, "")
	store, _ := newCLIStore(t, cliNative())
	passFile := writeCLIPassFile(t, cliPassphrase)
	dir := filepath.Join(t.TempDir(), "managed")

	var uploadStatus = http.StatusCreated
	var uploaded []byte
	var uploadedPath, uploadedAuth string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploadedPath = r.URL.Path
		uploadedAuth = r.Header.Get("Authorization")
		uploaded, _ = io.ReadAll(r.Body)
		w.WriteHeader(uploadStatus)
	}))
	defer server.Close()
	env := map[string]string{
		backup.EnvWebDAVURL:      server.URL + "/remote/dav/",
		backup.EnvWebDAVUsername: "cli-dav-user",
		backup.EnvWebDAVPassword: "cli-dav-password",
	}

	code, stdout, stderr := runCLIRunWithWebDAV(t, store.StateDir, dir, passFile, env)
	if code != 0 {
		t.Fatalf("run with WebDAV success exit=%d stdout=%s stderr=%s", code, stdout, stderr)
	}
	for _, want := range []string{"container: tar.gz", "payloads: router-config", "Vantage database NOT included", "webdav upload: OK target=" + server.URL} {
		if !strings.Contains(stdout, want) {
			t.Errorf("run with WebDAV stdout missing %q: %s", want, stdout)
		}
	}
	for _, secret := range []string{cliPassphrase, cliNativeCanary, "cli-dav-password", "cli-dav-user", "/remote/dav"} {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("run output leaked %q: stdout=%s stderr=%s", secret, stdout, stderr)
		}
	}
	if uploadedAuth == "" || !strings.HasPrefix(uploadedPath, "/remote/dav/vantage-backup-") || !strings.HasSuffix(uploadedPath, ".tar.gz") {
		t.Fatalf("unexpected upload request path=%q authSent=%v", uploadedPath, uploadedAuth != "")
	}
	if len(uploaded) < 2 || uploaded[0] != 0x1f || uploaded[1] != 0x8b {
		t.Fatal("uploaded body is not a gzip archive")
	}
	archiveName := filepath.Base(uploadedPath)
	onDisk := mustReadTestFile(t, filepath.Join(dir, archiveName))
	if !bytes.Equal(uploaded, onDisk) {
		t.Fatal("uploaded archive differs from the local archive")
	}
	if _, err := backup.VerifyFile(filepath.Join(dir, archiveName), []byte(cliPassphrase)); err != nil {
		t.Fatalf("local archive does not verify: %v", err)
	}

	// Upload failure (401): exit 1, local backup kept and verifiable, manifest
	// records the failure; no secret or URL path leaks.
	uploadStatus = http.StatusUnauthorized
	code, stdout, stderr = runCLIRunWithWebDAV(t, store.StateDir, dir, passFile, env)
	if code != 1 {
		t.Fatalf("run with WebDAV 401 exit=%d, want 1 (stdout=%s stderr=%s)", code, stdout, stderr)
	}
	for _, want := range []string{"webdav upload: FAILED (code=WEBDAV_AUTH); local backup kept", "Backup run complete: "} {
		if !strings.Contains(stdout, want) {
			t.Errorf("failed upload stdout missing %q: %s", want, stdout)
		}
	}
	if !strings.Contains(stderr, "local backup was created and kept") {
		t.Fatalf("failed upload stderr = %q", stderr)
	}
	for _, secret := range []string{cliPassphrase, cliNativeCanary, "cli-dav-password", "cli-dav-user", "/remote/dav"} {
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) {
			t.Fatalf("failed upload output leaked %q: stdout=%s stderr=%s", secret, stdout, stderr)
		}
	}
	manifest, exists, err := backup.ReadManifest(dir)
	if err != nil || !exists {
		t.Fatalf("ReadManifest: exists=%v err=%v", exists, err)
	}
	failedName := ""
	for _, entry := range manifest.Entries {
		if entry.UploadStatus == "failed" && entry.UploadCode == backup.UploadCodeAuth && entry.UploadedAt != nil {
			failedName = entry.Name
		}
	}
	if failedName == "" {
		t.Fatalf("manifest did not record the failed upload: %+v", manifest.Entries)
	}
	failedPath := filepath.Join(dir, failedName)
	if _, err := os.Lstat(failedPath); err != nil {
		t.Fatalf("local backup missing after upload failure: %v", err)
	}
	if _, err := backup.VerifyFile(failedPath, []byte(cliPassphrase)); err != nil {
		t.Fatalf("local backup after upload failure does not verify: %v", err)
	}

	// Misconfigured WebDAV (plain http non-loopback) never blocks the local
	// backup; the upload is recorded as failed with a static code and exit 1.
	badEnv := map[string]string{
		backup.EnvWebDAVURL:      "http://dav.example.com/secret-path/",
		backup.EnvWebDAVUsername: "cli-dav-user",
		backup.EnvWebDAVPassword: "cli-dav-password",
	}
	code, stdout, stderr = runCLIRunWithWebDAV(t, store.StateDir, dir, passFile, badEnv)
	if code != 1 {
		t.Fatalf("run with invalid WebDAV config exit=%d, want 1 (stdout=%s stderr=%s)", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "webdav upload: FAILED (code=WEBDAV_INSECURE_URL); local backup kept") {
		t.Fatalf("invalid WebDAV stdout = %s", stdout)
	}
	if strings.Contains(stdout, "secret-path") || strings.Contains(stdout, "dav.example.com") || strings.Contains(stderr, "dav.example.com") {
		t.Fatalf("invalid WebDAV output leaked URL: stdout=%s stderr=%s", stdout, stderr)
	}
	manifest, exists, err = backup.ReadManifest(dir)
	if err != nil || !exists {
		t.Fatalf("ReadManifest after invalid WebDAV config: exists=%v err=%v", exists, err)
	}
	invalidFound := false
	for _, entry := range manifest.Entries {
		if entry.UploadStatus == "failed" && entry.UploadCode == backup.WebDAVCodeInsecureURL {
			invalidFound = true
			if _, err := backup.VerifyFile(filepath.Join(dir, entry.Name), []byte(cliPassphrase)); err != nil {
				t.Fatalf("local backup with invalid WebDAV config does not verify: %v", err)
			}
		}
	}
	if !invalidFound {
		t.Fatalf("manifest did not record the WEBDAV_INSECURE_URL failure: %+v", manifest.Entries)
	}
}
