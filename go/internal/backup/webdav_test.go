package backup

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func envMap(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func webdavConfigFromEnv(t *testing.T, env map[string]string) *WebDAVConfig {
	t.Helper()
	settings := LoadWebDAVSettings(envMap(env))
	if !settings.Ready || settings.Config == nil {
		t.Fatalf("WebDAV settings not ready: code=%q notice=%q", settings.Code, settings.Notice)
	}
	return settings.Config
}

func TestLoadWebDAVSettingsValidation(t *testing.T) {
	off := LoadWebDAVSettings(nil)
	if off.Configured || off.Ready || off.Config != nil || off.Code != WebDAVCodeDisabled {
		t.Fatalf("default WebDAV settings: %+v", off)
	}

	ok := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL:      "https://dav.example.com/remote.php/dav/files/alice",
		EnvWebDAVUsername: "alice",
		EnvWebDAVPassword: "dav-secret-password",
	}))
	if !ok.Configured || !ok.Ready || ok.Code != WebDAVCodeReady || ok.Config == nil {
		t.Fatalf("valid WebDAV settings: %+v", ok)
	}
	if ok.Target != "https://dav.example.com" {
		t.Fatalf("redacted target = %q, want scheme://host only", ok.Target)
	}
	for _, forbidden := range []string{"alice", "dav-secret-password", "/remote.php", "dav.example.com/remote"} {
		if strings.Contains(ok.Target, forbidden) || strings.Contains(ok.Notice, forbidden) {
			t.Fatalf("WebDAV settings leaked %q: target=%q notice=%q", forbidden, ok.Target, ok.Notice)
		}
	}
	if got := ok.Config.url.String(); got != "https://dav.example.com/remote.php/dav/files/alice/" {
		t.Fatalf("normalized URL = %q, want trailing slash", got)
	}

	// Loopback http is allowed for tests/local destinations; non-loopback http is not.
	for _, raw := range []string{"http://127.0.0.1:8080/dav", "http://localhost/dav/", "http://[::1]:9000/dav/"} {
		settings := LoadWebDAVSettings(envMap(map[string]string{
			EnvWebDAVURL: raw, EnvWebDAVUsername: "u", EnvWebDAVPassword: "p",
		}))
		if !settings.Ready || settings.Config == nil {
			t.Fatalf("loopback http URL %q should be allowed: %+v", raw, settings)
		}
	}
	if insecure := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL: "http://dav.example.com/dav", EnvWebDAVUsername: "u", EnvWebDAVPassword: "p",
	})); insecure.Ready || insecure.Code != WebDAVCodeInsecureURL || insecure.Config != nil {
		t.Fatalf("non-loopback http must be refused: %+v", insecure)
	}

	invalidURLs := []string{
		"not a url",
		"ftp://dav.example.com/dav",
		"https://user:pass@dav.example.com/dav",
		"https://dav.example.com/dav?token=secret",
		"https://dav.example.com/dav#frag",
		"https://dav.example.com/../secret",
		"https:///missing-host",
		"https://dav.example.com/" + strings.Repeat("a", maxWebDAVURLLength),
		"https://dav.example.com/dav\nInjected: yes",
	}
	for _, raw := range invalidURLs {
		settings := LoadWebDAVSettings(envMap(map[string]string{
			EnvWebDAVURL: raw, EnvWebDAVUsername: "u", EnvWebDAVPassword: "p",
		}))
		if settings.Ready || settings.Config != nil || settings.Target != "" && strings.Contains(settings.Target, "pass") {
			t.Errorf("invalid URL %q accepted: %+v", raw, settings)
		}
		if settings.Code != WebDAVCodeInvalidURL && settings.Code != WebDAVCodeInsecureURL {
			t.Errorf("invalid URL %q code = %q", raw, settings.Code)
		}
		if strings.Contains(settings.Notice, "user:pass") || strings.Contains(settings.Notice, "dav.example.com") || strings.Contains(settings.Notice, "token=") {
			t.Errorf("invalid URL %q notice leaked URL content: %q", raw, settings.Notice)
		}
	}

	// Username and password requirements.
	for name, env := range map[string]map[string]string{
		"missing username": {EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVPassword: "p"},
		"colon username":   {EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVUsername: "a:b", EnvWebDAVPassword: "p"},
		"missing password": {EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVUsername: "alice"},
		"empty password":   {EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVUsername: "alice", EnvWebDAVPassword: ""},
	} {
		settings := LoadWebDAVSettings(envMap(env))
		if settings.Ready || settings.Config != nil || settings.Code == "" || settings.Code == WebDAVCodeReady {
			t.Errorf("%s: settings=%+v, want configured-invalid", name, settings)
		}
		if !settings.Configured {
			t.Errorf("%s: Configured should stay true", name)
		}
	}

	// Password file path: owner-only 0600 regular file; trailing newline stripped.
	passFile := filepath.Join(t.TempDir(), "webdav.pass")
	if err := os.WriteFile(passFile, []byte("file-dav-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fromFile := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL:          "https://dav.example.com/dav/",
		EnvWebDAVUsername:     "alice",
		EnvWebDAVPasswordFile: passFile,
	}))
	if !fromFile.Ready || string(fromFile.Config.password) != "file-dav-password" {
		t.Fatalf("password file settings: %+v", fromFile)
	}
	both := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL:          "https://dav.example.com/dav/",
		EnvWebDAVUsername:     "alice",
		EnvWebDAVPasswordFile: passFile,
		EnvWebDAVPassword:     "env-password",
	}))
	if both.Ready || both.Code != WebDAVCodeAmbiguousPW || both.Config != nil {
		t.Fatalf("ambiguous WebDAV password sources: %+v", both)
	}
	missingFile := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL:          "https://dav.example.com/dav/",
		EnvWebDAVUsername:     "alice",
		EnvWebDAVPasswordFile: filepath.Join(t.TempDir(), "absent.pass"),
	}))
	if missingFile.Ready || missingFile.Code != WebDAVCodePasswordFle || strings.Contains(missingFile.Notice, "absent.pass") {
		t.Fatalf("missing password file settings: %+v", missingFile)
	}
	emptyFile := filepath.Join(t.TempDir(), "empty.pass")
	if err := os.WriteFile(emptyFile, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if empty := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVUsername: "alice", EnvWebDAVPasswordFile: emptyFile,
	})); empty.Ready || empty.Code != WebDAVCodePasswordEmp {
		t.Fatalf("empty password file settings: %+v", empty)
	}
	if runtime.GOOS != "windows" {
		loose := filepath.Join(t.TempDir(), "loose.pass")
		if err := os.WriteFile(loose, []byte("secret\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(loose, 0o644); err != nil {
			t.Fatal(err)
		}
		if looseSettings := LoadWebDAVSettings(envMap(map[string]string{
			EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVUsername: "alice", EnvWebDAVPasswordFile: loose,
		})); looseSettings.Ready || looseSettings.Code != WebDAVCodePasswordFle {
			t.Fatalf("group-readable password file must be rejected: %+v", looseSettings)
		}
		link := filepath.Join(t.TempDir(), "link.pass")
		if err := os.Symlink(passFile, link); err == nil {
			if linkSettings := LoadWebDAVSettings(envMap(map[string]string{
				EnvWebDAVURL: "https://dav.example.com/dav/", EnvWebDAVUsername: "alice", EnvWebDAVPasswordFile: link,
			})); linkSettings.Ready || linkSettings.Code != WebDAVCodePasswordFle {
				t.Fatalf("symlink password file must be rejected: %+v", linkSettings)
			}
		}
	}
}

func newManagedArchiveFixture(t *testing.T) (dir, name, path string) {
	t.Helper()
	store, _ := newTestStore(t, targetNative)
	dir = t.TempDir()
	var err error
	name, err = newBackupName(dir, DefaultBackupPrefix, testNowTime)
	if err != nil {
		t.Fatalf("newBackupName: %v", err)
	}
	path = filepath.Join(dir, name)
	if _, err := CreateArchive(context.Background(), CreateOptions{
		Store: store, Output: path, Passphrase: []byte(testPassphrase),
		Hostname: "vyos-lab", Now: fixedNow, KDF: fastKDF(),
	}); err != nil {
		t.Fatalf("CreateArchive: %v", err)
	}
	return dir, name, path
}

func TestWebDAVUploadSuccess(t *testing.T) {
	dir, name, path := newManagedArchiveFixture(t)
	want := mustReadFile(t, path)
	var gotPath, gotUser, gotPass, gotContentType, gotMethod string
	var gotBody []byte
	var hit int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit++
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotUser, gotPass, _ = r.BasicAuth()
		gotContentType = r.Header.Get("Content-Type")
		body, _ := io.ReadAll(r.Body)
		gotBody = body
		for key := range r.Header {
			switch key {
			case "Authorization", "Content-Type", "Content-Length", "User-Agent", "Accept-Encoding":
			default:
				t.Errorf("unexpected request header %q", key)
			}
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer server.Close()
	cfg := webdavConfigFromEnv(t, map[string]string{
		EnvWebDAVURL:      server.URL + "/dav/backups",
		EnvWebDAVUsername: "backup-user",
		EnvWebDAVPassword: "backup-password-123",
	})
	_ = dir
	if err := cfg.uploadArchive(context.Background(), path, name); err != nil {
		t.Fatalf("uploadArchive: %v", err)
	}
	if hit != 1 || gotMethod != http.MethodPut || gotPath != "/dav/backups/"+name {
		t.Fatalf("unexpected upload request: hit=%d method=%q path=%q", hit, gotMethod, gotPath)
	}
	if gotUser != "backup-user" || gotPass != "backup-password-123" {
		t.Fatal("Basic Auth credentials were not sent correctly")
	}
	if gotContentType != "application/gzip" {
		t.Fatalf("Content-Type = %q", gotContentType)
	}
	if string(gotBody) != string(want) {
		t.Fatalf("uploaded body differs from local archive: got %d want %d", len(gotBody), len(want))
	}
	if cfg.Target() != server.URL {
		t.Fatalf("Target() = %q", cfg.Target())
	}
	// The archived manifest remains encrypted-payload-only and the server
	// never sees the passphrase.
	if strings.Contains(string(gotBody), testPassphrase) || strings.Contains(string(gotBody), configCanary) {
		t.Fatal("uploaded archive contains plaintext or passphrase")
	}
}

func TestWebDAVUploadFailuresAndNoSecretLeak(t *testing.T) {
	_, name, path := newManagedArchiveFixture(t)
	secretUser := "sensitive-webdav-user"
	secretPass := "sensitive-webdav-password"
	assertNoLeak := func(t *testing.T, err error, extra ...string) {
		t.Helper()
		if err == nil {
			t.Fatal("upload unexpectedly succeeded")
		}
		text := err.Error()
		for _, forbidden := range append([]string{secretUser, secretPass, "dav-secret-path", "/dav/"}, extra...) {
			if forbidden != "" && strings.Contains(text, forbidden) {
				t.Fatalf("upload error leaked %q: %v", forbidden, err)
			}
		}
	}

	t.Run("auth failure", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusUnauthorized)
		}))
		defer server.Close()
		cfg := webdavConfigFromEnv(t, map[string]string{EnvWebDAVURL: server.URL + "/dav-secret-path/", EnvWebDAVUsername: secretUser, EnvWebDAVPassword: secretPass})
		err := cfg.uploadArchive(context.Background(), path, name)
		assertNoLeak(t, err)
		var werr *WebDAVError
		if !errors.As(err, &werr) || werr.Code != UploadCodeAuth {
			t.Fatalf("error = %v, want code %s", err, UploadCodeAuth)
		}
	})

	t.Run("http error", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusInsufficientStorage)
		}))
		defer server.Close()
		cfg := webdavConfigFromEnv(t, map[string]string{EnvWebDAVURL: server.URL + "/dav-secret-path/", EnvWebDAVUsername: secretUser, EnvWebDAVPassword: secretPass})
		err := cfg.uploadArchive(context.Background(), path, name)
		assertNoLeak(t, err)
		var werr *WebDAVError
		if !errors.As(err, &werr) || werr.Code != UploadCodeHTTPStatus {
			t.Fatalf("error = %v, want code %s", err, UploadCodeHTTPStatus)
		}
	})

	t.Run("redirect is never followed", func(t *testing.T) {
		var targetHit int
		var targetAuth string
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			targetHit++
			targetAuth = r.Header.Get("Authorization")
			w.WriteHeader(http.StatusCreated)
		}))
		defer target.Close()
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/dav-secret-path/"+name, http.StatusTemporaryRedirect)
		}))
		defer server.Close()
		cfg := webdavConfigFromEnv(t, map[string]string{EnvWebDAVURL: server.URL + "/dav-secret-path/", EnvWebDAVUsername: secretUser, EnvWebDAVPassword: secretPass})
		err := cfg.uploadArchive(context.Background(), path, name)
		assertNoLeak(t, err, target.URL)
		var werr *WebDAVError
		if !errors.As(err, &werr) || werr.Code != UploadCodeRedirect {
			t.Fatalf("error = %v, want code %s", err, UploadCodeRedirect)
		}
		if targetHit != 0 || targetAuth != "" {
			t.Fatalf("redirect target was contacted: hit=%d authSent=%v", targetHit, targetAuth != "")
		}
	})

	t.Run("timeout", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(300 * time.Millisecond):
			}
			w.WriteHeader(http.StatusCreated)
		}))
		defer server.Close()
		cfg := webdavConfigFromEnv(t, map[string]string{EnvWebDAVURL: server.URL + "/dav-secret-path/", EnvWebDAVUsername: secretUser, EnvWebDAVPassword: secretPass})
		cfg.timeout = 40 * time.Millisecond
		start := time.Now()
		err := cfg.uploadArchive(context.Background(), path, name)
		assertNoLeak(t, err)
		var werr *WebDAVError
		if !errors.As(err, &werr) || werr.Code != UploadCodeTimeout {
			t.Fatalf("error = %v, want code %s", err, UploadCodeTimeout)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("upload timeout took too long: %v", elapsed)
		}
	})

	t.Run("tls verification is mandatory", func(t *testing.T) {
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusCreated)
		}))
		defer server.Close()
		// The test server uses a self-signed certificate; verification must fail.
		cfg := webdavConfigFromEnv(t, map[string]string{EnvWebDAVURL: server.URL + "/dav-secret-path/", EnvWebDAVUsername: secretUser, EnvWebDAVPassword: secretPass})
		err := cfg.uploadArchive(context.Background(), path, name)
		assertNoLeak(t, err)
		var werr *WebDAVError
		if !errors.As(err, &werr) || werr.Code != UploadCodeNetwork {
			t.Fatalf("error = %v, want code %s", err, UploadCodeNetwork)
		}
	})

	t.Run("local file and name guards", func(t *testing.T) {
		cfg := webdavConfigFromEnv(t, map[string]string{EnvWebDAVURL: "http://127.0.0.1:1/dav-secret-path/", EnvWebDAVUsername: secretUser, EnvWebDAVPassword: secretPass})
		if err := cfg.uploadArchive(context.Background(), filepath.Join(t.TempDir(), "missing.tar.gz"), name); err == nil || uploadCodeForError(err) != UploadCodeLocalFile {
			t.Fatalf("missing local archive error = %v", err)
		}
		if err := cfg.uploadArchive(context.Background(), path, "vantage-backup-20260101T000000Z-aaaaaaaaaaaa.vngbak"); err == nil || uploadCodeForError(err) != UploadCodeConfig {
			t.Fatalf("legacy name upload error = %v", err)
		}
		if err := cfg.uploadArchive(context.Background(), path, "../"+name); err == nil || uploadCodeForError(err) != UploadCodeConfig {
			t.Fatalf("traversal name upload error = %v", err)
		}
	})
}

func TestRunRecordsWebDAVSuccessAndFailure(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	var lastBody []byte
	var status = http.StatusCreated
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(status)
	}))
	defer server.Close()
	cfg := webdavConfigFromEnv(t, map[string]string{
		EnvWebDAVURL: server.URL + "/dav/backups/", EnvWebDAVUsername: "u", EnvWebDAVPassword: "p",
	})

	first := runManagedAt(t, store, dir, 1, true, testNowTime, func(opts *RunOptions) { opts.WebDAV = cfg })
	if first.Upload == nil || first.Upload.Status != "ok" || first.Upload.Code != "" || first.Upload.Target != server.URL {
		t.Fatalf("first upload result: %+v", first.Upload)
	}
	local := mustReadFile(t, first.File)
	if string(lastBody) != string(local) {
		t.Fatal("uploaded bytes do not match the local archive")
	}
	if _, err := VerifyFile(first.File, []byte(testPassphrase)); err != nil {
		t.Fatalf("local archive after upload does not verify: %v", err)
	}
	manifest, _, err := ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 1 || manifest.Entries[0].UploadStatus != "ok" || manifest.Entries[0].UploadCode != "" || manifest.Entries[0].UploadedAt == nil || manifest.Entries[0].Container != ContainerArchive {
		t.Fatalf("manifest after successful upload: %+v err=%v", manifest, err)
	}

	// Upload failure: local backup stays, manifest records the failure, and
	// retention still applies to the local directory only.
	status = http.StatusUnauthorized
	second := runManagedAt(t, store, dir, 1, true, testNowTime.Add(time.Second), func(opts *RunOptions) { opts.WebDAV = cfg })
	if second.Upload == nil || second.Upload.Status != "failed" || second.Upload.Code != UploadCodeAuth {
		t.Fatalf("second upload result: %+v", second.Upload)
	}
	if len(second.Pruned) != 1 || second.Pruned[0] != first.Name {
		t.Fatalf("local retention should still prune the older tracked backup: %+v", second.Pruned)
	}
	if _, err := os.Lstat(second.File); err != nil {
		t.Fatalf("local backup was removed after upload failure: %v", err)
	}
	if _, err := VerifyFile(second.File, []byte(testPassphrase)); err != nil {
		t.Fatalf("local backup after failed upload does not verify: %v", err)
	}
	manifest, _, err = ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 1 || manifest.Entries[0].Name != second.Name ||
		manifest.Entries[0].UploadStatus != "failed" || manifest.Entries[0].UploadCode != UploadCodeAuth || manifest.Entries[0].UploadedAt == nil {
		t.Fatalf("manifest after failed upload: %+v err=%v", manifest, err)
	}
	rawManifest := mustReadFile(t, filepath.Join(dir, ManifestFileName))
	for _, secret := range []string{"dav-secret", testPassphrase, configCanary, server.URL, "webdav-user", "webdav-pass"} {
		if secret != "" && strings.Contains(string(rawManifest), secret) {
			t.Fatalf("manifest leaked %q after upload: %s", secret, rawManifest)
		}
	}

	// A configured-but-invalid destination is recorded as a failed upload
	// without any network call and without touching the local backup.
	third := runManagedAt(t, store, dir, 1, true, testNowTime.Add(2*time.Second), func(opts *RunOptions) {
		opts.WebDAVCode = WebDAVCodeInvalidURL
	})
	if third.Upload == nil || third.Upload.Status != "failed" || third.Upload.Code != WebDAVCodeInvalidURL {
		t.Fatalf("misconfigured WebDAV result: %+v", third.Upload)
	}
	if _, err := VerifyFile(third.File, []byte(testPassphrase)); err != nil {
		t.Fatalf("local backup after misconfigured WebDAV does not verify: %v", err)
	}
}

func TestServiceWebDAVStatusRedaction(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups")
	var status = http.StatusCreated
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(status)
	}))
	defer server.Close()
	const davUser = "webdav-user-secret"
	const davPass = "webdav-pass-secret"
	const davPath = "/dav-secret-path/files/owner/"
	settings := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL: server.URL + davPath, EnvWebDAVUsername: davUser, EnvWebDAVPassword: davPass,
	}))
	if !settings.Ready {
		t.Fatalf("settings not ready: %+v", settings)
	}
	seq := 0
	now := func() time.Time {
		seq++
		return testNowTime.Add(time.Duration(seq) * time.Minute)
	}
	svc := NewService(ServiceOptions{
		Dir: dir, Keep: 2, Passphrase: []byte(testPassphrase), Source: store, Now: now, KDF: fastKDF(), WebDAV: settings,
	})
	t.Cleanup(svc.Close)
	summary, err := svc.Run(context.Background())
	if err != nil {
		t.Fatalf("Run with WebDAV: %v", err)
	}
	if summary.UploadStatus != "ok" || summary.UploadCode != "" || summary.UploadTarget != server.URL || summary.Container != ContainerArchive || summary.UploadedAt == nil {
		t.Fatalf("run summary with WebDAV: %+v", summary)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.WebDAV.Configured || st.WebDAV.Target != server.URL || st.WebDAV.Code != WebDAVCodeReady || st.LastUpload == nil || st.LastUpload.Status != "ok" || st.LastUpload.Name != summary.Name {
		t.Fatalf("status WebDAV fields: %+v lastUpload=%+v", st.WebDAV, st.LastUpload)
	}
	if len(st.Entries) != 1 || st.Entries[0].Container != ContainerArchive || st.Entries[0].UploadStatus != "ok" || st.Entries[0].UploadedAt == nil {
		t.Fatalf("status entry upload fields: %+v", st.Entries)
	}
	if st.LastOperation == nil || !st.LastOperation.OK || st.LastOperation.Code != "OK" || st.LastOperation.UploadStatus != "ok" {
		t.Fatalf("last operation with WebDAV: %+v", st.LastOperation)
	}
	raw, _ := json.Marshal(st)
	for _, secret := range []string{davUser, davPass, "dav-secret-path", testPassphrase, configCanary, fpOf(targetNative), dir} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("status JSON leaked %q: %s", secret, raw)
		}
	}

	// Upload failure marks the operation failed but keeps the local backup.
	status = http.StatusInternalServerError
	failed, err := svc.Run(context.Background())
	if err != nil {
		t.Fatalf("Run with failing upload must still return the local summary: %v", err)
	}
	if failed.UploadStatus != "failed" || failed.UploadCode != UploadCodeHTTPStatus {
		t.Fatalf("failed upload summary: %+v", failed)
	}
	st, err = svc.Status()
	if err != nil {
		t.Fatalf("Status after failed upload: %v", err)
	}
	if st.LastOperation == nil || st.LastOperation.OK || st.LastOperation.Code != "UPLOAD_FAILED" || st.LastOperation.UploadCode != UploadCodeHTTPStatus {
		t.Fatalf("last operation after failed upload: %+v", st.LastOperation)
	}
	if st.LastUpload == nil || st.LastUpload.Status != "failed" || st.LastUpload.Code != UploadCodeHTTPStatus {
		t.Fatalf("last upload after failed upload: %+v", st.LastUpload)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dir, failed.Name)); err != nil {
		t.Fatalf("local backup must remain after upload failure: %v", err)
	}
	if _, err := VerifyFile(filepath.Join(dir, failed.Name), []byte(testPassphrase)); err != nil {
		t.Fatalf("local backup after upload failure does not verify: %v", err)
	}
	_ = entries

	// A new service with invalid WebDAV config stays enabled for local backups,
	// reports the static WebDAV issue and records failures without leaking.
	invalidSettings := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL: "http://dav.example.com/" + strings.Repeat("x", 10), EnvWebDAVUsername: "u", EnvWebDAVPassword: "p",
	}))
	if !invalidSettings.Configured || invalidSettings.Ready {
		t.Fatalf("expected configured-invalid settings: %+v", invalidSettings)
	}
	dir2 := filepath.Join(t.TempDir(), "backups2")
	svc2 := NewService(ServiceOptions{Dir: dir2, Keep: 2, Passphrase: []byte(testPassphrase), Source: store, Now: now, KDF: fastKDF(), WebDAV: invalidSettings})
	t.Cleanup(svc2.Close)
	summary2, err := svc2.Run(context.Background())
	if err != nil {
		t.Fatalf("Run with invalid WebDAV config must keep local backups working: %v", err)
	}
	if summary2.UploadStatus != "failed" || summary2.UploadCode != WebDAVCodeInsecureURL {
		t.Fatalf("invalid-config run summary: %+v", summary2)
	}
	if _, err := VerifyFile(filepath.Join(dir2, summary2.Name), []byte(testPassphrase)); err != nil {
		t.Fatalf("local backup with invalid WebDAV config does not verify: %v", err)
	}
	st2, err := svc2.Status()
	if err != nil {
		t.Fatalf("Status svc2: %v", err)
	}
	if !st2.Configured || !st2.WebDAV.Configured || st2.WebDAV.Code != WebDAVCodeInsecureURL || (st2.WebDAV.Target != "" && st2.WebDAV.Target != "http://dav.example.com") {
		t.Fatalf("svc2 WebDAV status: %+v", st2.WebDAV)
	}
}

type webDAVCapture struct {
	mu    sync.Mutex
	auths []string
	paths []string
}

func newWebDAVCaptureServer(t *testing.T) (*httptest.Server, *webDAVCapture) {
	t.Helper()
	capture := &webDAVCapture{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		capture.mu.Lock()
		capture.auths = append(capture.auths, r.Header.Get("Authorization"))
		capture.paths = append(capture.paths, r.URL.Path)
		capture.mu.Unlock()
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(server.Close)
	return server, capture
}

func (c *webDAVCapture) snapshot() ([]string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.auths...), append([]string(nil), c.paths...)
}

func basicAuthHeader(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestServiceRunWithWebDAVPerRunIsolationAndEnvFallback(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups")
	envServer, envCapture := newWebDAVCaptureServer(t)
	uiAServer, uiACapture := newWebDAVCaptureServer(t)
	uiBServer, uiBCapture := newWebDAVCaptureServer(t)
	anonServer, anonCapture := newWebDAVCaptureServer(t)

	settings := LoadWebDAVSettings(envMap(map[string]string{
		EnvWebDAVURL:      envServer.URL + "/env-secret/",
		EnvWebDAVUsername: "env-user",
		EnvWebDAVPassword: "env-pass",
	}))
	if !settings.Ready || settings.Config == nil {
		t.Fatalf("env WebDAV settings not ready: %+v", settings)
	}
	seq := 0
	now := func() time.Time {
		seq++
		return testNowTime.Add(time.Duration(seq) * time.Minute)
	}
	svc := NewService(ServiceOptions{
		Dir: dir, Keep: 10, Passphrase: []byte(testPassphrase), Source: store, Now: now, KDF: fastKDF(), WebDAV: settings,
	})
	t.Cleanup(svc.Close)
	ctx := context.Background()

	targetA, _, err := NewWebDAVConfig(uiAServer.URL+"/private-a/", "user-a", "pass-a")
	if err != nil {
		t.Fatalf("NewWebDAVConfig A: %v", err)
	}
	targetB, _, err := NewWebDAVConfig(uiBServer.URL+"/private-b/", "user-b", "pass-b")
	if err != nil {
		t.Fatalf("NewWebDAVConfig B: %v", err)
	}
	anonTarget, _, err := NewWebDAVConfig(anonServer.URL+"/anon/", "", "")
	if err != nil {
		t.Fatalf("NewWebDAVConfig anonymous: %v", err)
	}

	summaryA, err := svc.RunWithWebDAV(ctx, targetA)
	if err != nil {
		t.Fatalf("RunWithWebDAV A: %v", err)
	}
	if summaryA.UploadStatus != "ok" || summaryA.UploadTarget != uiAServer.URL || summaryA.UploadCode != "" {
		t.Fatalf("run A summary: %+v", summaryA)
	}
	auths, paths := uiACapture.snapshot()
	if len(auths) != 1 || auths[0] != basicAuthHeader("user-a", "pass-a") || len(paths) != 1 || paths[0] != "/private-a/"+summaryA.Name {
		t.Fatalf("target A upload auths=%v paths=%v", auths, paths)
	}
	if a, p := envCapture.snapshot(); len(a) != 0 || len(p) != 0 {
		t.Fatalf("per-run target must not also upload to env destination: auths=%v paths=%v", a, p)
	}

	// The per-run target must not mutate the service's env destination.
	st, err := svc.Status()
	if err != nil {
		t.Fatalf("Status after target A: %v", err)
	}
	if st.WebDAV.Target != envServer.URL || st.WebDAV.Code != WebDAVCodeReady || !st.WebDAV.Configured {
		t.Fatalf("service WebDAV status mutated by per-run target: %+v", st.WebDAV)
	}
	if st.LastUpload == nil || st.LastUpload.Target != envServer.URL || st.LastUpload.Status != "ok" || st.LastUpload.Name != summaryA.Name {
		t.Fatalf("status last upload after per-run target: %+v", st.LastUpload)
	}

	// Without an override the env destination is used as before.
	summaryEnv, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("Run env fallback: %v", err)
	}
	if summaryEnv.UploadStatus != "ok" || summaryEnv.UploadTarget != envServer.URL {
		t.Fatalf("env run summary: %+v", summaryEnv)
	}
	envAuths, envPaths := envCapture.snapshot()
	if len(envAuths) != 1 || envAuths[0] != basicAuthHeader("env-user", "env-pass") || len(envPaths) != 1 || envPaths[0] != "/env-secret/"+summaryEnv.Name {
		t.Fatalf("env upload auths=%v paths=%v", envAuths, envPaths)
	}
	if a, _ := uiACapture.snapshot(); len(a) != 1 {
		t.Fatalf("env fallback also hit UI target A: %v", a)
	}

	// A second per-run target works after the env fallback run with no residue.
	summaryB, err := svc.RunWithWebDAV(ctx, targetB)
	if err != nil || summaryB.UploadStatus != "ok" || summaryB.UploadTarget != uiBServer.URL {
		t.Fatalf("RunWithWebDAV B: %+v err=%v", summaryB, err)
	}
	authsB, pathsB := uiBCapture.snapshot()
	if len(authsB) != 1 || authsB[0] != basicAuthHeader("user-b", "pass-b") || pathsB[0] != "/private-b/"+summaryB.Name {
		t.Fatalf("target B upload auths=%v paths=%v", authsB, pathsB)
	}
	if a, _ := envCapture.snapshot(); len(a) != 1 {
		t.Fatalf("target B also hit env destination: %v", a)
	}

	// Anonymous WebDAV is allowed and sends no Authorization header.
	summaryAnon, err := svc.RunWithWebDAV(ctx, anonTarget)
	if err != nil || summaryAnon.UploadStatus != "ok" || summaryAnon.UploadTarget != anonServer.URL {
		t.Fatalf("anonymous RunWithWebDAV: %+v err=%v", summaryAnon, err)
	}
	anonAuths, anonPaths := anonCapture.snapshot()
	if len(anonAuths) != 1 || anonAuths[0] != "" || len(anonPaths) != 1 || anonPaths[0] != "/anon/"+summaryAnon.Name {
		t.Fatalf("anonymous upload auths=%v paths=%v", anonAuths, anonPaths)
	}

	// Invalid per-run target is rejected before touching files or network.
	beforeManifest, _, err := ReadManifest(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.RunWithWebDAV(ctx, &WebDAVConfig{}); !errors.Is(err, ErrInvalidWebDAV) {
		t.Fatalf("invalid target Run = %v, want ErrInvalidWebDAV", err)
	}
	afterManifest, _, err := ReadManifest(dir)
	if err != nil || len(afterManifest.Entries) != len(beforeManifest.Entries) {
		t.Fatalf("invalid target changed manifest: before=%d after=%d err=%v", len(beforeManifest.Entries), len(afterManifest.Entries), err)
	}

	// RunWithWebDAV shares the existing operation lock and reports ErrBusy.
	svc.opMu.Lock()
	if _, err := svc.RunWithWebDAV(ctx, targetA); !errors.Is(err, ErrBusy) {
		svc.opMu.Unlock()
		t.Fatalf("RunWithWebDAV while locked = %v, want ErrBusy", err)
	}
	svc.opMu.Unlock()
	if a, _ := uiACapture.snapshot(); len(a) != 1 {
		t.Fatalf("busy RunWithWebDAV still uploaded: %v", a)
	}
}

func TestNewWebDAVConfigOptionalCredentialsAndValidation(t *testing.T) {
	cfg, code, err := NewWebDAVConfig("https://dav.example.com/private/files", " alice ", "secret")
	if err != nil || code != "" || cfg.Target() != "https://dav.example.com" || cfg.DirectoryURL() != "https://dav.example.com/private/files/" || cfg.Username() != "alice" {
		t.Fatalf("NewWebDAVConfig valid = %+v code=%q err=%v", cfg, code, err)
	}
	anon, code, err := NewWebDAVConfig("http://127.0.0.1:8080/dav", "", "")
	if err != nil || code != "" || anon.Username() != "" || anon.DirectoryURL() != "http://127.0.0.1:8080/dav/" {
		t.Fatalf("NewWebDAVConfig loopback anonymous = %+v code=%q err=%v", anon, code, err)
	}
	if _, code, err := NewWebDAVConfig("http://dav.example.com/dav", "", ""); err == nil || code != WebDAVCodeInsecureURL {
		t.Fatalf("insecure per-run URL code=%q err=%v", code, err)
	}
	if _, code, err := NewWebDAVConfig("https://dav.example.com/dav", "", "orphan-pass"); err == nil || code != WebDAVCodeBadUsername || strings.Contains(err.Error(), "orphan-pass") {
		t.Fatalf("password without username code=%q err=%v", code, err)
	}
	if _, code, err := NewWebDAVConfig("https://dav.example.com/dav", "a:b", "p"); err == nil || code != WebDAVCodeBadUsername {
		t.Fatalf("bad username code=%q err=%v", code, err)
	}
}
