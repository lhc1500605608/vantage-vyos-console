package backupweb

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/backup"
	"vantage/internal/config"
	"vantage/internal/guard"
	"vantage/internal/httpapi"
	"vantage/internal/ipc"
	"vantage/internal/vyos"
)

const (
	webTestPassphrase = "correct-horse-battery-staple"
	webTestCanary     = "PLAINTEXT-CANARY-DO-NOT-LEAK-7f3a"
	webUntrackedName  = "vantage-backup-20200101T000000Z-aaaaaaaaaaaa.vngbak"
)

func webTestKDF() *backup.KDFParams { return &backup.KDFParams{N: 16384, R: 8, P: 1, KeyLen: 32} }

func newGuardStore(t *testing.T) *guard.Store {
	t.Helper()
	store, err := guard.OpenStore(t.TempDir())
	if err != nil {
		t.Fatalf("open guard store: %v", err)
	}
	native := "interfaces {\n    ethernet eth0 {\n        address dhcp\n    }\n}\nsystem {\n    login {\n        user admin {\n            authentication {\n                plaintext-password '" + webTestCanary + "'\n            }\n        }\n    }\n}\n"
	if _, err := store.Promote(vyos.Snapshot{
		Fingerprint:  strings.Repeat("ab", 32),
		Commands:     []byte("set system host-name e2e-backup\n"),
		ConfigNative: []byte(native),
	}, "e2e-tx", time.Now().UTC()); err != nil {
		t.Fatalf("promote snapshot: %v", err)
	}
	return store
}

func newWebBackupService(t *testing.T, store backup.SnapshotSource, dir string, keep int, pass string) *backup.Service {
	t.Helper()
	svc := backup.NewService(backup.ServiceOptions{
		Dir:        dir,
		Keep:       keep,
		Passphrase: []byte(pass),
		Source:     store,
		KDF:        webTestKDF(),
	})
	t.Cleanup(svc.Close)
	return svc
}

// startGuardd runs a real ipc.Server on a Unix socket with a simulated peer
// identity (SO_PEERCRED is Linux-only, so tests inject the peer explicitly).
func startGuardd(t *testing.T, handler ipc.Handler, allowedUID, peerUID uint32) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "vbw-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "g.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("unix sockets are unavailable in this environment: %v", err)
	}
	server := &ipc.Server{
		AllowedUIDs: map[uint32]bool{allowedUID: true},
		PeerOf:      func(net.Conn) (ipc.Peer, error) { return ipc.Peer{UID: peerUID, GID: peerUID}, nil },
		Handler:     handler,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, ln)
	}()
	t.Cleanup(func() {
		cancel()
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Errorf("fake guardd did not stop")
		}
	})
	return sock
}

func startBackupGuardd(t *testing.T, svc *backup.Service) string {
	t.Helper()
	return startGuardd(t, func(ctx context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
		return HandleGuard(ctx, svc, req)
	}, 1001, 1001)
}

type backupApp struct {
	server *httpapi.Server
	http   *httptest.Server
	module *Module
}

func startBackupApp(t *testing.T, socket string) *backupApp {
	t.Helper()
	values := map[string]string{
		"VYOS_MODE":            "demo",
		"DATA_DIR":             t.TempDir(),
		"HOST":                 "127.0.0.1",
		"DEMO_SEED_FLOWS":      "false",
		"ALERT_GUARD_SOCKET":   "off",
		"VANTAGE_GUARD_SOCKET": socket,
	}
	cfg, err := config.LoadMap(values)
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	server, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	module := NewModule(cfg.BackupSocket)
	if err := module.Register(server); err != nil {
		module.Close()
		_ = server.Close()
		t.Fatalf("backupweb.Register: %v", err)
	}
	ts := httptest.NewServer(server)
	t.Cleanup(func() {
		ts.Close()
		module.Close()
		_ = server.Close()
	})
	return &backupApp{server: server, http: ts, module: module}
}

func (a *backupApp) login(t *testing.T, username, password string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	status, raw := a.doRaw(t, client, http.MethodPost, "/api/auth/login", body, map[string]string{
		"Content-Type": "application/json", "X-Vantage-Client": "web",
	})
	if status != http.StatusOK {
		t.Fatalf("login %s status=%d body=%s", username, status, raw)
	}
	return client
}

func (a *backupApp) doRaw(t *testing.T, client *http.Client, method, path, body string, headers map[string]string) (int, []byte) {
	t.Helper()
	status, _, raw := a.doResp(t, client, method, path, body, headers)
	return status, raw
}

func (a *backupApp) doResp(t *testing.T, client *http.Client, method, path, body string, headers map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, a.http.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header, raw
}

// doJSON sends an authenticated browser-style write request (JSON content type
// and the client header required by the global CSRF check).
func (a *backupApp) doJSON(t *testing.T, client *http.Client, method, path, body string) (int, []byte) {
	t.Helper()
	return a.doRaw(t, client, method, path, body, map[string]string{
		"Content-Type": "application/json", "X-Vantage-Client": "web",
	})
}

type errorEnvelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func errorCode(t *testing.T, raw []byte) string {
	t.Helper()
	var env errorEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		t.Fatalf("not an error envelope: %q", raw)
	}
	return env.Error.Code
}

func vngbakFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read backup dir: %v", err)
	}
	names := []string{}
	for _, entry := range entries {
		if backup.IsManagedBackupName(entry.Name()) {
			names = append(names, entry.Name())
		}
	}
	sort.Strings(names)
	return names
}

func containsString(list []string, want string) bool {
	for _, item := range list {
		if item == want {
			return true
		}
	}
	return false
}

func rawIPC(t *testing.T, sock, line string) ipc.Response {
	t.Helper()
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial fake guardd: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte(line + "\n")); err != nil {
		t.Fatalf("write request: %v", err)
	}
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		t.Fatalf("no IPC response: %v", scanner.Err())
	}
	var resp ipc.Response
	if err := json.Unmarshal(scanner.Bytes(), &resp); err != nil {
		t.Fatalf("decode IPC response %q: %v", scanner.Text(), err)
	}
	return resp
}

func TestBackupWebEndToEnd(t *testing.T) {
	store := newGuardStore(t)
	baseDir, err := os.MkdirTemp("", "vbw-data-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(baseDir) })
	dir := filepath.Join(baseDir, "backups") // missing: guardd must create it 0700
	svc := newWebBackupService(t, store, dir, 2, webTestPassphrase)
	sock := startBackupGuardd(t, svc)
	app := startBackupApp(t, sock)
	admin := app.login(t, "admin", "admin")
	operator := app.login(t, "operator", "ops-demo")
	viewer := app.login(t, "viewer", "view-demo")
	anonymous := &http.Client{Timeout: 10 * time.Second}

	// Unauthenticated requests are rejected before the handler.
	status, raw := app.doRaw(t, anonymous, http.MethodGet, "/api/backups/status", "", nil)
	if status != http.StatusUnauthorized || errorCode(t, raw) != "UNAUTHENTICATED" {
		t.Fatalf("anonymous status: %d %s", status, raw)
	}
	// Admin-only RBAC for every backup route.
	for _, nonAdmin := range []struct {
		name   string
		client *http.Client
	}{{"operator", operator}, {"viewer", viewer}} {
		status, raw = app.doRaw(t, nonAdmin.client, http.MethodGet, "/api/backups/status", "", nil)
		if status != http.StatusForbidden || errorCode(t, raw) != "FORBIDDEN" {
			t.Fatalf("%s status: %d %s", nonAdmin.name, status, raw)
		}
		status, raw = app.doJSON(t, nonAdmin.client, http.MethodPost, "/api/backups/run", "")
		if status != http.StatusForbidden || errorCode(t, raw) != "FORBIDDEN" {
			t.Fatalf("%s run: %d %s", nonAdmin.name, status, raw)
		}
		status, raw = app.doJSON(t, nonAdmin.client, http.MethodPost, "/api/backups/verify", "")
		if status != http.StatusForbidden || errorCode(t, raw) != "FORBIDDEN" {
			t.Fatalf("%s verify: %d %s", nonAdmin.name, status, raw)
		}
		status, raw = app.doRaw(t, nonAdmin.client, http.MethodGet, "/api/backups/download/"+webUntrackedName, "", nil)
		if status != http.StatusForbidden || errorCode(t, raw) != "FORBIDDEN" {
			t.Fatalf("%s download: %d %s", nonAdmin.name, status, raw)
		}
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("non-admin or anonymous requests must not create or touch the backup dir: %v", err)
	}

	// Global CSRF checks apply to the write routes.
	status, raw = app.doRaw(t, admin, http.MethodPost, "/api/backups/run", "", map[string]string{"Content-Type": "application/json"})
	if status != http.StatusForbidden || errorCode(t, raw) != "CSRF_FAILED" {
		t.Fatalf("run without X-Vantage-Client: %d %s", status, raw)
	}
	status, raw = app.doRaw(t, admin, http.MethodPost, "/api/backups/run", "", map[string]string{"X-Vantage-Client": "web", "Content-Type": "text/plain"})
	if status != http.StatusUnsupportedMediaType {
		t.Fatalf("run with non-JSON content type: %d %s", status, raw)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected write requests must not create the backup dir: %v", err)
	}

	// Initial status is enabled with no backups yet.
	status, raw = app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	if status != http.StatusOK {
		t.Fatalf("status: %d %s", status, raw)
	}
	var st StatusResponse
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode status: %v body=%s", err, raw)
	}
	if !st.Reachable || !st.Supported || !st.Available || !st.Configured || st.Code != "READY" || st.Notice == "" ||
		st.Retention != 2 || st.RestorePolicy != "cli-only" || st.Limits.DownloadChunkBytes != backup.MaxDownloadChunkBytes ||
		st.Limits.MaxDownloadBytes != int64(backup.MaxManagedBackupBytes) || st.Entries == nil || len(st.Entries) != 0 || st.LastOperation != nil || st.WebDAV.Configured || st.WebDAV.Code != backup.WebDAVCodeDisabled {
		t.Fatalf("initial status: %+v", st)
	}

	runOnce := func() backup.RunSummary {
		t.Helper()
		status, raw := app.doJSON(t, admin, http.MethodPost, "/api/backups/run", "")
		if status != http.StatusOK {
			t.Fatalf("run: %d %s", status, raw)
		}
		var sum backup.RunSummary
		if err := json.Unmarshal(raw, &sum); err != nil {
			t.Fatalf("decode run summary: %v body=%s", err, raw)
		}
		for _, secret := range []string{webTestPassphrase, webTestCanary, baseDir, "manifestPath", "fingerprint"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("run response leaked %q: %s", secret, raw)
			}
		}
		return sum
	}
	run1 := runOnce()
	run2 := runOnce()
	run3 := runOnce()
	if !backup.IsManagedBackupName(run1.Name) || run1.Kept != 1 || run1.Pruned != 0 || run1.Size <= 0 || run1.Retention != 2 || run1.Snapshot == "" {
		t.Fatalf("run1 summary: %+v", run1)
	}
	if run2.Kept != 2 || run2.Pruned != 0 || run2.Size <= 0 {
		t.Fatalf("run2 summary: %+v", run2)
	}
	if run3.Kept != 2 || run3.Pruned != 1 || run3.Size <= 0 {
		t.Fatalf("run3 summary: %+v", run3)
	}
	onDisk := vngbakFiles(t, dir)
	if len(onDisk) != 2 || !containsString(onDisk, run2.Name) || !containsString(onDisk, run3.Name) || containsString(onDisk, run1.Name) {
		t.Fatalf("retention on disk: %v (runs %s %s %s)", onDisk, run1.Name, run2.Name, run3.Name)
	}

	// Status reports the manifest-derived recent entries and last operation
	// without paths, fingerprints, passphrase or plaintext.
	status, raw = app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	if status != http.StatusOK {
		t.Fatalf("status after runs: %d %s", status, raw)
	}
	st = StatusResponse{}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.Available || len(st.Entries) != 2 || st.TotalEntries != 2 || st.Entries[0].Name != run3.Name || st.Entries[1].Name != run2.Name {
		t.Fatalf("status entries: %+v", st)
	}
	if st.Entries[0].Size != run3.Size || st.Entries[0].Snapshot == "" || st.Entries[0].Hostname == "" || st.Entries[0].FormatVersion != backup.FormatVersion {
		t.Fatalf("status entry fields: %+v", st.Entries[0])
	}
	if st.UpdatedAt == nil || st.LastOperation == nil || st.LastOperation.Kind != "run" || !st.LastOperation.OK ||
		st.LastOperation.Name != run3.Name || st.LastOperation.Kept != 2 || st.LastOperation.Pruned != 1 {
		t.Fatalf("status lastOperation: %+v updatedAt=%v", st.LastOperation, st.UpdatedAt)
	}
	for _, secret := range []string{webTestPassphrase, webTestCanary, baseDir, strings.Repeat("ab", 32), "fingerprint", "fingerprints"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("status response leaked %q: %s", secret, raw)
		}
	}

	// Verify every tracked backup in guardd memory.
	status, raw = app.doJSON(t, admin, http.MethodPost, "/api/backups/verify", "")
	if status != http.StatusOK {
		t.Fatalf("verify: %d %s", status, raw)
	}
	var verified backup.VerifySummary
	if err := json.Unmarshal(raw, &verified); err != nil {
		t.Fatalf("decode verify: %v body=%s", err, raw)
	}
	if !verified.OK || verified.Total != 2 || verified.Passed != 2 || verified.Failed != 0 || len(verified.Results) != 2 {
		t.Fatalf("verify summary: %+v", verified)
	}
	verifiedNames := map[string]bool{}
	for _, result := range verified.Results {
		if !result.OK || result.Reason != "" || result.Size <= 0 {
			t.Fatalf("verify result: %+v", result)
		}
		verifiedNames[result.Name] = true
	}
	if !verifiedNames[run2.Name] || !verifiedNames[run3.Name] {
		t.Fatalf("verify results: %+v", verified.Results)
	}
	for _, secret := range []string{webTestPassphrase, webTestCanary, baseDir, strings.Repeat("ab", 32)} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("verify response leaked %q: %s", secret, raw)
		}
	}

	// Download the newest ciphertext with a tiny chunk size to exercise the
	// multi-chunk IPC path, then the other with the default chunk size.
	app.module.Client().ChunkBytes = 100
	expected3, err := os.ReadFile(filepath.Join(dir, run3.Name))
	if err != nil {
		t.Fatal(err)
	}
	status, headers, body := app.doResp(t, admin, http.MethodGet, "/api/backups/download/"+run3.Name, "", nil)
	if status != http.StatusOK {
		t.Fatalf("download 1: %d %s", status, body)
	}
	if got := headers.Get("Content-Type"); got != "application/gzip" || !backup.IsArchiveManagedName(run3.Name) {
		t.Fatalf("download Content-Type = %q for %s, want application/gzip archive", got, run3.Name)
	}
	if got := headers.Get("Content-Disposition"); got != `attachment; filename="`+run3.Name+`"` {
		t.Fatalf("download Content-Disposition = %q", got)
	}
	if headers.Get("Cache-Control") != "no-store" || headers.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("download safety headers: %+v", headers)
	}
	if !bytes.Equal(body, expected3) || len(body) != int(run3.Size) {
		t.Fatalf("chunked download bytes differ from ciphertext on disk: got %d want %d", len(body), len(expected3))
	}
	if len(body) < 2 || body[0] != 0x1f || body[1] != 0x8b {
		t.Fatal("download is not a gzip backup archive")
	}
	if bytes.Contains(body, []byte(webTestCanary)) || bytes.Contains(body, []byte(webTestPassphrase)) {
		t.Fatal("download contains plaintext or passphrase")
	}
	app.module.Client().ChunkBytes = backup.MaxDownloadChunkBytes
	expected2, err := os.ReadFile(filepath.Join(dir, run2.Name))
	if err != nil {
		t.Fatal(err)
	}
	status, _, body = app.doResp(t, admin, http.MethodGet, "/api/backups/download/"+run2.Name, "", nil)
	if status != http.StatusOK || !bytes.Equal(body, expected2) {
		t.Fatalf("download 2: status=%d equal=%v", status, bytes.Equal(body, expected2))
	}

	// Successful run/verify/download are audited without secrets or paths.
	page, err := app.server.AuditTrail().List(1, 100)
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	counts := map[string]int{}
	for _, item := range page.Items {
		if !strings.HasPrefix(item.Action, "backups.") {
			continue
		}
		counts[item.Action]++
		detail := ""
		if item.Detail != nil {
			detail = *item.Detail
		}
		for _, secret := range []string{webTestPassphrase, webTestCanary, baseDir, strings.Repeat("ab", 32)} {
			if strings.Contains(item.Target, secret) || strings.Contains(detail, secret) {
				t.Fatalf("audit %s leaked %q: target=%q detail=%q", item.Action, secret, item.Target, detail)
			}
		}
	}
	if counts["backups.run"] != 3 || counts["backups.verify"] != 1 || counts["backups.download"] != 2 {
		t.Fatalf("audit counts: %+v", counts)
	}

	// Invalid, untracked and traversal-shaped download names never return a file.
	rejects := []struct {
		path       string
		wantStatus int
		wantCode   string
	}{
		{"/api/backups/download/not-a-backup.txt", http.StatusBadRequest, "BACKUP_INVALID_NAME"},
		{"/api/backups/download/" + webUntrackedName, http.StatusNotFound, "BACKUP_NOT_FOUND"},
		{"/api/backups/download/" + run3.Name + ".tmp", http.StatusBadRequest, "BACKUP_INVALID_NAME"},
	}
	for _, tc := range rejects {
		status, _, raw := app.doResp(t, admin, http.MethodGet, tc.path, "", nil)
		if status != tc.wantStatus || errorCode(t, raw) != tc.wantCode {
			t.Fatalf("GET %s: %d %s", tc.path, status, raw)
		}
		if bytes.Contains(raw, expected3) {
			t.Fatalf("rejected download %s returned file bytes", tc.path)
		}
	}
	// A managed-looking foreign file inside the backup directory is still not
	// readable because it is absent from the manifest.
	foreignName := "vantage-backup-20200101T000000Z-bbbbbbbbbbbb.vngbak"
	if err := os.WriteFile(filepath.Join(dir, foreignName), expected3, 0o600); err != nil {
		t.Fatal(err)
	}
	status, _, raw = app.doResp(t, admin, http.MethodGet, "/api/backups/download/"+foreignName, "", nil)
	if status != http.StatusNotFound || errorCode(t, raw) != "BACKUP_NOT_FOUND" || bytes.Contains(raw, expected3) {
		t.Fatalf("foreign managed-name file: %d %s", status, raw)
	}
	_ = os.Remove(filepath.Join(dir, foreignName))

	// Traversal attempts against a file outside the backup directory.
	outside := filepath.Join(baseDir, "outside-secret.vngbak")
	if err := os.WriteFile(outside, []byte("TOP-SECRET-OUTSIDE-MARKER"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{
		"/api/backups/download/..%2Foutside-secret.vngbak",
		"/api/backups/download/%2e%2e%2foutside-secret.vngbak",
		"/api/backups/download/..%252Foutside-secret.vngbak",
		"/api/backups/download/..%5Coutside-secret.vngbak",
		"/api/backups/download/..%2Fbackups%2F" + run3.Name,
	} {
		status, _, raw := app.doResp(t, admin, http.MethodGet, path, "", nil)
		if status == http.StatusOK || bytes.Contains(raw, []byte("TOP-SECRET-OUTSIDE-MARKER")) {
			t.Fatalf("traversal path %s returned data: status=%d body=%s", path, status, raw)
		}
	}

	// Restore/delete/prune are CLI-only and have no Web route; files stay put.
	for _, path := range []string{"/api/backups/restore", "/api/backups/prune", "/api/backups/delete"} {
		status, raw = app.doJSON(t, admin, http.MethodPost, path, `{"name":"`+run3.Name+`"}`)
		if status != http.StatusNotFound {
			t.Fatalf("POST %s must not exist: %d %s", path, status, raw)
		}
	}
	// The shared mux reports method mismatches as JSON 404; either way the
	// read-only method must never trigger a backup run.
	status, raw = app.doRaw(t, admin, http.MethodGet, "/api/backups/run", "", nil)
	if status == http.StatusOK || (status != http.StatusNotFound && status != http.StatusMethodNotAllowed) {
		t.Fatalf("GET /api/backups/run: %d %s", status, raw)
	}
	if files := vngbakFiles(t, dir); len(files) != 2 || !containsString(files, run3.Name) {
		t.Fatalf("CLI-only/unsupported requests changed backups: %v", files)
	}

	// A tracked file replaced by a symlink is refused by guardd (Unix only;
	// creating symlinks on Windows needs extra privileges).
	if runtime.GOOS != "windows" {
		tracked := filepath.Join(dir, run2.Name)
		moved := filepath.Join(baseDir, "moved-backup.bin")
		if err := os.Rename(tracked, moved); err == nil {
			if err := os.Symlink(moved, tracked); err == nil {
				status, _, raw := app.doResp(t, admin, http.MethodGet, "/api/backups/download/"+run2.Name, "", nil)
				if status != http.StatusConflict || errorCode(t, raw) != "BACKUP_FILE_UNSAFE" || bytes.Contains(raw, expected3) {
					t.Fatalf("symlinked backup download: %d %s", status, raw)
				}
				_ = os.Remove(tracked)
				_ = os.Rename(moved, tracked)
			}
		}
	}

	// The tracked ciphertext is untouched by all rejected requests and still
	// downloads byte-for-byte.
	status, _, body = app.doResp(t, admin, http.MethodGet, "/api/backups/download/"+run3.Name, "", nil)
	if status != http.StatusOK || !bytes.Equal(body, expected3) {
		t.Fatalf("final download: status=%d equal=%v", status, bytes.Equal(body, expected3))
	}
}

func TestBackupWebDisabledWithoutPassphrase(t *testing.T) {
	store := newGuardStore(t)
	dir := filepath.Join(t.TempDir(), "backups")
	svc := backup.NewService(backup.ServiceOptions{Dir: dir, Keep: 3, Source: store})
	t.Cleanup(svc.Close)
	sock := startBackupGuardd(t, svc)
	app := startBackupApp(t, sock)
	admin := app.login(t, "admin", "admin")

	status, raw := app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	if status != http.StatusOK {
		t.Fatalf("disabled status: %d %s", status, raw)
	}
	var st StatusResponse
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode status: %v body=%s", err, raw)
	}
	if !st.Reachable || !st.Supported || st.Available || st.Configured || st.Code != "DISABLED_NOT_CONFIGURED" ||
		st.Notice == "" || st.Retention != 3 || st.RestorePolicy != "cli-only" || len(st.Entries) != 0 {
		t.Fatalf("disabled status: %+v", st)
	}
	failures := []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/api/backups/run"},
		{http.MethodPost, "/api/backups/verify"},
		{http.MethodGet, "/api/backups/download/" + webUntrackedName},
	}
	for _, tc := range failures {
		var status int
		var raw []byte
		if tc.method == http.MethodGet {
			status, raw = app.doRaw(t, admin, tc.method, tc.path, "", nil)
		} else {
			status, raw = app.doJSON(t, admin, tc.method, tc.path, "")
		}
		if status != http.StatusServiceUnavailable || errorCode(t, raw) != "BACKUP_DISABLED" {
			t.Fatalf("%s %s while disabled: %d %s", tc.method, tc.path, status, raw)
		}
		if strings.Contains(string(raw), webTestPassphrase) {
			t.Fatalf("disabled error leaked a passphrase: %s", raw)
		}
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled backup operations must not create the backup dir: %v", err)
	}
	page, err := app.server.AuditTrail().List(1, 50)
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	audited := map[string]int{}
	for _, item := range page.Items {
		if strings.HasPrefix(item.Action, "backups.") && item.Result == "failure" {
			audited[item.Action]++
		}
	}
	if audited["backups.run"] < 1 || audited["backups.verify"] < 1 || audited["backups.download"] < 1 {
		t.Fatalf("disabled attempts should be audited as failures: %+v", audited)
	}
}

type blockingSource struct {
	inner   backup.SnapshotSource
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingSource) ReadSnapshot(name string) (guard.SnapshotInfo, []byte, error) {
	b.once.Do(func() { close(b.entered) })
	<-b.release
	return b.inner.ReadSnapshot(name)
}

func TestBackupWebConcurrentRunReturns409(t *testing.T) {
	store := newGuardStore(t)
	dir := filepath.Join(t.TempDir(), "backups")
	src := &blockingSource{inner: store, entered: make(chan struct{}), release: make(chan struct{})}
	svc := newWebBackupService(t, src, dir, 2, webTestPassphrase)
	sock := startBackupGuardd(t, svc)
	app := startBackupApp(t, sock)
	admin := app.login(t, "admin", "admin")

	type result struct {
		status int
		raw    []byte
	}
	done := make(chan result, 1)
	go func() {
		req, err := http.NewRequest(http.MethodPost, app.http.URL+"/api/backups/run", nil)
		if err != nil {
			done <- result{0, []byte(err.Error())}
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Vantage-Client", "web")
		resp, err := admin.Do(req)
		if err != nil {
			done <- result{0, []byte(err.Error())}
			return
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		done <- result{resp.StatusCode, raw}
	}()
	select {
	case <-src.entered:
	case <-time.After(10 * time.Second):
		close(src.release)
		t.Fatal("first run never reached the snapshot source")
	}
	status, raw := app.doJSON(t, admin, http.MethodPost, "/api/backups/run", "")
	if status != http.StatusConflict || errorCode(t, raw) != "BACKUP_BUSY" {
		close(src.release)
		t.Fatalf("second run during a job: %d %s", status, raw)
	}
	status, raw = app.doJSON(t, admin, http.MethodPost, "/api/backups/verify", "")
	if status != http.StatusConflict || errorCode(t, raw) != "BACKUP_BUSY" {
		close(src.release)
		t.Fatalf("verify during a run: %d %s", status, raw)
	}
	status, raw = app.doRaw(t, admin, http.MethodGet, "/api/backups/download/"+webUntrackedName, "", nil)
	if status != http.StatusConflict || errorCode(t, raw) != "BACKUP_BUSY" {
		close(src.release)
		t.Fatalf("download during a run: %d %s", status, raw)
	}
	close(src.release)
	select {
	case res := <-done:
		if res.status != http.StatusOK {
			t.Fatalf("first run failed after release: %d %s", res.status, res.raw)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("first run did not finish after release")
	}
	// The job lock is released: a follow-up verify succeeds and sees the new backup.
	status, raw = app.doJSON(t, admin, http.MethodPost, "/api/backups/verify", "")
	if status != http.StatusOK {
		t.Fatalf("verify after run: %d %s", status, raw)
	}
	var verified backup.VerifySummary
	if err := json.Unmarshal(raw, &verified); err != nil || !verified.OK || verified.Total != 1 || verified.Passed != 1 {
		t.Fatalf("verify after run: %+v err=%v", verified, err)
	}
}

func TestBackupWebUnavailableStates(t *testing.T) {
	// A guardd that predates the backup ops rejects them with FORBIDDEN.
	oldSock := startGuardd(t, func(context.Context, ipc.Peer, ipc.Request) ipc.Response {
		return ipc.ErrorResponse("FORBIDDEN", "API socket only accepts status, apply, confirm and rollback")
	}, 1001, 1001)
	app := startBackupApp(t, oldSock)
	admin := app.login(t, "admin", "admin")
	status, raw := app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	var st StatusResponse
	if status != http.StatusOK || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("status against old guardd: %d %s", status, raw)
	}
	if !st.Reachable || st.Supported || st.Available || st.Code != "UNSUPPORTED" || st.Configured || len(st.Entries) != 0 {
		t.Fatalf("old guardd status: %+v", st)
	}
	status, raw = app.doJSON(t, admin, http.MethodPost, "/api/backups/run", "")
	if status != http.StatusServiceUnavailable || errorCode(t, raw) != "BACKUP_UNAVAILABLE" {
		t.Fatalf("old guardd run: %d %s", status, raw)
	}

	// An unreachable socket is reported as unreachable, not as disabled.
	missingDir, err := os.MkdirTemp("", "vbw-missing-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(missingDir) })
	app2 := startBackupApp(t, filepath.Join(missingDir, "absent.sock"))
	admin2 := app2.login(t, "admin", "admin")
	status, raw = app2.doRaw(t, admin2, http.MethodGet, "/api/backups/status", "", nil)
	st = StatusResponse{}
	if status != http.StatusOK || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("unreachable status: %d %s", status, raw)
	}
	if st.Reachable || st.Supported || st.Available || st.Code != "GUARD_UNREACHABLE" || !strings.Contains(st.Notice, "guardd") {
		t.Fatalf("unreachable status: %+v", st)
	}
	status, raw = app2.doJSON(t, admin2, http.MethodPost, "/api/backups/verify", "")
	if status != http.StatusServiceUnavailable || errorCode(t, raw) != "BACKUP_UNAVAILABLE" {
		t.Fatalf("unreachable verify: %d %s", status, raw)
	}

	// VANTAGE_GUARD_SOCKET=off keeps the routes but reports unavailability.
	app3 := startBackupApp(t, "off")
	admin3 := app3.login(t, "admin", "admin")
	status, raw = app3.doRaw(t, admin3, http.MethodGet, "/api/backups/status", "", nil)
	st = StatusResponse{}
	if status != http.StatusOK || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("disabled socket status: %d %s", status, raw)
	}
	if st.Reachable || st.Supported || st.Available || st.Code != "GUARD_UNREACHABLE" || !strings.Contains(st.Notice, "VANTAGE_GUARD_SOCKET") {
		t.Fatalf("disabled socket status: %+v", st)
	}
	status, raw = app3.doJSON(t, admin3, http.MethodPost, "/api/backups/run", "")
	if status != http.StatusServiceUnavailable || errorCode(t, raw) != "BACKUP_UNAVAILABLE" {
		t.Fatalf("disabled socket run: %d %s", status, raw)
	}
}

func TestBackupWebRejectsUnauthorizedPeer(t *testing.T) {
	store := newGuardStore(t)
	svc := newWebBackupService(t, store, filepath.Join(t.TempDir(), "backups"), 2, webTestPassphrase)
	// The socket only authorizes UID 1001, but the peer presents UID 1002.
	sock := startGuardd(t, func(ctx context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
		return HandleGuard(ctx, svc, req)
	}, 1001, 1002)

	// Unauthorized peers are rejected by ipc.Server before the handler runs.
	// The rejection is written immediately after accept (before any request is
	// read), so it is always observable by connecting and reading the line.
	conn, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		t.Fatalf("dial fake guardd: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	scanner := bufio.NewScanner(conn)
	if !scanner.Scan() {
		_ = conn.Close()
		t.Fatalf("unauthorized peer received no rejection: %v", scanner.Err())
	}
	var reject ipc.Response
	if err := json.Unmarshal(scanner.Bytes(), &reject); err != nil {
		_ = conn.Close()
		t.Fatalf("decode rejection %q: %v", scanner.Text(), err)
	}
	_ = conn.Close()
	if reject.OK || reject.Code != "FORBIDDEN" || reject.BackupStatus != nil || reject.BackupRun != nil || reject.BackupChunk != nil {
		t.Fatalf("unauthorized peer rejection: %+v", reject)
	}

	// A full request from the unauthorized peer is also rejected. A reset
	// racing the server's early close can surface as GUARD_IO instead of the
	// FORBIDDEN line; either way no operation may succeed or return data.
	client := NewClient(sock)
	allowedCodes := map[string]bool{"FORBIDDEN": true, "GUARD_IO": true}
	checkRejected := func(name string, cerr *CallError) {
		t.Helper()
		if cerr == nil || !allowedCodes[cerr.Code] {
			t.Fatalf("unauthorized peer %s = %+v, want %v", name, cerr, allowedCodes)
		}
	}
	stRes, cerr := client.Status(context.Background())
	if stRes != nil {
		t.Fatalf("unauthorized peer received status data: %+v", stRes)
	}
	checkRejected("status", cerr)
	if runRes, cerr := client.Run(context.Background()); runRes != nil {
		t.Fatalf("unauthorized peer triggered run: %+v", runRes)
	} else {
		checkRejected("run", cerr)
	}
	if verRes, cerr := client.Verify(context.Background()); verRes != nil {
		t.Fatalf("unauthorized peer triggered verify: %+v", verRes)
	} else {
		checkRejected("verify", cerr)
	}
	if data, cerr := client.Download(context.Background(), webUntrackedName); cerr == nil || data != nil {
		t.Fatalf("unauthorized peer received download data: len=%d err=%+v", len(data), cerr)
	} else {
		checkRejected("download", cerr)
	}

	app := startBackupApp(t, sock)
	admin := app.login(t, "admin", "admin")
	status, raw := app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	var st StatusResponse
	if status != http.StatusOK || json.Unmarshal(raw, &st) != nil {
		t.Fatalf("unauthorized peer status over HTTP: %d %s", status, raw)
	}
	if st.Supported || st.Available || st.Configured || len(st.Entries) != 0 || st.Limits.DownloadChunkBytes != backup.MaxDownloadChunkBytes {
		t.Fatalf("unauthorized peer HTTP status: %+v", st)
	}
	if st.Code != "UNSUPPORTED" && st.Code != "GUARD_UNREACHABLE" {
		t.Fatalf("unauthorized peer HTTP status code: %+v", st)
	}
	if st.Code == "UNSUPPORTED" && !st.Reachable {
		t.Fatalf("UNSUPPORTED must mean the socket is reachable: %+v", st)
	}
	status, raw = app.doJSON(t, admin, http.MethodPost, "/api/backups/run", "")
	if status != http.StatusServiceUnavailable || errorCode(t, raw) != "BACKUP_UNAVAILABLE" {
		t.Fatalf("unauthorized peer run over HTTP: %d %s", status, raw)
	}
}

func TestGuardIPCRestrictedRequests(t *testing.T) {
	store := newGuardStore(t)
	dir := filepath.Join(t.TempDir(), "backups")
	svc := newWebBackupService(t, store, dir, 2, webTestPassphrase)
	sock := startBackupGuardd(t, svc)

	// Only the three restricted backup operations plus status exist; restore,
	// delete and prune are rejected at the protocol boundary.
	for _, line := range []string{
		`{"op":"backup-restore"}`,
		`{"op":"backup-delete","name":"` + webUntrackedName + `"}`,
		`{"op":"backup-prune"}`,
		`{"op":"restore-lkg"}`,
	} {
		resp := rawIPC(t, sock, line)
		if resp.OK || resp.Code != "FORBIDDEN" || resp.BackupChunk != nil || resp.BackupStatus != nil {
			t.Fatalf("request %s must be FORBIDDEN: %+v", line, resp)
		}
	}
	// Unknown JSON fields (for example an arbitrary path) are rejected by the
	// strict protocol decoder.
	for _, line := range []string{
		`{"op":"backup-download","name":"` + webUntrackedName + `","offset":0,"length":16,"path":"/etc/passwd"}`,
		`{"op":"backup-status","path":"/etc"}`,
		`{"op":"backup-run","command":"id"}`,
	} {
		resp := rawIPC(t, sock, line)
		if resp.OK || resp.Code != "INVALID_REQUEST" {
			t.Fatalf("request %s must be INVALID_REQUEST: %+v", line, resp)
		}
	}
	// Parameter smuggling on otherwise valid ops.
	for _, line := range []string{
		`{"op":"backup-status","name":"` + webUntrackedName + `"}`,
		`{"op":"backup-run","snapshot":"lkg-x.boot"}`,
		`{"op":"backup-verify","offset":1}`,
		`{"op":"backup-download","name":"` + webUntrackedName + `","offset":0,"length":999999999}`,
		`{"op":"backup-download","name":"` + webUntrackedName + `","offset":-1,"length":16}`,
		`{"op":"backup-run","offset":3}`,
	} {
		resp := rawIPC(t, sock, line)
		if resp.OK || resp.Code != "INVALID_REQUEST" {
			t.Fatalf("request %s must be INVALID_REQUEST: %+v", line, resp)
		}
	}
	// Traversal/non-managed names never reach the filesystem.
	for _, line := range []string{
		`{"op":"backup-download","name":"../secret.vngbak","offset":0,"length":16}`,
		`{"op":"backup-download","name":"..\\secret.vngbak","offset":0,"length":16}`,
		`{"op":"backup-download","name":"/etc/passwd","offset":0,"length":16}`,
		`{"op":"backup-download","name":"backup.vngbak","offset":0,"length":16}`,
		`{"op":"backup-download","name":"..%2Fsecret.vngbak","offset":0,"length":16}`,
	} {
		resp := rawIPC(t, sock, line)
		if resp.OK || resp.Code != "INVALID_NAME" || resp.BackupChunk != nil {
			t.Fatalf("request %s must be INVALID_NAME: %+v", line, resp)
		}
	}
	// A well-formed managed name that is not in the manifest is NOT_FOUND.
	resp := rawIPC(t, sock, `{"op":"backup-download","name":"`+webUntrackedName+`","offset":0,"length":16}`)
	if resp.OK || resp.Code != "NOT_FOUND" || resp.BackupChunk != nil {
		t.Fatalf("untracked name: %+v", resp)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("rejected IPC requests must not create the backup dir: %v", err)
	}
}

func TestBackupWebWebDAVStatusAndUploadFailure(t *testing.T) {
	store := newGuardStore(t)
	dir := filepath.Join(t.TempDir(), "backups")
	const (
		davUser = "webdav-user-canary"
		davPass = "webdav-pass-canary"
		davPath = "/secret-dav-path/files/"
	)
	serverStatus := http.StatusCreated
	var uploaded int
	var uploadedPath string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uploaded++
		uploadedPath = r.URL.Path
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(serverStatus)
	}))
	defer server.Close()
	settings := backup.LoadWebDAVSettings(func(key string) string {
		switch key {
		case backup.EnvWebDAVURL:
			return server.URL + davPath
		case backup.EnvWebDAVUsername:
			return davUser
		case backup.EnvWebDAVPassword:
			return davPass
		}
		return ""
	})
	if !settings.Ready || settings.Config == nil {
		t.Fatalf("WebDAV settings not ready: %+v", settings)
	}
	svc := backup.NewService(backup.ServiceOptions{
		Dir: dir, Keep: 2, Passphrase: []byte(webTestPassphrase), Source: store, KDF: webTestKDF(), WebDAV: settings,
	})
	t.Cleanup(svc.Close)
	app := startBackupApp(t, startBackupGuardd(t, svc))
	admin := app.login(t, "admin", "admin")

	assertNoWebDAVLeak := func(t *testing.T, label string, raw []byte) {
		t.Helper()
		for _, secret := range []string{davUser, davPass, "secret-dav-path"} {
			if strings.Contains(string(raw), secret) {
				t.Fatalf("%s leaked %q: %s", label, secret, raw)
			}
		}
	}

	// Successful run uploads the archive and reports the redacted destination.
	status, raw := app.doJSON(t, admin, http.MethodPost, "/api/backups/run", "")
	if status != http.StatusOK {
		t.Fatalf("run with WebDAV: %d %s", status, raw)
	}
	assertNoWebDAVLeak(t, "run summary", raw)
	var summary backup.RunSummary
	if err := json.Unmarshal(raw, &summary); err != nil {
		t.Fatalf("decode run summary: %v", err)
	}
	if summary.Container != backup.ContainerArchive || summary.UploadStatus != "ok" || summary.UploadCode != "" || summary.UploadTarget != server.URL || summary.UploadedAt == nil {
		t.Fatalf("run summary WebDAV fields: %+v", summary)
	}
	if uploaded != 1 || uploadedPath != davPath+summary.Name {
		t.Fatalf("WebDAV upload: count=%d path=%q want %q", uploaded, uploadedPath, davPath+summary.Name)
	}
	if _, err := os.Lstat(filepath.Join(dir, summary.Name)); err != nil {
		t.Fatalf("local archive missing: %v", err)
	}

	status, raw = app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	if status != http.StatusOK {
		t.Fatalf("status with WebDAV: %d %s", status, raw)
	}
	assertNoWebDAVLeak(t, "status", raw)
	var st StatusResponse
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.WebDAV.Configured || st.WebDAV.Target != server.URL || st.WebDAV.Code != backup.WebDAVCodeReady ||
		st.LastUpload == nil || st.LastUpload.Status != "ok" || st.LastUpload.Name != summary.Name || st.LastUpload.Target != server.URL ||
		len(st.Entries) != 1 || st.Entries[0].Container != backup.ContainerArchive || st.Entries[0].UploadStatus != "ok" || st.Entries[0].UploadedAt == nil {
		t.Fatalf("status WebDAV fields: webdav=%+v lastUpload=%+v entries=%+v", st.WebDAV, st.LastUpload, st.Entries)
	}
	if st.LastOperation == nil || !st.LastOperation.OK || st.LastOperation.UploadStatus != "ok" || st.LastOperation.Code != "OK" {
		t.Fatalf("lastOperation with WebDAV: %+v", st.LastOperation)
	}

	// A failing WebDAV upload still returns the local run summary (HTTP 200),
	// marks the upload/operation failed and keeps the local archive verifiable.
	serverStatus = http.StatusUnauthorized
	status, raw = app.doJSON(t, admin, http.MethodPost, "/api/backups/run", "")
	if status != http.StatusOK {
		t.Fatalf("run with failing WebDAV should still return the local summary: %d %s", status, raw)
	}
	assertNoWebDAVLeak(t, "failed-upload run summary", raw)
	var failedSummary backup.RunSummary
	if err := json.Unmarshal(raw, &failedSummary); err != nil {
		t.Fatalf("decode failed run summary: %v", err)
	}
	if failedSummary.UploadStatus != "failed" || failedSummary.UploadCode != backup.UploadCodeAuth || failedSummary.UploadTarget != server.URL {
		t.Fatalf("failed-upload run summary: %+v", failedSummary)
	}
	localPath := filepath.Join(dir, failedSummary.Name)
	if _, err := os.Lstat(localPath); err != nil {
		t.Fatalf("local archive removed after upload failure: %v", err)
	}
	if _, err := backup.VerifyFile(localPath, []byte(webTestPassphrase)); err != nil {
		t.Fatalf("local archive after upload failure does not verify: %v", err)
	}
	status, raw = app.doRaw(t, admin, http.MethodGet, "/api/backups/status", "", nil)
	if status != http.StatusOK {
		t.Fatalf("status after failed upload: %d %s", status, raw)
	}
	assertNoWebDAVLeak(t, "status after failed upload", raw)
	st = StatusResponse{}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatalf("decode status after failed upload: %v", err)
	}
	if st.LastOperation == nil || st.LastOperation.OK || st.LastOperation.Code != "UPLOAD_FAILED" || st.LastOperation.UploadCode != backup.UploadCodeAuth {
		t.Fatalf("lastOperation after failed upload: %+v", st.LastOperation)
	}
	if st.LastUpload == nil || st.LastUpload.Status != "failed" || st.LastUpload.Code != backup.UploadCodeAuth || st.LastUpload.Name != failedSummary.Name {
		t.Fatalf("lastUpload after failed upload: %+v", st.LastUpload)
	}

	// The run audit marks the failed upload while keeping local backup details.
	page, err := app.server.AuditTrail().List(1, 200)
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	foundFailedAudit := false
	for _, item := range page.Items {
		if item.Action != "backups.run" {
			continue
		}
		detail := ""
		if item.Detail != nil {
			detail = *item.Detail
		}
		for _, secret := range []string{davUser, davPass, "secret-dav-path", webTestPassphrase, webTestCanary, baseDirForTest(dir)} {
			if strings.Contains(item.Target, secret) || strings.Contains(detail, secret) {
				t.Fatalf("run audit leaked %q: target=%q detail=%q", secret, item.Target, detail)
			}
		}
		if item.Result == "failure" && strings.Contains(detail, "WEBDAV_AUTH") && strings.Contains(detail, "本地归档已保留") {
			foundFailedAudit = true
		}
	}
	if !foundFailedAudit {
		t.Fatalf("failed WebDAV upload was not audited as failure: %+v", page.Items)
	}
}

func baseDirForTest(dir string) string { return filepath.Dir(dir) }

func TestClientDownloadDetectsTampering(t *testing.T) {
	data := append([]byte(backup.FileMagic), bytes.Repeat([]byte("A"), 40)...)
	shaOf := func() string { return strings.Repeat("0", 64) }

	// Wrong whole-file digest: the client must refuse to return the bytes.
	sock := startGuardd(t, func(_ context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
		if req.Op != OpDownload || req.Offset != 0 {
			return ipc.ErrorResponse("INVALID_REQUEST", "unexpected")
		}
		return ipc.Response{OK: true, BackupChunk: &backup.Chunk{Name: req.Name, Offset: 0, TotalSize: int64(len(data)), SHA256: shaOf(), Data: data}}
	}, 1001, 1001)
	if got, cerr := NewClient(sock).Download(context.Background(), webUntrackedName); cerr == nil || cerr.Code != "INTEGRITY" || got != nil {
		t.Fatalf("tampered digest: got=%d err=%+v, want INTEGRITY", len(got), cerr)
	}

	// Chunk for a different name than requested: protocol error, no bytes.
	sock2 := startGuardd(t, func(_ context.Context, _ ipc.Peer, req ipc.Request) ipc.Response {
		return ipc.Response{OK: true, BackupChunk: &backup.Chunk{Name: "vantage-backup-20200101T000000Z-cccccccccccc.vngbak", Offset: 0, TotalSize: int64(len(data)), SHA256: shaOf(), Data: data}}
	}, 1001, 1001)
	if got, cerr := NewClient(sock2).Download(context.Background(), webUntrackedName); cerr == nil || cerr.Code != "GUARD_PROTOCOL" || got != nil {
		t.Fatalf("mismatched chunk name: got=%d err=%+v, want GUARD_PROTOCOL", len(got), cerr)
	}

	// Malformed name is rejected before any IPC call.
	if got, cerr := NewClient("Z:\\does-not-exist.sock").Download(context.Background(), "../secret.vngbak"); cerr == nil || cerr.Code != "INVALID_NAME" || got != nil {
		t.Fatalf("invalid name: got=%d err=%+v, want INVALID_NAME", len(got), cerr)
	}
}
