package main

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
	"strings"
	"testing"

	"vantage/internal/backup"
	"vantage/internal/guard"
	"vantage/internal/ipc"
)

type nopBackupSource struct{}

func (nopBackupSource) ReadSnapshot(string) (guard.SnapshotInfo, []byte, error) {
	return guard.SnapshotInfo{}, nil, errors.New("not used in config tests")
}

const guardTestPassphrase = "guardd-web-backup-passphrase-1234"

func envOf(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func TestLoadGuardBackupServiceDisabledByDefault(t *testing.T) {
	svc := loadGuardBackupService(nopBackupSource{}, envOf(map[string]string{}))
	if svc.Code() != "DISABLED_NOT_CONFIGURED" {
		t.Fatalf("no passphrase code = %q", svc.Code())
	}
	status, err := svc.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.Configured || status.Code != "DISABLED_NOT_CONFIGURED" || status.Notice == "" || status.Retention != backup.DefaultServiceKeep {
		t.Fatalf("disabled status: %+v", status)
	}
	if _, err := svc.Run(context.Background()); !errors.Is(err, backup.ErrServiceDisabled) {
		t.Fatalf("Run without passphrase = %v", err)
	}
}

func TestLoadGuardBackupServiceFromEnvironment(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backups")
	svc := loadGuardBackupService(nopBackupSource{}, envOf(map[string]string{
		"VANTAGE_BACKUP_DIR":        dir,
		"VANTAGE_BACKUP_KEEP":       "3",
		"VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase,
	}))
	if svc.Code() != "READY" {
		t.Fatalf("valid env code = %q notice=%q", svc.Code(), svc.Notice())
	}
	status, err := svc.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !status.Configured || status.Code != "READY" || status.Retention != 3 || status.Configured == false {
		t.Fatalf("enabled status: %+v", status)
	}
	raw, _ := json.Marshal(status)
	if strings.Contains(string(raw), guardTestPassphrase) || strings.Contains(string(raw), "passphrase\":") {
		t.Fatalf("status leaked the passphrase: %s", raw)
	}
	if strings.Contains(svc.Notice(), guardTestPassphrase) {
		t.Fatal("notice leaked the passphrase")
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("loading configuration must not create the backup directory: %v", err)
	}
	svc.Close()
	// Closed services must refuse to run rather than silently using a zero key.
	if _, err := svc.Run(context.Background()); err == nil {
		t.Fatal("Run after Close must fail")
	}
}

func TestLoadGuardBackupServicePassphraseFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backups")
	file := filepath.Join(t.TempDir(), "backup.pass")
	if err := os.WriteFile(file, []byte(guardTestPassphrase+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	svc := loadGuardBackupService(nopBackupSource{}, envOf(map[string]string{
		"VANTAGE_BACKUP_DIR":             dir,
		"VANTAGE_BACKUP_PASSPHRASE_FILE": file,
	}))
	if svc.Code() != "READY" {
		t.Fatalf("passphrase file code = %q notice=%q", svc.Code(), svc.Notice())
	}
	status, err := svc.Status()
	if err != nil || !status.Configured || status.Retention != backup.DefaultServiceKeep {
		t.Fatalf("passphrase file status: %+v err=%v", status, err)
	}
	// Both sources together are ambiguous and must not be guessed.
	both := loadGuardBackupService(nopBackupSource{}, envOf(map[string]string{
		"VANTAGE_BACKUP_DIR":             dir,
		"VANTAGE_BACKUP_PASSPHRASE_FILE": file,
		"VANTAGE_BACKUP_PASSPHRASE":      guardTestPassphrase,
	}))
	if both.Code() != "DISABLED_AMBIGUOUS_PASSPHRASE" {
		t.Fatalf("ambiguous passphrase sources code = %q", both.Code())
	}
	if _, err := both.Run(context.Background()); !errors.Is(err, backup.ErrServiceDisabled) {
		t.Fatalf("ambiguous sources Run = %v", err)
	}
	// Missing passphrase file: disabled, with no path or content in the notice.
	missing := loadGuardBackupService(nopBackupSource{}, envOf(map[string]string{
		"VANTAGE_BACKUP_DIR":             dir,
		"VANTAGE_BACKUP_PASSPHRASE_FILE": filepath.Join(t.TempDir(), "absent.pass"),
	}))
	mstatus, err := missing.Status()
	if err != nil {
		t.Fatal(err)
	}
	if mstatus.Configured || mstatus.Code != "DISABLED_PASSPHRASE_FILE" || mstatus.Notice == "" {
		t.Fatalf("missing passphrase file status: %+v", mstatus)
	}
	if strings.Contains(mstatus.Notice, "absent.pass") || strings.Contains(mstatus.Notice, guardTestPassphrase) {
		t.Fatalf("missing passphrase file notice leaked detail: %q", mstatus.Notice)
	}
}

func TestLoadGuardBackupServiceRejectsBadConfiguration(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "backups")
	cases := []struct {
		name string
		env  map[string]string
		code string
	}{
		{"weak passphrase", map[string]string{"VANTAGE_BACKUP_DIR": dir, "VANTAGE_BACKUP_PASSPHRASE": "short"}, "DISABLED_WEAK_PASSPHRASE"},
		{"newline passphrase", map[string]string{"VANTAGE_BACKUP_DIR": dir, "VANTAGE_BACKUP_PASSPHRASE": "long-enough-passphrase\nwith-newline"}, "DISABLED_WEAK_PASSPHRASE"},
		{"non-numeric keep", map[string]string{"VANTAGE_BACKUP_DIR": dir, "VANTAGE_BACKUP_KEEP": "many", "VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase}, "DISABLED_INVALID_RETENTION"},
		{"zero keep", map[string]string{"VANTAGE_BACKUP_DIR": dir, "VANTAGE_BACKUP_KEEP": "0", "VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase}, "DISABLED_INVALID_RETENTION"},
		{"too large keep", map[string]string{"VANTAGE_BACKUP_DIR": dir, "VANTAGE_BACKUP_KEEP": "1001", "VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase}, "DISABLED_INVALID_RETENTION"},
		{"relative dir", map[string]string{"VANTAGE_BACKUP_DIR": "backups", "VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase}, "DISABLED_INVALID_BACKUP_DIR"},
		{"dotdot dir", map[string]string{"VANTAGE_BACKUP_DIR": dir + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "x", "VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase}, "DISABLED_INVALID_BACKUP_DIR"},
	}
	for _, tc := range cases {
		svc := loadGuardBackupService(nopBackupSource{}, envOf(tc.env))
		status, err := svc.Status()
		if err != nil {
			t.Fatalf("%s: Status: %v", tc.name, err)
		}
		if status.Configured || status.Code != tc.code {
			t.Fatalf("%s: code=%q configured=%v, want %q", tc.name, status.Code, status.Configured, tc.code)
		}
		if strings.Contains(status.Notice, guardTestPassphrase) || strings.Contains(status.Notice, "short") {
			t.Fatalf("%s: notice leaked a passphrase: %q", tc.name, status.Notice)
		}
		if _, err := svc.Run(context.Background()); !errors.Is(err, backup.ErrServiceDisabled) {
			t.Fatalf("%s: Run = %v, want ErrServiceDisabled", tc.name, err)
		}
	}
}

func TestGuarddAPIBackupOpsRestrictions(t *testing.T) {
	ctx := context.Background()
	backend := &svcBackend{current: "fp-pre"}
	svc, _, store, _ := newTestService(t, backend)
	peer := ipc.Peer{UID: 1001, GID: 1001}
	validName := "vantage-backup-20261229T120000Z-0123456789ab.vngbak"

	// No backup passphrase configured: guardd still installs a disabled
	// service so status explains why, while mutations/downloads are refused.
	svc.backups = loadGuardBackupService(store, envOf(map[string]string{}))
	resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-status"})
	if !resp.OK || resp.BackupStatus == nil || resp.BackupStatus.Configured || resp.BackupStatus.Code != "DISABLED_NOT_CONFIGURED" {
		t.Fatalf("backup-status with nil service: %+v", resp)
	}
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-run"}); resp.OK || resp.Code != "BACKUP_DISABLED" {
		t.Fatalf("backup-run must be disabled: %+v", resp)
	}
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-verify"}); resp.OK || resp.Code != "BACKUP_DISABLED" {
		t.Fatalf("backup-verify must be disabled: %+v", resp)
	}
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-download", Name: validName, Length: 16}); resp.OK || resp.Code != "BACKUP_DISABLED" {
		t.Fatalf("backup-download must be disabled: %+v", resp)
	}

	// Enabled service (no job is run here; this exercises request validation).
	svc.backups = loadGuardBackupService(store, envOf(map[string]string{
		"VANTAGE_BACKUP_DIR":        filepath.Join(t.TempDir(), "backups"),
		"VANTAGE_BACKUP_KEEP":       "5",
		"VANTAGE_BACKUP_PASSPHRASE": guardTestPassphrase,
	}))
	t.Cleanup(svc.backups.Close)
	resp = svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-status"})
	if !resp.OK || resp.BackupStatus == nil || !resp.BackupStatus.Configured || resp.BackupStatus.Code != "READY" || resp.BackupStatus.Retention != 5 {
		t.Fatalf("enabled backup-status: %+v", resp)
	}
	raw, _ := json.Marshal(resp)
	if strings.Contains(string(raw), guardTestPassphrase) {
		t.Fatalf("backup-status leaked passphrase: %s", raw)
	}
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-verify"}); !resp.OK || resp.BackupVerify == nil || !resp.BackupVerify.OK || resp.BackupVerify.Total != 0 {
		t.Fatalf("backup-verify on empty directory: %+v", resp)
	}

	// Parameter smuggling and unsupported restore/delete operations.
	davTarget, _, err := backup.NewWebDAVConfig("https://dav.example.com/secret-dav-path", "dav-user", "dav-pass")
	if err != nil {
		t.Fatalf("NewWebDAVConfig: %v", err)
	}
	bad := []ipc.Request{
		{Op: "backup-status", Name: validName},
		{Op: "backup-status", Offset: 1},
		{Op: "backup-status", Length: 1},
		{Op: "backup-status", Summary: "x"},
		{Op: "backup-status", BackupWebDAV: davTarget},
		{Op: "backup-run", Name: validName},
		{Op: "backup-run", Snapshot: "lkg-x.boot"},
		{Op: "backup-run", Length: 16},
		{Op: "backup-run", BackupWebDAV: &backup.WebDAVConfig{}},
		{Op: "backup-run", Snapshot: "lkg-x.boot", BackupWebDAV: davTarget},
		{Op: "backup-verify", Offset: 16},
		{Op: "backup-verify", BackupWebDAV: davTarget},
		{Op: "backup-download", Name: validName},
		{Op: "backup-download", Length: 16},
		{Op: "backup-download", Name: validName, Offset: -1, Length: 16},
		{Op: "backup-download", Name: validName, Offset: 0, Length: backup.MaxDownloadChunkBytes + 1},
		{Op: "backup-download", Name: validName, Length: 16, Summary: "x"},
		{Op: "backup-download", Name: validName, Length: 16, BackupWebDAV: davTarget},
		{Op: "status", Name: validName},
		{Op: "status", BackupWebDAV: davTarget},
		{Op: "apply", Length: 16},
		{Op: "apply", BackupWebDAV: davTarget},
		{Op: "backup-restore"},
		{Op: "backup-delete"},
		{Op: "backup-prune"},
		{Op: "restore-lkg"},
		{Op: "restore-backup"},
	}
	for _, req := range bad {
		resp := svc.handleAPI(ctx, peer, req)
		if resp.OK {
			t.Fatalf("request %+v must be rejected", req)
		}
		if req.Op == "backup-status" || req.Op == "backup-run" || req.Op == "backup-verify" || req.Op == "backup-download" || req.Op == "status" || req.Op == "apply" {
			if resp.Code != "INVALID_REQUEST" {
				t.Fatalf("request %+v code = %q, want INVALID_REQUEST", req, resp.Code)
			}
		} else if resp.Code != "FORBIDDEN" {
			t.Fatalf("request %+v code = %q, want FORBIDDEN", req, resp.Code)
		}
		if strings.Contains(resp.Error, guardTestPassphrase) {
			t.Fatalf("rejection leaked passphrase: %+v", resp)
		}
	}

	// Path traversal and non-managed names never reach the filesystem.
	traversal := []string{"../vyos.conf", "..\\vyos.conf", validName + "/..", "sub/" + validName, "backup.vngbak", validName[:len(validName)-1]}
	for _, name := range traversal {
		resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-download", Name: name, Length: 16})
		if resp.OK || resp.Code != "INVALID_NAME" || resp.BackupChunk != nil {
			t.Fatalf("download name %q must be INVALID_NAME: %+v", name, resp)
		}
	}
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-download", Name: "", Length: 16}); resp.OK || resp.Code != "INVALID_REQUEST" {
		t.Fatalf("download with empty name must be INVALID_REQUEST: %+v", resp)
	}
	// Well-formed but untracked managed name: not in manifest -> NOT_FOUND.
	if resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-download", Name: validName, Length: 16}); resp.OK || resp.Code != "NOT_FOUND" || resp.BackupChunk != nil {
		t.Fatalf("untracked managed name must be NOT_FOUND: %+v", resp)
	}
	if backend.loadCalls != 0 || backend.confirmCalls != 0 || backend.saveCalls != 0 {
		t.Fatalf("backup operations touched the router backend: %+v", backend)
	}
}

type guarddWebDAVSource struct{}

func (guarddWebDAVSource) ReadSnapshot(string) (guard.SnapshotInfo, []byte, error) {
	return guard.SnapshotInfo{Name: "lkg-test.boot", Fingerprint: strings.Repeat("ab", 32)}, []byte("interfaces {}\n"), nil
}

func TestGuarddAPIForwardsEphemeralWebDAVTarget(t *testing.T) {
	ctx := context.Background()
	backend := &svcBackend{current: "fp-pre"}
	svc, _, _, _ := newTestService(t, backend)
	peer := ipc.Peer{UID: 1001, GID: 1001}
	const (
		uiUser  = "guardd-ui-user-canary"
		uiPass  = "guardd-ui-pass-canary"
		uiPath  = "/guardd-ui-dav-secret/"
		envUser = "guardd-env-user-canary"
		envPass = "guardd-env-pass-canary"
		envPath = "/guardd-env-dav-secret/"
	)
	var envHits, uiHits int
	var uiAuth, uiPathSeen, envAuth, envPathSeen string
	uiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		uiHits++
		uiAuth = r.Header.Get("Authorization")
		uiPathSeen = r.URL.Path
		w.WriteHeader(http.StatusCreated)
	}))
	defer uiServer.Close()
	envServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		envHits++
		envAuth = r.Header.Get("Authorization")
		envPathSeen = r.URL.Path
		w.WriteHeader(http.StatusCreated)
	}))
	defer envServer.Close()

	envSettings := backup.LoadWebDAVSettings(envOf(map[string]string{
		backup.EnvWebDAVURL:      envServer.URL + envPath,
		backup.EnvWebDAVUsername: envUser,
		backup.EnvWebDAVPassword: envPass,
	}))
	if !envSettings.Ready || envSettings.Config == nil {
		t.Fatalf("env WebDAV settings not ready: %+v", envSettings)
	}
	svc.backups = backup.NewService(backup.ServiceOptions{
		Dir:        filepath.Join(t.TempDir(), "backups"),
		Keep:       5,
		Passphrase: []byte(guardTestPassphrase),
		Source:     guarddWebDAVSource{},
		KDF:        &backup.KDFParams{N: 16384, R: 8, P: 1, KeyLen: 32},
		WebDAV:     envSettings,
	})
	t.Cleanup(svc.backups.Close)

	target, _, err := backup.NewWebDAVConfig(uiServer.URL+uiPath, uiUser, uiPass)
	if err != nil {
		t.Fatalf("NewWebDAVConfig: %v", err)
	}
	resp := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-run", BackupWebDAV: target})
	if !resp.OK || resp.BackupRun == nil {
		t.Fatalf("backup-run with ephemeral target: %+v", resp)
	}
	if resp.BackupRun.UploadStatus != "ok" || resp.BackupRun.UploadTarget != uiServer.URL || resp.BackupRun.UploadCode != "" {
		t.Fatalf("ephemeral summary: %+v", resp.BackupRun)
	}
	wantUIAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(uiUser+":"+uiPass))
	if uiHits != 1 || uiAuth != wantUIAuth || uiPathSeen != uiPath+resp.BackupRun.Name {
		t.Fatalf("UI upload hits=%d auth=%q path=%q", uiHits, uiAuth, uiPathSeen)
	}
	if envHits != 0 {
		t.Fatalf("ephemeral run also uploaded to env destination: hits=%d", envHits)
	}
	raw, _ := json.Marshal(resp)
	for _, secret := range []string{uiUser, uiPass, "guardd-ui-dav-secret", envUser, envPass, "guardd-env-dav-secret"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("backup-run response leaked %q: %s", secret, raw)
		}
	}

	// Without a target the same guardd service keeps using its env destination.
	resp = svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-run"})
	if !resp.OK || resp.BackupRun == nil || resp.BackupRun.UploadStatus != "ok" || resp.BackupRun.UploadTarget != envServer.URL {
		t.Fatalf("env fallback backup-run: %+v", resp)
	}
	wantEnvAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(envUser+":"+envPass))
	if envHits != 1 || envAuth != wantEnvAuth || envPathSeen != envPath+resp.BackupRun.Name || uiHits != 1 {
		t.Fatalf("env upload hits=%d auth=%q path=%q uiHits=%d", envHits, envAuth, envPathSeen, uiHits)
	}
	st := svc.handleAPI(ctx, peer, ipc.Request{Op: "backup-status"})
	if !st.OK || st.BackupStatus == nil || st.BackupStatus.WebDAV.Target != envServer.URL {
		t.Fatalf("guardd status destination changed: %+v", st.BackupStatus)
	}
}
