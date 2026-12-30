package backup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func newTestBackupService(t *testing.T, store SnapshotSource, dir string, keep int, pass string, now func() time.Time) *Service {
	t.Helper()
	if now == nil {
		now = func() time.Time { return testNowTime }
	}
	svc := NewService(ServiceOptions{
		Dir:        dir,
		Keep:       keep,
		Passphrase: []byte(pass),
		Source:     store,
		Now:        now,
		KDF:        fastKDF(),
	})
	t.Cleanup(svc.Close)
	return svc
}

func TestServiceDisabledStates(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	ctx := context.Background()
	parent := t.TempDir()
	dir := filepath.Join(parent, "never-created")

	svc := NewService(ServiceOptions{Dir: dir, Keep: 2, Source: store})
	st, err := svc.Status()
	if err != nil {
		t.Fatalf("disabled Status: %v", err)
	}
	if st.Configured || st.Code != "DISABLED_NOT_CONFIGURED" || st.Notice == "" || st.Busy {
		t.Fatalf("unexpected disabled status: %+v", st)
	}
	if st.RestorePolicy != "cli-only" || st.Entries == nil || len(st.Entries) != 0 {
		t.Fatalf("disabled status shape: %+v", st)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("Run without passphrase = %v, want ErrServiceDisabled", err)
	} else {
		var de *DisabledError
		if !errors.As(err, &de) || de.Code != "DISABLED_NOT_CONFIGURED" {
			t.Fatalf("disabled error code: %v", err)
		}
		if strings.Contains(err.Error(), testPassphrase) || strings.Contains(err.Error(), dir) {
			t.Fatalf("disabled error leaked secret/path: %v", err)
		}
	}
	if _, err := svc.Verify(ctx); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("Verify without passphrase = %v", err)
	}
	if _, err := svc.DownloadChunk("vantage-backup-20261229T120000Z-0123456789ab.vngbak", 0, 16); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("Download without passphrase = %v", err)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("disabled service must not create the backup directory: %v", err)
	}
	if svc.Code() != "DISABLED_NOT_CONFIGURED" {
		t.Fatalf("disabled code = %q", svc.Code())
	}

	// Weak/absent passphrase is never auto-generated or echoed.
	weak := NewService(ServiceOptions{Dir: dir, Keep: 2, Passphrase: []byte("short"), Source: store})
	wst, err := weak.Status()
	if err != nil {
		t.Fatal(err)
	}
	if wst.Configured || wst.Code != "DISABLED_WEAK_PASSPHRASE" || strings.Contains(wst.Notice, "short") {
		t.Fatalf("weak passphrase status: %+v", wst)
	}

	cases := []struct {
		name string
		opts ServiceOptions
		code string
	}{
		{"invalid keep", ServiceOptions{Dir: dir, Keep: 0, Passphrase: []byte(testPassphrase), Source: store}, "DISABLED_INVALID_RETENTION"},
		{"relative dir", ServiceOptions{Dir: "relative/backups", Keep: 2, Passphrase: []byte(testPassphrase), Source: store}, "DISABLED_INVALID_BACKUP_DIR"},
		{"dotdot dir", ServiceOptions{Dir: parent + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "backups", Keep: 2, Passphrase: []byte(testPassphrase), Source: store}, "DISABLED_INVALID_BACKUP_DIR"},
		{"nil source", ServiceOptions{Dir: dir, Keep: 2, Passphrase: []byte(testPassphrase)}, "DISABLED_NO_SNAPSHOT_SOURCE"},
	}
	fileAsDir := filepath.Join(parent, "plain-file")
	if err := os.WriteFile(fileAsDir, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cases = append(cases, struct {
		name string
		opts ServiceOptions
		code string
	}{"file as dir", ServiceOptions{Dir: fileAsDir, Keep: 2, Passphrase: []byte(testPassphrase), Source: store}, "DISABLED_INVALID_BACKUP_DIR"})
	for _, tc := range cases {
		s := NewService(tc.opts)
		got, err := s.Status()
		if err != nil {
			t.Fatalf("%s: Status: %v", tc.name, err)
		}
		if got.Configured || got.Code != tc.code {
			t.Fatalf("%s: code=%q configured=%v, want %q", tc.name, got.Code, got.Configured, tc.code)
		}
		if strings.Contains(got.Notice, parent) || strings.Contains(got.Notice, testPassphrase) {
			t.Fatalf("%s: notice leaked path/passphrase: %q", tc.name, got.Notice)
		}
	}

	disabled := NewDisabledService("CUSTOM_CODE", "static notice")
	dst, err := disabled.Status()
	if err != nil || dst.Configured || dst.Code != "CUSTOM_CODE" || dst.Notice != "static notice" || dst.RestorePolicy != "cli-only" {
		t.Fatalf("NewDisabledService status: %+v err=%v", dst, err)
	}
}

func TestServiceUnixDirectoryPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX directory permission bits are not enforced on Windows")
	}
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "loose-backups")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	svc := newTestBackupService(t, store, dir, 2, testPassphrase, nil)
	st, err := svc.Status()
	if err != nil || st.Configured || st.Code != "DISABLED_INVALID_BACKUP_DIR" || st.Retention != 2 {
		t.Fatalf("group-readable directory must disable the service: %+v err=%v", st, err)
	}
	if _, err := svc.Run(context.Background()); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("Run on loose directory = %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(t.TempDir(), "elsewhere")); err != nil {
		// Symlink creation may be unavailable; the permission check above is the
		// essential assertion for this test.
		return
	}
}

func TestServiceRunVerifyStatusAndChunkedDownload(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups") // missing on purpose; Run creates it 0700
	seq := 0
	now := func() time.Time {
		seq++
		return testNowTime.Add(time.Duration(seq) * time.Minute)
	}
	svc := newTestBackupService(t, store, dir, 2, testPassphrase, now)
	ctx := context.Background()

	run1, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("Run 1: %v", err)
	}
	if !IsManagedBackupName(run1.Name) || run1.Size <= 0 || run1.Kept != 1 || run1.Pruned != 0 || run1.Retention != 2 || run1.Snapshot == "" {
		t.Fatalf("Run 1 summary: %+v", run1)
	}
	if _, err := svc.Run(ctx); err != nil {
		t.Fatalf("Run 2: %v", err)
	}
	run3, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("Run 3: %v", err)
	}
	if run3.Kept != 2 || run3.Pruned != 1 {
		t.Fatalf("Run 3 retention: %+v", run3)
	}
	if _, err := os.Lstat(filepath.Join(dir, run1.Name)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest backup should have been pruned: %v", err)
	}

	manifest, exists, err := ReadManifest(dir)
	if err != nil || !exists || len(manifest.Entries) != 2 {
		t.Fatalf("manifest after retention: exists=%v entries=%d err=%v", exists, len(manifest.Entries), err)
	}
	tracked := map[string]bool{}
	for _, entry := range manifest.Entries {
		tracked[entry.Name] = true
	}
	if !tracked[run3.Name] || tracked[run1.Name] {
		t.Fatalf("manifest tracked set wrong: %+v", tracked)
	}

	st, err := svc.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if !st.Configured || st.Code != "READY" || st.Retention != 2 || st.TotalEntries != 2 || len(st.Entries) != 2 {
		t.Fatalf("status after runs: %+v", st)
	}
	if st.Entries[0].Name != run3.Name {
		t.Fatalf("status entries must be newest first: %+v", st.Entries)
	}
	if st.UpdatedAt == nil || st.LastOperation == nil || st.LastOperation.Kind != "run" || !st.LastOperation.OK || st.LastOperation.Name != run3.Name || st.LastOperation.Kept != 2 || st.LastOperation.Pruned != 1 {
		t.Fatalf("status lastOperation: %+v", st.LastOperation)
	}
	if st.RestorePolicy != "cli-only" || st.Limits.DownloadChunkBytes != MaxDownloadChunkBytes || st.Limits.MaxDownloadBytes != int64(MaxManagedBackupBytes) {
		t.Fatalf("status policy/limits: %+v", st)
	}
	statusRaw, _ := json.Marshal(st)
	for _, secret := range []string{testPassphrase, configCanary, dir, fpOf(targetNative), "fingerprint"} {
		if strings.Contains(string(statusRaw), secret) {
			t.Fatalf("status JSON leaked %q: %s", secret, statusRaw)
		}
	}

	verified, err := svc.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if !verified.OK || verified.Total != 2 || verified.Passed != 2 || verified.Failed != 0 || len(verified.Results) != 2 {
		t.Fatalf("Verify summary: %+v", verified)
	}
	seen := map[string]bool{}
	for _, result := range verified.Results {
		if !result.OK || result.Reason != "" || !tracked[result.Name] {
			t.Fatalf("verify result: %+v", result)
		}
		seen[result.Name] = true
	}
	if len(seen) != 2 {
		t.Fatalf("verify results duplicated: %+v", verified.Results)
	}
	if st, _ := svc.Status(); st.LastOperation == nil || st.LastOperation.Kind != "verify" || !st.LastOperation.OK || st.LastOperation.Verified != 2 || st.LastOperation.Failed != 0 {
		t.Fatalf("lastOperation after verify: %+v", st.LastOperation)
	}

	path := filepath.Join(dir, run3.Name)
	raw := mustReadFile(t, path)
	var got []byte
	offset := int64(0)
	digest := ""
	for offset < int64(len(raw)) {
		chunk, err := svc.DownloadChunk(run3.Name, offset, 37)
		if err != nil {
			t.Fatalf("DownloadChunk at %d: %v", offset, err)
		}
		if chunk.Name != run3.Name || chunk.Offset != offset || chunk.TotalSize != int64(len(raw)) {
			t.Fatalf("chunk metadata mismatch at %d: %+v", offset, chunk)
		}
		if offset == 0 {
			if chunk.SHA256 == "" {
				t.Fatal("first chunk must carry the full-file SHA-256")
			}
			digest = chunk.SHA256
		} else if chunk.SHA256 != "" {
			t.Fatalf("digest must only be present on the first chunk: %+v", chunk)
		}
		if len(chunk.Data) == 0 {
			t.Fatal("empty chunk before EOF")
		}
		got = append(got, chunk.Data...)
		offset += int64(len(chunk.Data))
	}
	if !bytes.Equal(got, raw) {
		t.Fatalf("reassembled chunked download differs from the ciphertext on disk")
	}
	sum := sha256.Sum256(raw)
	if digest != hex.EncodeToString(sum[:]) {
		t.Fatalf("chunk digest = %s, want %s", digest, hex.EncodeToString(sum[:]))
	}
	if bytes.Contains(got, []byte(configCanary)) || bytes.Contains(got, []byte(testPassphrase)) {
		t.Fatal("downloaded ciphertext contains plaintext or passphrase")
	}
	if !isGzipData(got) || !IsArchiveManagedName(run3.Name) || run3.Container != ContainerArchive {
		t.Fatal("download is not a backup archive")
	}
	// The first bounded chunk must never exceed the requested length.
	big, err := svc.DownloadChunk(run3.Name, 0, MaxDownloadChunkBytes)
	if err != nil {
		t.Fatalf("DownloadChunk max: %v", err)
	}
	if len(big.Data) != len(raw) || big.TotalSize != int64(len(raw)) || big.SHA256 != digest {
		t.Fatalf("large chunk mismatch: len=%d total=%d", len(big.Data), big.TotalSize)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("backup file mode = %v err=%v, want 0600", info, err)
		}
	}
}

func TestServiceDownloadRejectsUnsafeTargets(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups")
	svc := newTestBackupService(t, store, dir, 2, testPassphrase, nil)
	ctx := context.Background()
	run, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	path := filepath.Join(dir, run.Name)
	original := mustReadFile(t, path)

	missingFormat := "vantage-backup-20200101T000000Z-aaaaaaaaaaaa.vngbak"
	nameCases := []struct {
		name string
		want error
	}{
		{"", ErrInvalidBackupName},
		{"../" + run.Name, ErrInvalidBackupName},
		{run.Name + "/..", ErrInvalidBackupName},
		{"sub/" + run.Name, ErrInvalidBackupName},
		{"..\\" + run.Name, ErrInvalidBackupName},
		{strings.Replace(run.Name, ArchiveExtension, "\x00.tar.gz", 1), ErrInvalidBackupName},
		{strings.Replace(run.Name, ArchiveExtension, ".vngbak", 1), ErrUnknownBackup},
		{"backup.vngbak", ErrInvalidBackupName},
		{missingFormat, ErrUnknownBackup},
	}
	for _, tc := range nameCases {
		if _, err := svc.DownloadChunk(tc.name, 0, 16); !errors.Is(err, tc.want) {
			t.Fatalf("DownloadChunk(%q) err=%v, want %v", tc.name, err, tc.want)
		}
	}
	rangeCases := []struct {
		offset int64
		length int
	}{
		{-1, 16}, {0, 0}, {0, -1}, {0, MaxDownloadChunkBytes + 1}, {run.Size, 16}, {run.Size + 5, 1},
	}
	for _, tc := range rangeCases {
		if _, err := svc.DownloadChunk(run.Name, tc.offset, tc.length); !errors.Is(err, ErrInvalidRange) {
			t.Fatalf("DownloadChunk offset=%d length=%d err=%v, want ErrInvalidRange", tc.offset, tc.length, err)
		}
	}

	// A managed-looking file that is not tracked by the manifest is unreadable.
	untracked := "vantage-backup-20200101T000000Z-bbbbbbbbbbbb.vngbak"
	if err := os.WriteFile(filepath.Join(dir, untracked), original, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DownloadChunk(untracked, 0, 16); !errors.Is(err, ErrUnknownBackup) {
		t.Fatalf("untracked managed-name file must be rejected, got %v", err)
	}

	// Tracked path replaced by a directory (non-regular).
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrUnsafeBackupFile) {
		t.Fatalf("directory in place of backup must be rejected, got %v", err)
	}
	if verified, err := svc.Verify(ctx); err != nil || verified.OK || verified.Failed != 1 || verified.Results[0].Reason != "not_regular" {
		t.Fatalf("verify directory: %+v err=%v", verified, err)
	}
	_ = os.Remove(path)

	// Tracked path replaced by a regular file of the wrong size.
	if err := os.WriteFile(path, append(append([]byte(nil), original...), 0), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrUnsafeBackupFile) {
		t.Fatalf("size mismatch must be rejected, got %v", err)
	}
	if verified, err := svc.Verify(ctx); err != nil || verified.OK || verified.Results[0].Reason != "size_mismatch" {
		t.Fatalf("verify size mismatch: %+v err=%v", verified, err)
	}

	// Same size, not a backup envelope (no magic).
	if err := os.WriteFile(path, make([]byte, len(original)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrUnsafeBackupFile) {
		t.Fatalf("non-backup content must be rejected, got %v", err)
	}
	if verified, err := svc.Verify(ctx); err != nil || verified.OK || verified.Results[0].Reason != "invalid_file" {
		t.Fatalf("verify non-backup content: %+v err=%v", verified, err)
	}

	// Same size with valid magic but tampered ciphertext: verify must fail with
	// a generic reason and never echo the passphrase or plaintext.
	tampered := append([]byte(nil), original...)
	tampered[len(tampered)-1] ^= 0x5a
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	verified, err := svc.Verify(ctx)
	if err != nil {
		t.Fatalf("Verify tampered: %v", err)
	}
	if verified.OK || verified.Failed != 1 || verified.Passed != 0 || verified.Results[0].OK || verified.Results[0].Reason != "invalid_file" {
		t.Fatalf("verify tampered: %+v", verified)
	}
	rawJSON, _ := json.Marshal(verified)
	for _, secret := range []string{testPassphrase, configCanary, dir, fpOf(targetNative)} {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("verify summary leaked %q: %s", secret, rawJSON)
		}
	}

	// Restore the original archive before checking the wrong-passphrase path.
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	// Wrong passphrase yields the same generic decrypt failure.
	wrong := newTestBackupService(t, store, dir, 2, otherPassphrase, nil)
	if wrongVerified, err := wrong.Verify(ctx); err != nil || wrongVerified.OK || wrongVerified.Failed != 1 || wrongVerified.Results[0].Reason != "decrypt_failed" {
		t.Fatalf("verify with wrong passphrase: %+v err=%v", wrongVerified, err)
	}

	// Symlink in place of the tracked file is never followed.
	if runtime.GOOS != "windows" {
		outside := filepath.Join(t.TempDir(), "outside.bin")
		if err := os.WriteFile(outside, original, 0o600); err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(path)
		if err := os.Symlink(outside, path); err == nil {
			if _, err := svc.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrUnsafeBackupFile) {
				t.Fatalf("symlink in place of backup must be rejected, got %v", err)
			}
			if verified, err := svc.Verify(ctx); err != nil || verified.OK || verified.Results[0].Reason != "not_regular" {
				t.Fatalf("verify symlink: %+v err=%v", verified, err)
			}
			_ = os.Remove(path)
		} else {
			_ = os.WriteFile(path, original, 0o600)
		}
	} else {
		_ = os.WriteFile(path, original, 0o600)
	}

	// Missing tracked file.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrUnknownBackup) {
		t.Fatalf("missing tracked file must be NOT_FOUND, got %v", err)
	}
	if verified, err := svc.Verify(ctx); err != nil || verified.OK || verified.Results[0].Reason != "missing" {
		t.Fatalf("verify missing file: %+v err=%v", verified, err)
	}
}

func TestServiceBusyAndRetentionLock(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups")
	svc := newTestBackupService(t, store, dir, 2, testPassphrase, nil)
	ctx := context.Background()
	run, err := svc.Run(ctx)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}

	svc.opMu.Lock()
	if st, err := svc.Status(); err != nil || !st.Busy {
		t.Fatalf("status should report busy while a job holds the lock: %+v err=%v", st, err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("concurrent Run = %v, want ErrBusy", err)
	}
	if _, err := svc.Verify(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("concurrent Verify = %v, want ErrBusy", err)
	}
	if _, err := svc.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrBusy) {
		t.Fatalf("download during job = %v, want ErrBusy", err)
	}
	svc.opMu.Unlock()
	if st, err := svc.Status(); err != nil || st.Busy {
		t.Fatalf("status should be idle after unlock: %+v err=%v", st, err)
	}

	// A live cross-process run lock (for example `vantage-ctl backup run`) maps
	// to ErrBusy and leaves the lock untouched.
	lockPath := filepath.Join(dir, runLockFileName)
	if err := os.WriteFile(lockPath, []byte("pid="+strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Run(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("Run with held directory lock = %v, want ErrBusy", err)
	}
	if _, err := os.Lstat(lockPath); err != nil {
		t.Fatalf("busy Run must not remove the foreign lock: %v", err)
	}
	if st, _ := svc.Status(); st.LastOperation == nil || st.LastOperation.OK || st.LastOperation.Code != "BUSY" {
		t.Fatalf("busy Run should be recorded as failed in lastOperation: %+v", st.LastOperation)
	}
	_ = os.Remove(lockPath)

	// A corrupt manifest is reported as an error and never leaks content.
	if err := os.WriteFile(filepath.Join(dir, ManifestFileName), []byte(`{"version":1,"entries":"PLAINTEXT-CANARY-DO-NOT-LEAK-7f3a"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Status(); err == nil {
		t.Fatal("Status must fail on a corrupt manifest")
	} else if strings.Contains(err.Error(), configCanary) || strings.Contains(err.Error(), testPassphrase) {
		t.Fatalf("manifest error leaked sensitive content: %v", err)
	}
	if _, err := svc.Verify(ctx); err == nil {
		t.Fatal("Verify must fail on a corrupt manifest")
	}
	if _, err := svc.Run(ctx); err == nil {
		t.Fatal("Run must fail on a corrupt manifest")
	}
	if _, err := svc.DownloadChunk(run.Name, 0, 16); err == nil {
		t.Fatal("Download must fail on a corrupt manifest")
	}
	// Failed runs must not prune anything.
	if _, err := os.Lstat(filepath.Join(dir, run.Name)); err != nil {
		t.Fatalf("failed run removed an existing backup: %v", err)
	}
}

func TestServiceVerifyLimitsAndCaps(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dir, 0o700)
	}
	svc := newTestBackupService(t, store, dir, 2, testPassphrase, nil)
	base := testNowTime
	entries := make([]ManifestEntry, 0, MaxVerifyBackups+1)
	for i := 0; i <= MaxVerifyBackups; i++ {
		entries = append(entries, ManifestEntry{
			Name:          fmt.Sprintf("vantage-backup-20260101T000000Z-%012x%s", i, BackupExtension),
			Size:          64,
			CreatedAt:     base.Add(time.Duration(i) * time.Second),
			Snapshot:      "lkg-x.boot",
			Fingerprint:   fpOf(fmt.Sprintf("snap-%d", i)),
			Hostname:      "vyos-lab",
			FormatVersion: FormatVersion,
		})
	}
	if err := writeManifest(dir, Manifest{Version: ManifestVersion, UpdatedAt: base, Entries: entries}, base); err != nil {
		t.Fatalf("writeManifest: %v", err)
	}
	if _, err := svc.Verify(context.Background()); !errors.Is(err, ErrTooManyBackups) {
		t.Fatalf("Verify over limit = %v, want ErrTooManyBackups", err)
	}
	st, err := svc.Status()
	if err != nil {
		t.Fatalf("Status over limit: %v", err)
	}
	if st.TotalEntries != MaxVerifyBackups+1 || len(st.Entries) != maxStatusEntries {
		t.Fatalf("status caps: total=%d entries=%d", st.TotalEntries, len(st.Entries))
	}
	if st.Entries[0].Name != entries[len(entries)-1].Name {
		t.Fatalf("status entries must be newest first: first=%s", st.Entries[0].Name)
	}
}

func TestServiceStatusWorksWhileDisabledWithExistingManifest(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := filepath.Join(t.TempDir(), "backups")
	svc := newTestBackupService(t, store, dir, 2, testPassphrase, nil)
	run, err := svc.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	disabled := NewService(ServiceOptions{Dir: dir, Keep: 5, Source: store})
	st, err := disabled.Status()
	if err != nil {
		t.Fatalf("disabled Status with manifest: %v", err)
	}
	if st.Configured || st.Code != "DISABLED_NOT_CONFIGURED" || st.TotalEntries != 1 || len(st.Entries) != 1 || st.Entries[0].Name != run.Name || st.Retention != 5 {
		t.Fatalf("disabled status with existing backups: %+v", st)
	}
	if _, err := disabled.DownloadChunk(run.Name, 0, 16); !errors.Is(err, ErrServiceDisabled) {
		t.Fatalf("download while disabled = %v", err)
	}
}
