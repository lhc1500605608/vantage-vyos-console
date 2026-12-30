package backup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"vantage/internal/guard"
)

func runManagedAt(t *testing.T, store SnapshotSource, dir string, keep int, prune bool, at time.Time, extra ...func(*RunOptions)) RunResult {
	t.Helper()
	opts := RunOptions{
		Store:      store,
		OutputDir:  dir,
		Keep:       keep,
		Passphrase: []byte(testPassphrase),
		Prune:      prune,
		Now:        func() time.Time { return at },
		KDF:        fastKDF(),
	}
	for _, fn := range extra {
		fn(&opts)
	}
	result, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run(keep=%d prune=%v at=%s): %v", keep, prune, at.Format(time.RFC3339), err)
	}
	return result
}

func backupFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	names := []string{}
	for _, name := range dirEntries(t, dir) {
		if IsManagedBackupName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

func TestRunRotationKeepsNewestN(t *testing.T) {
	store, infos := newTestStore(t, targetNative)
	latest := infos[len(infos)-1]
	parent := t.TempDir()
	dir := filepath.Join(parent, "managed-backups") // missing on purpose
	base := testNowTime

	results := make([]RunResult, 0, 4)
	for i := 0; i < 4; i++ {
		at := base.Add(time.Duration(i) * time.Second)
		results = append(results, runManagedAt(t, store, dir, 3, true, at))
	}
	// Newly created directory is private on Unix.
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, dir); mode != 0o700 {
			t.Fatalf("created output directory mode = %04o, want 0700", mode)
		}
		if mode := fileMode(t, filepath.Join(dir, ManifestFileName)); mode != 0o600 {
			t.Fatalf("manifest mode = %04o, want 0600", mode)
		}
	}
	for i, result := range results {
		if !IsManagedBackupName(result.Name) {
			t.Fatalf("run %d name %q is not a managed backup name", i, result.Name)
		}
		if filepath.Dir(result.File) != dir || result.Name != filepath.Base(result.File) {
			t.Fatalf("run %d file %q not directly inside %q", i, result.File, dir)
		}
		if result.Backup.Fingerprint != latest.Fingerprint || result.Backup.Snapshot != latest.Name {
			t.Fatalf("run %d source mismatch: %+v", i, result.Backup)
		}
		if result.Backup.FileBytes <= 0 || result.Backup.ConfigBytes != len(targetNative) {
			t.Fatalf("run %d unexpected sizes: %+v", i, result.Backup)
		}
		if !result.Backup.CreatedAt.Equal(base.Add(time.Duration(i) * time.Second)) {
			t.Fatalf("run %d createdAt = %v", i, result.Backup.CreatedAt)
		}
	}
	if len(results[0].Pruned) != 0 || len(results[1].Pruned) != 0 || len(results[2].Pruned) != 0 {
		t.Fatalf("no backup should be pruned before the 4th: %v %v %v", results[0].Pruned, results[1].Pruned, results[2].Pruned)
	}
	if !results[3].PruneRequested || len(results[3].Pruned) != 1 || results[3].Pruned[0] != results[0].Name {
		t.Fatalf("4th run should prune exactly the oldest backup %q, got %+v", results[0].Name, results[3].Pruned)
	}
	if results[3].Kept != 3 || len(results[3].Skipped) != 0 {
		t.Fatalf("4th run retention unexpected: kept=%d skipped=%v", results[3].Kept, results[3].Skipped)
	}
	if _, err := os.Lstat(results[0].File); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest backup was not removed: %v", err)
	}
	for _, result := range results[1:] {
		if _, err := os.Lstat(result.File); err != nil {
			t.Fatalf("retained backup %s missing: %v", result.Name, err)
		}
		if _, err := VerifyFile(result.File, []byte(testPassphrase)); err != nil {
			t.Fatalf("retained backup %s does not verify: %v", result.Name, err)
		}
	}
	// Directory: manifest + 3 backups, no lock or temp files left.
	wantFiles := []string{ManifestFileName, results[1].Name, results[2].Name, results[3].Name}
	sort.Strings(wantFiles)
	if got := dirEntries(t, dir); !slices.Equal(got, wantFiles) {
		t.Fatalf("directory entries = %v, want %v", got, wantFiles)
	}

	manifest, exists, err := ReadManifest(dir)
	if err != nil || !exists {
		t.Fatalf("ReadManifest: exists=%v err=%v", exists, err)
	}
	if manifest.Version != ManifestVersion || len(manifest.Entries) != 3 {
		t.Fatalf("manifest unexpected: %+v", manifest)
	}
	if !manifest.UpdatedAt.Equal(base.Add(3 * time.Second)) {
		t.Fatalf("manifest updatedAt = %v, want %v", manifest.UpdatedAt, base.Add(3*time.Second))
	}
	wantNames := []string{results[1].Name, results[2].Name, results[3].Name}
	for i, entry := range manifest.Entries {
		if entry.Name != wantNames[i] {
			t.Fatalf("manifest entry %d = %q, want %q (ascending createdAt)", i, entry.Name, wantNames[i])
		}
		if entry.Fingerprint != latest.Fingerprint || entry.Snapshot != latest.Name || entry.FormatVersion != FormatVersion {
			t.Fatalf("manifest entry %d metadata unexpected: %+v", i, entry)
		}
		if entry.Size <= 0 || entry.Hostname == "" || entry.CreatedAt.IsZero() {
			t.Fatalf("manifest entry %d incomplete: %+v", i, entry)
		}
	}
	rawManifest := mustReadFile(t, filepath.Join(dir, ManifestFileName))
	for _, secret := range []string{testPassphrase, configCanary, "plaintext-password"} {
		if bytes.Contains(rawManifest, []byte(secret)) {
			t.Fatalf("manifest contains secret/plaintext marker %q", secret)
		}
	}
	// Every backup file must be private and must not contain plaintext.
	for _, result := range results[1:] {
		data := mustReadFile(t, result.File)
		if bytes.Contains(data, []byte(configCanary)) {
			t.Fatalf("backup %s contains plaintext", result.Name)
		}
		if runtime.GOOS != "windows" {
			if mode := fileMode(t, result.File); mode != 0o600 {
				t.Fatalf("backup %s mode = %04o, want 0600", result.Name, mode)
			}
		}
	}
}

func TestRunUsesRequestedSnapshot(t *testing.T) {
	store, infos := newTestStore(t, olderNative, targetNative)
	older := infos[0]
	dir := t.TempDir()
	result := runManagedAt(t, store, dir, 5, false, testNowTime, func(opts *RunOptions) {
		opts.Snapshot = older.Name
	})
	if result.Backup.Snapshot != older.Name || result.Backup.Fingerprint != older.Fingerprint {
		t.Fatalf("requested snapshot was not used: %+v", result.Backup)
	}
	opened, err := openBackupData(mustReadFile(t, result.File), []byte(testPassphrase))
	if err != nil || string(opened.Config) != olderNative {
		t.Fatalf("backup does not contain the requested snapshot: err=%v", err)
	}
	manifest, _, err := ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 1 || manifest.Entries[0].Snapshot != older.Name || manifest.Entries[0].Fingerprint != older.Fingerprint {
		t.Fatalf("manifest entry for requested snapshot unexpected: %+v err=%v", manifest, err)
	}
}

func TestRunWithoutPruneThenStandalonePrune(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	base := testNowTime
	results := []RunResult{}
	for i := 0; i < 3; i++ {
		results = append(results, runManagedAt(t, store, dir, 1, false, base.Add(time.Duration(i)*time.Second)))
	}
	for i, result := range results {
		if result.PruneRequested || len(result.Pruned) != 0 || result.Kept != i+1 {
			t.Fatalf("run without --prune must not delete or prune: %+v", result)
		}
	}
	if got := backupFilesIn(t, dir); len(got) != 3 {
		t.Fatalf("expected 3 backups without --prune, got %v", got)
	}
	manifest, _, err := ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 3 {
		t.Fatalf("manifest after 3 unpruned runs: %+v err=%v", manifest, err)
	}

	pruneAt := base.Add(time.Hour)
	pruned, err := Prune(PruneOptions{OutputDir: dir, Keep: 2, Now: func() time.Time { return pruneAt }})
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if len(pruned.Removed) != 1 || pruned.Removed[0] != results[0].Name || pruned.Kept != 2 || len(pruned.Skipped) != 0 {
		t.Fatalf("unexpected PruneResult: %+v", pruned)
	}
	if _, err := os.Lstat(results[0].File); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("oldest backup still exists after Prune: %v", err)
	}
	remaining := backupFilesIn(t, dir)
	if !slices.Equal(remaining, []string{results[1].Name, results[2].Name}) {
		t.Fatalf("remaining backups = %v", remaining)
	}
	manifest, _, err = ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 2 || !manifest.UpdatedAt.Equal(pruneAt) {
		t.Fatalf("manifest after Prune: %+v err=%v", manifest, err)
	}
	// Pruning again with nothing beyond --keep is a no-op success.
	again, err := Prune(PruneOptions{OutputDir: dir, Keep: 2})
	if err != nil || len(again.Removed) != 0 || again.Kept != 2 {
		t.Fatalf("idempotent Prune: %+v err=%v", again, err)
	}
	// A manifest that lists a file deleted manually is reconciled by the next prune.
	manifest.Entries = append(manifest.Entries, ManifestEntry{
		Name: "vantage-backup-20200101T000000Z-aaaaaaaaaaaa.vngbak", Size: 10,
		CreatedAt: base.Add(-time.Hour), Snapshot: manifest.Entries[0].Snapshot,
		Fingerprint: manifest.Entries[0].Fingerprint, Hostname: "vyos", FormatVersion: FormatVersion,
	})
	if err := writeManifest(dir, manifest, base); err != nil {
		t.Fatal(err)
	}
	reconciled, err := Prune(PruneOptions{OutputDir: dir, Keep: 2})
	if err != nil || len(reconciled.Removed) != 0 || reconciled.Kept != 2 {
		t.Fatalf("Prune should drop missing manifest entries: %+v err=%v", reconciled, err)
	}
	manifest, _, _ = ReadManifest(dir)
	if len(manifest.Entries) != 2 {
		t.Fatalf("missing manifest entry was not reconciled: %+v", manifest.Entries)
	}
}

func TestRunFailureNeverPrunesOrChangesManifest(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	base := testNowTime
	first := runManagedAt(t, store, dir, 1, true, base)
	manifestBefore := mustReadFile(t, filepath.Join(dir, ManifestFileName))
	backupBefore := mustReadFile(t, first.File)
	entriesBefore := dirEntries(t, dir)

	// Source read error: creation fails after the lock is taken.
	failingSource := &fakeSource{err: errors.New("guardd store unavailable")}
	_, err := Run(context.Background(), RunOptions{Store: failingSource, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Prune: true, Now: func() time.Time { return base.Add(time.Minute) }, KDF: fastKDF()})
	if err == nil || !strings.Contains(err.Error(), "no existing backup was pruned") {
		t.Fatalf("source failure error = %v", err)
	}
	// Invalid source fingerprint: Create fails after reading the snapshot.
	badSource := &fakeSource{info: guard.SnapshotInfo{Name: "lkg-20261229T120000.000000000Z-abc.boot", Fingerprint: ""}, data: []byte("cfg")}
	_, err = Run(context.Background(), RunOptions{Store: badSource, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Prune: true, Now: func() time.Time { return base.Add(2 * time.Minute) }, KDF: fastKDF()})
	if err == nil || !strings.Contains(err.Error(), "no valid recorded fingerprint") {
		t.Fatalf("invalid source error = %v", err)
	}
	// Context already cancelled: no backup, no prune.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = Run(cancelled, RunOptions{Store: store, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Prune: true, Now: func() time.Time { return base.Add(3 * time.Minute) }, KDF: fastKDF()})
	if err == nil {
		t.Fatal("cancelled Run succeeded")
	}
	if got := dirEntries(t, dir); !slices.Equal(got, entriesBefore) {
		t.Fatalf("failed runs changed directory entries: %v, want %v", got, entriesBefore)
	}
	if !bytes.Equal(mustReadFile(t, filepath.Join(dir, ManifestFileName)), manifestBefore) {
		t.Fatal("failed run changed the manifest")
	}
	if !bytes.Equal(mustReadFile(t, first.File), backupBefore) {
		t.Fatal("failed run changed the existing backup")
	}
	if _, err := os.Lstat(filepath.Join(dir, runLockFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file left behind after failures: %v", err)
	}

	// A corrupt manifest aborts Run before creating anything.
	if err := os.WriteFile(filepath.Join(dir, ManifestFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	entriesWithCorruptManifest := dirEntries(t, dir)
	_, err = Run(context.Background(), RunOptions{Store: store, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Prune: true, Now: func() time.Time { return base.Add(4 * time.Minute) }, KDF: fastKDF()})
	if err == nil || !strings.Contains(err.Error(), "manifest is corrupt") {
		t.Fatalf("corrupt manifest error = %v", err)
	}
	if got := dirEntries(t, dir); !slices.Equal(got, entriesWithCorruptManifest) {
		t.Fatalf("corrupt manifest run created files: %v", got)
	}
	if _, err := os.Lstat(first.File); err != nil {
		t.Fatalf("existing backup was deleted after manifest corruption: %v", err)
	}
}

func TestPruneNeverDeletesForeignOrUntrackedFiles(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	base := testNowTime
	first := runManagedAt(t, store, dir, 1, false, base)

	// Foreign non-managed file.
	foreign := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(foreign, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Valid-looking untracked managed name (valid magic, old timestamp) that is
	// NOT recorded in the manifest must never be pruned.
	untrackedName := "vantage-backup-20200101T000000Z-bbbbbbbbbbbb.vngbak"
	if err := os.WriteFile(filepath.Join(dir, untrackedName), mustReadFile(t, first.File), 0o600); err != nil {
		t.Fatal(err)
	}
	// Managed-name garbage (bad magic) must never be pruned either.
	garbageName := "vantage-backup-20190101T000000Z-dddddddddddd.vngbak"
	if err := os.WriteFile(filepath.Join(dir, garbageName), []byte("not a backup"), 0o600); err != nil {
		t.Fatal(err)
	}

	second := runManagedAt(t, store, dir, 1, true, base.Add(time.Second))
	if len(second.Pruned) != 1 || second.Pruned[0] != first.Name {
		t.Fatalf("expected only the tracked oldest backup to be pruned, got %+v", second.Pruned)
	}
	for _, path := range []string{foreign, filepath.Join(dir, untrackedName), filepath.Join(dir, garbageName), second.File} {
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("prune removed a file it must not manage (%s): %v", filepath.Base(path), err)
		}
	}
	if got := string(mustReadFile(t, foreign)); got != "keep me\n" {
		t.Fatalf("foreign file content changed: %q", got)
	}
	manifest, _, err := ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 1 || manifest.Entries[0].Name != second.Name {
		t.Fatalf("manifest after prune = %+v err=%v", manifest, err)
	}

	if runtime.GOOS == "windows" {
		return // symlink creation needs extra privileges on Windows
	}
	linkName := "vantage-backup-20180101T000000Z-cccccccccccc.vngbak"
	linkPath := filepath.Join(dir, linkName)
	if err := os.Symlink("notes.txt", linkPath); err != nil {
		t.Skipf("cannot create symlink: %v", err)
	}
	// Replace the tracked second backup with a symlink to a foreign file. The
	// manifest still tracks it, but prune must skip it without following it.
	if err := os.Remove(second.File); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("notes.txt", second.File); err != nil {
		t.Fatal(err)
	}
	third := runManagedAt(t, store, dir, 1, true, base.Add(2*time.Second))
	if len(third.Pruned) != 0 {
		t.Fatalf("tracked symlink must not be pruned, got %v", third.Pruned)
	}
	if !slices.Contains(third.Skipped, second.Name) {
		t.Fatalf("tracked symlink should be reported skipped: %v", third.Skipped)
	}
	if info, err := os.Lstat(second.File); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("tracked symlink was modified or removed: info=%v err=%v", info, err)
	}
	if info, err := os.Lstat(linkPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("untracked symlink was modified or removed: info=%v err=%v", info, err)
	}
	if got := string(mustReadFile(t, foreign)); got != "keep me\n" {
		t.Fatalf("symlink target was modified: %q", got)
	}
	manifest, _, err = ReadManifest(dir)
	if err != nil || len(manifest.Entries) != 2 {
		t.Fatalf("tracked symlink entry should remain in manifest: %+v err=%v", manifest, err)
	}
	if !slices.Contains(manifest.Entries, ManifestEntry{Name: second.Name, Size: int64(second.Backup.FileBytes), CreatedAt: second.Backup.CreatedAt, Snapshot: second.Backup.Snapshot, Fingerprint: second.Backup.Fingerprint, Hostname: second.Backup.Hostname, FormatVersion: FormatVersion, Container: ContainerArchive}) {
		t.Fatalf("unexpected entries after symlink skip: %+v", manifest.Entries)
	}
}

func TestPruneRequiresManifestAndRejectsUnsafeDirectories(t *testing.T) {
	// Empty directory without manifest: refuse to prune, create nothing.
	empty := t.TempDir()
	if _, err := Prune(PruneOptions{OutputDir: empty, Keep: 1}); err == nil || !strings.Contains(err.Error(), "no managed-backup manifest") {
		t.Fatalf("Prune without manifest error = %v", err)
	}
	if entries := dirEntries(t, empty); len(entries) != 0 {
		t.Fatalf("Prune without manifest left files: %v", entries)
	}
	// Missing directory and regular file are rejected.
	if _, err := Prune(PruneOptions{OutputDir: filepath.Join(t.TempDir(), "missing"), Keep: 1}); err == nil {
		t.Fatal("Prune on missing directory succeeded")
	}
	filePath := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(filePath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prune(PruneOptions{OutputDir: filePath, Keep: 1}); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Fatalf("Prune on regular file error = %v", err)
	}
	// Corrupt manifest is never pruned through.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ManifestFileName), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Prune(PruneOptions{OutputDir: dir, Keep: 1}); err == nil || !strings.Contains(err.Error(), "manifest is corrupt") {
		t.Fatalf("Prune with corrupt manifest error = %v", err)
	}
	if entries := dirEntries(t, dir); !slices.Equal(entries, []string{ManifestFileName}) {
		t.Fatalf("corrupt-manifest prune changed directory: %v", entries)
	}

	// Output directory validation for Run.
	store, _ := newTestStore(t, targetNative)
	validStore := store
	for _, bad := range []string{"", "  ", ".", "../relative", "a/../b", "dir\nname"} {
		if _, err := Run(context.Background(), RunOptions{Store: validStore, OutputDir: bad, Keep: 1, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err == nil {
			t.Errorf("Run accepted unsafe output dir %q", bad)
		}
	}
	if runtime.GOOS != "windows" {
		realDir := t.TempDir()
		linkDir := filepath.Join(t.TempDir(), "backup-link")
		if err := os.Symlink(realDir, linkDir); err == nil {
			if _, err := Run(context.Background(), RunOptions{Store: validStore, OutputDir: linkDir, Keep: 1, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
				t.Errorf("Run through symlink directory error = %v", err)
			}
			if entries := dirEntries(t, realDir); len(entries) != 0 {
				t.Errorf("Run through symlink created files in target: %v", entries)
			}
		}
	}
}

func TestRunPruneArgumentValidation(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	for _, keep := range []int{0, -1, MaxRetention + 1} {
		if _, err := Run(context.Background(), RunOptions{Store: store, OutputDir: dir, Keep: keep, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err == nil {
			t.Errorf("Run accepted --keep %d", keep)
		}
		if _, err := Prune(PruneOptions{OutputDir: dir, Keep: keep}); err == nil {
			t.Errorf("Prune accepted --keep %d", keep)
		}
	}
	for _, prefix := range []string{"bad/prefix", ".hidden", "-leading", "has space", strings.Repeat("a", 49), "bad\x00prefix"} {
		if _, err := Run(context.Background(), RunOptions{Store: store, OutputDir: dir, Keep: 1, Prefix: prefix, Passphrase: []byte(testPassphrase), KDF: fastKDF()}); err == nil {
			t.Errorf("Run accepted invalid prefix %q", prefix)
		}
	}
	if entries := dirEntries(t, dir); len(entries) != 0 {
		t.Fatalf("validation failures left files: %v", entries)
	}
	for _, prefix := range []string{"vantage-backup", "custom", "backup-daily.v2", "A_1"} {
		if !ValidBackupPrefix(prefix) {
			t.Errorf("ValidBackupPrefix(%q) = false, want true", prefix)
		}
	}
}

func TestRunConcurrentDirectoryLock(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	base := testNowTime

	// An O_EXCL lock held by another operation blocks Run and Prune.
	lock, err := acquireRunLock(dir)
	if err != nil {
		t.Fatalf("acquireRunLock: %v", err)
	}
	if _, err := Run(context.Background(), RunOptions{Store: store, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Prune: true, Now: func() time.Time { return base }, KDF: fastKDF()}); err == nil || !strings.Contains(err.Error(), "another backup operation is already running") {
		t.Fatalf("Run with held lock error = %v", err)
	}
	if _, err := Prune(PruneOptions{OutputDir: dir, Keep: 1}); err == nil || !strings.Contains(err.Error(), "another backup operation is already running") {
		t.Fatalf("Prune with held lock error = %v", err)
	}
	if got := dirEntries(t, dir); !slices.Equal(got, []string{runLockFileName}) {
		t.Fatalf("locked Run/Prune created unexpected files: %v", got)
	}
	if err := lock.release(); err != nil {
		t.Fatalf("release lock: %v", err)
	}

	// A lock file naming this (alive) process also blocks.
	if err := os.WriteFile(filepath.Join(dir, runLockFileName), []byte(fmt.Sprintf("pid=%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), RunOptions{Store: store, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Now: func() time.Time { return base }, KDF: fastKDF()}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("Run with alive-pid lock error = %v", err)
	}
	if err := os.Remove(filepath.Join(dir, runLockFileName)); err != nil {
		t.Fatal(err)
	}

	// Unparseable lock content is treated as active (fail closed), never removed.
	if err := os.WriteFile(filepath.Join(dir, runLockFileName), []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Run(context.Background(), RunOptions{Store: store, OutputDir: dir, Keep: 1, Passphrase: []byte(testPassphrase), Now: func() time.Time { return base }, KDF: fastKDF()}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("Run with malformed lock error = %v", err)
	}
	if err := os.Remove(filepath.Join(dir, runLockFileName)); err != nil {
		t.Fatal(err)
	}

	if runtime.GOOS != "windows" {
		// A lock left by a dead process is stale and replaced once; a lock path
		// that is a symlink is refused and never followed/removed.
		if err := os.WriteFile(filepath.Join(dir, runLockFileName), []byte("pid=2147483647\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		first := runManagedAt(t, store, dir, 1, false, base)
		if _, err := os.Lstat(first.File); err != nil {
			t.Fatalf("Run did not replace a stale dead-pid lock: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(dir, runLockFileName)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stale lock still present after Run: %v", err)
		}
		target := filepath.Join(dir, "lock-target")
		if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		lockPath := filepath.Join(dir, runLockFileName)
		if err := os.Symlink("lock-target", lockPath); err == nil {
			if _, err := acquireRunLock(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("symlink lock error = %v", err)
			}
			if info, err := os.Lstat(lockPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
				t.Fatalf("symlink lock was modified: info=%v err=%v", info, err)
			}
			_ = os.Remove(lockPath)
		}
	}

	// After release the same directory can be used normally and leaves no lock.
	runManagedAt(t, store, dir, 1, false, base.Add(time.Minute))
	if _, err := os.Lstat(filepath.Join(dir, runLockFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("lock file left behind after successful Run: %v", err)
	}
}

func TestListBackupsAndVerifyAll(t *testing.T) {
	store, _ := newTestStore(t, targetNative)
	dir := t.TempDir()
	base := testNowTime
	results := []RunResult{}
	for i := 0; i < 3; i++ {
		results = append(results, runManagedAt(t, store, dir, 5, false, base.Add(time.Duration(i)*time.Second)))
	}

	// List needs no passphrase and reads metadata from each file header.
	listed, err := ListBackups(dir)
	if err != nil {
		t.Fatalf("ListBackups: %v", err)
	}
	if len(listed.Entries) != 3 || listed.Skipped != 0 {
		t.Fatalf("unexpected ListResult: %+v", listed)
	}
	for i, entry := range listed.Entries {
		want := results[2-i] // newest first
		if entry.Err != "" || entry.Info == nil {
			t.Fatalf("list entry %d invalid: %+v", i, entry)
		}
		if entry.Name != want.Name || entry.Info.Fingerprint != want.Backup.Fingerprint ||
			entry.Info.Snapshot != want.Backup.Snapshot || entry.Info.Size != int64(want.Backup.FileBytes) ||
			!entry.Info.CreatedAt.Equal(want.Backup.CreatedAt) || entry.Info.Version != FormatVersion || entry.Info.Cipher != CipherAES256GCM {
			t.Fatalf("list entry %d mismatch: %+v vs %+v", i, entry.Info, want.Backup)
		}
	}

	// Foreign files are ignored by list/verify-all.
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("user file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manual-copy.dat"), mustReadFile(t, results[0].File), 0o600); err != nil {
		t.Fatal(err)
	}
	listed, err = ListBackups(dir)
	if err != nil || len(listed.Entries) != 3 || listed.Skipped != 0 {
		t.Fatalf("foreign files affected list: %+v err=%v", listed, err)
	}

	// VerifyAll: 3 ok, 0 failed.
	verified, err := VerifyAll(dir, []byte(testPassphrase))
	if err != nil {
		t.Fatalf("VerifyAll: %v", err)
	}
	if verified.OK != 3 || verified.Failed != 0 || verified.Skipped != 0 || len(verified.Entries) != 3 {
		t.Fatalf("unexpected VerifyAll result: %+v", verified)
	}
	for _, entry := range verified.Entries {
		if !entry.OK || entry.Metadata == nil || entry.Metadata.Fingerprint != fpOf(targetNative) {
			t.Fatalf("verify-all entry unexpected: %+v", entry)
		}
	}

	// A managed-name garbage file is reported invalid by list and failed by
	// verify-all, but foreign files are still ignored.
	garbageName := "vantage-backup-20200101T000000Z-dddddddddddd.vngbak"
	garbagePath := filepath.Join(dir, garbageName)
	if err := os.WriteFile(garbagePath, []byte("not a backup"), 0o600); err != nil {
		t.Fatal(err)
	}
	listed, err = ListBackups(dir)
	if err != nil || len(listed.Entries) != 4 || listed.Entries[3].Name != garbageName || !strings.Contains(listed.Entries[3].Err, "bad magic") {
		t.Fatalf("list should report managed-name garbage: %+v err=%v", listed, err)
	}
	verified, err = VerifyAll(dir, []byte(testPassphrase))
	if err != nil || verified.OK != 3 || verified.Failed != 1 || len(verified.Entries) != 4 {
		t.Fatalf("verify-all with garbage: %+v err=%v", verified, err)
	}
	garbageFound := false
	for _, entry := range verified.Entries {
		if entry.Name != garbageName {
			continue
		}
		garbageFound = true
		if entry.OK || !strings.Contains(entry.Err, "bad magic") {
			t.Fatalf("garbage entry unexpected: %+v", entry)
		}
	}
	if !garbageFound {
		t.Fatalf("garbage entry missing from verify-all result: %+v", verified.Entries)
	}
	if err := os.Remove(garbagePath); err != nil {
		t.Fatal(err)
	}

	// Tampering a ciphertext byte makes exactly that file fail authentication;
	// list/verify-all never modify files or the manifest.
	manifestBefore := mustReadFile(t, filepath.Join(dir, ManifestFileName))
	tamperedPath := results[1].File
	tampered := mustReadFile(t, tamperedPath)
	tampered[len(tampered)-1] ^= 0x01
	if err := os.WriteFile(tamperedPath, tampered, 0o600); err != nil {
		t.Fatal(err)
	}
	verified, err = VerifyAll(dir, []byte(testPassphrase))
	if err != nil || verified.OK != 2 || verified.Failed != 1 || verified.Skipped != 0 {
		t.Fatalf("verify-all with tampered backup: %+v err=%v", verified, err)
	}
	failedName := ""
	for _, entry := range verified.Entries {
		if !entry.OK {
			failedName = entry.Name
			if entry.Err == "" || strings.Contains(entry.Err, testPassphrase) || strings.Contains(entry.Err, configCanary) || strings.Contains(entry.Err, otherPassphrase) {
				t.Fatalf("unexpected failure detail: %q", entry.Err)
			}
		}
	}
	if failedName != results[1].Name {
		t.Fatalf("failed entry = %q, want %q", failedName, results[1].Name)
	}
	// Wrong passphrase fails every candidate with the same generic error.
	verified, err = VerifyAll(dir, []byte(otherPassphrase))
	if err != nil || verified.OK != 0 || verified.Failed != 3 {
		t.Fatalf("verify-all with wrong passphrase: %+v err=%v", verified, err)
	}
	for _, entry := range verified.Entries {
		if entry.OK || entry.Metadata != nil || entry.Err == "" || strings.Contains(entry.Err, otherPassphrase) || strings.Contains(entry.Err, testPassphrase) {
			t.Fatalf("wrong-passphrase entry unexpected: %+v", entry)
		}
	}
	// Header metadata is still readable without passphrase even after tamper.
	listed, err = ListBackups(dir)
	if err != nil || len(listed.Entries) != 3 {
		t.Fatalf("ListBackups after tamper: %+v err=%v", listed, err)
	}
	if !bytes.Equal(mustReadFile(t, filepath.Join(dir, ManifestFileName)), manifestBefore) {
		t.Fatal("ListBackups/VerifyAll modified the manifest")
	}

	// Symlinks with managed names are skipped, never followed; foreign files ignored.
	if runtime.GOOS != "windows" {
		linkName := "vantage-backup-20180101T000000Z-eeeeeeeeeeee.vngbak"
		if err := os.Symlink(results[0].Name, filepath.Join(dir, linkName)); err != nil {
			t.Skipf("cannot create symlink: %v", err)
		}
		listed, err = ListBackups(dir)
		if err != nil || listed.Skipped != 1 || len(listed.Entries) != 3 {
			t.Fatalf("ListBackups with symlink: %+v err=%v", listed, err)
		}
		verified, err = VerifyAll(dir, []byte(testPassphrase))
		if err != nil || verified.Skipped != 1 || len(verified.Entries) != 3 || verified.OK != 2 || verified.Failed != 1 {
			t.Fatalf("VerifyAll with symlink: %+v err=%v", verified, err)
		}
	}

	// Empty dir: list/verify-all return zero counts without error.
	empty := t.TempDir()
	listed, err = ListBackups(empty)
	if err != nil || len(listed.Entries) != 0 || listed.Skipped != 0 {
		t.Fatalf("ListBackups(empty): %+v err=%v", listed, err)
	}
	verified, err = VerifyAll(empty, []byte(testPassphrase))
	if err != nil || verified.OK != 0 || verified.Failed != 0 || verified.Skipped != 0 {
		t.Fatalf("VerifyAll(empty): %+v err=%v", verified, err)
	}
	// Missing dir / dir symlink are errors.
	if _, err := ListBackups(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("ListBackups(missing) succeeded")
	}
	if _, err := VerifyAll(filepath.Join(t.TempDir(), "missing"), []byte(testPassphrase)); err == nil {
		t.Fatal("VerifyAll(missing) succeeded")
	}
	if _, err := VerifyAll(empty, []byte("short")); err == nil || !strings.Contains(err.Error(), "at least 12") {
		t.Fatalf("VerifyAll(short passphrase) error = %v", err)
	}
	if runtime.GOOS != "windows" {
		linkDir := filepath.Join(t.TempDir(), "dir-link")
		if err := os.Symlink(empty, linkDir); err == nil {
			if _, err := ListBackups(linkDir); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
				t.Fatalf("ListBackups(symlink dir) error = %v", err)
			}
			if _, err := VerifyAll(linkDir, []byte(testPassphrase)); err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
				t.Fatalf("VerifyAll(symlink dir) error = %v", err)
			}
		}
	}
}

func TestManifestValidationAndPermissions(t *testing.T) {
	dir := t.TempDir()
	manifest, exists, err := ReadManifest(dir)
	if err != nil || exists || manifest.Version != ManifestVersion || len(manifest.Entries) != 0 {
		t.Fatalf("ReadManifest(empty dir) = %+v exists=%v err=%v", manifest, exists, err)
	}
	created := testNowTime
	validEntry := ManifestEntry{
		Name: "vantage-backup-20261229T120000Z-0123456789ab.vngbak", Size: 123,
		CreatedAt: created, Snapshot: "lkg-20261229T120000.000000000Z-abc12345.boot",
		Fingerprint: fpOf("manifest"), Hostname: "vyos", FormatVersion: FormatVersion,
	}
	manifest = Manifest{Version: ManifestVersion, UpdatedAt: created, Entries: []ManifestEntry{validEntry}}
	if err := writeManifest(dir, manifest, created); err != nil {
		t.Fatalf("writeManifest: %v", err)
	}
	if runtime.GOOS != "windows" {
		if mode := fileMode(t, filepath.Join(dir, ManifestFileName)); mode != 0o600 {
			t.Fatalf("manifest mode = %04o, want 0600", mode)
		}
	}
	raw := mustReadFile(t, filepath.Join(dir, ManifestFileName))
	for _, secret := range []string{testPassphrase, configCanary, "private-key"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Fatalf("manifest contains %q", secret)
		}
	}
	readBack, exists, err := ReadManifest(dir)
	if err != nil || !exists || len(readBack.Entries) != 1 || readBack.Entries[0].Name != validEntry.Name || !readBack.UpdatedAt.Equal(created) {
		t.Fatalf("manifest roundtrip unexpected: %+v exists=%v err=%v", readBack, exists, err)
	}
	// Rewriting is atomic: only the manifest file remains and content is valid JSON.
	if err := writeManifest(dir, manifest, created.Add(time.Minute)); err != nil {
		t.Fatalf("rewrite manifest: %v", err)
	}
	if entries := dirEntries(t, dir); !slices.Equal(entries, []string{ManifestFileName}) {
		t.Fatalf("manifest write left extra files: %v", entries)
	}
	var decoded Manifest
	if err := json.Unmarshal(mustReadFile(t, filepath.Join(dir, ManifestFileName)), &decoded); err != nil {
		t.Fatalf("manifest is not valid JSON after rewrite: %v", err)
	}

	// Entry validation.
	badEntries := map[string]ManifestEntry{
		"bad name":      func() ManifestEntry { e := validEntry; e.Name = "../evil.vngbak"; return e }(),
		"short name":    func() ManifestEntry { e := validEntry; e.Name = "backup.vngbak"; return e }(),
		"negative size": func() ManifestEntry { e := validEntry; e.Size = -1; return e }(),
		"huge size":     func() ManifestEntry { e := validEntry; e.Size = int64(MaxManagedBackupBytes) + 1; return e }(),
		"zero created":  func() ManifestEntry { e := validEntry; e.CreatedAt = time.Time{}; return e }(),
		"bad snapshot":  func() ManifestEntry { e := validEntry; e.Snapshot = "../x.boot"; return e }(),
		"bad fp":        func() ManifestEntry { e := validEntry; e.Fingerprint = "ABCD"; return e }(),
		"empty host":    func() ManifestEntry { e := validEntry; e.Hostname = ""; return e }(),
		"ctrl host":     func() ManifestEntry { e := validEntry; e.Hostname = "vyos\nlab"; return e }(),
		"bad format":    func() ManifestEntry { e := validEntry; e.FormatVersion = 2; return e }(),
	}
	for name, entry := range badEntries {
		if err := validateManifestEntry(entry); err == nil {
			t.Errorf("validateManifestEntry accepted %s", name)
		}
	}
	if err := validateManifest(Manifest{Version: 2}); err == nil {
		t.Error("validateManifest accepted version 2")
	}
	if err := validateManifest(Manifest{Version: 1, Entries: []ManifestEntry{validEntry, validEntry}}); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("validateManifest duplicate error = %v", err)
	}

	// Corrupt manifest files are rejected by ReadManifest.
	corruptCases := map[string]struct {
		content string
		want    string
	}{
		"invalid json":   {"{", "invalid JSON"},
		"version":        {`{"version":2,"updatedAt":"2026-12-29T12:00:00Z","entries":[]}`, "unsupported backup manifest version 2"},
		"missing update": {`{"version":1,"entries":[]}`, "updatedAt is missing"},
		"traversal name": {`{"version":1,"updatedAt":"2026-12-29T12:00:00Z","entries":[{"name":"../x.vngbak","size":1,"createdAt":"2026-12-29T12:00:00Z","snapshot":"lkg-x.boot","fingerprint":"` + fpOf("x") + `","hostname":"h","formatVersion":1}]}`, "invalid backup file name"},
		"duplicate":      {`{"version":1,"updatedAt":"2026-12-29T12:00:00Z","entries":[` + manifestEntryJSON(t, validEntry) + `,` + manifestEntryJSON(t, validEntry) + `]}`, "duplicate"},
	}
	for name, tc := range corruptCases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ManifestFileName), []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, _, err := ReadManifest(dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ReadManifest error = %v, want %q", err, tc.want)
			}
		})
	}
	if runtime.GOOS != "windows" {
		dir := t.TempDir()
		target := filepath.Join(t.TempDir(), "target.json")
		if err := os.WriteFile(target, []byte(`{"version":1,"updatedAt":"2026-12-29T12:00:00Z","entries":[]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(dir, ManifestFileName)); err == nil {
			if _, _, err := ReadManifest(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
				t.Fatalf("symlink manifest error = %v", err)
			}
		}
	}
	// Oversized manifest is rejected without reading it fully.
	dir = t.TempDir()
	big := filepath.Join(dir, ManifestFileName)
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(MaxManifestBytes) + 1); err != nil {
		_ = f.Close()
		t.Skipf("cannot create sparse manifest: %v", err)
	}
	_ = f.Close()
	if _, _, err := ReadManifest(dir); err == nil || !strings.Contains(err.Error(), "exceeds the safety limit") {
		t.Fatalf("oversized manifest error = %v", err)
	}
	// Parent traversal in the directory argument is rejected before touching disk.
	if _, _, err := ReadManifest("../" + filepath.Base(dir)); err == nil || !strings.Contains(err.Error(), "..") {
		t.Fatalf("ReadManifest traversal error = %v", err)
	}
}

func manifestEntryJSON(t *testing.T, entry ManifestEntry) string {
	t.Helper()
	raw, err := json.Marshal(entry)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}
