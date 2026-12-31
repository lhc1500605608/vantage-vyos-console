package backup

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// RunOptions configures Run: one managed backup creation in OutputDir with
// optional retention pruning. The passphrase has the same secure-source
// requirements as Create and is never written to the directory or manifest.
type RunOptions struct {
	Store      SnapshotSource
	Snapshot   string
	OutputDir  string
	Keep       int
	Prefix     string
	Passphrase []byte
	// Prune enables deletion of tracked backups beyond the newest Keep after
	// the new backup has been created successfully. Without it nothing is
	// deleted even when Keep is exceeded.
	Prune bool
	Now   func() time.Time
	Rand  io.Reader
	// KDF overrides default scrypt parameters (tests/library); nil = default.
	KDF *KDFParams
	// DB optionally includes a consistent, ephemeral-stripped snapshot of the
	// Vantage SQLite control-plane database (producing a v2 archive).
	DB *sql.DB
	// WebDAV optionally uploads the new archive after the local backup has
	// been created and recorded. An upload failure is recorded in the manifest
	// and RunResult.Upload but never removes or invalidates the local backup.
	WebDAV *WebDAVConfig
	// WebDAVCode is a static misconfiguration code recorded as a failed upload
	// without a network attempt (guardd sets it when its WebDAV environment is
	// configured but invalid). Ignored when WebDAV is nil and code is empty.
	WebDAVCode string
}

// UploadResult summarizes the optional WebDAV upload of one archive. Target is
// the redacted scheme://host destination; Code is a static failure token and
// never contains credentials, paths or raw network errors.
type UploadResult struct {
	Status string    `json:"status"`
	Code   string    `json:"code,omitempty"`
	At     time.Time `json:"at"`
	Target string    `json:"target,omitempty"`
}

// RunResult summarizes one managed backup run. It contains no plaintext,
// passphrase or ciphertext.
type RunResult struct {
	Backup         CreateResult  `json:"backup"`
	File           string        `json:"file"`
	Name           string        `json:"name"`
	Container      string        `json:"container"`
	ManifestPath   string        `json:"manifestPath"`
	Kept           int           `json:"kept"`
	Pruned         []string      `json:"pruned"`
	Skipped        []string      `json:"skipped"`
	PruneRequested bool          `json:"pruneRequested"`
	Upload         *UploadResult `json:"upload,omitempty"`
}

// PruneOptions configures standalone Prune.
type PruneOptions struct {
	OutputDir string
	Keep      int
	Now       func() time.Time
}

// PruneResult summarizes standalone pruning.
type PruneResult struct {
	ManifestPath string   `json:"manifestPath"`
	Removed      []string `json:"removed"`
	Skipped      []string `json:"skipped"`
	Kept         int      `json:"kept"`
}

func validateKeep(keep int) error {
	if keep < 1 || keep > MaxRetention {
		return fmt.Errorf("retention --keep must be between 1 and %d", MaxRetention)
	}
	return nil
}

// Run creates a managed encrypted backup in OutputDir using the existing
// Create path (same AES-256-GCM/scrypt format, mode 0600, atomic write),
// records it in .vantage-backup-manifest.json and, when Prune is set, removes
// the oldest tracked backups beyond the newest Keep only after the new backup
// succeeded. A failed creation never prunes or changes the manifest.
//
// Only manifest-tracked, strictly named, regular files whose content starts
// with the backup magic are eligible for deletion. Foreign files, symlinks,
// non-regular entries and untracked files are never deleted.
func Run(ctx context.Context, opts RunOptions) (RunResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Store == nil {
		return RunResult{}, errors.New("backup run requires a snapshot source")
	}
	if err := ValidatePassphrase(opts.Passphrase); err != nil {
		return RunResult{}, err
	}
	if err := validateKeep(opts.Keep); err != nil {
		return RunResult{}, err
	}
	prefix := opts.Prefix
	if prefix == "" {
		prefix = DefaultBackupPrefix
	}
	if !ValidBackupPrefix(prefix) {
		return RunResult{}, errors.New("invalid backup prefix: use 1..48 letters, digits, '.', '_' or '-' and start with a letter or digit")
	}
	dir, err := ensureBackupDir(opts.OutputDir)
	if err != nil {
		return RunResult{}, err
	}
	lock, err := acquireRunLock(dir)
	if err != nil {
		return RunResult{}, err
	}
	result, runErr := runLocked(ctx, opts, dir, prefix)
	if relErr := lock.release(); relErr != nil && runErr == nil {
		runErr = fmt.Errorf("backup completed but releasing the directory lock failed: %w", relErr)
	}
	return result, runErr
}

func runLocked(ctx context.Context, opts RunOptions, dir, prefix string) (RunResult, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	manifest, _, err := ReadManifest(dir)
	if err != nil {
		return RunResult{}, fmt.Errorf("%w; nothing was created or pruned", err)
	}
	manifest.Entries = dropMissingEntries(dir, manifest.Entries)
	name, err := newBackupName(dir, prefix, now())
	if err != nil {
		return RunResult{}, fmt.Errorf("%w; nothing was created or pruned", err)
	}
	output := filepath.Join(dir, name)
	createResult, err := CreateArchive(ctx, CreateOptions{
		Store:      opts.Store,
		Snapshot:   opts.Snapshot,
		Output:     output,
		Passphrase: opts.Passphrase,
		Now:        opts.Now,
		Rand:       opts.Rand,
		KDF:        opts.KDF,
		DB:         opts.DB,
	})
	if err != nil {
		return RunResult{}, fmt.Errorf("create backup: %w; no existing backup was pruned and the manifest was not changed", err)
	}
	manifest.Entries = append(manifest.Entries, ManifestEntry{
		Name:             name,
		Size:             int64(createResult.FileBytes),
		CreatedAt:        createResult.CreatedAt.UTC(),
		Snapshot:         createResult.Snapshot,
		Fingerprint:      createResult.Fingerprint,
		Hostname:         createResult.Hostname,
		FormatVersion:    createResult.Version,
		Container:        createResult.Container,
		DatabaseIncluded: createResult.DatabaseIncluded,
		SchemaVersion:    createResult.SchemaVersion,
	})
	pruned := []string{}
	skipped := []string{}
	var pruneErr error
	if opts.Prune {
		manifest.Entries, pruned, skipped, pruneErr = pruneEntries(dir, manifest.Entries, opts.Keep, name)
	}
	sortManifestEntries(manifest.Entries)
	manifest.UpdatedAt = now().UTC()
	result := RunResult{
		Backup:         createResult,
		File:           output,
		Name:           name,
		Container:      createResult.Container,
		ManifestPath:   filepath.Join(dir, ManifestFileName),
		Kept:           len(manifest.Entries),
		Pruned:         pruned,
		Skipped:        skipped,
		PruneRequested: opts.Prune,
	}
	if err := writeManifest(dir, manifest, now()); err != nil {
		if pruneErr != nil {
			return result, fmt.Errorf("backup created at %s, manifest update failed: %v; prune errors: %v", output, err, pruneErr)
		}
		return result, fmt.Errorf("backup created at %s but updating the manifest failed: %w", output, err)
	}
	// The local backup is complete and recorded from here on. The optional
	// WebDAV upload never removes or invalidates it; its outcome is recorded
	// in the manifest entry and RunResult.Upload.
	if opts.WebDAV != nil || opts.WebDAVCode != "" {
		upload := &UploadResult{Status: "failed", At: now().UTC()}
		switch {
		case opts.WebDAVCode != "":
			upload.Code = opts.WebDAVCode
			if !uploadCodeRe.MatchString(upload.Code) {
				upload.Code = UploadCodeConfig
			}
		case opts.WebDAV != nil:
			upload.Target = opts.WebDAV.Target()
			if err := opts.WebDAV.uploadArchive(ctx, output, name); err != nil {
				upload.Code = uploadCodeForError(err)
			} else {
				upload.Status = "ok"
				upload.Code = ""
			}
		}
		result.Upload = upload
		for i := range manifest.Entries {
			if manifest.Entries[i].Name != name {
				continue
			}
			manifest.Entries[i].UploadStatus = upload.Status
			manifest.Entries[i].UploadCode = upload.Code
			at := upload.At
			manifest.Entries[i].UploadedAt = &at
		}
		manifest.UpdatedAt = now().UTC()
		if err := writeManifest(dir, manifest, now()); err != nil {
			if pruneErr != nil {
				return result, fmt.Errorf("backup created at %s, recording the WebDAV upload result failed: %v; prune errors: %v", output, err, pruneErr)
			}
			return result, fmt.Errorf("backup created at %s but recording the WebDAV upload result failed: %w", output, err)
		}
	}
	if pruneErr != nil {
		return result, fmt.Errorf("backup created and recorded, but retention was incomplete: %w", pruneErr)
	}
	return result, nil
}

// Prune removes manifest-tracked backups beyond the newest Keep in OutputDir.
// It requires an existing manifest and never creates backups or manifests.
// Deletion is restricted to entries whose on-disk object is a regular,
// non-symlink file with a strict managed name and the backup file magic;
// anything else is reported in Skipped and preserved. All other files in the
// directory are ignored.
func Prune(opts PruneOptions) (PruneResult, error) {
	if err := validateKeep(opts.Keep); err != nil {
		return PruneResult{}, err
	}
	dir, err := existingBackupDir(opts.OutputDir)
	if err != nil {
		return PruneResult{}, err
	}
	lock, err := acquireRunLock(dir)
	if err != nil {
		return PruneResult{}, err
	}
	result, pruneErr := pruneLocked(opts, dir)
	if relErr := lock.release(); relErr != nil && pruneErr == nil {
		pruneErr = fmt.Errorf("prune completed but releasing the directory lock failed: %w", relErr)
	}
	return result, pruneErr
}

func pruneLocked(opts PruneOptions, dir string) (PruneResult, error) {
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	manifest, exists, err := ReadManifest(dir)
	if err != nil {
		return PruneResult{}, err
	}
	if !exists {
		return PruneResult{}, errors.New("no managed-backup manifest was found in the output directory; refusing to prune untracked files")
	}
	entries, removed, skipped, pruneErr := pruneEntries(dir, manifest.Entries, opts.Keep, "")
	sortManifestEntries(entries)
	manifest.Entries = entries
	manifest.UpdatedAt = now().UTC()
	result := PruneResult{
		ManifestPath: filepath.Join(dir, ManifestFileName),
		Removed:      removed,
		Skipped:      skipped,
		Kept:         len(entries),
	}
	if err := writeManifest(dir, manifest, now()); err != nil {
		if pruneErr != nil {
			return result, fmt.Errorf("manifest update failed: %v; prune errors: %v", err, pruneErr)
		}
		return result, err
	}
	if pruneErr != nil {
		return result, pruneErr
	}
	return result, nil
}

// pruneEntries keeps the newest keep entries by manifest CreatedAt (with the
// optional protect name always kept) and returns the surviving entries plus
// removed and skipped (not deletable) names. Files are deleted only when the
// entry is manifest-tracked, the name is strictly managed, the path is a
// regular non-symlink file and the content begins with the backup magic.
func pruneEntries(dir string, entries []ManifestEntry, keep int, protect string) (kept []ManifestEntry, removed []string, skipped []string, err error) {
	removed = []string{}
	skipped = []string{}
	present := make([]ManifestEntry, 0, len(entries))
	for _, entry := range entries {
		path := filepath.Join(dir, entry.Name)
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			skipped = appendUnique(skipped, entry.Name)
			present = append(present, entry)
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			skipped = appendUnique(skipped, entry.Name)
			present = append(present, entry)
			continue
		}
		present = append(present, entry)
	}
	sort.SliceStable(present, func(i, j int) bool {
		if present[i].CreatedAt.Equal(present[j].CreatedAt) {
			return present[i].Name > present[j].Name
		}
		return present[i].CreatedAt.After(present[j].CreatedAt)
	})
	var errs []error
	for index, entry := range present {
		if index < keep || (protect != "" && entry.Name == protect) {
			kept = append(kept, entry)
			continue
		}
		if !IsManagedBackupName(entry.Name) {
			skipped = appendUnique(skipped, entry.Name)
			kept = append(kept, entry)
			continue
		}
		path := filepath.Join(dir, entry.Name)
		magicOK, magicErr := hasBackupMagicFor(path, entry.Name)
		if magicErr != nil || !magicOK {
			skipped = appendUnique(skipped, entry.Name)
			kept = append(kept, entry)
			continue
		}
		if rmErr := os.Remove(path); rmErr != nil {
			errs = append(errs, fmt.Errorf("remove %s: %v", entry.Name, rmErr))
			skipped = appendUnique(skipped, entry.Name)
			kept = append(kept, entry)
			continue
		}
		removed = append(removed, entry.Name)
	}
	return kept, removed, skipped, errors.Join(errs...)
}

func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}
