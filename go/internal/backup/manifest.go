package backup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ManifestFileName is the self-describing manifest stored in an output
	// directory managed by `vantage-ctl backup run`. It is written atomically
	// with mode 0600 and contains only non-secret metadata.
	ManifestFileName = ".vantage-backup-manifest.json"
	// ManifestVersion is the only manifest schema version written/accepted.
	ManifestVersion = 1
	// BackupExtension is the legacy encrypted-envelope suffix. New managed
	// backups use ArchiveExtension (.tar.gz); legacy files stay readable.
	BackupExtension = ".vngbak"
	// DefaultBackupPrefix is used when `backup run` is not given --prefix.
	DefaultBackupPrefix = "vantage-backup"
	// MaxRetention bounds --keep.
	MaxRetention = 1000
	// MaxManifestBytes bounds the manifest file read from disk.
	MaxManifestBytes = 1 << 20

	maxManifestEntries = 10000
	runLockFileName    = ".vantage-backup.lock"
)

var (
	prefixRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)
	managedNameRe = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]{0,47})-([0-9]{8}T[0-9]{6}Z)-([0-9a-f]{12})(?:\.vngbak|\.tar\.gz)$`)
	uploadCodeRe  = regexp.MustCompile(`^[A-Z0-9_]{1,40}$`)
)

// ManifestEntry records one successful managed backup (local). It never
// contains the passphrase, key material, ciphertext or configuration plaintext.
// Container is "tar.gz" for consolidated archives (new default) or "vngbak"
// for legacy envelopes; old manifests omit it and are interpreted by suffix.
// UploadStatus/UploadCode/UploadedAt record the optional WebDAV upload attempt.
type ManifestEntry struct {
	Name             string     `json:"name"`
	Size             int64      `json:"size"`
	CreatedAt        time.Time  `json:"createdAt"`
	Snapshot         string     `json:"snapshot"`
	Fingerprint      string     `json:"fingerprint"`
	Hostname         string     `json:"hostname"`
	FormatVersion    int        `json:"formatVersion"`
	Container        string     `json:"container,omitempty"`
	DatabaseIncluded bool       `json:"databaseIncluded,omitempty"`
	SchemaVersion    int        `json:"schemaVersion,omitempty"`
	UploadStatus     string     `json:"uploadStatus,omitempty"`
	UploadCode       string     `json:"uploadCode,omitempty"`
	UploadedAt       *time.Time `json:"uploadedAt,omitempty"`
}

// Manifest is the schema of .vantage-backup-manifest.json.
type Manifest struct {
	Version   int             `json:"version"`
	UpdatedAt time.Time       `json:"updatedAt"`
	Entries   []ManifestEntry `json:"entries"`
}

// ValidBackupPrefix reports whether prefix is safe for a managed backup name.
func ValidBackupPrefix(prefix string) bool { return prefixRe.MatchString(prefix) }

// IsManagedBackupName reports whether name has the strict managed shape
// <prefix>-YYYYMMDDTHHMMSSZ-<12 hex>.tar.gz (current default) or .vngbak
// (legacy). It is only a candidate selector: metadata is always read from file
// content, and the container magic is checked before download or prune.
func IsManagedBackupName(name string) bool { return managedNameRe.MatchString(name) }

func containerFromManagedName(name string) string {
	if strings.HasSuffix(name, ArchiveExtension) {
		return ContainerArchive
	}
	return ContainerLegacy
}

// ContainerOfManagedName returns "tar.gz" or "vngbak" for a managed name.
func ContainerOfManagedName(name string) (string, bool) {
	if !IsManagedBackupName(name) {
		return "", false
	}
	return containerFromManagedName(name), true
}

// IsArchiveManagedName reports whether name is a managed .tar.gz archive.
func IsArchiveManagedName(name string) bool {
	return IsManagedBackupName(name) && strings.HasSuffix(name, ArchiveExtension)
}

// managedNamePrefix returns the prefix part of a managed backup name.
func managedNamePrefix(name string) string {
	matches := managedNameRe.FindStringSubmatch(name)
	if len(matches) == 4 {
		return matches[1]
	}
	return ""
}

// validateBackupDirPath validates a user-supplied output directory path:
// non-empty, single logical string without control characters, no ".."
// segments, and not ".". It returns the cleaned path.
func validateBackupDirPath(dir string) (string, error) {
	if strings.TrimSpace(dir) == "" || strings.ContainsAny(dir, "\x00\r\n") {
		return "", errors.New("backup output directory path is required and must not contain control characters")
	}
	for _, segment := range strings.FieldsFunc(dir, func(r rune) bool { return r == '/' || r == '\\' }) {
		if segment == ".." {
			return "", errors.New("backup output directory path must not contain '..' segments")
		}
	}
	clean := filepath.Clean(dir)
	if clean == "." || clean == "" {
		return "", errors.New("backup output directory path is invalid")
	}
	return clean, nil
}

// ensureBackupDir validates dir, creates it with mode 0700 when missing and
// rejects symlinks or non-directories. Existing directories are left as-is.
func ensureBackupDir(dir string) (string, error) {
	clean, err := validateBackupDirPath(dir)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(clean)
	if errors.Is(err, os.ErrNotExist) {
		if mkErr := os.MkdirAll(clean, 0o700); mkErr != nil {
			return "", fmt.Errorf("create backup output directory: %w", mkErr)
		}
		return clean, nil
	}
	if err != nil {
		return "", fmt.Errorf("inspect backup output directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("backup output directory must not be a symlink")
	}
	if !info.IsDir() {
		return "", errors.New("backup output path is not a directory")
	}
	return clean, nil
}

// existingBackupDir validates dir and requires it to be an existing real
// directory (not a symlink).
func existingBackupDir(dir string) (string, error) {
	clean, err := validateBackupDirPath(dir)
	if err != nil {
		return "", err
	}
	info, err := os.Lstat(clean)
	if err != nil {
		return "", fmt.Errorf("open backup output directory: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("backup output directory must not be a symlink")
	}
	if !info.IsDir() {
		return "", errors.New("backup output path is not a directory")
	}
	return clean, nil
}

func validateManifestEntry(entry ManifestEntry) error {
	if !IsManagedBackupName(entry.Name) || filepath.Base(entry.Name) != entry.Name || strings.ContainsAny(entry.Name, `/\`) {
		return fmt.Errorf("invalid backup file name %q", entry.Name)
	}
	if entry.Size < 0 || entry.Size > int64(MaxManagedBackupBytes) {
		return fmt.Errorf("invalid size for %q", entry.Name)
	}
	if entry.CreatedAt.IsZero() {
		return fmt.Errorf("missing createdAt for %q", entry.Name)
	}
	if !ValidSnapshotName(entry.Snapshot) {
		return fmt.Errorf("invalid snapshot for %q", entry.Name)
	}
	if !ValidFingerprint(entry.Fingerprint) {
		return fmt.Errorf("invalid fingerprint for %q", entry.Name)
	}
	if entry.Hostname == "" || len(entry.Hostname) > 255 || !utf8.ValidString(entry.Hostname) || controlCharRe.MatchString(entry.Hostname) {
		return fmt.Errorf("invalid hostname for %q", entry.Name)
	}
	if entry.FormatVersion != FormatVersion {
		return fmt.Errorf("unsupported format version %d for %q", entry.FormatVersion, entry.Name)
	}
	expectedContainer := containerFromManagedName(entry.Name)
	if entry.Container != "" && entry.Container != expectedContainer {
		return fmt.Errorf("container %q does not match the file name %q", entry.Container, entry.Name)
	}
	switch entry.UploadStatus {
	case "":
		if entry.UploadCode != "" || entry.UploadedAt != nil {
			return fmt.Errorf("upload metadata without upload status for %q", entry.Name)
		}
	case "ok":
		if entry.UploadCode != "" {
			return fmt.Errorf("successful upload for %q must not carry an error code", entry.Name)
		}
		if entry.UploadedAt == nil || entry.UploadedAt.IsZero() {
			return fmt.Errorf("missing uploadedAt for %q", entry.Name)
		}
	case "failed":
		if !uploadCodeRe.MatchString(entry.UploadCode) {
			return fmt.Errorf("invalid upload error code for %q", entry.Name)
		}
		if entry.UploadedAt == nil || entry.UploadedAt.IsZero() {
			return fmt.Errorf("missing uploadedAt for %q", entry.Name)
		}
	default:
		return fmt.Errorf("invalid upload status %q for %q", entry.UploadStatus, entry.Name)
	}
	return nil
}

func validateManifest(manifest Manifest) error {
	if manifest.Version != ManifestVersion {
		return fmt.Errorf("unsupported backup manifest version %d", manifest.Version)
	}
	if len(manifest.Entries) > maxManifestEntries {
		return fmt.Errorf("backup manifest lists too many entries (%d)", len(manifest.Entries))
	}
	seen := make(map[string]bool, len(manifest.Entries))
	for i, entry := range manifest.Entries {
		if err := validateManifestEntry(entry); err != nil {
			return fmt.Errorf("manifest entry %d: %w", i, err)
		}
		if seen[entry.Name] {
			return fmt.Errorf("backup manifest has duplicate entry %q", entry.Name)
		}
		seen[entry.Name] = true
	}
	return nil
}

// ReadManifest reads and strictly validates the managed-backup manifest in
// dir. It is a pure read-only function suitable for upper layers that need to
// display managed backup metadata (no API endpoints use it yet). A missing
// manifest returns an empty manifest with exists=false and no error.
func ReadManifest(dir string) (Manifest, bool, error) {
	clean, err := validateBackupDirPath(dir)
	if err != nil {
		return Manifest{}, false, err
	}
	path := filepath.Join(clean, ManifestFileName)
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{Version: ManifestVersion, Entries: []ManifestEntry{}}, false, nil
	}
	if err != nil {
		return Manifest{}, false, fmt.Errorf("inspect backup manifest: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return Manifest{}, false, errors.New("backup manifest is not a regular file")
	}
	if info.Size() <= 0 || info.Size() > MaxManifestBytes {
		return Manifest{}, false, errors.New("backup manifest is empty or exceeds the safety limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return Manifest{}, false, fmt.Errorf("open backup manifest: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxManifestBytes+1))
	if err != nil {
		return Manifest{}, false, fmt.Errorf("read backup manifest: %w", err)
	}
	if len(raw) > MaxManifestBytes {
		return Manifest{}, false, errors.New("backup manifest exceeds the safety limit")
	}
	var manifest Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return Manifest{}, false, errors.New("backup manifest is corrupt: invalid JSON")
	}
	if manifest.Entries == nil {
		manifest.Entries = []ManifestEntry{}
	}
	if err := validateManifest(manifest); err != nil {
		return Manifest{}, false, fmt.Errorf("backup manifest is corrupt: %w", err)
	}
	if manifest.UpdatedAt.IsZero() {
		return Manifest{}, false, errors.New("backup manifest is corrupt: updatedAt is missing")
	}
	return manifest, true, nil
}

// writeManifest validates and atomically writes the manifest with mode 0600.
func writeManifest(dir string, manifest Manifest, now time.Time) error {
	manifest.Version = ManifestVersion
	if manifest.UpdatedAt.IsZero() {
		manifest.UpdatedAt = now.UTC()
	}
	if manifest.Entries == nil {
		manifest.Entries = []ManifestEntry{}
	}
	if err := validateManifest(manifest); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("encode backup manifest: %w", err)
	}
	raw = append(raw, '\n')
	if len(raw) > MaxManifestBytes {
		return errors.New("backup manifest exceeds the safety limit")
	}
	if err := writeFileAtomic(filepath.Join(dir, ManifestFileName), raw, 0o600); err != nil {
		return fmt.Errorf("write backup manifest: %w", err)
	}
	return nil
}

func sortManifestEntries(entries []ManifestEntry) {
	sort.SliceStable(entries, func(i, j int) bool {
		if entries[i].CreatedAt.Equal(entries[j].CreatedAt) {
			return entries[i].Name < entries[j].Name
		}
		return entries[i].CreatedAt.Before(entries[j].CreatedAt)
	})
}

// dropMissingEntries removes manifest entries whose files no longer exist.
// Entries whose path exists but is a symlink/non-regular are kept (and later
// skipped by prune) so they are never silently forgotten or deleted.
func dropMissingEntries(dir string, entries []ManifestEntry) []ManifestEntry {
	out := make([]ManifestEntry, 0, len(entries))
	for _, entry := range entries {
		if _, err := os.Lstat(filepath.Join(dir, entry.Name)); errors.Is(err, os.ErrNotExist) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// hasBackupMagicFor reports whether path starts with the magic expected for
// the container implied by name: VNGBKUP1 for legacy .vngbak or the gzip magic
// 1f 8b for .tar.gz archives. Callers pass paths already verified as regular
// non-symlink files.
func hasBackupMagicFor(path, name string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	buf := make([]byte, len(FileMagic))
	n, err := io.ReadFull(f, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return false, err
	}
	if containerFromManagedName(name) == ContainerArchive {
		return n >= 2 && buf[0] == 0x1f && buf[1] == 0x8b, nil
	}
	return n == len(FileMagic) && string(buf) == FileMagic, nil
}

// newBackupName allocates a unique managed <prefix>-<UTC>-<hex>.tar.gz name in
// dir. It never reuses an existing path.
func newBackupName(dir, prefix string, now time.Time) (string, error) {
	for attempt := 0; attempt < 5; attempt++ {
		suffix, err := randomHex(6)
		if err != nil {
			return "", fmt.Errorf("generate backup name: %w", err)
		}
		name := fmt.Sprintf("%s-%s-%s%s", prefix, now.UTC().Format("20060102T150405Z"), suffix, ArchiveExtension)
		if !IsManagedBackupName(name) {
			return "", errors.New("generated backup name is invalid")
		}
		if _, err := os.Lstat(filepath.Join(dir, name)); errors.Is(err, os.ErrNotExist) {
			return name, nil
		} else if err != nil {
			return "", fmt.Errorf("inspect backup name: %w", err)
		}
	}
	return "", errors.New("could not allocate a unique backup file name")
}
