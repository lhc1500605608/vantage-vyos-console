package backup

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// BackupInfo is the unauthenticated metadata read from a backup file header
// without any passphrase. Header fields are bound to the ciphertext by AAD,
// but they are only proven authentic after VerifyFile/VerifyAll succeeds.
// Container is "vngbak" for legacy envelopes and "tar.gz" for consolidated
// archives; Payloads lists the logical payload names (this build only has
// "router-config" and never reports the Vantage database as included).
type BackupInfo struct {
	File             string    `json:"file"`
	Name             string    `json:"name"`
	Size             int64     `json:"size"`
	Container        string    `json:"container"`
	Version          int       `json:"version"`
	Cipher           string    `json:"cipher"`
	KDF              KDFParams `json:"kdf"`
	Snapshot         string    `json:"snapshot"`
	Fingerprint      string    `json:"fingerprint"`
	Hostname         string    `json:"hostname"`
	CreatedAt        time.Time `json:"createdAt"`
	DatabaseIncluded bool      `json:"databaseIncluded"`
	SchemaVersion    int       `json:"schemaVersion,omitempty"`
	Payloads         []string  `json:"payloads"`
}

// InspectFile reads the plaintext header of a backup file (legacy .vngbak or
// consolidated .tar.gz) without decrypting it and without needing a passphrase.
// It never follows symlinks and never exposes ciphertext. For archives it also
// validates the tar/gzip structure, fixed member allowlist, manifest limits,
// payload checksum and header/manifest metadata agreement. The returned
// metadata is not authenticated until a verification succeeds.
func InspectFile(path string) (BackupInfo, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return BackupInfo{}, fmt.Errorf("open backup file: %w", err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return BackupInfo{}, errors.New("backup file is not a regular file")
	}
	data, err := readBackupFile(path)
	if err != nil {
		return BackupInfo{}, err
	}
	if err := checkBackupContainerExtension(path, data); err != nil {
		return BackupInfo{}, err
	}
	container := ContainerLegacy
	if isGzipData(data) {
		contents, err := parseArchiveData(data)
		if err != nil {
			return BackupInfo{}, err
		}
		header, _, _, err := parseEnvelope(contents.Payload)
		if err != nil {
			return BackupInfo{}, err
		}
		if header.Version != FormatVersion {
			return BackupInfo{}, fmt.Errorf("unsupported backup version %d (this build supports version %d)", header.Version, FormatVersion)
		}
		if err := validateHeaderFields(header); err != nil {
			return BackupInfo{}, err
		}
		payloadTypes := make([]string, 0, len(contents.Manifest.Payloads))
		for _, p := range contents.Manifest.Payloads {
			payloadTypes = append(payloadTypes, p.Type)
		}
		return BackupInfo{
			File:             path,
			Name:             filepath.Base(path),
			Size:             info.Size(),
			Container:        ContainerArchive,
			Version:          contents.Manifest.FormatVersion,
			Cipher:           header.Cipher,
			KDF:              header.KDFParams,
			Snapshot:         contents.Manifest.Snapshot,
			Fingerprint:      contents.Manifest.SourceFingerprint,
			Hostname:         contents.Manifest.Hostname,
			CreatedAt:        contents.Manifest.CreatedAt.UTC(),
			DatabaseIncluded: contents.Manifest.DatabaseIncluded,
			SchemaVersion:    contents.Manifest.SchemaVersion,
			Payloads:         payloadTypes,
		}, nil
	}
	header, _, _, err := parseEnvelope(data)
	if err != nil {
		return BackupInfo{}, err
	}
	if header.Version != FormatVersion {
		return BackupInfo{}, fmt.Errorf("unsupported backup version %d (this build supports version %d)", header.Version, FormatVersion)
	}
	if err := validateHeaderFields(header); err != nil {
		return BackupInfo{}, err
	}
	createdAt, _ := time.Parse(time.RFC3339Nano, header.CreatedAt)
	return BackupInfo{
		File:             path,
		Name:             filepath.Base(path),
		Size:             info.Size(),
		Container:        container,
		Version:          header.Version,
		Cipher:           header.Cipher,
		KDF:              header.KDFParams,
		Snapshot:         header.Snapshot,
		Fingerprint:      header.SourceFingerprint,
		Hostname:         header.Hostname,
		CreatedAt:        createdAt,
		DatabaseIncluded: false,
		Payloads:         []string{PayloadTypeRouterConfig},
	}, nil
}

// ListEntry is one managed-name candidate in an output directory. Err is set
// when the file matched the managed name but its header is unreadable/invalid.
type ListEntry struct {
	Name string      `json:"name"`
	Path string      `json:"path"`
	Info *BackupInfo `json:"info,omitempty"`
	Err  string      `json:"error,omitempty"`
}

// ListResult is the result of ListBackups.
type ListResult struct {
	Dir     string      `json:"dir"`
	Entries []ListEntry `json:"entries"`
	// Skipped counts managed-name entries that are symlinks or non-regular
	// files; they are never followed or listed.
	Skipped int `json:"skipped"`
}

// ListBackups lists managed-name backup files in dir by reading each file's
// own header (not by trusting its filename). No passphrase is required and
// nothing is written. Valid headers are ordered newest first; invalid or
// corrupt candidates follow, ordered by name.
func ListBackups(dir string) (ListResult, error) {
	clean, err := existingBackupDir(dir)
	if err != nil {
		return ListResult{}, err
	}
	dirEntries, err := os.ReadDir(clean)
	if err != nil {
		return ListResult{}, fmt.Errorf("read backup output directory: %w", err)
	}
	result := ListResult{Dir: clean, Entries: []ListEntry{}}
	for _, entry := range dirEntries {
		name := entry.Name()
		if !IsManagedBackupName(name) {
			continue
		}
		path := filepath.Join(clean, name)
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			result.Entries = append(result.Entries, ListEntry{Name: name, Path: path, Err: sanitizeLine("inspect failed: "+statErr.Error(), 200)})
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			result.Skipped++
			continue
		}
		backupInfo, inspectErr := InspectFile(path)
		if inspectErr != nil {
			result.Entries = append(result.Entries, ListEntry{Name: name, Path: path, Err: sanitizeLine(inspectErr.Error(), 200)})
			continue
		}
		entryInfo := backupInfo
		result.Entries = append(result.Entries, ListEntry{Name: name, Path: path, Info: &entryInfo})
	}
	sort.SliceStable(result.Entries, func(i, j int) bool {
		a, b := result.Entries[i], result.Entries[j]
		if (a.Info != nil) != (b.Info != nil) {
			return a.Info != nil
		}
		if a.Info != nil && b.Info != nil {
			if !a.Info.CreatedAt.Equal(b.Info.CreatedAt) {
				return a.Info.CreatedAt.After(b.Info.CreatedAt)
			}
		}
		return a.Name < b.Name
	})
	return result, nil
}

// VerifyAllEntry is the verification outcome for one managed-name candidate.
type VerifyAllEntry struct {
	Name     string    `json:"name"`
	Path     string    `json:"path"`
	OK       bool      `json:"ok"`
	Err      string    `json:"error,omitempty"`
	Metadata *Metadata `json:"metadata,omitempty"`
}

// VerifyAllResult aggregates VerifyAll outcomes.
type VerifyAllResult struct {
	Dir     string           `json:"dir"`
	OK      int              `json:"ok"`
	Failed  int              `json:"failed"`
	Skipped int              `json:"skipped"`
	Entries []VerifyAllEntry `json:"entries"`
}

// VerifyAll decrypts and authenticates every managed-name regular backup file
// in dir with the supplied passphrase, entirely in memory (no writes, no
// configuration/state changes). Symlinks and non-regular entries are skipped
// and never followed; files with other names are ignored. A missing directory
// is an error; an empty directory returns zero counts.
func VerifyAll(dir string, passphrase []byte) (VerifyAllResult, error) {
	if err := ValidatePassphrase(passphrase); err != nil {
		return VerifyAllResult{}, err
	}
	clean, err := existingBackupDir(dir)
	if err != nil {
		return VerifyAllResult{}, err
	}
	dirEntries, err := os.ReadDir(clean)
	if err != nil {
		return VerifyAllResult{}, fmt.Errorf("read backup output directory: %w", err)
	}
	result := VerifyAllResult{Dir: clean, Entries: []VerifyAllEntry{}}
	for _, entry := range dirEntries {
		name := entry.Name()
		if !IsManagedBackupName(name) {
			continue
		}
		path := filepath.Join(clean, name)
		info, statErr := os.Lstat(path)
		if errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		if statErr != nil {
			result.Failed++
			result.Entries = append(result.Entries, VerifyAllEntry{Name: name, Path: path, Err: sanitizeLine("inspect failed: "+statErr.Error(), 220)})
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			result.Skipped++
			continue
		}
		verified, verifyErr := VerifyFile(path, passphrase)
		if verifyErr != nil {
			result.Failed++
			result.Entries = append(result.Entries, VerifyAllEntry{Name: name, Path: path, Err: sanitizeLine(verifyErr.Error(), 220)})
			continue
		}
		result.OK++
		metadata := verified.Metadata
		result.Entries = append(result.Entries, VerifyAllEntry{Name: name, Path: path, OK: true, Metadata: &metadata})
	}
	return result, nil
}
