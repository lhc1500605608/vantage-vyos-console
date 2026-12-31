package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"vantage/internal/store"
)

const (
	// ArchiveVersion is the consolidated archive container version written and
	// accepted by this build. A future payload type (for example a Vantage DB
	// snapshot) must bump it so older binaries refuse rather than guess.
	ArchiveVersion = 1
	// ArchiveKind identifies the archive manifest schema.
	ArchiveKind = "vantage-consolidated-backup"
	// ArchiveExtension is the suffix required for archive files.
	ArchiveExtension = ".tar.gz"
	// ArchiveManifestName, ArchiveConfigPayloadName and PayloadTypeRouterConfig
	// are the fixed manifest and encrypted router-config payload names.
	ArchiveManifestName      = "manifest.json"
	ArchiveConfigPayloadName = "router-config.vngbak"
	PayloadTypeRouterConfig  = "router-config"
	// ArchiveEncryption describes how the payload is sealed. Each payload is an
	// AES-256-GCM/scrypt envelope; the tar.gz wrapper is not encrypted itself
	// and only carries non-secret manifest metadata plus ciphertext payloads.
	ArchiveEncryption = "AES-256-GCM/scrypt"
	// ArchiveRestorePolicy states what an archive import restores.
	ArchiveRestorePolicy = "router-config-only"

	// Container names recorded in metadata and the managed manifest.
	ContainerLegacy  = "vngbak"
	ContainerArchive = "tar.gz"

	// MaxArchiveManifestBytes bounds the plaintext manifest inside the archive.
	MaxArchiveManifestBytes = 16 << 10
	// MaxArchiveBytes bounds a compressed archive file and therefore any
	// managed backup file. It leaves room for the manifest, router config,
	// optional encrypted control-plane database snapshot, tar headers and gzip
	// framing.
	MaxArchiveBytes = MaxBackupBytes + maxDBPayloadBytes + MaxArchiveManifestBytes + 64<<10
	// MaxManagedBackupBytes is the largest managed backup file (either
	// container) the service, manifest or download path will accept.
	MaxManagedBackupBytes = MaxArchiveBytes

	maxArchiveMembers        = 4
	maxArchiveExpandedBytes  = MaxBackupBytes + maxDBPayloadBytes + MaxArchiveManifestBytes + 16<<10
	archivePayloadsPerV1Arch = 1
	archivePayloadsPerV2Arch = 2
)

var errArchiveExpandedLimit = errors.New("backup archive expanded size exceeds the safety limit")

// ArchivePayload describes one encrypted payload member of an archive.
type ArchivePayload struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	Encrypted bool   `json:"encrypted"`
}

// ArchiveManifest is the bounded, non-secret plaintext manifest stored as the
// first member of every consolidated archive. It never contains credentials,
// key material, configuration plaintext or a passphrase; its metadata is
// cross-checked against the authenticated payload header when the archive is
// inspected, verified or restored.
type ArchiveManifest struct {
	Kind              string           `json:"kind"`
	FormatVersion     int              `json:"formatVersion"`
	CreatedAt         time.Time        `json:"createdAt"`
	Hostname          string           `json:"hostname"`
	Snapshot          string           `json:"snapshot"`
	SourceFingerprint string           `json:"sourceFingerprint"`
	Encryption        string           `json:"encryption"`
	DatabaseIncluded  bool             `json:"databaseIncluded"`
	SchemaVersion     int              `json:"schemaVersion,omitempty"`
	RestorePolicy     string           `json:"restorePolicy"`
	Payloads          []ArchivePayload `json:"payloads"`
}

type archiveContents struct {
	Manifest  ArchiveManifest
	Payload   []byte
	DBPayload []byte
}

func isGzipData(data []byte) bool {
	return len(data) >= 2 && data[0] == 0x1f && data[1] == 0x8b
}

func validUTF8NoControls(value string) bool {
	return utf8.ValidString(value) && !controlCharRe.MatchString(value)
}

// checkBackupContainerExtension enforces that a consolidated archive carries a
// .tar.gz name and that a non-archive file is never presented as .tar.gz.
// Legacy envelopes keep their historical acceptance of any other extension.
func checkBackupContainerExtension(path string, data []byte) error {
	lower := strings.ToLower(path)
	if isGzipData(data) {
		if !strings.HasSuffix(lower, ArchiveExtension) {
			return errors.New("Vantage backup archive content requires a .tar.gz file name")
		}
		return nil
	}
	if strings.HasSuffix(lower, ArchiveExtension) {
		return errors.New("file name ends with .tar.gz but the content is not a Vantage backup archive")
	}
	return nil
}

func validateArchiveManifest(m *ArchiveManifest) error {
	if m.Kind != ArchiveKind {
		return errors.New("backup archive manifest kind is invalid")
	}
	if m.CreatedAt.IsZero() {
		return errors.New("backup archive manifest createdAt is invalid")
	}
	if len(m.Hostname) == 0 || len(m.Hostname) > 255 || !validUTF8NoControls(m.Hostname) {
		return errors.New("backup archive manifest hostname is invalid")
	}
	if !ValidSnapshotName(m.Snapshot) {
		return errors.New("backup archive manifest snapshot name is invalid")
	}
	if !ValidFingerprint(m.SourceFingerprint) {
		return errors.New("backup archive manifest fingerprint is invalid")
	}
	if m.Encryption != ArchiveEncryption {
		return errors.New("backup archive manifest encryption scheme is unsupported")
	}
	if m.FormatVersion == ArchiveVersion {
		if m.RestorePolicy != ArchiveRestorePolicy {
			return errors.New("backup archive manifest restore policy is unsupported")
		}
		if m.DatabaseIncluded {
			return errors.New("backup archive v1 cannot claim a Vantage database payload")
		}
		if len(m.Payloads) != archivePayloadsPerV1Arch {
			return errors.New("backup archive manifest payload set is unsupported")
		}
	} else if m.FormatVersion == ArchiveVersionV2 {
		if m.RestorePolicy != ArchiveRestorePolicyControlPlane {
			return errors.New("backup archive manifest restore policy is unsupported")
		}
		if !m.DatabaseIncluded {
			return errors.New("backup archive v2 must include the Vantage database payload")
		}
		if m.SchemaVersion <= 0 || m.SchemaVersion > store.CurrentSchemaVersion {
			return fmt.Errorf("backup archive database schema version %d is unsupported (max %d)", m.SchemaVersion, store.CurrentSchemaVersion)
		}
		if len(m.Payloads) != archivePayloadsPerV2Arch {
			return errors.New("backup archive v2 manifest payload set is unsupported")
		}
	}
	seen := map[string]bool{}
	for _, p := range m.Payloads {
		switch p.Type {
		case PayloadTypeRouterConfig:
			if p.Name != ArchiveConfigPayloadName {
				return errors.New("backup archive router-config payload name is invalid")
			}
			if p.Size <= 0 || p.Size > int64(MaxBackupBytes) {
				return errors.New("backup archive payload size is invalid")
			}
		case PayloadTypeControlPlaneDB:
			if m.FormatVersion != ArchiveVersionV2 || p.Name != ArchiveDBPayloadName {
				return errors.New("backup archive contains an unsupported database payload")
			}
			if p.Size <= 0 || p.Size > int64(maxDBPayloadBytes) {
				return errors.New("backup archive database payload size is invalid")
			}
		default:
			return errors.New("backup archive contains an unsupported payload type")
		}
		if !p.Encrypted {
			return errors.New("backup archive payload must be encrypted")
		}
		if !ValidFingerprint(p.SHA256) {
			return errors.New("backup archive payload checksum is invalid")
		}
		if seen[p.Name] {
			return errors.New("backup archive manifest lists a duplicate payload")
		}
		seen[p.Name] = true
	}
	if !seen[ArchiveConfigPayloadName] {
		return errors.New("backup archive manifest is missing router-config payload")
	}
	if m.FormatVersion == ArchiveVersionV2 && !seen[ArchiveDBPayloadName] {
		return errors.New("backup archive v2 manifest is missing vantage-db payload")
	}
	return nil
}

func decodeArchiveManifest(raw []byte) (ArchiveManifest, error) {
	var manifest ArchiveManifest
	if len(raw) == 0 || len(raw) > MaxArchiveManifestBytes {
		return manifest, errors.New("backup archive manifest is empty or exceeds the safety limit")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&manifest); err != nil {
		return ArchiveManifest{}, errors.New("backup archive manifest is not valid JSON")
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ArchiveManifest{}, errors.New("backup archive manifest has trailing data")
	}
	if manifest.FormatVersion != ArchiveVersion && manifest.FormatVersion != ArchiveVersionV2 {
		return ArchiveManifest{}, fmt.Errorf("unsupported backup archive version %d (this build supports versions %d and %d)", manifest.FormatVersion, ArchiveVersion, ArchiveVersionV2)
	}
	if err := validateArchiveManifest(&manifest); err != nil {
		return ArchiveManifest{}, err
	}
	return manifest, nil
}

// boundedArchiveReader caps the decompressed tar stream and reports when more
// data exists beyond the cap (a gzip bomb or an oversized archive).
type boundedArchiveReader struct {
	r         io.Reader
	remaining int64
}

func (b *boundedArchiveReader) Read(p []byte) (int, error) {
	if b.remaining <= 0 {
		var probe [1]byte
		n, err := b.r.Read(probe[:])
		if n > 0 {
			return 0, errArchiveExpandedLimit
		}
		return 0, err
	}
	if int64(len(p)) > b.remaining {
		p = p[:b.remaining]
	}
	n, err := b.r.Read(p)
	b.remaining -= int64(n)
	return n, err
}

// parseArchiveData parses and structurally validates a consolidated archive
// entirely in memory. It never extracts anything to disk, never follows a
// member name as a path and only accepts the fixed allowlisted member names
// as regular files. No passphrase is needed: the payload remains ciphertext
// and only its size/checksum and the inner plaintext header are cross-checked.
func parseArchiveData(data []byte) (*archiveContents, error) {
	if !isGzipData(data) {
		return nil, errors.New("not a Vantage backup archive (bad magic)")
	}
	if len(data) > MaxArchiveBytes {
		return nil, fmt.Errorf("backup archive exceeds the safety limit of %d bytes", MaxArchiveBytes)
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, errors.New("backup archive is not valid gzip data")
	}
	defer gz.Close()
	br := &boundedArchiveReader{r: gz, remaining: int64(maxArchiveExpandedBytes)}
	tr := tar.NewReader(br)
	contents := &archiveContents{}
	haveManifest := false
	seenPayload := map[string]bool{}
	members := 0
	for {
		hdr, nextErr := tr.Next()
		if nextErr == io.EOF {
			break
		}
		if nextErr != nil {
			if errors.Is(nextErr, errArchiveExpandedLimit) {
				return nil, errArchiveExpandedLimit
			}
			return nil, errors.New("backup archive is corrupt or truncated")
		}
		members++
		if members > maxArchiveMembers {
			return nil, errors.New("backup archive contains too many members")
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			return nil, errors.New("backup archive contains a non-regular member")
		}
		if hdr.Linkname != "" || hdr.Devmajor != 0 || hdr.Devminor != 0 {
			return nil, errors.New("backup archive contains an unsupported member header")
		}
		if members == 1 && hdr.Name != ArchiveManifestName {
			return nil, errors.New("backup archive manifest must be the first member")
		}
		switch hdr.Name {
		case ArchiveManifestName:
			if haveManifest {
				return nil, errors.New("backup archive contains a duplicate manifest")
			}
			if hdr.Size <= 0 || hdr.Size > MaxArchiveManifestBytes {
				return nil, errors.New("backup archive manifest is empty or exceeds the safety limit")
			}
			raw := make([]byte, hdr.Size)
			if _, err := io.ReadFull(tr, raw); err != nil {
				return nil, errors.New("backup archive manifest is truncated")
			}
			manifest, err := decodeArchiveManifest(raw)
			if err != nil {
				return nil, err
			}
			contents.Manifest = manifest
			haveManifest = true
		case ArchiveConfigPayloadName, ArchiveDBPayloadName:
			if !haveManifest {
				return nil, errors.New("backup archive payload appears before the manifest")
			}
			var declared *ArchivePayload
			for i := range contents.Manifest.Payloads {
				if contents.Manifest.Payloads[i].Name == hdr.Name {
					declared = &contents.Manifest.Payloads[i]
					break
				}
			}
			if declared == nil {
				return nil, errors.New("backup archive manifest does not declare this payload")
			}
			if seenPayload[declared.Name] {
				return nil, errors.New("backup archive contains a duplicate payload")
			}
			if hdr.Size != declared.Size {
				return nil, errors.New("backup archive payload size does not match the manifest")
			}
			payload := make([]byte, hdr.Size)
			if _, err := io.ReadFull(tr, payload); err != nil {
				return nil, errors.New("backup archive payload is truncated")
			}
			sum := sha256.Sum256(payload)
			if hex.EncodeToString(sum[:]) != declared.SHA256 {
				return nil, errors.New("backup archive payload checksum mismatch")
			}
			if hdr.Name == ArchiveConfigPayloadName {
				contents.Payload = payload
			} else {
				contents.DBPayload = payload
			}
			seenPayload[declared.Name] = true
		default:
			// The allowlist means path traversal, absolute names, symlink or
			// device names and unknown payloads can never be extracted.
			return nil, errors.New("backup archive contains an unexpected member")
		}
	}
	if !haveManifest {
		return nil, errors.New("backup archive has no manifest")
	}
	if len(contents.Payload) == 0 || len(seenPayload) != len(contents.Manifest.Payloads) {
		return nil, errors.New("backup archive is missing a declared payload")
	}
	if members != 1+len(contents.Manifest.Payloads) {
		return nil, errors.New("backup archive member set does not match the manifest")
	}
	// Drain the gzip stream so its CRC and length trailer are verified and any
	// trailing bytes after the tar end marker are rejected.
	rest, drainErr := io.Copy(io.Discard, br)
	if drainErr != nil {
		if errors.Is(drainErr, errArchiveExpandedLimit) {
			return nil, errArchiveExpandedLimit
		}
		return nil, errors.New("backup archive is corrupt or truncated")
	}
	if rest != 0 {
		return nil, errors.New("backup archive contains trailing data after the tar end marker")
	}
	// The inner legacy header is plaintext metadata authenticated by GCM; its
	// fields must agree with the archive manifest.
	header, _, _, headerErr := parseEnvelope(contents.Payload)
	if headerErr != nil {
		return nil, fmt.Errorf("backup archive router-config payload is invalid: %w", headerErr)
	}
	if header.Version != FormatVersion {
		return nil, fmt.Errorf("unsupported backup version %d (this build supports version %d)", header.Version, FormatVersion)
	}
	if err := validateHeaderFields(header); err != nil {
		return nil, err
	}
	if err := crossCheckArchiveHeader(&contents.Manifest, header); err != nil {
		return nil, err
	}
	return contents, nil
}

func crossCheckArchiveHeader(manifest *ArchiveManifest, header Header) error {
	headerCreated, err := time.Parse(time.RFC3339Nano, header.CreatedAt)
	if err != nil {
		return errors.New("backup header createdAt is invalid")
	}
	if manifest.Snapshot != header.Snapshot || manifest.SourceFingerprint != header.SourceFingerprint ||
		manifest.Hostname != header.Hostname || !manifest.CreatedAt.Equal(headerCreated) {
		return errors.New("backup archive manifest does not match the encrypted router-config payload metadata")
	}
	return nil
}

// openArchiveData decrypts the router-config payload of a consolidated archive
// and fully validates both the archive structure and the inner envelope.
func openArchiveData(data, passphrase []byte) (*openedBackup, error) {
	contents, err := parseArchiveData(data)
	if err != nil {
		return nil, err
	}
	opened, err := openLegacyBackupData(contents.Payload, passphrase)
	if err != nil {
		return nil, err
	}
	if err := crossCheckArchiveHeader(&contents.Manifest, opened.Header); err != nil {
		zeroBytes(opened.Config)
		return nil, err
	}
	if contents.Manifest.DatabaseIncluded {
		plainDB, _, dbErr := decryptControlPlaneDB(contents.DBPayload, passphrase, &contents.Manifest)
		if dbErr != nil {
			zeroBytes(opened.Config)
			return nil, dbErr
		}
		zeroBytes(plainDB)
	}
	manifest := contents.Manifest
	opened.Container = ContainerArchive
	opened.Archive = &manifest
	opened.FileBytes = len(data)
	return opened, nil
}

func writeTarMember(tw *tar.Writer, name string, data []byte, modTime time.Time) error {
	hdr := &tar.Header{
		Name:     name,
		Mode:     0o600,
		Uid:      0,
		Gid:      0,
		Size:     int64(len(data)),
		ModTime:  modTime.UTC().Truncate(time.Second),
		Typeflag: tar.TypeReg,
		Format:   tar.FormatUSTAR,
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

// buildArchive wraps the encrypted router-config envelope in a single
// gzip-compressed tar with a bounded plaintext manifest. The only payload is
// ciphertext; the Vantage SQLite database, VANTAGE_DATA_KEY and audit data are
// not included (the manifest records databaseIncluded=false).
func buildArchive(legacyData []byte, result CreateResult, dbEnvelope []byte, schemaVersion int) ([]byte, error) {
	if len(legacyData) == 0 || len(legacyData) > MaxBackupBytes {
		return nil, errors.New("router-config payload is empty or exceeds the safety limit")
	}
	sum := sha256.Sum256(legacyData)
	includeDB := len(dbEnvelope) > 0
	manifest := ArchiveManifest{
		Kind:              ArchiveKind,
		FormatVersion:     ArchiveVersion,
		CreatedAt:         result.CreatedAt.UTC(),
		Hostname:          result.Hostname,
		Snapshot:          result.Snapshot,
		SourceFingerprint: result.Fingerprint,
		Encryption:        ArchiveEncryption,
		DatabaseIncluded:  false,
		RestorePolicy:     ArchiveRestorePolicy,
		Payloads: []ArchivePayload{{
			Name:      ArchiveConfigPayloadName,
			Type:      PayloadTypeRouterConfig,
			Size:      int64(len(legacyData)),
			SHA256:    hex.EncodeToString(sum[:]),
			Encrypted: true,
		}},
	}
	if includeDB {
		dbSum := sha256.Sum256(dbEnvelope)
		manifest.FormatVersion = ArchiveVersionV2
		manifest.DatabaseIncluded = true
		manifest.SchemaVersion = schemaVersion
		manifest.RestorePolicy = ArchiveRestorePolicyControlPlane
		manifest.Payloads = append(manifest.Payloads, ArchivePayload{
			Name:      ArchiveDBPayloadName,
			Type:      PayloadTypeControlPlaneDB,
			Size:      int64(len(dbEnvelope)),
			SHA256:    hex.EncodeToString(dbSum[:]),
			Encrypted: true,
		})
	}
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode backup archive manifest: %w", err)
	}
	if len(manifestJSON) == 0 || len(manifestJSON) > MaxArchiveManifestBytes {
		return nil, errors.New("backup archive manifest exceeds the safety limit")
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := writeTarMember(tw, ArchiveManifestName, manifestJSON, result.CreatedAt); err != nil {
		return nil, fmt.Errorf("write backup archive manifest: %w", err)
	}
	if err := writeTarMember(tw, ArchiveConfigPayloadName, legacyData, result.CreatedAt); err != nil {
		return nil, fmt.Errorf("write backup archive payload: %w", err)
	}
	if includeDB {
		if err := writeTarMember(tw, ArchiveDBPayloadName, dbEnvelope, result.CreatedAt); err != nil {
			return nil, fmt.Errorf("write backup archive db payload: %w", err)
		}
	}
	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("finish backup archive tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("finish backup archive gzip: %w", err)
	}
	if buf.Len() > MaxArchiveBytes {
		return nil, errors.New("backup archive exceeds the safety limit")
	}
	return buf.Bytes(), nil
}

// CreateArchive encrypts one native VyOS configuration snapshot (and, when
// opts.DB is set, a verified consistent SQLite snapshot of the Vantage
// control-plane database) into the consolidated .tar.gz archive format.
func CreateArchive(ctx context.Context, opts CreateOptions) (CreateResult, error) {
	output, err := validateCreateOutput(opts)
	if err != nil {
		return CreateResult{}, err
	}
	if !strings.HasSuffix(strings.ToLower(output), ArchiveExtension) {
		return CreateResult{}, fmt.Errorf("backup archive output path must end with %s", ArchiveExtension)
	}
	legacyData, result, err := buildLegacyEnvelope(ctx, opts)
	if err != nil {
		return CreateResult{}, err
	}
	var dbEnvelope []byte
	var schemaVersion int
	if opts.DB != nil {
		dbBytes, ver, snapErr := snapshotControlPlaneDB(ctx, opts.DB)
		if snapErr != nil {
			return CreateResult{}, snapErr
		}
		defer zeroBytes(dbBytes)
		dbEnvelope, err = encryptControlPlaneDB(opts, result, dbBytes, ver)
		if err != nil {
			return CreateResult{}, err
		}
		schemaVersion = ver
	}
	archiveData, err := buildArchive(legacyData, result, dbEnvelope, schemaVersion)
	if err != nil {
		return CreateResult{}, err
	}
	if err := writeFileAtomic(output, archiveData, 0o600); err != nil {
		return CreateResult{}, fmt.Errorf("write encrypted backup archive: %w", err)
	}
	result.Output = output
	result.Container = ContainerArchive
	result.FileBytes = len(archiveData)
	if len(dbEnvelope) > 0 {
		result.Version = ArchiveVersionV2
		result.DatabaseIncluded = true
		result.SchemaVersion = schemaVersion
	} else {
		result.Version = ArchiveVersion
	}
	return result, nil
}
