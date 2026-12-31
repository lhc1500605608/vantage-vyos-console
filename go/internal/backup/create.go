package backup

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vantage/internal/guard"
)

// SnapshotSource reads a retained native snapshot by name. *guard.Store
// implements it through ReadSnapshot: "" or "lkg.boot" selects the latest LKG
// and any other value must be a retained lkg-*.boot snapshot name.
type SnapshotSource interface {
	ReadSnapshot(name string) (guard.SnapshotInfo, []byte, error)
}

// CreateOptions configures Create and CreateArchive. Passphrase must come from
// a secure source (a root-owned 0600 file, an environment variable or a
// no-echo terminal prompt); it is never written to disk or included in results
// or errors.
type CreateOptions struct {
	Store      SnapshotSource
	Snapshot   string
	Output     string
	Passphrase []byte
	// Hostname defaults to os.Hostname and is recorded in the authenticated
	// header and encrypted payload.
	Hostname string
	Now      func() time.Time
	Rand     io.Reader
	// Force allows replacing an existing output file.
	Force bool
	// KDF overrides the default scrypt parameters. Nil selects
	// DefaultKDFParams(); values are validated against the same bounds used
	// when reading backups.
	KDF *KDFParams
	// DB, when non-nil for CreateArchive, produces a formatVersion 2 archive
	// containing both the encrypted router configuration and an encrypted
	// consistent snapshot of the Vantage SQLite control-plane database.
	DB *sql.DB
}

// CreateResult summarizes a created backup. It never contains the
// configuration plaintext, ciphertext or passphrase. Container is "vngbak"
// for the legacy envelope and "tar.gz" for the consolidated archive.
type CreateResult struct {
	Output           string    `json:"output"`
	Container        string    `json:"container"`
	Version          int       `json:"version"`
	Snapshot         string    `json:"snapshot"`
	Fingerprint      string    `json:"fingerprint"`
	Hostname         string    `json:"hostname"`
	CreatedAt        time.Time `json:"createdAt"`
	ConfigBytes      int       `json:"configBytes"`
	FileBytes        int       `json:"fileBytes"`
	KDF              KDFParams `json:"kdf"`
	DatabaseIncluded bool      `json:"databaseIncluded,omitempty"`
	SchemaVersion    int       `json:"schemaVersion,omitempty"`
}

// validateCreateOutput validates the output path and returns its cleaned form.
func validateCreateOutput(opts CreateOptions) (string, error) {
	if strings.TrimSpace(opts.Output) == "" || strings.ContainsAny(opts.Output, "\x00\r\n") {
		return "", errors.New("backup output path is required and must not contain control characters")
	}
	output := filepath.Clean(opts.Output)
	if info, err := os.Lstat(output); err == nil {
		if info.IsDir() {
			return "", errors.New("backup output path is a directory")
		}
		if !opts.Force {
			return "", fmt.Errorf("output file %s already exists (use --force to overwrite)", output)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("inspect output path: %w", err)
	}
	return output, nil
}

// buildLegacyEnvelope encrypts the selected native snapshot into the legacy
// VNGBKUP1 envelope in memory. The plaintext configuration only ever exists
// in memory: no unencrypted temporary file is created. The source snapshot's
// recorded fingerprint is required and is embedded both in the authenticated
// header (as AAD) and inside the encrypted payload.
func buildLegacyEnvelope(ctx context.Context, opts CreateOptions) (fileData []byte, result CreateResult, err error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, CreateResult{}, err
		}
	}
	if opts.Store == nil {
		return nil, CreateResult{}, errors.New("backup create requires a snapshot source")
	}
	if err := ValidatePassphrase(opts.Passphrase); err != nil {
		return nil, CreateResult{}, err
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	createdAt := now().UTC()
	hostname := sanitizeHostname(opts.Hostname)
	if strings.TrimSpace(opts.Hostname) == "" {
		if host, hostErr := os.Hostname(); hostErr == nil {
			hostname = sanitizeHostname(host)
		}
	}
	params := DefaultKDFParams()
	if opts.KDF != nil {
		params = *opts.KDF
	}
	if err := validateKDF(params); err != nil {
		return nil, CreateResult{}, err
	}

	info, config, err := opts.Store.ReadSnapshot(opts.Snapshot)
	if err != nil {
		return nil, CreateResult{}, fmt.Errorf("read source snapshot: %w", err)
	}
	defer zeroBytes(config)
	if !ValidSnapshotName(info.Name) {
		return nil, CreateResult{}, fmt.Errorf("source snapshot name %q is invalid", info.Name)
	}
	if !ValidFingerprint(info.Fingerprint) {
		return nil, CreateResult{}, errors.New("source snapshot has no valid recorded fingerprint; refusing to create an unverifiable backup")
	}
	if len(config) == 0 {
		return nil, CreateResult{}, errors.New("source snapshot is empty; refusing to create an empty backup")
	}
	if len(config) > MaxConfigBytes {
		return nil, CreateResult{}, fmt.Errorf("source snapshot exceeds the backup limit of %d bytes", MaxConfigBytes)
	}

	salt := make([]byte, SaltLen)
	nonce := make([]byte, NonceLen)
	if err := randomBytes(opts.Rand, salt); err != nil {
		return nil, CreateResult{}, fmt.Errorf("generate backup salt: %w", err)
	}
	if err := randomBytes(opts.Rand, nonce); err != nil {
		return nil, CreateResult{}, fmt.Errorf("generate backup nonce: %w", err)
	}
	header := Header{
		Version:           FormatVersion,
		Cipher:            CipherAES256GCM,
		KDF:               KDFScrypt,
		KDFParams:         params,
		Salt:              base64.RawURLEncoding.EncodeToString(salt),
		Nonce:             base64.RawURLEncoding.EncodeToString(nonce),
		CreatedAt:         createdAt.Format(time.RFC3339Nano),
		Hostname:          hostname,
		Snapshot:          info.Name,
		SourceFingerprint: info.Fingerprint,
	}
	payload, err := buildPayload(header, config)
	if err != nil {
		return nil, CreateResult{}, err
	}
	defer zeroBytes(payload)
	fileData, err = encryptPayload(header, payload, opts.Passphrase, salt, nonce)
	if err != nil {
		return nil, CreateResult{}, err
	}
	return fileData, CreateResult{
		Container:   ContainerLegacy,
		Version:     FormatVersion,
		Snapshot:    info.Name,
		Fingerprint: info.Fingerprint,
		Hostname:    hostname,
		CreatedAt:   createdAt,
		ConfigBytes: len(config),
		FileBytes:   len(fileData),
		KDF:         params,
	}, nil
}

// Create encrypts one native VyOS configuration snapshot from the guardd LKG
// store into a self-contained legacy backup file (magic VNGBKUP1, mode 0600,
// atomic rename).
func Create(ctx context.Context, opts CreateOptions) (CreateResult, error) {
	output, err := validateCreateOutput(opts)
	if err != nil {
		return CreateResult{}, err
	}
	fileData, result, err := buildLegacyEnvelope(ctx, opts)
	if err != nil {
		return CreateResult{}, err
	}
	if err := writeFileAtomic(output, fileData, 0o600); err != nil {
		return CreateResult{}, fmt.Errorf("write encrypted backup: %w", err)
	}
	result.Output = output
	return result, nil
}
