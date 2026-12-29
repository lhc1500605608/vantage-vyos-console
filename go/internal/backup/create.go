package backup

import (
	"context"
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

// CreateOptions configures Create. Passphrase must come from a secure source
// (a root-owned 0600 file, an environment variable or a no-echo terminal
// prompt); it is never written to disk or included in results or errors.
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
}

// CreateResult summarizes a created backup. It never contains the
// configuration plaintext, ciphertext or passphrase.
type CreateResult struct {
	Output      string    `json:"output"`
	Version     int       `json:"version"`
	Snapshot    string    `json:"snapshot"`
	Fingerprint string    `json:"fingerprint"`
	Hostname    string    `json:"hostname"`
	CreatedAt   time.Time `json:"createdAt"`
	ConfigBytes int       `json:"configBytes"`
	FileBytes   int       `json:"fileBytes"`
	KDF         KDFParams `json:"kdf"`
}

// Create encrypts one native VyOS configuration snapshot from the guardd LKG
// store into a self-contained backup file (mode 0600, atomic rename).
//
// The plaintext configuration only ever exists in memory: no unencrypted
// temporary file is created. The source snapshot's recorded fingerprint is
// required and is embedded both in the authenticated header (as AAD) and
// inside the encrypted payload.
func Create(ctx context.Context, opts CreateOptions) (CreateResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return CreateResult{}, err
		}
	}
	if opts.Store == nil {
		return CreateResult{}, errors.New("backup create requires a snapshot source")
	}
	if err := ValidatePassphrase(opts.Passphrase); err != nil {
		return CreateResult{}, err
	}
	if strings.TrimSpace(opts.Output) == "" || strings.ContainsAny(opts.Output, "\x00\r\n") {
		return CreateResult{}, errors.New("backup output path is required and must not contain control characters")
	}
	output := filepath.Clean(opts.Output)
	if info, err := os.Lstat(output); err == nil {
		if info.IsDir() {
			return CreateResult{}, errors.New("backup output path is a directory")
		}
		if !opts.Force {
			return CreateResult{}, fmt.Errorf("output file %s already exists (use --force to overwrite)", output)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return CreateResult{}, fmt.Errorf("inspect output path: %w", err)
	}

	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	createdAt := now().UTC()
	hostname := sanitizeHostname(opts.Hostname)
	if strings.TrimSpace(opts.Hostname) == "" {
		if host, err := os.Hostname(); err == nil {
			hostname = sanitizeHostname(host)
		}
	}
	params := DefaultKDFParams()
	if opts.KDF != nil {
		params = *opts.KDF
	}
	if err := validateKDF(params); err != nil {
		return CreateResult{}, err
	}

	info, config, err := opts.Store.ReadSnapshot(opts.Snapshot)
	if err != nil {
		return CreateResult{}, fmt.Errorf("read source snapshot: %w", err)
	}
	defer zeroBytes(config)
	if !ValidSnapshotName(info.Name) {
		return CreateResult{}, fmt.Errorf("source snapshot name %q is invalid", info.Name)
	}
	if !ValidFingerprint(info.Fingerprint) {
		return CreateResult{}, errors.New("source snapshot has no valid recorded fingerprint; refusing to create an unverifiable backup")
	}
	if len(config) == 0 {
		return CreateResult{}, errors.New("source snapshot is empty; refusing to create an empty backup")
	}
	if len(config) > MaxConfigBytes {
		return CreateResult{}, fmt.Errorf("source snapshot exceeds the backup limit of %d bytes", MaxConfigBytes)
	}

	salt := make([]byte, SaltLen)
	nonce := make([]byte, NonceLen)
	if err := randomBytes(opts.Rand, salt); err != nil {
		return CreateResult{}, fmt.Errorf("generate backup salt: %w", err)
	}
	if err := randomBytes(opts.Rand, nonce); err != nil {
		return CreateResult{}, fmt.Errorf("generate backup nonce: %w", err)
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
		return CreateResult{}, err
	}
	defer zeroBytes(payload)
	fileData, err := encryptPayload(header, payload, opts.Passphrase, salt, nonce)
	if err != nil {
		return CreateResult{}, err
	}
	if err := writeFileAtomic(output, fileData, 0o600); err != nil {
		return CreateResult{}, fmt.Errorf("write encrypted backup: %w", err)
	}
	return CreateResult{
		Output:      output,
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
