package backup

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/scrypt"
)

const (
	// FormatVersion is the only backup format version written and accepted.
	FormatVersion = 1

	// FileMagic is the 8-byte prefix of every backup file.
	FileMagic = "VNGBKUP1"
	// CipherAES256GCM is the only accepted cipher.
	CipherAES256GCM = "AES-256-GCM"
	// KDFScrypt is the only accepted key derivation function.
	KDFScrypt = "scrypt"

	// DefaultScryptN, DefaultScryptR and DefaultScryptP are the default scrypt
	// cost parameters (32 MiB memory). They are recorded in every file header
	// so future versions can raise them without breaking existing backups.
	DefaultScryptN = 32768
	DefaultScryptR = 8
	DefaultScryptP = 1

	// KeyLen is the AES-256 key length in bytes.
	KeyLen = 32
	// SaltLen and NonceLen are the random per-file salt and GCM nonce sizes.
	SaltLen  = 16
	NonceLen = 12

	tagLen = 16

	// MaxHeaderBytes caps the authenticated JSON header size.
	MaxHeaderBytes = 16 << 10
	// MaxMetaBytes caps the encrypted payload metadata size.
	MaxMetaBytes = 4 << 10
	// MaxConfigBytes caps the native configuration stored in a backup. It
	// matches guardd's own snapshot safety limit.
	MaxConfigBytes = 32 << 20

	payloadMagicLen  = 8
	payloadPrefixLen = payloadMagicLen + 4
	// MaxBackupBytes caps the whole file read by Verify and Restore.
	MaxBackupBytes = len(FileMagic) + 4 + MaxHeaderBytes + payloadPrefixLen + MaxMetaBytes + MaxConfigBytes + tagLen

	// MinPassphraseRunes and MaxPassphraseBytes bound backup passphrases.
	MinPassphraseRunes = 12
	MaxPassphraseBytes = 1024

	// Accepted KDF bounds when reading untrusted files. They prevent a hostile
	// header from forcing unbounded memory or CPU use during verification.
	minScryptN     = 16384
	maxScryptN     = 131072
	minScryptR     = 8
	maxScryptR     = 16
	maxScryptP     = 4
	maxScryptBytes = 128 << 20
)

const payloadMagic = "VNGBPAY1"

var (
	// ErrDecrypt is deliberately identical for a wrong passphrase and for a
	// corrupted or tampered ciphertext. It never includes key material.
	ErrDecrypt = errors.New("backup decryption failed: wrong passphrase or corrupted/tampered backup")

	fingerprintRe  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	snapshotNameRe = regexp.MustCompile(`^lkg-[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.boot$`)
	controlCharRe  = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

// KDFParams are the scrypt parameters recorded in the header.
type KDFParams struct {
	N      int `json:"n"`
	R      int `json:"r"`
	P      int `json:"p"`
	KeyLen int `json:"keyLen"`
}

// DefaultKDFParams returns the default scrypt parameters.
func DefaultKDFParams() KDFParams {
	return KDFParams{N: DefaultScryptN, R: DefaultScryptR, P: DefaultScryptP, KeyLen: KeyLen}
}

// Header is the authenticated plaintext header of a backup file. Every field
// is bound to the ciphertext as additional authenticated data.
type Header struct {
	Version           int       `json:"version"`
	Cipher            string    `json:"cipher"`
	KDF               string    `json:"kdf"`
	KDFParams         KDFParams `json:"kdfParams"`
	Salt              string    `json:"salt"`
	Nonce             string    `json:"nonce"`
	CreatedAt         string    `json:"createdAt"`
	Hostname          string    `json:"hostname"`
	Snapshot          string    `json:"snapshot"`
	SourceFingerprint string    `json:"sourceFingerprint"`
}

// payloadMeta is the plaintext metadata encrypted inside the payload. The
// fingerprint (and the snapshot, hostname and creation time) must agree with
// the outer header.
type payloadMeta struct {
	Version      int    `json:"version"`
	CreatedAt    string `json:"createdAt"`
	Hostname     string `json:"hostname"`
	Snapshot     string `json:"snapshot"`
	Fingerprint  string `json:"fingerprint"`
	ConfigSize   int    `json:"configSize"`
	ConfigSHA256 string `json:"configSha256"`
}

// Metadata describes a verified backup without exposing the configuration.
// Container is "vngbak" for the legacy encrypted envelope and "tar.gz" for the
// consolidated archive. Payloads lists the logical payload names contained in
// the backup; this build only ever creates and restores "router-config".
type Metadata struct {
	Version          int       `json:"version"`
	Container        string    `json:"container"`
	Cipher           string    `json:"cipher"`
	KDF              KDFParams `json:"kdf"`
	Snapshot         string    `json:"snapshot"`
	Fingerprint      string    `json:"fingerprint"`
	Hostname         string    `json:"hostname"`
	CreatedAt        time.Time `json:"createdAt"`
	ConfigBytes      int       `json:"configBytes"`
	FileBytes        int       `json:"fileBytes"`
	DatabaseIncluded bool      `json:"databaseIncluded"`
	SchemaVersion    int       `json:"schemaVersion,omitempty"`
	Payloads         []string  `json:"payloads"`
}

// VerifyResult is returned by VerifyFile after successful decryption and
// authentication. It never contains the decrypted configuration.
type VerifyResult struct {
	File string `json:"file"`
	Metadata
}

type openedBackup struct {
	Header    Header
	Meta      payloadMeta
	Config    []byte
	KDF       KDFParams
	FileBytes int
	Container string
	Archive   *ArchiveManifest
}

// ValidFingerprint reports whether value is a lower-case SHA-256 hex digest.
func ValidFingerprint(value string) bool { return fingerprintRe.MatchString(value) }

// ValidSnapshotName reports whether name is a retained guardd LKG snapshot name.
func ValidSnapshotName(name string) bool { return snapshotNameRe.MatchString(name) }

func validateKDF(params KDFParams) error {
	if params.KeyLen != KeyLen {
		return fmt.Errorf("unsupported kdf keyLen %d (want %d)", params.KeyLen, KeyLen)
	}
	if params.N < minScryptN || params.N > maxScryptN || params.N&(params.N-1) != 0 {
		return fmt.Errorf("unsupported kdf n %d (want a power of two between %d and %d)", params.N, minScryptN, maxScryptN)
	}
	if params.R < minScryptR || params.R > maxScryptR {
		return fmt.Errorf("unsupported kdf r %d (want %d..%d)", params.R, minScryptR, maxScryptR)
	}
	if params.P < 1 || params.P > maxScryptP {
		return fmt.Errorf("unsupported kdf p %d (want 1..%d)", params.P, maxScryptP)
	}
	// scrypt uses 128*N*r bytes; keep hostile headers from exhausting memory.
	memory := uint64(128) * uint64(params.N) * uint64(params.R)
	if memory > maxScryptBytes {
		return fmt.Errorf("unsupported kdf parameters: scrypt memory %d exceeds safety limit %d", memory, maxScryptBytes)
	}
	return nil
}

func decodeBase64Field(value string, wantLen int, field string) ([]byte, error) {
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(decoded) != wantLen || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, fmt.Errorf("backup header %s is invalid", field)
	}
	return decoded, nil
}

func validateHeaderFields(header Header) error {
	if header.Cipher != CipherAES256GCM {
		return fmt.Errorf("unsupported backup cipher %q", header.Cipher)
	}
	if header.KDF != KDFScrypt {
		return fmt.Errorf("unsupported backup kdf %q", header.KDF)
	}
	if err := validateKDF(header.KDFParams); err != nil {
		return err
	}
	if _, err := decodeBase64Field(header.Salt, SaltLen, "salt"); err != nil {
		return err
	}
	if _, err := decodeBase64Field(header.Nonce, NonceLen, "nonce"); err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, header.CreatedAt); err != nil {
		return errors.New("backup header createdAt is invalid")
	}
	if len(header.Hostname) == 0 || len(header.Hostname) > 255 || !utf8.ValidString(header.Hostname) || controlCharRe.MatchString(header.Hostname) {
		return errors.New("backup header hostname is invalid")
	}
	if !snapshotNameRe.MatchString(header.Snapshot) {
		return errors.New("backup header snapshot name is invalid")
	}
	if !fingerprintRe.MatchString(header.SourceFingerprint) {
		return errors.New("backup header source fingerprint is invalid")
	}
	return nil
}

func sanitizeHostname(raw string) string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return "unknown"
	}
	var b strings.Builder
	for _, r := range value {
		if r < 0x20 || r == 0x7f || r == utf8.RuneError {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if out == "" {
		return "unknown"
	}
	if len(out) > 255 {
		cut := 255
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return out
}

func buildAAD(headerJSON []byte) []byte {
	aad := make([]byte, 0, len(FileMagic)+4+len(headerJSON))
	aad = append(aad, FileMagic...)
	aad = binary.BigEndian.AppendUint32(aad, uint32(len(headerJSON)))
	aad = append(aad, headerJSON...)
	return aad
}

func buildPayload(header Header, config []byte) ([]byte, error) {
	if len(config) == 0 || len(config) > MaxConfigBytes {
		return nil, errors.New("native configuration is empty or exceeds the backup size limit")
	}
	sum := sha256.Sum256(config)
	meta := payloadMeta{
		Version:      FormatVersion,
		CreatedAt:    header.CreatedAt,
		Hostname:     header.Hostname,
		Snapshot:     header.Snapshot,
		Fingerprint:  header.SourceFingerprint,
		ConfigSize:   len(config),
		ConfigSHA256: hex.EncodeToString(sum[:]),
	}
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return nil, fmt.Errorf("encode backup metadata: %w", err)
	}
	if len(metaJSON) == 0 || len(metaJSON) > MaxMetaBytes {
		return nil, errors.New("backup metadata exceeds the safety limit")
	}
	payload := make([]byte, 0, payloadPrefixLen+len(metaJSON)+len(config))
	payload = append(payload, payloadMagic...)
	payload = binary.BigEndian.AppendUint32(payload, uint32(len(metaJSON)))
	payload = append(payload, metaJSON...)
	payload = append(payload, config...)
	return payload, nil
}

// encryptPayload seals payload into the complete on-disk backup representation.
// The caller supplies the random salt/nonce (Create reads them from crypto/rand).
func encryptPayload(header Header, payload, passphrase, salt, nonce []byte) ([]byte, error) {
	if header.Version != FormatVersion {
		return nil, fmt.Errorf("unsupported backup version %d", header.Version)
	}
	if err := validateHeaderFields(header); err != nil {
		return nil, err
	}
	if len(salt) != SaltLen || len(nonce) != NonceLen {
		return nil, errors.New("backup salt or nonce has an invalid length")
	}
	params := header.KDFParams
	key, err := scrypt.Key(passphrase, salt, params.N, params.R, params.P, params.KeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive backup key: %w", err)
	}
	defer zeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize backup cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize backup GCM: %w", err)
	}
	headerJSON, err := json.Marshal(header)
	if err != nil {
		return nil, fmt.Errorf("encode backup header: %w", err)
	}
	if len(headerJSON) == 0 || len(headerJSON) > MaxHeaderBytes {
		return nil, errors.New("backup header exceeds the safety limit")
	}
	if len(payload)+tagLen > MaxBackupBytes {
		return nil, errors.New("backup payload exceeds the safety limit")
	}
	sealed := gcm.Seal(nil, nonce, payload, buildAAD(headerJSON))
	out := make([]byte, 0, len(FileMagic)+4+len(headerJSON)+len(sealed))
	out = append(out, FileMagic...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(headerJSON)))
	out = append(out, headerJSON...)
	out = append(out, sealed...)
	return out, nil
}

// parseEnvelope splits the file into header and ciphertext. It performs only
// length/structure checks; version and field validation happen afterwards so
// unsupported versions get a precise error.
func parseEnvelope(data []byte) (Header, []byte, []byte, error) {
	if len(data) < len(FileMagic)+4 {
		return Header{}, nil, nil, errors.New("not a Vantage backup file (too short)")
	}
	if string(data[:len(FileMagic)]) != FileMagic {
		return Header{}, nil, nil, errors.New("not a Vantage backup file (bad magic)")
	}
	headerLen := binary.BigEndian.Uint32(data[len(FileMagic) : len(FileMagic)+4])
	if headerLen == 0 || headerLen > MaxHeaderBytes {
		return Header{}, nil, nil, fmt.Errorf("invalid backup header length %d", headerLen)
	}
	headerEnd := len(FileMagic) + 4 + int(headerLen)
	if len(data) < headerEnd+tagLen {
		return Header{}, nil, nil, errors.New("backup file is truncated (header or ciphertext incomplete)")
	}
	rawHeader := data[len(FileMagic)+4 : headerEnd]
	ciphertext := data[headerEnd:]
	if len(ciphertext) > payloadPrefixLen+MaxMetaBytes+MaxConfigBytes+tagLen {
		return Header{}, nil, nil, errors.New("backup ciphertext exceeds the safety limit")
	}
	var header Header
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return Header{}, nil, nil, errors.New("backup header is not valid JSON")
	}
	return header, rawHeader, ciphertext, nil
}

func parsePayload(payload []byte) (payloadMeta, []byte, error) {
	var meta payloadMeta
	if len(payload) < payloadPrefixLen {
		return meta, nil, errors.New("backup payload is truncated")
	}
	if string(payload[:payloadMagicLen]) != payloadMagic {
		return meta, nil, errors.New("backup payload magic is invalid")
	}
	metaLen := binary.BigEndian.Uint32(payload[payloadMagicLen:payloadPrefixLen])
	if metaLen == 0 || metaLen > MaxMetaBytes {
		return meta, nil, errors.New("backup payload metadata length is invalid")
	}
	metaEnd := payloadPrefixLen + int(metaLen)
	if len(payload) < metaEnd {
		return meta, nil, errors.New("backup payload metadata is truncated")
	}
	if err := json.Unmarshal(payload[payloadPrefixLen:metaEnd], &meta); err != nil {
		return meta, nil, errors.New("backup payload metadata is not valid JSON")
	}
	config := payload[metaEnd:]
	if meta.Version != FormatVersion {
		return meta, nil, fmt.Errorf("unsupported backup payload version %d", meta.Version)
	}
	if meta.ConfigSize != len(config) {
		return meta, nil, errors.New("backup payload configuration size mismatch")
	}
	if len(config) == 0 || len(config) > MaxConfigBytes {
		return meta, nil, errors.New("backup payload configuration is empty or exceeds the safety limit")
	}
	sum := sha256.Sum256(config)
	if meta.ConfigSHA256 != hex.EncodeToString(sum[:]) {
		return meta, nil, errors.New("backup payload configuration checksum mismatch")
	}
	return meta, config, nil
}

// openBackupData decrypts and fully validates one backup file in memory. Both
// the legacy .vngbak envelope and the consolidated .tar.gz archive are
// accepted; the container is detected from the content magic, never from the
// file name.
func openBackupData(data, passphrase []byte) (*openedBackup, error) {
	if isGzipData(data) {
		return openArchiveData(data, passphrase)
	}
	return openLegacyBackupData(data, passphrase)
}

// openLegacyBackupData decrypts and fully validates one legacy envelope.
func openLegacyBackupData(data, passphrase []byte) (*openedBackup, error) {
	if len(data) > MaxBackupBytes {
		return nil, fmt.Errorf("backup file exceeds the safety limit of %d bytes", MaxBackupBytes)
	}
	header, rawHeader, ciphertext, err := parseEnvelope(data)
	if err != nil {
		return nil, err
	}
	if header.Version != FormatVersion {
		return nil, fmt.Errorf("unsupported backup version %d (this build supports version %d)", header.Version, FormatVersion)
	}
	if err := validateHeaderFields(header); err != nil {
		return nil, err
	}
	salt, _ := decodeBase64Field(header.Salt, SaltLen, "salt")
	nonce, _ := decodeBase64Field(header.Nonce, NonceLen, "nonce")
	params := header.KDFParams
	key, err := scrypt.Key(passphrase, salt, params.N, params.R, params.P, params.KeyLen)
	if err != nil {
		return nil, fmt.Errorf("derive backup key: %w", err)
	}
	defer zeroBytes(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize backup cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize backup GCM: %w", err)
	}
	plain, err := gcm.Open(nil, nonce, ciphertext, buildAAD(rawHeader))
	if err != nil {
		return nil, ErrDecrypt
	}
	defer zeroBytes(plain)
	meta, config, err := parsePayload(plain)
	if err != nil {
		return nil, err
	}
	if meta.Fingerprint != header.SourceFingerprint || meta.Snapshot != header.Snapshot ||
		meta.Hostname != header.Hostname || meta.CreatedAt != header.CreatedAt {
		return nil, errors.New("backup metadata mismatch between header and encrypted payload")
	}
	// config aliases plain, which is zeroed by defer: keep an independent copy.
	return &openedBackup{Header: header, Meta: meta, Config: append([]byte(nil), config...), KDF: params, FileBytes: len(data), Container: ContainerLegacy}, nil
}

func readBackupFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("open backup file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("backup file is not a regular file")
	}
	if info.Size() <= 0 {
		return nil, errors.New("backup file is empty")
	}
	if info.Size() > int64(MaxManagedBackupBytes) {
		return nil, fmt.Errorf("backup file exceeds the safety limit of %d bytes", MaxManagedBackupBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open backup file: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, int64(MaxManagedBackupBytes)+1))
	if err != nil {
		return nil, fmt.Errorf("read backup file: %w", err)
	}
	if int64(len(data)) > int64(MaxManagedBackupBytes) {
		return nil, fmt.Errorf("backup file exceeds the safety limit of %d bytes", MaxManagedBackupBytes)
	}
	return data, nil
}

func metadataFromOpened(opened *openedBackup) Metadata {
	createdAt, _ := time.Parse(time.RFC3339Nano, opened.Header.CreatedAt)
	container := opened.Container
	if container == "" {
		container = ContainerLegacy
	}
	version := opened.Header.Version
	dbIncluded := false
	schemaVersion := 0
	payloads := []string{PayloadTypeRouterConfig}
	if opened.Archive != nil {
		version = opened.Archive.FormatVersion
		dbIncluded = opened.Archive.DatabaseIncluded
		schemaVersion = opened.Archive.SchemaVersion
		payloads = make([]string, 0, len(opened.Archive.Payloads))
		for _, p := range opened.Archive.Payloads {
			payloads = append(payloads, p.Type)
		}
	}
	return Metadata{
		Version:          version,
		Container:        container,
		Cipher:           opened.Header.Cipher,
		KDF:              opened.KDF,
		Snapshot:         opened.Header.Snapshot,
		Fingerprint:      opened.Header.SourceFingerprint,
		Hostname:         opened.Header.Hostname,
		CreatedAt:        createdAt,
		ConfigBytes:      len(opened.Config),
		FileBytes:        opened.FileBytes,
		DatabaseIncluded: dbIncluded,
		SchemaVersion:    schemaVersion,
		Payloads:         payloads,
	}
}

// ValidatePassphrase enforces the passphrase policy: 12..1024 bytes of valid
// UTF-8 text on a single line, not only whitespace. The error never contains
// the passphrase itself.
func ValidatePassphrase(passphrase []byte) error {
	if len(passphrase) == 0 {
		return errors.New("backup passphrase is empty")
	}
	if len(passphrase) > MaxPassphraseBytes {
		return fmt.Errorf("backup passphrase exceeds %d bytes", MaxPassphraseBytes)
	}
	if !utf8.Valid(passphrase) {
		return errors.New("backup passphrase must be valid UTF-8 text")
	}
	if strings.TrimSpace(string(passphrase)) == "" {
		return errors.New("backup passphrase must not be only whitespace")
	}
	if utf8.RuneCount(passphrase) < MinPassphraseRunes {
		return fmt.Errorf("backup passphrase must contain at least %d characters", MinPassphraseRunes)
	}
	for _, r := range string(passphrase) {
		if r < 0x20 || r == 0x7f {
			return errors.New("backup passphrase must be a single line without control characters")
		}
	}
	return nil
}

// VerifyFile decrypts, authenticates and structurally validates a backup file
// entirely in memory. It writes nothing and changes no configuration or state.
func VerifyFile(path string, passphrase []byte) (VerifyResult, error) {
	if err := ValidatePassphrase(passphrase); err != nil {
		return VerifyResult{}, err
	}
	data, err := readBackupFile(path)
	if err != nil {
		return VerifyResult{}, err
	}
	if err := checkBackupContainerExtension(path, data); err != nil {
		return VerifyResult{}, err
	}
	opened, err := openBackupData(data, passphrase)
	if err != nil {
		return VerifyResult{}, err
	}
	return VerifyResult{File: path, Metadata: metadataFromOpened(opened)}, nil
}

// randomBytes fills buf from reader (crypto/rand.Reader when reader is nil).
func randomBytes(reader io.Reader, buf []byte) error {
	if reader == nil {
		reader = rand.Reader
	}
	_, err := io.ReadFull(reader, buf)
	return err
}

func zeroBytes(buf []byte) {
	for i := range buf {
		buf[i] = 0
	}
}

// sanitizeLine reduces untrusted text to one printable line of bounded length.
func sanitizeLine(text string, max int) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if idx := strings.IndexByte(text, '\n'); idx >= 0 {
		text = text[:idx]
	}
	text = strings.TrimSpace(text)
	var b strings.Builder
	for _, r := range text {
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		if b.Len() >= max*4 {
			break
		}
		b.WriteRune(r)
	}
	out := b.String()
	if len(out) > max {
		cut := max
		for cut > 0 && !utf8.RuneStart(out[cut]) {
			cut--
		}
		out = out[:cut]
	}
	return strings.TrimSpace(out)
}
