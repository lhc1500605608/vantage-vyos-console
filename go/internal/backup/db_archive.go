package backup

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/scrypt"

	"vantage/internal/store"
)

const (
	// ArchiveVersionV2 identifies a consolidated archive that carries both the
	// encrypted VyOS router configuration and an encrypted consistent SQLite
	// snapshot of the Vantage control-plane database.
	ArchiveVersionV2 = 2
	// ArchiveDBPayloadName and PayloadTypeControlPlaneDB name the encrypted
	// control-plane database member inside a v2 archive.
	ArchiveDBPayloadName      = "vantage-db.vngdb"
	PayloadTypeControlPlaneDB = "vantage-db"
	// ArchiveRestorePolicyControlPlane states that a v2 archive carries both
	// router configuration and the control-plane database.
	ArchiveRestorePolicyControlPlane = "router-config-and-db"

	dbEnvelopeMagic     = "VNGDB001"
	maxDBEnvelopeHeader = 4096
	maxDBPayloadBytes   = store.DefaultMaxSnapshotBytes + maxDBEnvelopeHeader + 1024
)

type dbEnvelopeHeader struct {
	Version       int       `json:"version"`
	Cipher        string    `json:"cipher"`
	KDF           string    `json:"kdf"`
	KDFParams     KDFParams `json:"kdfParams"`
	Salt          string    `json:"salt"`
	Nonce         string    `json:"nonce"`
	CreatedAt     string    `json:"createdAt"`
	Hostname      string    `json:"hostname"`
	Snapshot      string    `json:"snapshot"`
	SchemaVersion int       `json:"schemaVersion"`
	DBBytes       int64     `json:"dbBytes"`
	DBSHA256      string    `json:"dbSha256"`
}

func encryptControlPlaneDB(opts CreateOptions, result CreateResult, dbBytes []byte, schemaVersion int) ([]byte, error) {
	if len(dbBytes) < 16 || !bytes.HasPrefix(dbBytes, []byte("SQLite format 3\x00")) {
		return nil, errors.New("control-plane database snapshot is not a valid SQLite file")
	}
	if int64(len(dbBytes)) > store.DefaultMaxSnapshotBytes {
		return nil, fmt.Errorf("control-plane database snapshot exceeds limit of %d bytes", store.DefaultMaxSnapshotBytes)
	}
	salt := make([]byte, SaltLen)
	nonce := make([]byte, NonceLen)
	if err := randomBytes(opts.Rand, salt); err != nil {
		return nil, fmt.Errorf("generate db backup salt: %w", err)
	}
	if err := randomBytes(opts.Rand, nonce); err != nil {
		return nil, fmt.Errorf("generate db backup nonce: %w", err)
	}
	dbSum := sha256.Sum256(dbBytes)
	hdr := dbEnvelopeHeader{
		Version:       ArchiveVersionV2,
		Cipher:        CipherAES256GCM,
		KDF:           KDFScrypt,
		KDFParams:     result.KDF,
		Salt:          base64.RawURLEncoding.EncodeToString(salt),
		Nonce:         base64.RawURLEncoding.EncodeToString(nonce),
		CreatedAt:     result.CreatedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		Hostname:      result.Hostname,
		Snapshot:      result.Snapshot,
		SchemaVersion: schemaVersion,
		DBBytes:       int64(len(dbBytes)),
		DBSHA256:      hex.EncodeToString(dbSum[:]),
	}
	hdrJSON, err := json.Marshal(hdr)
	if err != nil {
		return nil, fmt.Errorf("encode db backup header: %w", err)
	}
	if len(hdrJSON) > maxDBEnvelopeHeader {
		return nil, errors.New("db backup header exceeds maximum length")
	}
	key, err := scrypt.Key(opts.Passphrase, salt, hdr.KDFParams.N, hdr.KDFParams.R, hdr.KDFParams.P, 32)
	if err != nil {
		return nil, fmt.Errorf("derive db backup key: %w", err)
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	aad := make([]byte, 0, len(dbEnvelopeMagic)+4+len(hdrJSON))
	aad = append(aad, dbEnvelopeMagic...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(hdrJSON)))
	aad = append(aad, lenBuf[:]...)
	aad = append(aad, hdrJSON...)

	ciphertext := gcm.Seal(nil, nonce, dbBytes, aad)
	out := make([]byte, 0, len(aad)+len(ciphertext))
	out = append(out, aad...)
	out = append(out, ciphertext...)
	return out, nil
}

func decryptControlPlaneDB(envelope, passphrase []byte, manifest *ArchiveManifest) ([]byte, dbEnvelopeHeader, error) {
	if len(envelope) < len(dbEnvelopeMagic)+4+16 {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload is truncated")
	}
	if string(envelope[:len(dbEnvelopeMagic)]) != dbEnvelopeMagic {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload has invalid magic")
	}
	hdrLen := binary.BigEndian.Uint32(envelope[len(dbEnvelopeMagic) : len(dbEnvelopeMagic)+4])
	if hdrLen == 0 || int(hdrLen) > maxDBEnvelopeHeader || len(envelope) < len(dbEnvelopeMagic)+4+int(hdrLen)+16 {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload header length is invalid")
	}
	aadEnd := len(dbEnvelopeMagic) + 4 + int(hdrLen)
	hdrJSON := envelope[len(dbEnvelopeMagic)+4 : aadEnd]
	var hdr dbEnvelopeHeader
	dec := json.NewDecoder(bytes.NewReader(hdrJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hdr); err != nil {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload header is not valid JSON")
	}
	if hdr.Version != ArchiveVersionV2 || hdr.Cipher != CipherAES256GCM || hdr.KDF != KDFScrypt {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload uses unsupported format or cipher")
	}
	if err := validateKDF(hdr.KDFParams); err != nil {
		return nil, dbEnvelopeHeader{}, err
	}
	if hdr.SchemaVersion <= 0 || hdr.SchemaVersion > store.CurrentSchemaVersion {
		return nil, dbEnvelopeHeader{}, fmt.Errorf("control-plane db schema version %d is not supported by this build (max %d)", hdr.SchemaVersion, store.CurrentSchemaVersion)
	}
	if manifest != nil {
		if hdr.SchemaVersion != manifest.SchemaVersion || hdr.Hostname != manifest.Hostname || hdr.Snapshot != manifest.Snapshot {
			return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload metadata does not match archive manifest")
		}
	}
	salt, err := base64.RawURLEncoding.DecodeString(hdr.Salt)
	if err != nil || len(salt) != SaltLen {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload salt is invalid")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(hdr.Nonce)
	if err != nil || len(nonce) != NonceLen {
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload nonce is invalid")
	}
	key, err := scrypt.Key(passphrase, salt, hdr.KDFParams.N, hdr.KDFParams.R, hdr.KDFParams.P, 32)
	if err != nil {
		return nil, dbEnvelopeHeader{}, fmt.Errorf("derive db backup key: %w", err)
	}
	defer zeroBytes(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, dbEnvelopeHeader{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, dbEnvelopeHeader{}, err
	}
	plain, err := gcm.Open(nil, nonce, envelope[aadEnd:], envelope[:aadEnd])
	if err != nil {
		return nil, dbEnvelopeHeader{}, errors.New("backup decryption failed: wrong passphrase or tampered database payload")
	}
	if int64(len(plain)) != hdr.DBBytes {
		zeroBytes(plain)
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload size mismatch")
	}
	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != hdr.DBSHA256 {
		zeroBytes(plain)
		return nil, dbEnvelopeHeader{}, errors.New("control-plane db payload checksum mismatch")
	}
	if len(plain) < 16 || !bytes.HasPrefix(plain, []byte("SQLite format 3\x00")) {
		zeroBytes(plain)
		return nil, dbEnvelopeHeader{}, errors.New("decrypted control-plane db payload is not a valid SQLite database")
	}
	return plain, hdr, nil
}

// snapshotControlPlaneDB produces a verified, sanitized consistent snapshot of
// srcDB in an isolated 0700 temporary directory, reads it into memory and
// removes the temporary directory before returning.
func snapshotControlPlaneDB(ctx context.Context, srcDB *sql.DB) ([]byte, int, error) {
	tmpDir, err := os.MkdirTemp("", "vantage-db-snap-*")
	if err != nil {
		return nil, 0, fmt.Errorf("create db snapshot temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	_ = os.Chmod(tmpDir, 0o700)

	snapPath := filepath.Join(tmpDir, "vantage.sqlite")
	info, err := store.SnapshotConsistentDB(ctx, srcDB, snapPath, store.DefaultMaxSnapshotBytes)
	if err != nil {
		return nil, 0, err
	}
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		return nil, 0, fmt.Errorf("read consistent db snapshot: %w", err)
	}
	return raw, info.SchemaVersion, nil
}

// ExtractVerifiedDatabase decrypts the control-plane SQLite payload from a v2
// backup archive, writes it atomically to destPath with mode 0600 and verifies
// SQLite integrity, foreign keys and schema version compatibility.
func ExtractVerifiedDatabase(ctx context.Context, archivePath string, passphrase []byte, destPath string) (store.DatabaseVerifyInfo, error) {
	if err := ValidatePassphrase(passphrase); err != nil {
		return store.DatabaseVerifyInfo{}, err
	}
	if strings.TrimSpace(destPath) == "" || strings.ContainsAny(destPath, "\x00\r\n") {
		return store.DatabaseVerifyInfo{}, errors.New("invalid database restore destination path")
	}
	data, err := readBackupFile(archivePath)
	if err != nil {
		return store.DatabaseVerifyInfo{}, err
	}
	contents, err := parseArchiveData(data)
	if err != nil {
		return store.DatabaseVerifyInfo{}, err
	}
	if !contents.Manifest.DatabaseIncluded || len(contents.DBPayload) == 0 {
		return store.DatabaseVerifyInfo{}, errors.New("backup archive does not include a control-plane database payload")
	}
	dbBytes, _, err := decryptControlPlaneDB(contents.DBPayload, passphrase, &contents.Manifest)
	if err != nil {
		return store.DatabaseVerifyInfo{}, err
	}
	defer zeroBytes(dbBytes)

	cleanDest := filepath.Clean(destPath)
	if err := os.MkdirAll(filepath.Dir(cleanDest), 0o700); err != nil {
		return store.DatabaseVerifyInfo{}, fmt.Errorf("prepare restore directory: %w", err)
	}
	if err := writeFileAtomic(cleanDest, dbBytes, 0o600); err != nil {
		return store.DatabaseVerifyInfo{}, fmt.Errorf("write restored database: %w", err)
	}
	verifyInfo, err := store.VerifyDatabaseFile(ctx, cleanDest)
	if err != nil {
		_ = os.Remove(cleanDest)
		return store.DatabaseVerifyInfo{}, err
	}
	return verifyInfo, nil
}
