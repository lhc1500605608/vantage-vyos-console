// Package backupconfig stores the single admin-configured WebDAV backup
// destination. URL, username and password are encrypted at rest in SQLite
// with VANTAGE_DATA_KEY and are only decrypted for redacted views or a
// per-run guardd IPC request. The optional leaf TLS pin is a public
// certificate fingerprint and is stored without encryption.
package backupconfig

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"vantage/internal/auth"
	"vantage/internal/backup"
	"vantage/internal/model"
)

const (
	webDAVTable = "backup_webdav_config"

	// WebDAVURLContext, WebDAVUsernameContext and WebDAVPasswordContext are
	// domain-separated AES-GCM AAD values for the stored fields.
	WebDAVURLContext      = "vantage.backup.webdav.url.v1"
	WebDAVUsernameContext = "vantage.backup.webdav.username.v1"
	WebDAVPasswordContext = "vantage.backup.webdav.password.v1"
)

var (
	// ErrEncryptionUnavailable means VANTAGE_DATA_KEY is not configured, so
	// WebDAV credentials cannot be saved or decrypted.
	ErrEncryptionUnavailable = errors.New("WebDAV configuration encryption is unavailable")
	// ErrCredentialsUnavailable means stored WebDAV fields cannot be decrypted
	// or validated, for example because VANTAGE_DATA_KEY changed.
	ErrCredentialsUnavailable = errors.New("stored WebDAV credentials cannot be decrypted")
	// ErrNotConfigured means no WebDAV target has been saved yet.
	ErrNotConfigured = errors.New("WebDAV configuration is not saved")
)

// ValidationError is a safe, static validation failure for an admin input.
// It never includes the submitted URL, path, username or password.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string { return e.Message }

// Input is the full PUT /api/backups/webdav body. Blank URL, username,
// password or TLS pin keeps the existing stored value;
// ClearUsername/ClearPassword/ClearPin explicitly remove those fields. URL is
// required for a first save.
type Input struct {
	Enabled       bool   `json:"enabled"`
	URL           string `json:"url"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	TLSPin        string `json:"tlsPin,omitempty"`
	ClearUsername bool   `json:"clearUsername,omitempty"`
	ClearPassword bool   `json:"clearPassword,omitempty"`
	ClearPin      bool   `json:"clearPin,omitempty"`
}

// View is the redacted GET/PUT/DELETE response. Target is scheme://host[:port]
// only; the URL path, username and password are never returned. The leaf
// certificate fingerprint is not secret and is returned when configured.
type View struct {
	Configured          bool   `json:"configured"`
	Enabled             bool   `json:"enabled"`
	Target              string `json:"target,omitempty"`
	UsernameConfigured  bool   `json:"usernameConfigured"`
	PasswordConfigured  bool   `json:"passwordConfigured"`
	TLSPin              string `json:"tlsPin,omitempty"`
	TLSPinConfigured    bool   `json:"tlsPinConfigured"`
	Available           bool   `json:"available"`
	EncryptionAvailable bool   `json:"encryptionAvailable"`
}

type storedConfig struct {
	Enabled     bool
	URLEnc      string
	UsernameEnc string
	PasswordEnc string
	TLSPin      string
	UpdatedAt   int64
}

// Service owns the singleton encrypted WebDAV configuration row.
type Service struct {
	db  *sql.DB
	key []byte
	now func() time.Time

	mu sync.Mutex
}

// New opens the configuration service and creates its table if needed. A nil
// key leaves reads available but reports encryption as unavailable and refuses
// saves; a non-nil key must be the parsed 32-byte VANTAGE_DATA_KEY.
func New(db *sql.DB, key []byte) (*Service, error) {
	if db == nil {
		return nil, errors.New("backupconfig: nil database")
	}
	if key != nil && len(key) != 32 {
		return nil, errors.New("backupconfig: data key must be 32 bytes")
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS backup_webdav_config (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
		url_enc TEXT NOT NULL,
		username_enc TEXT NOT NULL,
		password_enc TEXT NOT NULL,
		tls_pin TEXT NOT NULL DEFAULT '',
		updated_at INTEGER NOT NULL
	)`); err != nil {
		return nil, fmt.Errorf("backupconfig: create schema: %w", err)
	}
	if err := ensureTLSPinColumn(db); err != nil {
		return nil, err
	}
	return &Service{
		db:  db,
		key: append([]byte(nil), key...),
		now: time.Now,
	}, nil
}

// ensureTLSPinColumn upgrades a database created before certificate pinning
// was added; the pin itself is a public certificate fingerprint, not a secret.
func ensureTLSPinColumn(db *sql.DB) error {
	rows, err := db.Query(`PRAGMA table_info(backup_webdav_config)`)
	if err != nil {
		return fmt.Errorf("backupconfig: inspect schema: %w", err)
	}
	hasPin := false
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("backupconfig: inspect schema: %w", err)
		}
		if name == "tls_pin" {
			hasPin = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("backupconfig: inspect schema: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("backupconfig: inspect schema: %w", err)
	}
	if hasPin {
		return nil
	}
	if _, err := db.Exec(`ALTER TABLE backup_webdav_config ADD COLUMN tls_pin TEXT NOT NULL DEFAULT ''`); err != nil {
		return fmt.Errorf("backupconfig: migrate schema: %w", err)
	}
	return nil
}

func (s *Service) loadRow() (storedConfig, bool, error) {
	var row storedConfig
	var enabled int
	err := s.db.QueryRowContext(context.Background(),
		`SELECT enabled, url_enc, username_enc, password_enc, tls_pin, updated_at FROM backup_webdav_config WHERE id = 1`,
	).Scan(&enabled, &row.URLEnc, &row.UsernameEnc, &row.PasswordEnc, &row.TLSPin, &row.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return storedConfig{}, false, nil
	}
	if err != nil {
		return storedConfig{}, false, fmt.Errorf("backupconfig: load configuration failed")
	}
	row.Enabled = enabled == 1
	return row, true, nil
}

func (s *Service) encryptField(plain, context string) (string, error) {
	if s.key == nil {
		return "", ErrEncryptionUnavailable
	}
	encrypted, err := auth.EncryptSecretWithContext(plain, s.key, context)
	if err != nil {
		return "", fmt.Errorf("backupconfig: encrypt configuration failed")
	}
	return encrypted, nil
}

func (s *Service) decryptField(encoded, context string) (string, error) {
	if s.key == nil {
		return "", ErrEncryptionUnavailable
	}
	plain, err := auth.DecryptSecretWithContext(encoded, s.key, context)
	if err != nil {
		return "", ErrCredentialsUnavailable
	}
	return plain, nil
}

func validationError(field, message string) error {
	return &ValidationError{Field: field, Message: message}
}

func validationFromBackup(code string) error {
	switch code {
	case backup.WebDAVCodeInsecureURL:
		return validationError("url", "WebDAV 地址必须使用 HTTPS（仅回环地址允许 HTTP）。")
	case backup.WebDAVCodeInvalidURL:
		return validationError("url", "WebDAV 地址无效：不能包含账号、查询参数、片段或 . / .. 路径段。")
	case backup.WebDAVCodeBadUsername:
		return validationError("username", "WebDAV 用户名无效（不能包含冒号或控制字符）；填写密码时需同时填写用户名。")
	case backup.WebDAVCodePasswordEmp:
		return validationError("password", "WebDAV 密码无效或超过长度上限。")
	case backup.WebDAVCodeBadTLSPin:
		return validationError("tlsPin", "证书指纹需为 64 位小写十六进制 SHA-256。")
	default:
		return validationError("url", "WebDAV 配置无效。")
	}
}

func (s *Service) view(enabled, userConfigured, passwordConfigured bool, target, tlsPin string) View {
	return View{
		Configured:          true,
		Enabled:             enabled,
		Target:              target,
		UsernameConfigured:  userConfigured,
		PasswordConfigured:  passwordConfigured,
		TLSPin:              tlsPin,
		TLSPinConfigured:    tlsPin != "",
		Available:           s.key != nil,
		EncryptionAvailable: s.key != nil,
	}
}

// Save validates and stores the WebDAV target, encrypting URL, username and
// password with the data key. Blank URL/username/password keep the existing
// stored values when present. Nothing is written when encryption is
// unavailable or validation fails.
func (s *Service) Save(in Input) (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.key == nil {
		return View{}, ErrEncryptionUnavailable
	}
	existing, hasExisting, err := s.loadRow()
	if err != nil {
		return View{}, err
	}

	rawURL := strings.TrimSpace(in.URL)
	if rawURL == "" {
		if !hasExisting {
			return View{}, validationError("url", "请填写 WebDAV 目录地址。")
		}
		existingURL, decryptErr := s.decryptField(existing.URLEnc, WebDAVURLContext)
		if decryptErr != nil {
			return View{}, decryptErr
		}
		rawURL = existingURL
	}

	username := strings.TrimSpace(in.Username)
	password := in.Password
	if in.ClearUsername && username != "" {
		return View{}, validationError("username", "清除用户名时不能同时填写新用户名。")
	}
	if in.ClearPassword && password != "" {
		return View{}, validationError("password", "清除密码时不能同时填写新密码。")
	}
	if in.ClearUsername {
		username = ""
	} else if username == "" && hasExisting {
		existingUser, decryptErr := s.decryptField(existing.UsernameEnc, WebDAVUsernameContext)
		if decryptErr != nil {
			return View{}, decryptErr
		}
		username = existingUser
	}
	if in.ClearPassword {
		password = ""
	} else if password == "" && hasExisting {
		existingPassword, decryptErr := s.decryptField(existing.PasswordEnc, WebDAVPasswordContext)
		if decryptErr != nil {
			return View{}, decryptErr
		}
		password = existingPassword
	}

	tlsPin := strings.TrimSpace(in.TLSPin)
	if in.ClearPin && tlsPin != "" {
		return View{}, validationError("tlsPin", "清除证书指纹时不能同时填写新指纹。")
	}
	if in.ClearPin {
		tlsPin = ""
	} else if tlsPin == "" && hasExisting {
		tlsPin = existing.TLSPin
	}

	target, code, err := backup.NewWebDAVConfigWithPin(rawURL, username, password, tlsPin)
	if err != nil {
		return View{}, validationFromBackup(code)
	}
	encURL, err := s.encryptField(target.DirectoryURL(), WebDAVURLContext)
	if err != nil {
		return View{}, err
	}
	encUsername, err := s.encryptField(target.Username(), WebDAVUsernameContext)
	if err != nil {
		return View{}, err
	}
	encPassword, err := s.encryptField(password, WebDAVPasswordContext)
	if err != nil {
		return View{}, err
	}
	enabled := 0
	if in.Enabled {
		enabled = 1
	}
	if _, err := s.db.ExecContext(context.Background(), `INSERT INTO backup_webdav_config
		(id, enabled, url_enc, username_enc, password_enc, tls_pin, updated_at)
		VALUES (1, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			enabled = excluded.enabled,
			url_enc = excluded.url_enc,
			username_enc = excluded.username_enc,
			password_enc = excluded.password_enc,
			tls_pin = excluded.tls_pin,
			updated_at = excluded.updated_at`,
		enabled, encURL, encUsername, encPassword, target.TLSPin(), s.now().UTC().UnixMilli()); err != nil {
		return View{}, fmt.Errorf("backupconfig: save configuration failed")
	}
	return s.view(in.Enabled, target.Username() != "", password != "", target.Target(), target.TLSPin()), nil
}

// Get returns the redacted stored configuration. A missing key or unreadable
// ciphertext reports Available=false instead of failing the whole request.
func (s *Service) Get() (View, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, has, err := s.loadRow()
	if err != nil {
		return View{}, err
	}
	if !has {
		return View{Available: s.key != nil, EncryptionAvailable: s.key != nil}, nil
	}
	view := View{
		Configured:          true,
		Enabled:             row.Enabled,
		TLSPin:              row.TLSPin,
		TLSPinConfigured:    row.TLSPin != "",
		EncryptionAvailable: s.key != nil,
	}
	if s.key == nil {
		return view, nil
	}
	rawURL, err := s.decryptField(row.URLEnc, WebDAVURLContext)
	if err != nil {
		return view, nil
	}
	username, err := s.decryptField(row.UsernameEnc, WebDAVUsernameContext)
	if err != nil {
		return view, nil
	}
	password, err := s.decryptField(row.PasswordEnc, WebDAVPasswordContext)
	if err != nil {
		return view, nil
	}
	target, _, err := backup.NewWebDAVConfigWithPin(rawURL, username, password, row.TLSPin)
	if err != nil {
		return view, nil
	}
	view.Target = target.Target()
	view.UsernameConfigured = target.Username() != ""
	view.PasswordConfigured = password != ""
	view.TLSPin = target.TLSPin()
	view.TLSPinConfigured = target.TLSPin() != ""
	view.Available = true
	return view, nil
}

// Target resolves the stored configuration for a backup run. A nil target
// with a nil error means no enabled Web UI destination exists, so guardd's
// environment fallback stays in effect. An enabled configuration that cannot
// be decrypted returns an error rather than silently falling back.
func (s *Service) Target() (*backup.WebDAVConfig, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, has, err := s.loadRow()
	if err != nil {
		return nil, false, err
	}
	if !has {
		return nil, false, nil
	}
	if !row.Enabled {
		return nil, true, nil
	}
	if s.key == nil {
		return nil, true, ErrEncryptionUnavailable
	}
	rawURL, err := s.decryptField(row.URLEnc, WebDAVURLContext)
	if err != nil {
		return nil, true, err
	}
	username, err := s.decryptField(row.UsernameEnc, WebDAVUsernameContext)
	if err != nil {
		return nil, true, err
	}
	password, err := s.decryptField(row.PasswordEnc, WebDAVPasswordContext)
	if err != nil {
		return nil, true, err
	}
	target, _, err := backup.NewWebDAVConfigWithPin(rawURL, username, password, row.TLSPin)
	if err != nil {
		return nil, true, ErrCredentialsUnavailable
	}
	return target, true, nil
}

// StoredURL returns the decrypted saved WebDAV directory URL for the admin
// certificate probe when no replacement URL was supplied. It is never returned
// through an API response.
func (s *Service) StoredURL() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row, has, err := s.loadRow()
	if err != nil {
		return "", err
	}
	if !has {
		return "", ErrNotConfigured
	}
	if s.key == nil {
		return "", ErrEncryptionUnavailable
	}
	return s.decryptField(row.URLEnc, WebDAVURLContext)
}

// Delete removes the stored WebDAV configuration. It works even when the data
// key is unavailable because no ciphertext needs to be read.
func (s *Service) Delete() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.db.ExecContext(context.Background(), `DELETE FROM backup_webdav_config WHERE id = 1`); err != nil {
		return fmt.Errorf("backupconfig: delete configuration failed")
	}
	return nil
}

// ErrorFor maps backupconfig failures to static HTTP errors without exposing
// credentials, URL paths or raw storage errors.
func ErrorFor(err error) *model.AppError {
	var invalid *ValidationError
	switch {
	case errors.As(err, &invalid):
		return model.NewAppError(http.StatusBadRequest, "WEBDAV_INVALID_CONFIG", invalid.Message)
	case errors.Is(err, ErrNotConfigured):
		return model.NewAppError(http.StatusNotFound, "WEBDAV_NOT_CONFIGURED", "尚未保存 WebDAV 地址，请填写目录地址。")
	case errors.Is(err, ErrEncryptionUnavailable):
		return model.NewAppError(http.StatusConflict, "WEBDAV_ENCRYPTION_UNAVAILABLE", "当前服务未配置 VANTAGE_DATA_KEY，无法保存或读取 WebDAV 凭据。")
	case errors.Is(err, ErrCredentialsUnavailable):
		return model.NewAppError(http.StatusConflict, "WEBDAV_CREDENTIALS_UNAVAILABLE", "无法解密已保存的 WebDAV 凭据，请检查 VANTAGE_DATA_KEY 或重新填写完整配置。")
	default:
		return model.NewAppError(http.StatusInternalServerError, "WEBDAV_CONFIG_FAILED", "WebDAV 配置操作失败。")
	}
}
