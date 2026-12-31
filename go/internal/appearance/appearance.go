// Package appearance stores the global console appearance (primary color,
// login/application backgrounds, overlay, blur and pointer parallax) and serves
// its public read and admin-only management endpoints.
//
// Uploaded images are stored as BLOBs in SQLite and referenced by random IDs;
// HTTP clients can never name a server filesystem path.
package appearance

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"

	"vantage/internal/model"
	"vantage/internal/store"
)

const (
	// MaxImageBytes is the largest accepted uploaded image (5 MiB).
	MaxImageBytes = 5 << 20
	// MaxURLLength bounds external wallpaper URLs and stored image references.
	MaxURLLength = 2048
	// MaxOverlay is the highest accepted background dimming percentage.
	MaxOverlay = 85
	// MaxBlurPx is the highest accepted backdrop blur radius in pixels.
	MaxBlurPx = 40
	// DefaultOverlay is the built-in background dimming percentage.
	DefaultOverlay = 40
	// DefaultBlurPx is the built-in backdrop blur radius.
	DefaultBlurPx = 0
	// MinPanelOpacity / MaxPanelOpacity bound translucent panel opacity (%).
	MinPanelOpacity     = 40
	MaxPanelOpacity     = 100
	DefaultPanelOpacity = 100
	// MaxPanelBlurPx bounds panel frosted-glass blur radius in pixels.
	MaxPanelBlurPx     = 32
	DefaultPanelBlurPx = 12
	DefaultRadiusStyle = "default"
	DefaultDensity     = "comfortable"
	DefaultSurface     = "crisp"
	DefaultThemeStyle  = "vantage"

	assetPathPrefix = "/api/appearance/assets/"
	assetIDLength   = 32
	orphanAgeMillis = int64(time.Hour / time.Millisecond)
)

var (
	hexColorPattern = regexp.MustCompile(`^#[0-9a-fA-F]{6}$`)
	assetIDPattern  = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// Config is both the public representation and the persisted appearance state.
// Image fields hold either an http(s) URL or an asset path owned by this package.
type Config struct {
	PrimaryColor   *string `json:"primaryColor"`
	LoginWallpaper *string `json:"loginWallpaper"`
	PageBackground *string `json:"pageBackground"`
	Overlay        int     `json:"overlay"`
	BlurPx         int     `json:"blurPx"`
	MouseFollow    bool    `json:"mouseFollow"`
	PanelOpacity   int     `json:"panelOpacity"`
	PanelBlurPx    int     `json:"panelBlurPx"`
	RadiusStyle    string  `json:"radiusStyle"`
	Density        string  `json:"density"`
	SurfaceStyle   string  `json:"surfaceStyle"`
	ThemeStyle     string  `json:"themeStyle"`
	UpdatedAt      *int64  `json:"updatedAt"`
}

// Update is the PUT request body. Omitted fields take their default value;
// updatedAt is accepted for GET→PUT round-trips and ignored.
type Update struct {
	PrimaryColor   *string `json:"primaryColor"`
	LoginWallpaper *string `json:"loginWallpaper"`
	PageBackground *string `json:"pageBackground"`
	Overlay        *int    `json:"overlay"`
	BlurPx         *int    `json:"blurPx"`
	MouseFollow    *bool   `json:"mouseFollow"`
	PanelOpacity   *int    `json:"panelOpacity"`
	PanelBlurPx    *int    `json:"panelBlurPx"`
	RadiusStyle    *string `json:"radiusStyle"`
	Density        *string `json:"density"`
	SurfaceStyle   *string `json:"surfaceStyle"`
	ThemeStyle     *string `json:"themeStyle"`
	UpdatedAt      *int64  `json:"updatedAt"`
}

func (u Update) config() Config {
	cfg := DefaultConfig()
	cfg.PrimaryColor = u.PrimaryColor
	cfg.LoginWallpaper = u.LoginWallpaper
	cfg.PageBackground = u.PageBackground
	if u.Overlay != nil {
		cfg.Overlay = *u.Overlay
	}
	if u.BlurPx != nil {
		cfg.BlurPx = *u.BlurPx
	}
	if u.MouseFollow != nil {
		cfg.MouseFollow = *u.MouseFollow
	}
	if u.PanelOpacity != nil {
		cfg.PanelOpacity = *u.PanelOpacity
	}
	if u.PanelBlurPx != nil {
		cfg.PanelBlurPx = *u.PanelBlurPx
	}
	if u.RadiusStyle != nil {
		cfg.RadiusStyle = strings.TrimSpace(*u.RadiusStyle)
	}
	if u.Density != nil {
		cfg.Density = strings.TrimSpace(*u.Density)
	}
	if u.SurfaceStyle != nil {
		cfg.SurfaceStyle = strings.TrimSpace(*u.SurfaceStyle)
	}
	if u.ThemeStyle != nil {
		cfg.ThemeStyle = strings.TrimSpace(*u.ThemeStyle)
	}
	return cfg
}

// Asset describes an uploaded image after validation and storage.
type Asset struct {
	ID   string `json:"id"`
	URL  string `json:"url"`
	Mime string `json:"mime"`
	Size int    `json:"size"`
}

// DefaultConfig matches the built-in console look: no images, no custom color.
func DefaultConfig() Config {
	return Config{
		Overlay:      DefaultOverlay,
		BlurPx:       DefaultBlurPx,
		MouseFollow:  true,
		PanelOpacity: DefaultPanelOpacity,
		PanelBlurPx:  DefaultPanelBlurPx,
		RadiusStyle:  DefaultRadiusStyle,
		Density:      DefaultDensity,
		SurfaceStyle: DefaultSurface,
		ThemeStyle:   DefaultThemeStyle,
	}
}

func validationError(format string, args ...any) error {
	return model.NewAppError(http.StatusBadRequest, "VALIDATION_ERROR", fmt.Sprintf(format, args...))
}

func normalizeColor(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	value := strings.TrimSpace(*raw)
	if value == "" {
		return nil, nil
	}
	if !hexColorPattern.MatchString(value) {
		return nil, validationError("主题色需为 #RRGGBB 格式。")
	}
	value = strings.ToLower(value)
	return &value, nil
}

func normalizeImageRef(raw *string) (*string, error) {
	if raw == nil {
		return nil, nil
	}
	value := strings.TrimSpace(*raw)
	if value == "" {
		return nil, nil
	}
	if len(value) > MaxURLLength {
		return nil, validationError("背景图地址过长。")
	}
	for _, r := range value {
		if r <= 0x1f || r == 0x7f || unicode.IsSpace(r) {
			return nil, validationError("背景图地址格式无效。")
		}
	}
	if strings.HasPrefix(value, assetPathPrefix) {
		id := strings.TrimPrefix(value, assetPathPrefix)
		if !assetIDPattern.MatchString(id) {
			return nil, validationError("背景图片不存在，请重新上传。")
		}
		normalized := assetPathPrefix + id
		return &normalized, nil
	}
	// Site-relative and filesystem-looking paths are never accepted from HTTP.
	if strings.HasPrefix(value, "/") {
		return nil, validationError("背景图地址仅支持 http 或 https 链接。")
	}
	if !validExternalImageURL(value) {
		return nil, validationError("背景图地址仅支持 http 或 https 链接。")
	}
	return &value, nil
}

// validExternalImageURL accepts only absolute http/https URLs with a host and
// without embedded credentials. The URL is rendered by the browser as an <img>
// source; the server never fetches it.
func validExternalImageURL(value string) bool {
	// Quotes, parentheses, backslashes and angle brackets are rejected so the
	// URL can never break out of a CSS url()/string context in any client.
	if strings.ContainsAny(value, "\"'()\\<>`") {
		return false
	}
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return false
	}
	if parsed.Opaque != "" || parsed.Host == "" || parsed.Hostname() == "" || parsed.User != nil {
		return false
	}
	return true
}

func validateConfig(cfg Config) (Config, error) {
	out := Config{
		Overlay:      cfg.Overlay,
		BlurPx:       cfg.BlurPx,
		MouseFollow:  cfg.MouseFollow,
		PanelOpacity: cfg.PanelOpacity,
		PanelBlurPx:  cfg.PanelBlurPx,
		RadiusStyle:  strings.TrimSpace(cfg.RadiusStyle),
		Density:      strings.TrimSpace(cfg.Density),
		SurfaceStyle: strings.TrimSpace(cfg.SurfaceStyle),
		ThemeStyle:   strings.TrimSpace(cfg.ThemeStyle),
	}
	if out.PanelOpacity == 0 {
		out.PanelOpacity = DefaultPanelOpacity
	}
	if out.RadiusStyle == "" {
		out.RadiusStyle = DefaultRadiusStyle
	}
	if out.Density == "" {
		out.Density = DefaultDensity
	}
	if out.SurfaceStyle == "" {
		out.SurfaceStyle = DefaultSurface
	}
	if out.ThemeStyle == "" {
		out.ThemeStyle = DefaultThemeStyle
	}
	if out.Overlay < 0 || out.Overlay > MaxOverlay {
		return Config{}, validationError("背景遮罩需在 0–%d 之间。", MaxOverlay)
	}
	if out.BlurPx < 0 || out.BlurPx > MaxBlurPx {
		return Config{}, validationError("模糊强度需在 0–%d 像素之间。", MaxBlurPx)
	}
	if out.PanelOpacity < MinPanelOpacity || out.PanelOpacity > MaxPanelOpacity {
		return Config{}, validationError("面板透明度需在 %d–%d 之间。", MinPanelOpacity, MaxPanelOpacity)
	}
	if out.PanelBlurPx < 0 || out.PanelBlurPx > MaxPanelBlurPx {
		return Config{}, validationError("面板磨砂强度需在 0–%d 像素之间。", MaxPanelBlurPx)
	}
	switch out.RadiusStyle {
	case "sharp", "default", "soft":
	default:
		return Config{}, validationError("圆角风格仅支持 sharp、default 或 soft。")
	}
	switch out.Density {
	case "compact", "comfortable":
	default:
		return Config{}, validationError("信息密度仅支持 compact 或 comfortable。")
	}
	switch out.SurfaceStyle {
	case "flat", "crisp", "elevated":
	default:
		return Config{}, validationError("面板质感仅支持 flat、crisp 或 elevated。")
	}
	switch out.ThemeStyle {
	case "vantage", "nordic", "obsidian", "terminal", "porcelain":
	default:
		return Config{}, validationError("主题风格不受支持。")
	}
	var err error
	if out.PrimaryColor, err = normalizeColor(cfg.PrimaryColor); err != nil {
		return Config{}, err
	}
	if out.LoginWallpaper, err = normalizeImageRef(cfg.LoginWallpaper); err != nil {
		return Config{}, err
	}
	if out.PageBackground, err = normalizeImageRef(cfg.PageBackground); err != nil {
		return Config{}, err
	}
	return out, nil
}

func assetIDFromRef(ref *string) (string, bool) {
	if ref == nil || !strings.HasPrefix(*ref, assetPathPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(*ref, assetPathPrefix)
	if !assetIDPattern.MatchString(id) {
		return "", false
	}
	return id, true
}

const schema = `
CREATE TABLE IF NOT EXISTS appearance_config (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  config_json TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  updated_by INTEGER
);
CREATE TABLE IF NOT EXISTS appearance_assets (
  id TEXT PRIMARY KEY,
  mime TEXT NOT NULL CHECK (mime IN ('image/png', 'image/jpeg', 'image/webp')),
  size INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  data BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_appearance_assets_created ON appearance_assets(created_at);
`

type queryExecer interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
	QueryRow(query string, args ...any) *sql.Row
}

// Service persists appearance state in the shared Vantage SQLite database.
type Service struct {
	db  *sql.DB
	now func() time.Time
}

// New creates the appearance tables if needed (idempotent).
func New(db *sql.DB) (*Service, error) {
	if db == nil {
		return nil, errors.New("appearance: nil database")
	}
	if _, err := db.Exec(schema); err != nil {
		return nil, fmt.Errorf("appearance schema: %w", err)
	}
	return &Service{db: db, now: time.Now}, nil
}

// Get returns the stored config or defaults. Only display fields leave the server.
func (s *Service) Get() (Config, error) {
	var raw string
	var updatedAt int64
	err := s.db.QueryRow("SELECT config_json, updated_at FROM appearance_config WHERE id = 1").Scan(&raw, &updatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return DefaultConfig(), nil
	}
	if err != nil {
		return Config{}, err
	}
	cfg := DefaultConfig()
	if json.Unmarshal([]byte(raw), &cfg) != nil {
		return DefaultConfig(), nil
	}
	normalized, err := validateConfig(cfg)
	if err != nil {
		return DefaultConfig(), nil
	}
	normalized.LoginWallpaper = s.pruneMissingAsset(normalized.LoginWallpaper)
	normalized.PageBackground = s.pruneMissingAsset(normalized.PageBackground)
	normalized.UpdatedAt = &updatedAt
	return normalized, nil
}

func (s *Service) pruneMissingAsset(ref *string) *string {
	id, ok := assetIDFromRef(ref)
	if !ok || assetExists(s.db, id) {
		return ref
	}
	return nil
}

func assetExists(q queryExecer, id string) bool {
	var present int
	return q.QueryRow("SELECT 1 FROM appearance_assets WHERE id = ?", id).Scan(&present) == nil
}

// Save validates and atomically replaces the config. Assets that were replaced
// are released immediately; older abandoned uploads are pruned as well.
func (s *Service) Save(cfg Config, actorID *int64) (Config, error) {
	normalized, err := validateConfig(cfg)
	if err != nil {
		return Config{}, err
	}
	now := s.now().UnixMilli()
	err = store.Tx(s.db, func(tx *sql.Tx) error {
		var prevRaw sql.NullString
		_ = tx.QueryRow("SELECT config_json FROM appearance_config WHERE id = 1").Scan(&prevRaw)
		keep := map[string]bool{}
		for _, ref := range []*string{normalized.LoginWallpaper, normalized.PageBackground} {
			if id, ok := assetIDFromRef(ref); ok {
				if !assetExists(tx, id) {
					return validationError("背景图片不存在，请重新上传。")
				}
				keep[id] = true
			}
		}
		normalized.UpdatedAt = nil
		raw, err := json.Marshal(normalized)
		if err != nil {
			return err
		}
		var actor any
		if actorID != nil {
			actor = *actorID
		}
		if _, err := tx.Exec(
			`INSERT INTO appearance_config(id, config_json, updated_at, updated_by) VALUES(1, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET config_json = excluded.config_json, updated_at = excluded.updated_at, updated_by = excluded.updated_by`,
			string(raw), now, actor,
		); err != nil {
			return err
		}
		previous := DefaultConfig()
		if prevRaw.Valid {
			_ = json.Unmarshal([]byte(prevRaw.String), &previous)
		}
		for _, ref := range []*string{previous.LoginWallpaper, previous.PageBackground} {
			if id, ok := assetIDFromRef(ref); ok && !keep[id] {
				if _, err := tx.Exec("DELETE FROM appearance_assets WHERE id = ?", id); err != nil {
					return err
				}
			}
		}
		return pruneOrphanAssets(tx, keep, now-orphanAgeMillis)
	})
	if err != nil {
		return Config{}, err
	}
	normalized.UpdatedAt = &now
	return normalized, nil
}

func pruneOrphanAssets(q queryExecer, keep map[string]bool, cutoff int64) error {
	rows, err := q.Query("SELECT id FROM appearance_assets WHERE created_at < ?", cutoff)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return err
		}
		if !keep[id] {
			stale = append(stale, id)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()
	for _, id := range stale {
		if _, err := q.Exec("DELETE FROM appearance_assets WHERE id = ?", id); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) referencedAssetIDs() map[string]bool {
	keep := map[string]bool{}
	var raw string
	if err := s.db.QueryRow("SELECT config_json FROM appearance_config WHERE id = 1").Scan(&raw); err != nil {
		return keep
	}
	cfg := DefaultConfig()
	if json.Unmarshal([]byte(raw), &cfg) != nil {
		return keep
	}
	for _, ref := range []*string{cfg.LoginWallpaper, cfg.PageBackground} {
		if id, ok := assetIDFromRef(ref); ok {
			keep[id] = true
		}
	}
	return keep
}

func randomAssetID() (string, error) {
	buf := make([]byte, assetIDLength/2)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

// PutAsset verifies the image magic bytes and stores the bytes in SQLite.
func (s *Service) PutAsset(data []byte) (Asset, error) {
	if len(data) == 0 {
		return Asset{}, validationError("请选择要上传的图片。")
	}
	if len(data) > MaxImageBytes {
		return Asset{}, model.NewAppError(http.StatusRequestEntityTooLarge, "PAYLOAD_TOO_LARGE", "图片不能超过 5 MB。")
	}
	mime := detectImageMime(data)
	if mime == "" {
		return Asset{}, validationError("仅支持 PNG、JPEG 或 WebP 图片。")
	}
	now := s.now().UnixMilli()
	var id string
	for attempt := 0; attempt < 3 && id == ""; attempt++ {
		candidate, err := randomAssetID()
		if err != nil {
			return Asset{}, err
		}
		_, err = s.db.Exec(
			"INSERT INTO appearance_assets(id, mime, size, created_at, data) VALUES(?, ?, ?, ?, ?)",
			candidate, mime, len(data), now, data,
		)
		if err == nil {
			id = candidate
			break
		}
		if !store.IsUniqueConstraint(err) {
			return Asset{}, err
		}
	}
	if id == "" {
		return Asset{}, errors.New("appearance: could not allocate asset id")
	}
	_ = pruneOrphanAssets(s.db, s.referencedAssetIDs(), now-orphanAgeMillis)
	return Asset{ID: id, URL: assetPathPrefix + id, Mime: mime, Size: len(data)}, nil
}

// Asset returns a stored image after re-verifying its magic bytes and type.
func (s *Service) Asset(id string) (string, []byte, bool, error) {
	if !assetIDPattern.MatchString(id) {
		return "", nil, false, nil
	}
	var storedMime string
	var data []byte
	err := s.db.QueryRow("SELECT mime, data FROM appearance_assets WHERE id = ?", id).Scan(&storedMime, &data)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil, false, nil
	}
	if err != nil {
		return "", nil, false, err
	}
	if len(data) > MaxImageBytes {
		return "", nil, false, nil
	}
	mime := detectImageMime(data)
	if mime == "" || mime != storedMime {
		return "", nil, false, nil
	}
	return mime, data, true, nil
}

var (
	pngMagic  = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}
	jpegMagic = []byte{0xff, 0xd8, 0xff}
)

// detectImageMime accepts only PNG, JPEG and WebP by magic bytes. SVG and other
// markup are intentionally rejected so an uploaded file can never be served as
// active content.
func detectImageMime(data []byte) string {
	switch {
	case len(data) >= len(pngMagic) && bytes.Equal(data[:len(pngMagic)], pngMagic):
		return "image/png"
	case len(data) >= len(jpegMagic) && bytes.Equal(data[:len(jpegMagic)], jpegMagic):
		return "image/jpeg"
	case len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP":
		return "image/webp"
	default:
		return ""
	}
}
