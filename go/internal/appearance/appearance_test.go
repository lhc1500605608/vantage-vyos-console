package appearance

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"vantage/internal/model"
	"vantage/internal/store"
)

func strPtr(v string) *string { return &v }

func newTestService(t *testing.T) (*Service, *store.Store) {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "appearance-test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(st.DB())
	if err != nil {
		t.Fatalf("appearance.New: %v", err)
	}
	return svc, st
}

func expectAppError(t *testing.T, err error, status int, code, messagePart string) {
	t.Helper()
	var appErr *model.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("error = %v, want *model.AppError", err)
	}
	if appErr.Status != status || appErr.Code != code {
		t.Fatalf("error = %d %s (%s), want %d %s", appErr.Status, appErr.Code, appErr.Message, status, code)
	}
	if messagePart != "" && !strings.Contains(appErr.Message, messagePart) {
		t.Fatalf("error message = %q, want it to contain %q", appErr.Message, messagePart)
	}
}

func TestValidateConfigDefaultsAndRanges(t *testing.T) {
	cfg, err := validateConfig(DefaultConfig())
	if err != nil {
		t.Fatalf("default config must validate: %v", err)
	}
	if cfg.Overlay != 40 || cfg.BlurPx != 0 || !cfg.MouseFollow {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if cfg.PrimaryColor != nil || cfg.LoginWallpaper != nil || cfg.PageBackground != nil {
		t.Fatalf("defaults must leave color and wallpapers unset: %+v", cfg)
	}

	for _, overlay := range []int{0, 1, MaxOverlay} {
		in := DefaultConfig()
		in.Overlay = overlay
		if _, err := validateConfig(in); err != nil {
			t.Fatalf("overlay %d should be valid: %v", overlay, err)
		}
	}
	for _, overlay := range []int{-1, MaxOverlay + 1} {
		in := DefaultConfig()
		in.Overlay = overlay
		expectAppError(t, func() error { _, err := validateConfig(in); return err }(), 400, "VALIDATION_ERROR", "背景遮罩")
	}
	for _, blur := range []int{0, 1, MaxBlurPx} {
		in := DefaultConfig()
		in.BlurPx = blur
		if _, err := validateConfig(in); err != nil {
			t.Fatalf("blur %d should be valid: %v", blur, err)
		}
	}
	for _, blur := range []int{-1, MaxBlurPx + 1} {
		in := DefaultConfig()
		in.BlurPx = blur
		expectAppError(t, func() error { _, err := validateConfig(in); return err }(), 400, "VALIDATION_ERROR", "模糊强度")
	}

	in := DefaultConfig()
	in.MouseFollow = false
	out, err := validateConfig(in)
	if err != nil || out.MouseFollow {
		t.Fatalf("mouseFollow=false must survive validation: %+v %v", out, err)
	}
}

func TestValidateConfigPrimaryColor(t *testing.T) {
	tests := []struct {
		name string
		raw  *string
		want *string
	}{
		{"unset", nil, nil},
		{"empty", strPtr("   "), nil},
		{"lowercase", strPtr("#3f6b5b"), strPtr("#3f6b5b")},
		{"uppercase normalized", strPtr(" #AABBCC "), strPtr("#aabbcc")},
		{"black", strPtr("#000000"), strPtr("#000000")},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			in := DefaultConfig()
			in.PrimaryColor = tc.raw
			out, err := validateConfig(in)
			if err != nil {
				t.Fatalf("validateConfig: %v", err)
			}
			if (out.PrimaryColor == nil) != (tc.want == nil) || (out.PrimaryColor != nil && *out.PrimaryColor != *tc.want) {
				t.Fatalf("primaryColor = %v, want %v", out.PrimaryColor, tc.want)
			}
		})
	}
	for _, bad := range []string{"red", "#fff", "#12345", "#1234567", "#gggggg", "rgb(0,0,0)", "#3f6b5b;background:url(x)", "javascript:alert(1)", "#3f6b\n5b"} {
		in := DefaultConfig()
		in.PrimaryColor = strPtr(bad)
		_, err := validateConfig(in)
		expectAppError(t, err, 400, "VALIDATION_ERROR", "#RRGGBB")
	}
}

func TestValidateConfigImageReferences(t *testing.T) {
	validExternal := []string{
		"https://example.com/wallpaper.jpg",
		"http://192.168.1.10:8080/bg.png?token=abc",
		"HTTPS://cdn.example.com/path/to/image.webp",
		"https://example.com/a.png#fragment",
	}
	for _, raw := range validExternal {
		in := DefaultConfig()
		in.LoginWallpaper = strPtr("  " + raw + "  ")
		out, err := validateConfig(in)
		if err != nil {
			t.Fatalf("valid URL %q rejected: %v", raw, err)
		}
		if out.LoginWallpaper == nil || *out.LoginWallpaper != raw {
			t.Fatalf("loginWallpaper = %v, want %q", out.LoginWallpaper, raw)
		}
	}

	assetID := strings.Repeat("ab", 16)
	for _, raw := range []string{assetPathPrefix + assetID} {
		in := DefaultConfig()
		in.PageBackground = strPtr(raw)
		out, err := validateConfig(in)
		if err != nil || out.PageBackground == nil || *out.PageBackground != raw {
			t.Fatalf("asset reference %q rejected: %+v %v", raw, out, err)
		}
	}

	rejected := []string{
		"javascript:alert(1)",
		"JavaScript:alert(document.cookie)",
		"data:image/png;base64,iVBORw0KGgo=",
		"data:text/html,<script>alert(1)</script>",
		"vbscript:msgbox(1)",
		"file:///etc/passwd",
		"file://C:/Windows/win.ini",
		"ftp://example.com/bg.png",
		"//evil.example/bg.png",
		"/etc/passwd",
		"/var/lib/vantage/bg.png",
		"bg.png",
		`C:\Windows\win.ini`,
		`\\server\share\bg.png`,
		"http://",
		"https:///nohost.png",
		"http://user:pass@example.com/bg.png",
		"http://user@example.com/bg.png",
		"https://example.com/bg with space.png",
		"https://example.com/bg\n.png",
		"https://example.com/bg\u0000.png",
		"https://example.com/" + strings.Repeat("a", MaxURLLength),
		assetPathPrefix + "../secret",
		assetPathPrefix + strings.Repeat("AB", 16),
		assetPathPrefix + strings.Repeat("ab", 15),
		assetPathPrefix + strings.Repeat("ab", 17),
		assetPathPrefix + assetID + "/../../etc/passwd",
		"/api/appearance/assets/",
	}
	for _, raw := range rejected {
		in := DefaultConfig()
		in.LoginWallpaper = strPtr(raw)
		_, err := validateConfig(in)
		expectAppError(t, err, 400, "VALIDATION_ERROR", "")
	}
}

func TestImageMagicDetection(t *testing.T) {
	png := append([]byte{}, pngMagic...)
	jpeg := append([]byte{}, jpegMagic...)
	webp := append([]byte("RIFF\x24\x00\x00\x00WEBPVP8 "), 1, 2, 3)
	cases := []struct {
		name string
		data []byte
		want string
	}{
		{"png", png, "image/png"},
		{"jpeg", jpeg, "image/jpeg"},
		{"webp", webp, "image/webp"},
		{"svg", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), ""},
		{"html", []byte("<html><script>alert(1)</script></html>"), ""},
		{"gif", []byte("GIF89a......"), ""},
		{"riff-not-webp", []byte("RIFF\x24\x00\x00\x00WAVEfmt "), ""},
		{"empty", nil, ""},
		{"text", []byte("not an image"), ""},
	}
	for _, tc := range cases {
		if got := detectImageMime(tc.data); got != tc.want {
			t.Errorf("%s: detectImageMime = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestServiceDefaultsPersistenceAndUpdatedAt(t *testing.T) {
	svc, st := newTestService(t)
	got, err := svc.Get()
	if err != nil {
		t.Fatalf("Get defaults: %v", err)
	}
	if got.Overlay != 40 || got.BlurPx != 0 || !got.MouseFollow || got.UpdatedAt != nil {
		t.Fatalf("unexpected defaults: %+v", got)
	}

	fixed := time.UnixMilli(1_700_000_000_123)
	svc.now = func() time.Time { return fixed }
	want := DefaultConfig()
	want.PrimaryColor = strPtr("#3f6b5b")
	want.LoginWallpaper = strPtr("https://example.com/login.jpg")
	want.PageBackground = strPtr("https://example.com/app.jpg")
	want.Overlay = 25
	want.BlurPx = 12
	want.MouseFollow = false
	actor := int64(7)
	saved, err := svc.Save(want, &actor)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if saved.UpdatedAt == nil || *saved.UpdatedAt != fixed.UnixMilli() {
		t.Fatalf("saved.UpdatedAt = %v, want %d", saved.UpdatedAt, fixed.UnixMilli())
	}

	// A fresh service over the same database reads identical persisted values.
	reloaded, err := New(st.DB())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	got, err = reloaded.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.PrimaryColor == nil || *got.PrimaryColor != "#3f6b5b" ||
		got.LoginWallpaper == nil || *got.LoginWallpaper != "https://example.com/login.jpg" ||
		got.PageBackground == nil || *got.PageBackground != "https://example.com/app.jpg" ||
		got.Overlay != 25 || got.BlurPx != 12 || got.MouseFollow ||
		got.UpdatedAt == nil || *got.UpdatedAt != fixed.UnixMilli() {
		t.Fatalf("reloaded config = %+v", got)
	}
	var updatedBy int64
	if err := st.DB().QueryRow("SELECT updated_by FROM appearance_config WHERE id = 1").Scan(&updatedBy); err != nil || updatedBy != actor {
		t.Fatalf("updated_by = %d (%v), want %d", updatedBy, err, actor)
	}

	// Invalid updates are rejected and leave the stored config untouched.
	bad := want
	bad.Overlay = 99
	if _, err := svc.Save(bad, &actor); err == nil {
		t.Fatal("expected invalid overlay to be rejected")
	}
	got, _ = svc.Get()
	if got.Overlay != 25 {
		t.Fatalf("invalid save must not overwrite stored config, got %+v", got)
	}

	// Explicitly resetting stores defaults again and refreshes updatedAt.
	fixed = fixed.Add(time.Minute)
	reset, err := svc.Save(DefaultConfig(), &actor)
	if err != nil {
		t.Fatalf("reset Save: %v", err)
	}
	if reset.UpdatedAt == nil || *reset.UpdatedAt != fixed.UnixMilli() {
		t.Fatalf("reset updatedAt = %v", reset.UpdatedAt)
	}
	got, _ = svc.Get()
	if got.PrimaryColor != nil || got.LoginWallpaper != nil || got.PageBackground != nil || got.Overlay != 40 || got.BlurPx != 0 || !got.MouseFollow {
		t.Fatalf("reset config = %+v", got)
	}
}

func TestServiceCorruptStoredConfigFallsBackToDefaults(t *testing.T) {
	svc, st := newTestService(t)
	if _, err := st.DB().Exec("INSERT INTO appearance_config(id, config_json, updated_at) VALUES(1, '{not json', 123)"); err != nil {
		t.Fatalf("seed corrupt row: %v", err)
	}
	got, err := svc.Get()
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Overlay != 40 || !got.MouseFollow || got.PrimaryColor != nil {
		t.Fatalf("corrupt stored config should fall back to defaults, got %+v", got)
	}
}

func TestAssetLifecycleReplacementAndOrphanCleanup(t *testing.T) {
	svc, st := newTestService(t)
	base := time.UnixMilli(1_800_000_000_000)
	svc.now = func() time.Time { return base }

	png := append([]byte{}, pngMagic...)
	png = append(png, []byte("fake-png-payload")...)
	first, err := svc.PutAsset(png)
	if err != nil {
		t.Fatalf("PutAsset png: %v", err)
	}
	if len(first.ID) != 32 || first.URL != assetPathPrefix+first.ID || first.Mime != "image/png" || first.Size != len(png) {
		t.Fatalf("unexpected asset: %+v", first)
	}
	mime, data, ok, err := svc.Asset(first.ID)
	if err != nil || !ok || mime != "image/png" || !bytes.Equal(data, png) {
		t.Fatalf("Asset(first) = %q, %q, %v, %v", mime, data, ok, err)
	}

	// Invalid uploads are rejected without storing anything.
	for _, bad := range [][]byte{nil, []byte("<svg onload=alert(1)>"), []byte("GIF89a"), []byte("\x89PNG")} {
		if _, err := svc.PutAsset(bad); err == nil {
			t.Fatalf("PutAsset(%q) should fail", bad)
		}
	}
	oversized := append([]byte{}, pngMagic...)
	oversized = append(oversized, make([]byte, MaxImageBytes)...)
	_, err = svc.PutAsset(oversized)
	expectAppError(t, err, 413, "PAYLOAD_TOO_LARGE", "5 MB")

	// A config may only reference assets that exist.
	missing := DefaultConfig()
	missing.LoginWallpaper = strPtr(assetPathPrefix + strings.Repeat("0", 32))
	_, err = svc.Save(missing, nil)
	expectAppError(t, err, 400, "VALIDATION_ERROR", "重新上传")

	// Reference the asset, then replace it with a second upload.
	cfg := DefaultConfig()
	cfg.LoginWallpaper = strPtr(first.URL)
	if _, err := svc.Save(cfg, nil); err != nil {
		t.Fatalf("Save first asset reference: %v", err)
	}
	second, err := svc.PutAsset([]byte("\xff\xd8\xff\xe0fake-jpeg"))
	if err != nil || second.Mime != "image/jpeg" {
		t.Fatalf("PutAsset jpeg = %+v, %v", second, err)
	}
	webp := append([]byte("RIFF\x10\x00\x00\x00WEBPVP8 "), 1, 2, 3, 4)
	third, err := svc.PutAsset(webp)
	if err != nil || third.Mime != "image/webp" {
		t.Fatalf("PutAsset webp = %+v, %v", third, err)
	}
	if first.ID == second.ID || second.ID == third.ID || first.ID == third.ID {
		t.Fatalf("asset ids must be unique: %s %s %s", first.ID, second.ID, third.ID)
	}

	cfg.PageBackground = strPtr(second.URL)
	if _, err := svc.Save(cfg, nil); err != nil {
		t.Fatalf("Save second asset reference: %v", err)
	}
	for _, id := range []string{first.ID, second.ID} {
		if _, _, ok, _ := svc.Asset(id); !ok {
			t.Fatalf("referenced asset %s must exist", id)
		}
	}

	// Replacing the login wallpaper releases the previous asset immediately while
	// the still-referenced page background stays available.
	cfg.LoginWallpaper = strPtr(third.URL)
	if _, err := svc.Save(cfg, nil); err != nil {
		t.Fatalf("Save replaced login wallpaper: %v", err)
	}
	if _, _, ok, _ := svc.Asset(first.ID); ok {
		t.Fatalf("replaced asset %s must be deleted", first.ID)
	}
	for _, id := range []string{second.ID, third.ID} {
		if _, _, ok, _ := svc.Asset(id); !ok {
			t.Fatalf("referenced asset %s must exist", id)
		}
	}

	// Clearing the backgrounds releases the referenced assets.
	cleared := DefaultConfig()
	if _, err := svc.Save(cleared, nil); err != nil {
		t.Fatalf("clear Save: %v", err)
	}
	for _, id := range []string{second.ID, third.ID} {
		if _, _, ok, _ := svc.Asset(id); ok {
			t.Fatalf("cleared asset %s must be deleted", id)
		}
	}

	// Unreferenced assets older than one hour are pruned on the next upload;
	// referenced assets stay regardless of age.
	old := base.Add(-2 * time.Hour).UnixMilli()
	fourth, err := svc.PutAsset(png)
	if err != nil {
		t.Fatalf("PutAsset fourth: %v", err)
	}
	cfg = DefaultConfig()
	cfg.PageBackground = strPtr(fourth.URL)
	if _, err := svc.Save(cfg, nil); err != nil {
		t.Fatalf("reference fourth asset: %v", err)
	}
	if _, err := st.DB().Exec("UPDATE appearance_assets SET created_at = ? WHERE id = ?", old, fourth.ID); err != nil {
		t.Fatalf("age asset: %v", err)
	}
	// Another save keeps the old but referenced asset.
	if _, err := svc.Save(cfg, nil); err != nil {
		t.Fatalf("re-save referenced old asset: %v", err)
	}
	if _, _, ok, _ := svc.Asset(fourth.ID); !ok {
		t.Fatalf("referenced old asset must be kept")
	}
	orphan := append([]byte{}, pngMagic...)
	if _, err := st.DB().Exec("INSERT INTO appearance_assets(id, mime, size, created_at, data) VALUES(?, 'image/png', ?, ?, ?)", strings.Repeat("cd", 16), len(orphan), old, orphan); err != nil {
		t.Fatalf("seed orphan: %v", err)
	}
	if _, err := svc.PutAsset(png); err != nil {
		t.Fatalf("PutAsset cleanup trigger: %v", err)
	}
	if _, _, ok, _ := svc.Asset(strings.Repeat("cd", 16)); ok {
		t.Fatalf("stale unreferenced asset must be pruned")
	}
	if _, _, ok, _ := svc.Asset(fourth.ID); !ok {
		t.Fatalf("referenced asset must survive orphan pruning")
	}
}

func TestAssetRejectsUnsafeIDsAndMismatchedTypes(t *testing.T) {
	svc, st := newTestService(t)
	for _, id := range []string{"", "..", "../../etc/passwd", "/etc/passwd", strings.Repeat("A", 32), strings.Repeat("a", 31), strings.Repeat("a", 33), strings.Repeat("g", 32), strings.Repeat("a", 32) + "../x"} {
		if _, _, ok, err := svc.Asset(id); ok || err != nil {
			t.Fatalf("Asset(%q) = ok=%v err=%v, want not found without error", id, ok, err)
		}
	}
	// A row whose MIME no longer matches its magic bytes is never served.
	id := strings.Repeat("ef", 16)
	if _, err := st.DB().Exec("INSERT INTO appearance_assets(id, mime, size, created_at, data) VALUES(?, 'image/png', 5, ?, ?)", id, time.Now().UnixMilli(), []byte("<svg>")); err != nil {
		t.Fatalf("seed mismatched asset: %v", err)
	}
	if _, _, ok, _ := svc.Asset(id); ok {
		t.Fatalf("asset with mismatched MIME must not be served")
	}
}
