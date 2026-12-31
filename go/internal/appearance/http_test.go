package appearance

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

const testKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

type testApp struct {
	t      *testing.T
	server *httpapi.Server
	http   *httptest.Server
}

func newTestApp(t *testing.T) *testApp {
	t.Helper()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":        "demo",
		"DATA_DIR":         t.TempDir(),
		"VANTAGE_DATA_KEY": testKeyHex,
		"DEMO_SEED_FLOWS":  "false",
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	if err := Register(srv); err != nil {
		_ = srv.Close()
		t.Fatalf("appearance.Register: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close()
	})
	return &testApp{t: t, server: srv, http: ts}
}

func (a *testApp) newClient() *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		a.t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: 20 * time.Second}
}

func (a *testApp) login(username, password string) *http.Client {
	a.t.Helper()
	client := a.newClient()
	status, body, _ := a.doJSON(client, http.MethodPost, "/api/auth/login", map[string]any{"username": username, "password": password}, nil)
	if status != http.StatusOK {
		a.t.Fatalf("login %s: status=%d body=%s", username, status, body)
	}
	return client
}

type requestOptions struct {
	noCSRF      bool
	origin      string
	contentType string
}

// doJSON sends a JSON request unless payload is a string or []byte, which are
// sent verbatim (used for malformed-body tests).
func (a *testApp) doJSON(client *http.Client, method, path string, payload any, opts *requestOptions) (int, []byte, http.Header) {
	a.t.Helper()
	var body []byte
	switch v := payload.(type) {
	case nil:
	case string:
		body = []byte(v)
	case []byte:
		body = v
	default:
		raw, err := json.Marshal(payload)
		if err != nil {
			a.t.Fatalf("marshal: %v", err)
		}
		body = raw
	}
	req, err := http.NewRequest(method, a.http.URL+path, bytes.NewReader(body))
	if err != nil {
		a.t.Fatalf("NewRequest: %v", err)
	}
	if opts == nil {
		opts = &requestOptions{}
	}
	req.Header.Set("Accept", "application/json")
	if !opts.noCSRF {
		req.Header.Set("X-Vantage-Client", "web")
	}
	contentType := "application/json"
	if opts.contentType != "" {
		contentType = opts.contentType
	}
	req.Header.Set("Content-Type", contentType)
	if opts.origin != "" {
		req.Header.Set("Origin", opts.origin)
	}
	resp, err := client.Do(req)
	if err != nil {
		a.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, raw, resp.Header.Clone()
}

func (a *testApp) doGET(client *http.Client, rawPath string) (int, []byte, http.Header) {
	a.t.Helper()
	req, err := http.NewRequest(http.MethodGet, a.http.URL+rawPath, nil)
	if err != nil {
		a.t.Fatalf("NewRequest(%q): %v", rawPath, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		a.t.Fatalf("GET %s: %v", rawPath, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, raw, resp.Header.Clone()
}

func (a *testApp) upload(client *http.Client, data []byte, filename, declaredType string, csrf bool) (int, []byte, http.Header) {
	a.t.Helper()
	var buf bytes.Buffer
	writer := multipart.NewWriter(&buf)
	partHeader := textproto.MIMEHeader{}
	partHeader.Set("Content-Disposition", `form-data; name="file"; filename="`+filename+`"`)
	if declaredType != "" {
		partHeader.Set("Content-Type", declaredType)
	}
	part, err := writer.CreatePart(partHeader)
	if err != nil {
		a.t.Fatalf("CreatePart: %v", err)
	}
	if _, err := part.Write(data); err != nil {
		a.t.Fatalf("write part: %v", err)
	}
	if err := writer.Close(); err != nil {
		a.t.Fatalf("close writer: %v", err)
	}
	req, err := http.NewRequest(http.MethodPost, a.http.URL+"/api/appearance/assets", &buf)
	if err != nil {
		a.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("Accept", "application/json")
	if csrf {
		req.Header.Set("X-Vantage-Client", "web")
	}
	resp, err := client.Do(req)
	if err != nil {
		a.t.Fatalf("upload: %v", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		a.t.Fatalf("read upload body: %v", err)
	}
	return resp.StatusCode, raw, resp.Header.Clone()
}

func decodeJSON(t *testing.T, body []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("invalid JSON: %v body=%s", err, body)
	}
	return out
}

func errorCode(t *testing.T, status int, body []byte) string {
	t.Helper()
	m := decodeJSON(t, body)
	envelope, ok := m["error"].(map[string]any)
	if !ok {
		t.Fatalf("status %d response is not an error envelope: %s", status, body)
	}
	code, _ := envelope["code"].(string)
	return code
}

func requireStatus(t *testing.T, got, want int, body []byte) {
	t.Helper()
	if got != want {
		t.Fatalf("status = %d, want %d; body=%s", got, want, body)
	}
}

func requireError(t *testing.T, status int, body []byte, wantStatus int, wantCode string) {
	t.Helper()
	requireStatus(t, status, wantStatus, body)
	if got := errorCode(t, status, body); got != wantCode {
		t.Fatalf("error code = %q, want %q; body=%s", got, wantCode, body)
	}
}

func requireField(t *testing.T, m map[string]any, key string, want any) {
	t.Helper()
	got, ok := m[key]
	if !ok {
		t.Fatalf("missing field %q in %v", key, m)
	}
	if got != want {
		t.Fatalf("field %q = %#v, want %#v", key, got, want)
	}
}

func TestHTTPPublicReadAndAdminUpdate(t *testing.T) {
	app := newTestApp(t)
	anon := app.newClient()

	status, body, headers := app.doJSON(anon, http.MethodGet, "/api/appearance", nil, nil)
	requireStatus(t, status, 200, body)
	cfg := decodeJSON(t, body)
	requireField(t, cfg, "primaryColor", nil)
	requireField(t, cfg, "loginWallpaper", nil)
	requireField(t, cfg, "pageBackground", nil)
	requireField(t, cfg, "overlay", float64(40))
	requireField(t, cfg, "blurPx", float64(0))
	requireField(t, cfg, "mouseFollow", true)
	requireField(t, cfg, "panelOpacity", float64(100))
	requireField(t, cfg, "panelBlurPx", float64(12))
	requireField(t, cfg, "radiusStyle", "default")
	requireField(t, cfg, "density", "comfortable")
	requireField(t, cfg, "surfaceStyle", "crisp")
	requireField(t, cfg, "themeStyle", "vantage")
	requireField(t, cfg, "updatedAt", nil)
	if len(cfg) != 13 {
		t.Fatalf("public config exposes unexpected fields: %v", cfg)
	}
	if got := headers.Get("Cache-Control"); got != "no-store" {
		t.Fatalf("GET /api/appearance Cache-Control = %q, want no-store", got)
	}
	csp := headers.Get("Content-Security-Policy")
	for _, fragment := range []string{"img-src 'self' data: https: http:", "script-src 'self'", "object-src 'none'"} {
		if !strings.Contains(csp, fragment) {
			t.Fatalf("CSP missing %q: %s", fragment, csp)
		}
	}

	validUpdate := map[string]any{
		"primaryColor":   "#A855F7",
		"loginWallpaper": "https://example.com/login.jpg",
		"pageBackground": "http://192.168.1.5:8080/bg.png",
		"overlay":        35,
		"blurPx":         14,
		"mouseFollow":    false,
	}

	// Anonymous writes never pass: CSRF header first, then authentication.
	status, body, _ = app.doJSON(anon, http.MethodPut, "/api/appearance", validUpdate, &requestOptions{noCSRF: true})
	requireError(t, status, body, 403, "CSRF_FAILED")
	status, body, _ = app.doJSON(anon, http.MethodPut, "/api/appearance", validUpdate, nil)
	requireError(t, status, body, 401, "UNAUTHENTICATED")
	status, body, _ = app.doJSON(anon, http.MethodDelete, "/api/appearance", nil, nil)
	requireError(t, status, body, 401, "UNAUTHENTICATED")

	admin := app.login("admin", "admin")
	status, body, _ = app.doJSON(admin, http.MethodDelete, "/api/appearance", nil, nil)
	if status != 404 && status != 405 {
		t.Fatalf("DELETE /api/appearance status = %d, want 404 or 405; body=%s", status, body)
	}
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", validUpdate, &requestOptions{noCSRF: true})
	requireError(t, status, body, 403, "CSRF_FAILED")
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", validUpdate, &requestOptions{origin: "https://evil.example"})
	requireError(t, status, body, 403, "CSRF_FAILED")
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", validUpdate, &requestOptions{contentType: "text/plain"})
	requireError(t, status, body, 415, "UNSUPPORTED_MEDIA_TYPE")
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", validUpdate, &requestOptions{origin: app.http.URL})
	requireStatus(t, status, 200, body)
	saved := decodeJSON(t, body)
	requireField(t, saved, "primaryColor", "#a855f7")
	requireField(t, saved, "loginWallpaper", "https://example.com/login.jpg")
	requireField(t, saved, "pageBackground", "http://192.168.1.5:8080/bg.png")
	requireField(t, saved, "overlay", float64(35))
	requireField(t, saved, "blurPx", float64(14))
	requireField(t, saved, "mouseFollow", false)
	updatedAt, ok := saved["updatedAt"].(float64)
	if !ok || updatedAt <= 0 {
		t.Fatalf("updatedAt = %#v, want positive epoch millis", saved["updatedAt"])
	}

	// Non-admin roles can read but never write.
	for _, user := range []struct{ name, password string }{{"operator", "ops-demo"}, {"viewer", "view-demo"}} {
		client := app.login(user.name, user.password)
		status, body, _ = app.doJSON(client, http.MethodGet, "/api/appearance", nil, nil)
		requireStatus(t, status, 200, body)
		requireField(t, decodeJSON(t, body), "primaryColor", "#a855f7")
		status, body, _ = app.doJSON(client, http.MethodPut, "/api/appearance", validUpdate, nil)
		requireError(t, status, body, 403, "FORBIDDEN")
		status, body, _ = app.doJSON(client, http.MethodPost, "/api/appearance", validUpdate, nil)
		if status != 404 && status != 405 {
			t.Fatalf("POST /api/appearance as %s status = %d, want 404 or 405; body=%s", user.name, status, body)
		}
	}

	// Public read reflects the saved config without exposing internals.
	status, body, _ = app.doJSON(anon, http.MethodGet, "/api/appearance", nil, nil)
	requireStatus(t, status, 200, body)
	public := decodeJSON(t, body)
	for key, want := range saved {
		if public[key] != want {
			t.Fatalf("public %s = %#v, want %#v", key, public[key], want)
		}
	}
	if raw := string(body); strings.Contains(raw, "updatedBy") || strings.Contains(raw, "config_json") || strings.Contains(raw, "password") {
		t.Fatalf("public response leaked internals: %s", raw)
	}

	// Malicious / invalid updates are rejected and leave the stored config intact.
	invalidBodies := []map[string]any{
		{"loginWallpaper": "javascript:alert(document.cookie)"},
		{"loginWallpaper": "data:image/png;base64,iVBORw0KGgo="},
		{"pageBackground": "data:text/html,<script>alert(1)</script>"},
		{"pageBackground": "file:///etc/passwd"},
		{"pageBackground": "/etc/passwd"},
		{"pageBackground": "C:\\Windows\\win.ini"},
		{"pageBackground": `https://example.com/a.png");background:url(javascript:alert(1)`},
		{"pageBackground": "/api/appearance/assets/../../etc/passwd"},
		{"pageBackground": "/api/appearance/assets/" + strings.Repeat("0", 32)},
		{"primaryColor": "red"},
		{"primaryColor": "#12"},
		{"primaryColor": "#123456; background: red"},
		{"overlay": 86},
		{"overlay": -1},
		{"blurPx": 41},
		{"blurPx": -1},
		{"unknownField": true},
	}
	for _, bad := range invalidBodies {
		status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", bad, nil)
		requireError(t, status, body, 400, "VALIDATION_ERROR")
	}
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", `{"overlay":"35"}`, nil)
	requireError(t, status, body, 400, "VALIDATION_ERROR")
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", `[]`, nil)
	requireError(t, status, body, 400, "VALIDATION_ERROR")

	status, body, _ = app.doJSON(anon, http.MethodGet, "/api/appearance", nil, nil)
	requireStatus(t, status, 200, body)
	after := decodeJSON(t, body)
	requireField(t, after, "loginWallpaper", "https://example.com/login.jpg")
	requireField(t, after, "overlay", float64(35))

	// PUT is a full replacement: omitted fields fall back to defaults, updatedAt is ignored.
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", map[string]any{"overlay": 50, "updatedAt": 123}, nil)
	requireStatus(t, status, 200, body)
	replaced := decodeJSON(t, body)
	requireField(t, replaced, "overlay", float64(50))
	requireField(t, replaced, "blurPx", float64(0))
	requireField(t, replaced, "mouseFollow", true)
	requireField(t, replaced, "primaryColor", nil)
	requireField(t, replaced, "loginWallpaper", nil)
	requireField(t, replaced, "pageBackground", nil)
	if replaced["updatedAt"].(float64) == 123 {
		t.Fatalf("client-supplied updatedAt must be ignored")
	}

	var success, failure int
	if err := app.server.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'appearance.update' AND result = 'success'").Scan(&success); err != nil {
		t.Fatalf("count audit success: %v", err)
	}
	if err := app.server.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'appearance.update' AND result = 'failure'").Scan(&failure); err != nil {
		t.Fatalf("count audit failure: %v", err)
	}
	if success < 2 || failure == 0 {
		t.Fatalf("audit counts success=%d failure=%d, want successes and failures logged", success, failure)
	}
}

func TestHTTPAssetUploadServeReplacementAndTraversal(t *testing.T) {
	app := newTestApp(t)
	anon := app.newClient()
	admin := app.login("admin", "admin")
	viewer := app.login("viewer", "view-demo")

	png := append([]byte{}, pngMagic...)
	png = append(png, []byte("fake-png-body")...)
	jpeg := append([]byte{}, jpegMagic...)
	jpeg = append(jpeg, []byte("fake-jpeg-body")...)
	webp := append([]byte("RIFF\x10\x00\x00\x00WEBPVP8 "), 1, 2, 3, 4)

	// Auth / CSRF boundaries for uploads.
	status, body, _ := app.upload(anon, png, "bg.png", "image/png", false)
	requireError(t, status, body, 403, "CSRF_FAILED")
	status, body, _ = app.upload(anon, png, "bg.png", "image/png", true)
	requireError(t, status, body, 401, "UNAUTHENTICATED")
	status, body, _ = app.upload(viewer, png, "bg.png", "image/png", true)
	requireError(t, status, body, 403, "FORBIDDEN")
	status, body, _ = app.upload(admin, png, "bg.png", "image/png", false)
	requireError(t, status, body, 403, "CSRF_FAILED")
	status, body, _ = app.doJSON(admin, http.MethodPost, "/api/appearance/assets", map[string]any{"file": "AAAA"}, nil)
	requireError(t, status, body, 400, "INVALID_UPLOAD")
	status, body, _ = app.doJSON(admin, http.MethodPost, "/api/appearance/assets", map[string]any{"file": "AAAA"}, &requestOptions{origin: "https://evil.example"})
	requireError(t, status, body, 403, "CSRF_FAILED")

	// Valid uploads: type is decided by magic bytes, never by filename or declared type.
	status, body, _ = app.upload(admin, png, "not-really.svg", "image/svg+xml", true)
	requireStatus(t, status, 201, body)
	first := decodeJSON(t, body)
	firstID, _ := first["id"].(string)
	firstURL, _ := first["url"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(firstID) || firstURL != assetPathPrefix+firstID {
		t.Fatalf("unexpected upload response: %v", first)
	}
	requireField(t, first, "mime", "image/png")
	requireField(t, first, "size", float64(len(png)))

	status, data, headers := app.doGET(anon, firstURL)
	requireStatus(t, status, 200, data)
	if !bytes.Equal(data, png) {
		t.Fatalf("served bytes differ from uploaded bytes")
	}
	if got := headers.Get("Content-Type"); got != "image/png" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := headers.Get("Cache-Control"); !strings.Contains(got, "public") || !strings.Contains(got, "immutable") {
		t.Fatalf("Cache-Control = %q", got)
	}
	if got := headers.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := headers.Get("Content-Disposition"); !strings.HasPrefix(got, "inline;") {
		t.Fatalf("Content-Disposition = %q", got)
	}
	if got := headers.Get("Content-Length"); got != strconv.Itoa(len(png)) {
		t.Fatalf("Content-Length = %q, want %d", got, len(png))
	}

	status, body, _ = app.upload(admin, jpeg, "photo.JPG", "image/jpeg", true)
	requireStatus(t, status, 201, body)
	second := decodeJSON(t, body)
	requireField(t, second, "mime", "image/jpeg")
	secondURL, _ := second["url"].(string)
	status, _, headers = app.doGET(anon, secondURL)
	requireStatus(t, status, 200, nil)
	if got := headers.Get("Content-Type"); got != "image/jpeg" {
		t.Fatalf("JPEG Content-Type = %q", got)
	}

	status, body, _ = app.upload(admin, webp, "pic.webp", "image/webp", true)
	requireStatus(t, status, 201, body)
	requireField(t, decodeJSON(t, body), "mime", "image/webp")

	// Disallowed payloads (SVG/HTML/GIF/empty) are rejected and not stored.
	var before int
	if err := app.server.Store.DB().QueryRow("SELECT COUNT(*) FROM appearance_assets").Scan(&before); err != nil {
		t.Fatalf("count assets: %v", err)
	}
	rejected := []struct {
		data []byte
		name string
		mime string
	}{
		{[]byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`), "x.svg", "image/svg+xml"},
		{[]byte(`<html><script>alert(1)</script></html>`), "x.png", "image/png"},
		{[]byte("GIF89a......"), "x.gif", "image/gif"},
		{[]byte("plain text"), "x.webp", ""},
		{[]byte{}, "empty.png", "image/png"},
	}
	for _, tc := range rejected {
		status, body, _ = app.upload(admin, tc.data, tc.name, tc.mime, true)
		requireError(t, status, body, 400, "VALIDATION_ERROR")
	}
	var after int
	if err := app.server.Store.DB().QueryRow("SELECT COUNT(*) FROM appearance_assets").Scan(&after); err != nil {
		t.Fatalf("count assets: %v", err)
	}
	if after != before {
		t.Fatalf("rejected uploads changed asset count from %d to %d", before, after)
	}

	// Body limits: one byte over the image limit and one far over the request cap.
	overLimit := append(append([]byte{}, pngMagic...), make([]byte, MaxImageBytes)...)
	status, body, _ = app.upload(admin, overLimit, "big.png", "image/png", true)
	requireError(t, status, body, 413, "PAYLOAD_TOO_LARGE")
	wayOver := append(append([]byte{}, pngMagic...), make([]byte, MaxImageBytes+128<<10)...)
	status, body, _ = app.upload(admin, wayOver, "huge.png", "image/png", true)
	requireError(t, status, body, 413, "PAYLOAD_TOO_LARGE")

	// Uploaded assets can be referenced, then replaced/cleared.
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", map[string]any{
		"loginWallpaper": firstURL,
		"pageBackground": secondURL,
		"overlay":        30,
		"blurPx":         6,
		"mouseFollow":    true,
	}, nil)
	requireStatus(t, status, 200, body)
	status, body, _ = app.doJSON(anon, http.MethodGet, "/api/appearance", nil, nil)
	requireStatus(t, status, 200, body)
	public := decodeJSON(t, body)
	requireField(t, public, "loginWallpaper", firstURL)
	requireField(t, public, "pageBackground", secondURL)

	// A different asset replacing the login wallpaper releases the old bytes immediately.
	status, body, _ = app.upload(admin, jpeg, "new-login.jpg", "image/jpeg", true)
	requireStatus(t, status, 201, body)
	replacementURL, _ := decodeJSON(t, body)["url"].(string)
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", map[string]any{
		"loginWallpaper": replacementURL,
		"pageBackground": secondURL,
	}, nil)
	requireStatus(t, status, 200, body)
	status, body, _ = app.doGET(anon, firstURL)
	requireError(t, status, body, 404, "NOT_FOUND")
	status, _, _ = app.doGET(anon, replacementURL)
	requireStatus(t, status, 200, nil)
	status, _, _ = app.doGET(anon, secondURL)
	requireStatus(t, status, 200, nil)

	// Clearing both images releases the remaining referenced assets.
	status, body, _ = app.doJSON(admin, http.MethodPut, "/api/appearance", map[string]any{}, nil)
	requireStatus(t, status, 200, body)
	status, body, _ = app.doGET(anon, replacementURL)
	requireError(t, status, body, 404, "NOT_FOUND")
	status, body, _ = app.doGET(anon, secondURL)
	requireError(t, status, body, 404, "NOT_FOUND")

	// Traversal and malformed IDs never resolve, and nothing leaks from the filesystem.
	probes := []string{
		"/api/appearance/assets/..%2F..%2Fetc%2Fpasswd",
		"/api/appearance/assets/%2e%2e%2fsecret",
		"/api/appearance/assets/..%5C..%5Cwindows%5Cwin.ini",
		"/api/appearance/assets/C:%5CWindows%5Cwin.ini",
		"/api/appearance/assets/" + strings.Repeat("a", 31),
		"/api/appearance/assets/" + strings.Repeat("a", 33),
		"/api/appearance/assets/" + strings.Repeat("A", 32),
		"/api/appearance/assets/not-an-id",
		"/api/appearance/assets/" + strings.Repeat("0", 32),
	}
	for _, probe := range probes {
		status, data, _ = app.doGET(anon, probe)
		if status == 200 {
			t.Fatalf("GET %s unexpectedly succeeded: %s", probe, data)
		}
		if bytes.Contains(data, []byte("root:x:")) || bytes.Contains(data, []byte("MSYS")) {
			t.Fatalf("GET %s leaked filesystem content", probe)
		}
	}
	// The unencoded traversal target may redirect to the SPA fallback; it must never
	// be answered with filesystem content or as an image.
	status, data, headers = app.doGET(anon, "/api/appearance/assets/../../etc/passwd")
	if bytes.Contains(data, []byte("root:x:")) {
		t.Fatalf("traversal leaked /etc/passwd")
	}
	if status == 200 && strings.HasPrefix(headers.Get("Content-Type"), "image/") {
		t.Fatalf("traversal must never be served as an image")
	}

	// A private/unknown asset never exposes audit-free error details.
	var uploadAudits int
	if err := app.server.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = 'appearance.asset.upload'").Scan(&uploadAudits); err != nil {
		t.Fatalf("count upload audits: %v", err)
	}
	if uploadAudits == 0 {
		t.Fatalf("upload audit entries were not recorded")
	}
}
