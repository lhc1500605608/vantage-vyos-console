package httpapi

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"

	"vantage/internal/config"
)

const testKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

type apiEnv struct {
	t       *testing.T
	srv     *Server
	ts      *httptest.Server
	baseURL string
}

func newAPI(t *testing.T, extra map[string]string) *apiEnv {
	t.Helper()
	env := map[string]string{
		"DATA_DIR":         t.TempDir(),
		"VANTAGE_DATA_KEY": testKeyHex,
	}
	for k, v := range extra {
		env[k] = v
	}
	cfg, err := config.LoadMap(env)
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close()
	})
	return &apiEnv{t: t, srv: srv, ts: ts, baseURL: ts.URL}
}

func (e *apiEnv) newClient() *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		e.t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{Jar: jar, Transport: e.ts.Client().Transport}
}

type rawResponse struct {
	Status int
	Body   []byte
	Header http.Header
}

func (r rawResponse) JSON(t *testing.T) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(r.Body, &out); err != nil {
		t.Fatalf("invalid JSON response (%d): %s", r.Status, string(r.Body))
	}
	return out
}

func (r rawResponse) errorCode(t *testing.T) string {
	t.Helper()
	m := r.JSON(t)
	envelope, _ := m["error"].(map[string]any)
	code, _ := envelope["code"].(string)
	return code
}

// do sends a request with browser-like defaults (JSON content type, custom client header, JSON accept).
func (e *apiEnv) do(c *http.Client, method, path string, body any, mutate func(*http.Request)) rawResponse {
	e.t.Helper()
	var reader io.Reader
	switch v := body.(type) {
	case nil:
	case []byte:
		reader = bytes.NewReader(v)
	case string:
		reader = strings.NewReader(v)
	default:
		data, err := json.Marshal(v)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.baseURL+path, reader)
	if err != nil {
		e.t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Vantage-Client", "web")
	if mutate != nil {
		mutate(req)
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	return rawResponse{Status: resp.StatusCode, Body: data, Header: resp.Header.Clone()}
}

func (e *apiEnv) login(c *http.Client, username, password string) rawResponse {
	e.t.Helper()
	return e.do(c, http.MethodPost, "/api/auth/login", map[string]string{"username": username, "password": password}, nil)
}

func (e *apiEnv) mustLogin(c *http.Client, username, password string) map[string]any {
	e.t.Helper()
	resp := e.login(c, username, password)
	if resp.Status != http.StatusOK {
		e.t.Fatalf("login %s failed: %d %s", username, resp.Status, resp.Body)
	}
	return resp.JSON(e.t)
}

func expectStatus(t *testing.T, resp rawResponse, status int) {
	t.Helper()
	if resp.Status != status {
		t.Fatalf("status = %d, want %d; body=%s", resp.Status, status, resp.Body)
	}
}

func expectError(t *testing.T, resp rawResponse, status int, code string) {
	t.Helper()
	if resp.Status != status {
		t.Fatalf("status = %d, want %d; body=%s", resp.Status, status, resp.Body)
	}
	if got := resp.errorCode(t); got != code {
		t.Fatalf("error code = %q, want %q; body=%s", got, code, resp.Body)
	}
}

func expectField(t *testing.T, obj map[string]any, key string, want any) {
	t.Helper()
	got, ok := obj[key]
	if !ok {
		t.Fatalf("missing field %q in %v", key, obj)
	}
	if got != want {
		t.Fatalf("field %q = %#v, want %#v", key, got, want)
	}
}

func userField(t *testing.T, auth map[string]any, key string) any {
	t.Helper()
	m, _ := auth["user"].(map[string]any)
	v, ok := m[key]
	if !ok {
		t.Fatalf("auth.user has no field %q: %v", key, auth)
	}
	return v
}

func permissionStrings(t *testing.T, auth map[string]any) []string {
	t.Helper()
	user, _ := auth["user"].(map[string]any)
	raw, _ := user["permissions"].([]any)
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if s, ok := p.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func containsString(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
