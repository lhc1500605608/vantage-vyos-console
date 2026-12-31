package settings

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vantage/internal/auth"
	"vantage/internal/config"
	"vantage/internal/model"
	"vantage/internal/store"
)

const testKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

func testKey(t *testing.T) []byte {
	t.Helper()
	key, err := auth.ParseDataKey(testKeyHex)
	if err != nil || len(key) != 32 {
		t.Fatalf("parse test key: %v", err)
	}
	return key
}

func newTestServiceWithStore(t *testing.T, dataKey string) (*Service, *store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":        "demo",
		"DATA_DIR":         dir,
		"VANTAGE_DATA_KEY": dataKey,
		"DEMO_SEED_FLOWS":  "false",
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	st, err := store.Open(filepath.Join(dir, "vantage.sqlite"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	svc, err := New(&cfg, st)
	if err != nil {
		t.Fatalf("settings.New: %v", err)
	}
	return svc, st, dir
}

func newTestService(t *testing.T, dataKey string) (*Service, string) {
	t.Helper()
	svc, _, dir := newTestServiceWithStore(t, dataKey)
	return svc, dir
}

func wantValidation(t *testing.T, err error, fragment string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected validation error containing %q, got nil", fragment)
	}
	var appErr *model.AppError
	if !errors.As(err, &appErr) {
		t.Fatalf("expected *model.AppError, got %T: %v", err, err)
	}
	if appErr.Status != http.StatusBadRequest || appErr.Code != "VALIDATION_ERROR" {
		t.Fatalf("error = %d %s (%s), want 400 VALIDATION_ERROR", appErr.Status, appErr.Code, appErr.Message)
	}
	if !strings.Contains(appErr.Message, fragment) {
		t.Fatalf("message %q does not contain %q", appErr.Message, fragment)
	}
}

func TestRenderRegistries(t *testing.T) {
	header := "# Managed by Vantage System Settings. Manual edits are overwritten when settings are saved.\n"
	cases := []struct {
		name     string
		registry RegistryConfig
		want     string
	}{
		{
			name:     "official",
			registry: RegistryConfig{Mode: RegistryOfficial},
			want:     header + "unqualified-search-registries = [\"docker.io\"]\n\n[[registry]]\nlocation = \"docker.io\"\n",
		},
		{
			name:     "daocloud preset",
			registry: RegistryConfig{Mode: RegistryMirror},
			want:     header + "unqualified-search-registries = [\"docker.io\"]\n\n[[registry]]\nlocation = \"docker.io\"\n\n[[registry.mirror]]\nlocation = \"docker.m.daocloud.io\"\n",
		},
		{
			name:     "custom host with port",
			registry: RegistryConfig{Mode: RegistryCustom, Custom: "Mirror.Example.com:5000"},
			want:     header + "unqualified-search-registries = [\"docker.io\"]\n\n[[registry]]\nlocation = \"docker.io\"\n\n[[registry.mirror]]\nlocation = \"mirror.example.com:5000\"\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RenderRegistries(tc.registry)
			if err != nil {
				t.Fatalf("RenderRegistries: %v", err)
			}
			if string(got) != tc.want {
				t.Fatalf("registries.conf mismatch:\n--- got ---\n%s--- want ---\n%s", got, tc.want)
			}
		})
	}
	if _, err := RenderRegistries(RegistryConfig{Mode: "custom"}); err == nil {
		t.Fatalf("custom mode without host must fail")
	}
	if _, err := RenderRegistries(RegistryConfig{Mode: "other"}); err == nil {
		t.Fatalf("unknown mode must fail")
	}
}

func TestNormalizeRegistry(t *testing.T) {
	valid := map[string]string{
		"mirror.example.com":          "mirror.example.com",
		"  Mirror.Example.COM:5000  ": "mirror.example.com:5000",
		"10.0.0.8":                    "10.0.0.8",
		"localhost:5000":              "localhost:5000",
	}
	for input, expected := range valid {
		got, err := normalizeRegistry(RegistryInput{Mode: RegistryCustom, Custom: input})
		if err != nil {
			t.Fatalf("normalizeRegistry(%q): %v", input, err)
		}
		if got.Mode != RegistryCustom || got.Custom != expected {
			t.Fatalf("normalizeRegistry(%q) = %+v, want custom %q", input, got, expected)
		}
	}
	official, err := normalizeRegistry(RegistryInput{Mode: " Official ", Custom: "ignored.example.com"})
	if err != nil || official.Mode != RegistryOfficial || official.Custom != "" {
		t.Fatalf("official = %+v, %v", official, err)
	}
	mirror, err := normalizeRegistry(RegistryInput{Mode: RegistryMirror})
	if err != nil || mirror.Mode != RegistryMirror || mirror.Custom != "" {
		t.Fatalf("mirror = %+v, %v", mirror, err)
	}

	invalid := []string{
		"",
		"https://mirror.example.com",
		"mirror.example.com/path",
		"user:pass@mirror.example.com",
		"mirror.example.com\nlocation = \"evil\"",
		"mirror.example.com\"",
		"mirror.example.com:0",
		"mirror.example.com:70000",
		"mirror.example.com:abc",
		"mirror.example.com:",
		"-bad.example.com",
		"bad-.example.com",
		"bad..example.com",
		"mirror.example.com/path",
		"[::1]:5000",
		"mirror_example.com",
		strings.Repeat("a", 64) + ".example.com",
	}
	for _, input := range invalid {
		if _, err := normalizeRegistry(RegistryInput{Mode: RegistryCustom, Custom: input}); err == nil {
			t.Fatalf("custom registry %q must be rejected", input)
		}
	}
	if _, err := normalizeRegistry(RegistryInput{Mode: "evil"}); err == nil {
		t.Fatalf("unknown registry mode must be rejected")
	}
}

func TestNormalizeProxyURL(t *testing.T) {
	valid := map[string]string{
		"http://proxy.example.com:8080":    "http://proxy.example.com:8080",
		"https://proxy.example.com":        "https://proxy.example.com",
		"socks5://127.0.0.1:1080":          "socks5://127.0.0.1:1080",
		" HTTP://Proxy.Example.com:8080/ ": "http://proxy.example.com:8080",
		"http://[::1]:8080":                "http://[::1]:8080",
		"http://proxy.internal:3128":       "http://proxy.internal:3128",
	}
	for input, expected := range valid {
		got, err := normalizeProxyURL(input, "代理")
		if err != nil {
			t.Fatalf("normalizeProxyURL(%q): %v", input, err)
		}
		if got != expected {
			t.Fatalf("normalizeProxyURL(%q) = %q, want %q", input, got, expected)
		}
	}
	if got, err := normalizeProxyURL("   ", "代理"); err != nil || got != "" {
		t.Fatalf("blank proxy = %q, %v", got, err)
	}

	invalid := []string{
		"ftp://proxy.example.com",
		"http://user:pass@proxy.example.com:8080",
		"http://user@proxy.example.com",
		"http://proxy.example.com:8080/path",
		"http://proxy.example.com:8080?token=abc",
		"http://proxy.example.com:8080?",
		"http://proxy.example.com:8080#frag",
		"http://proxy.example.com:0",
		"http://proxy.example.com:70000",
		"http://proxy.example.com:",
		"http://",
		"proxy.example.com:8080",
		"http://proxy example.com:8080",
		"http://proxy.example.com:8080\nhttp://evil.example.com",
		"http://bad_host.example.com",
		"socks4://proxy.example.com:1080",
	}
	for _, input := range invalid {
		if _, err := normalizeProxyURL(input, "代理"); err == nil {
			t.Fatalf("proxy URL %q must be rejected", input)
		}
	}
}

func TestNormalizeNoProxy(t *testing.T) {
	got, err := normalizeNoProxy(" localhost, 127.0.0.1 , .local, 10.0.0.0/8, *.example.com, localhost ")
	if err != nil {
		t.Fatalf("normalizeNoProxy: %v", err)
	}
	want := "localhost,127.0.0.1,.local,10.0.0.0/8,*.example.com"
	if got != want {
		t.Fatalf("no_proxy = %q, want %q", got, want)
	}
	if got, err := normalizeNoProxy(" , "); err != nil || got != "" {
		t.Fatalf("blank no_proxy = %q, %v", got, err)
	}
	invalid := []string{
		"localhost;rm -rf /",
		"bad token",
		"host\nProxy=http://evil",
		"10.0.0.0/99",
		"bad#comment",
		"user@host",
		strings.Repeat("a", 256),
	}
	for _, input := range invalid {
		if _, err := normalizeNoProxy(input); err == nil {
			t.Fatalf("no_proxy %q must be rejected", input)
		}
	}
}

func TestRenderProxyEnvEscapesCredentials(t *testing.T) {
	proxy := storedProxy{
		HTTPProxy:  "http://proxy.example.com:8080",
		HTTPSProxy: "socks5://proxy.example.com:1080",
		NoProxy:    "localhost,127.0.0.1,.local",
		Username:   "alice@corp",
	}
	password := "p@ss:w/ord# ' \" \\"
	data, err := RenderProxyEnv(proxy, password)
	if err != nil {
		t.Fatalf("RenderProxyEnv: %v", err)
	}
	encodedUser := "alice%40corp"
	encodedPass := "p%40ss%3Aw%2Ford%23%20%27%20%22%20%5C"
	want := managedFileHeader +
		"HTTP_PROXY=http://" + encodedUser + ":" + encodedPass + "@proxy.example.com:8080\n" +
		"HTTPS_PROXY=socks5://" + encodedUser + ":" + encodedPass + "@proxy.example.com:1080\n" +
		"NO_PROXY=localhost,127.0.0.1,.local\n"
	if string(data) != want {
		t.Fatalf("proxy env mismatch:\n--- got ---\n%s--- want ---\n%s", data, want)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || !envValueSafe(value) {
			t.Fatalf("unsafe or malformed env line %q (key=%q)", line, key)
		}
	}
	if strings.Contains(string(data), password) {
		t.Fatalf("raw password leaked into env file")
	}

	if data, err := RenderProxyEnv(storedProxy{}, ""); err != nil || data != nil {
		t.Fatalf("no proxy should render nil, got %q, %v", data, err)
	}
	if data, err := RenderProxyEnv(storedProxy{HTTPProxy: "http://proxy.example.com:8080"}, ""); err != nil || strings.Contains(string(data), "@") {
		t.Fatalf("no password must not add userinfo, got %q, %v", data, err)
	}
}

func TestNormalizeProxyCredentialSemantics(t *testing.T) {
	svc := &Service{key: testKey(t)}
	base := ProxyInput{HTTPProxy: "http://proxy.example.com:8080", Username: "alice", Password: "s3cret-pass"}
	first, err := svc.normalizeProxy(base, storedProxy{})
	if err != nil {
		t.Fatalf("initial credentials: %v", err)
	}
	if first.Username != "alice" || !strings.HasPrefix(first.PasswordEnc, "enc:v1:") || strings.Contains(first.PasswordEnc, "s3cret-pass") {
		t.Fatalf("stored credentials not encrypted/redacted: %+v", first)
	}

	// Unchanged username with an empty password field keeps the ciphertext.
	keep := base
	keep.Password = ""
	second, err := svc.normalizeProxy(keep, first)
	if err != nil {
		t.Fatalf("keep password: %v", err)
	}
	if second.PasswordEnc != first.PasswordEnc || second.Username != "alice" {
		t.Fatalf("empty password should keep existing ciphertext")
	}

	// A new password re-encrypts and decrypts to the new plaintext.
	rotate := base
	rotate.Password = "new-pass"
	third, err := svc.normalizeProxy(rotate, first)
	if err != nil {
		t.Fatalf("rotate password: %v", err)
	}
	if third.PasswordEnc == first.PasswordEnc {
		t.Fatalf("new password should produce new ciphertext")
	}
	plain, err := svc.decryptPassword(third.PasswordEnc)
	if err != nil || plain != "new-pass" {
		t.Fatalf("decrypt rotated password = %q, %v", plain, err)
	}

	// Username change without a new password is rejected.
	rename := base
	rename.Username = "bob"
	rename.Password = ""
	wantValidation(t, svc.normalizeProxyErr(rename, first), "同时输入新密码")

	wantValidation(t, svc.normalizeProxyErr(ProxyInput{HTTPProxy: "http://proxy.example.com:8080", Username: "alice"}, storedProxy{}), "同时填写代理密码")
	wantValidation(t, svc.normalizeProxyErr(ProxyInput{HTTPProxy: "http://proxy.example.com:8080", Password: "only-pass"}, storedProxy{}), "同时填写代理用户名")
	wantValidation(t, svc.normalizeProxyErr(ProxyInput{Username: "alice", Password: "pass"}, storedProxy{}), "至少一个代理地址")
	wantValidation(t, svc.normalizeProxyErr(ProxyInput{HTTPProxy: "http://proxy.example.com:8080", Username: "alice", ClearCredentials: true}, first), "不能同时填写")

	cleared, err := svc.normalizeProxy(ProxyInput{HTTPProxy: "http://proxy.example.com:8080", ClearCredentials: true}, first)
	if err != nil {
		t.Fatalf("clear credentials: %v", err)
	}
	if cleared.Username != "" || cleared.PasswordEnc != "" {
		t.Fatalf("clear credentials left data: %+v", cleared)
	}

	removed, err := svc.normalizeProxy(ProxyInput{NoProxy: "localhost"}, first)
	if err != nil {
		t.Fatalf("remove proxy: %v", err)
	}
	if removed != (storedProxy{}) {
		t.Fatalf("removing all proxies should clear credentials and bypass list: %+v", removed)
	}

	noKey := &Service{}
	wantValidation(t, noKey.normalizeProxyErr(base, storedProxy{}), "VANTAGE_DATA_KEY")
	// URL-only proxy works without a data key.
	if only, err := noKey.normalizeProxy(ProxyInput{HTTPSProxy: "http://proxy.example.com:8080"}, storedProxy{}); err != nil || only.HTTPSProxy != "http://proxy.example.com:8080" {
		t.Fatalf("URL-only proxy without key = %+v, %v", only, err)
	}
}

func (s *Service) normalizeProxyErr(in ProxyInput, prev storedProxy) error {
	_, err := s.normalizeProxy(in, prev)
	return err
}

func TestServiceSaveGetFilesAndRestartFlag(t *testing.T) {
	svc, st, dir := newTestServiceWithStore(t, testKeyHex)
	regsPath := filepath.Join(dir, ".config", "containers", "registries.conf")
	envPath := filepath.Join(dir, "podman-proxy.env")

	initial, err := svc.Get()
	if err != nil {
		t.Fatalf("initial Get: %v", err)
	}
	if initial.Registry.Mode != RegistryOfficial || initial.Registry.PresetMirror != PresetMirrorLocation || initial.UpdatedAt != nil || initial.RestartRequired || !initial.CredentialsAvailable {
		t.Fatalf("unexpected initial settings: %+v", initial)
	}
	if _, err := os.Stat(regsPath); !os.IsNotExist(err) {
		t.Fatalf("initial GET must not create registries.conf: %v", err)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("initial GET must not create proxy env: %v", err)
	}

	saved, err := svc.Save(Update{
		Registry: RegistryInput{Mode: RegistryMirror},
		Proxy: ProxyInput{
			HTTPProxy:  " http://Proxy.Example.com:8080/ ",
			HTTPSProxy: "socks5://proxy.example.com:1080",
			NoProxy:    "localhost, 127.0.0.1, .local",
			Username:   " alice ",
			Password:   "s3cret@pass",
		},
	})
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if saved.Registry.Mode != RegistryMirror || saved.Proxy.HTTPProxy != "http://proxy.example.com:8080" || saved.Proxy.HTTPSProxy != "socks5://proxy.example.com:1080" {
		t.Fatalf("normalized response mismatch: %+v", saved)
	}
	if saved.Proxy.NoProxy != "localhost,127.0.0.1,.local" || saved.Proxy.Username != "alice" || !saved.Proxy.PasswordConfigured {
		t.Fatalf("proxy response mismatch: %+v", saved.Proxy)
	}
	if !saved.RestartRequired || saved.UpdatedAt == nil || !saved.CredentialsAvailable {
		t.Fatalf("saved flags mismatch: %+v", saved)
	}
	rawJSON, _ := json.Marshal(saved)
	for _, forbidden := range []string{"s3cret@pass", "passwordEnc", "enc:v1:", "s3cret%40pass"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("public response leaked %q: %s", forbidden, rawJSON)
		}
	}

	regsData, err := os.ReadFile(regsPath)
	if err != nil {
		t.Fatalf("read registries.conf: %v", err)
	}
	wantRegs, _ := RenderRegistries(RegistryConfig{Mode: RegistryMirror})
	if string(regsData) != string(wantRegs) {
		t.Fatalf("registries.conf mismatch:\n%s", regsData)
	}
	envData, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatalf("read proxy env: %v", err)
	}
	for _, wantLine := range []string{
		"HTTP_PROXY=http://alice:s3cret%40pass@proxy.example.com:8080\n",
		"HTTPS_PROXY=socks5://alice:s3cret%40pass@proxy.example.com:1080\n",
		"NO_PROXY=localhost,127.0.0.1,.local\n",
	} {
		if !strings.Contains(string(envData), wantLine) {
			t.Fatalf("proxy env missing %q:\n%s", wantLine, envData)
		}
	}
	if strings.Contains(string(envData), "s3cret@pass") {
		t.Fatalf("raw proxy password leaked into env file")
	}
	if runtime.GOOS != "windows" {
		for _, path := range []string{regsPath, envPath} {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatalf("stat %s: %v", path, err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("%s mode = %o, want 600", filepath.Base(path), perm)
			}
		}
	}
	entries, _ := os.ReadDir(filepath.Dir(envPath))
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".vantage-settings-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}

	// The database must hold only ciphertext for the proxy password.
	rawStored, ok, err := store.GetKv(svc.db, kvKey)
	if err != nil || !ok {
		t.Fatalf("read stored settings: ok=%v err=%v", ok, err)
	}
	if strings.Contains(rawStored, "s3cret@pass") || strings.Contains(rawStored, "s3cret%40pass") {
		t.Fatalf("database stored plaintext password: %s", rawStored)
	}
	if !strings.Contains(rawStored, "enc:v1:") {
		t.Fatalf("database missing encrypted password: %s", rawStored)
	}

	// A fresh service reads the same persisted state and can keep the password.
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":        "demo",
		"DATA_DIR":         dir,
		"VANTAGE_DATA_KEY": testKeyHex,
		"DEMO_SEED_FLOWS":  "false",
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	reloaded, err := New(&cfg, st)
	if err != nil {
		t.Fatalf("reloaded service: %v", err)
	}
	got, err := reloaded.Get()
	if err != nil {
		t.Fatalf("reloaded Get: %v", err)
	}
	if got.Registry.Mode != RegistryMirror || got.Proxy.Username != "alice" || !got.Proxy.PasswordConfigured || !got.RestartRequired || got.UpdatedAt == nil {
		t.Fatalf("persisted settings mismatch after reload: %+v", got)
	}

	// Same settings: files unchanged and no new restart reminder.
	again, err := svc.Save(Update{
		Registry: RegistryInput{Mode: RegistryMirror},
		Proxy: ProxyInput{
			HTTPProxy:  "http://proxy.example.com:8080",
			HTTPSProxy: "socks5://proxy.example.com:1080",
			NoProxy:    "localhost,127.0.0.1,.local",
			Username:   "alice",
		},
	})
	if err != nil {
		t.Fatalf("idempotent save: %v", err)
	}
	if again.Proxy.HTTPProxy != saved.Proxy.HTTPProxy || !again.Proxy.PasswordConfigured || !again.RestartRequired {
		t.Fatalf("idempotent save mismatch: %+v", again)
	}

	acked, err := svc.AckRestart()
	if err != nil {
		t.Fatalf("AckRestart: %v", err)
	}
	if acked.RestartRequired || !acked.Proxy.PasswordConfigured || acked.Proxy.HTTPProxy != "http://proxy.example.com:8080" {
		t.Fatalf("ack mismatch: %+v", acked)
	}
	again, err = svc.Save(Update{
		Registry: RegistryInput{Mode: RegistryMirror},
		Proxy: ProxyInput{
			HTTPProxy:  "http://proxy.example.com:8080",
			HTTPSProxy: "socks5://proxy.example.com:1080",
			NoProxy:    "localhost,127.0.0.1,.local",
			Username:   "alice",
		},
	})
	if err != nil {
		t.Fatalf("idempotent save after ack: %v", err)
	}
	if again.RestartRequired {
		t.Fatalf("identical save after ack must not re-arm restartRequired")
	}

	// Clearing credentials keeps the proxy URLs but removes userinfo.
	cleared, err := svc.Save(Update{
		Registry: RegistryInput{Mode: RegistryCustom, Custom: "mirror.example.com:5000"},
		Proxy: ProxyInput{
			HTTPProxy:        "http://proxy.example.com:8080",
			ClearCredentials: true,
		},
	})
	if err != nil {
		t.Fatalf("clear credentials save: %v", err)
	}
	if cleared.Proxy.PasswordConfigured || cleared.Proxy.Username != "" || !cleared.RestartRequired || cleared.Registry.Custom != "mirror.example.com:5000" {
		t.Fatalf("cleared settings mismatch: %+v", cleared)
	}
	envData, _ = os.ReadFile(envPath)
	if strings.Contains(string(envData), "@") || !strings.Contains(string(envData), "HTTP_PROXY=http://proxy.example.com:8080\n") {
		t.Fatalf("env after clearing credentials unexpected:\n%s", envData)
	}
	customRegs, _ := RenderRegistries(RegistryConfig{Mode: RegistryCustom, Custom: "mirror.example.com:5000"})
	regsData, _ = os.ReadFile(regsPath)
	if string(regsData) != string(customRegs) {
		t.Fatalf("custom registries.conf mismatch:\n%s", regsData)
	}

	// Removing all proxy URLs deletes the env file and clears bypass/credential state.
	removed, err := svc.Save(Update{Registry: RegistryInput{Mode: RegistryOfficial}, Proxy: ProxyInput{NoProxy: "localhost"}})
	if err != nil {
		t.Fatalf("remove proxy save: %v", err)
	}
	if removed.Proxy.HTTPProxy != "" || removed.Proxy.HTTPSProxy != "" || removed.Proxy.NoProxy != "" || removed.Proxy.PasswordConfigured || !removed.RestartRequired {
		t.Fatalf("removed proxy response mismatch: %+v", removed.Proxy)
	}
	if _, err := os.Stat(envPath); !os.IsNotExist(err) {
		t.Fatalf("proxy env should be removed, stat err=%v", err)
	}
	officialRegs, _ := RenderRegistries(RegistryConfig{Mode: RegistryOfficial})
	regsData, _ = os.ReadFile(regsPath)
	if string(regsData) != string(officialRegs) {
		t.Fatalf("official registries.conf mismatch:\n%s", regsData)
	}
}

func TestImportExistingRegistriesConf(t *testing.T) {
	cases := []struct {
		name    string
		content string
		mode    string
		custom  string
	}{
		{
			name:    "example file with commented mirror is official",
			content: "# comment\nunqualified-search-registries = [\"docker.io\"]\n\n[[registry]]\nlocation = \"docker.io\"\n\n# [[registry.mirror]]\n# location = \"docker.m.daocloud.io\"\n",
			mode:    RegistryOfficial,
		},
		{
			name:    "manually hardcoded daocloud mirror",
			content: "unqualified-search-registries = [\"docker.io\"]\n[[registry]]\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"docker.m.daocloud.io\" # public mirror\n",
			mode:    RegistryMirror,
		},
		{
			name:    "manually hardcoded custom mirror",
			content: "[[registry]]\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = 'registry.lan:5000'\n",
			mode:    RegistryCustom,
			custom:  "registry.lan:5000",
		},
		{
			name:    "unsafe mirror falls back to official",
			content: "[[registry.mirror]]\nlocation = \"evil\\\"\\n\"\n",
			mode:    RegistryOfficial,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, dir := newTestService(t, testKeyHex)
			path := filepath.Join(dir, ".config", "containers", "registries.conf")
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatalf("write existing registries.conf: %v", err)
			}
			got, err := svc.Get()
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			if got.Registry.Mode != tc.mode || got.Registry.Custom != tc.custom || got.UpdatedAt != nil {
				t.Fatalf("imported registry = %+v, want mode=%s custom=%s updatedAt=nil", got.Registry, tc.mode, tc.custom)
			}
			// GET must not overwrite the existing manual file.
			data, _ := os.ReadFile(path)
			if string(data) != tc.content {
				t.Fatalf("Get modified existing registries.conf")
			}
		})
	}
}

func TestNoDataKeyRejectsCredentialsOnly(t *testing.T) {
	svc, _ := newTestService(t, "")
	if svc.key != nil {
		t.Fatalf("empty VANTAGE_DATA_KEY should leave key nil")
	}
	got, err := svc.Get()
	if err != nil || got.CredentialsAvailable {
		t.Fatalf("credentialsAvailable = %+v, %v", got, err)
	}
	saved, err := svc.Save(Update{
		Registry: RegistryInput{Mode: RegistryCustom, Custom: "mirror.example.com"},
		Proxy:    ProxyInput{HTTPProxy: "http://proxy.example.com:8080", NoProxy: "localhost"},
	})
	if err != nil {
		t.Fatalf("URL-only proxy without key: %v", err)
	}
	if saved.Proxy.HTTPProxy != "http://proxy.example.com:8080" || saved.Proxy.PasswordConfigured || saved.CredentialsAvailable {
		t.Fatalf("no-key URL-only response mismatch: %+v", saved)
	}
	wantValidation(t, svc.saveErr(Update{
		Registry: RegistryInput{Mode: RegistryOfficial},
		Proxy:    ProxyInput{HTTPProxy: "http://proxy.example.com:8080", Username: "alice", Password: "secret"},
	}), "VANTAGE_DATA_KEY")
}

func (s *Service) saveErr(in Update) error {
	_, err := s.Save(in)
	return err
}
