package config

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"vantage/internal/model"
)

func TestDefaults(t *testing.T) {
	cfg, err := LoadMap(map[string]string{"DATA_DIR": t.TempDir()})
	if err != nil {
		t.Fatalf("LoadMap: %v", err)
	}
	if cfg.Mode != model.ModeDemo || cfg.Product != "Vantage" || cfg.Version != "0.1.0" {
		t.Fatalf("unexpected identity: %+v", cfg)
	}
	if cfg.Host != "127.0.0.1" || cfg.Port != 8787 || cfg.ConfirmSeconds != 90 || cfg.SessionTTLHours != 12 {
		t.Fatalf("unexpected defaults host=%s port=%d confirm=%d ttl=%d", cfg.Host, cfg.Port, cfg.ConfirmSeconds, cfg.SessionTTLHours)
	}
	if !cfg.CSRFRequireHeader || cfg.CookieSecure || cfg.TrustProxy {
		t.Fatalf("unexpected security defaults")
	}
	if len(cfg.DemoAccounts) != 3 || cfg.DemoAccounts[0].Password != "admin" || cfg.DemoAccounts[1].Password != "ops-demo" || cfg.DemoAccounts[2].Password != "view-demo" {
		t.Fatalf("demo accounts: %+v", cfg.DemoAccounts)
	}
	if !cfg.WebAuthn.Enabled || cfg.WebAuthn.RPID != "localhost" || cfg.WebAuthn.RPName != "Vantage" || cfg.WebAuthn.TimeoutMs != 60000 {
		t.Fatalf("webauthn defaults: %+v", cfg.WebAuthn)
	}
	if len(cfg.WebAuthn.Origins) != 2 || cfg.WebAuthn.Origins[0] != "http://localhost:8787" || cfg.WebAuthn.Origins[1] != "http://localhost:8799" {
		t.Fatalf("webauthn origins: %+v", cfg.WebAuthn.Origins)
	}
	if cfg.MfaPolicy != model.MfaPolicyOptional || cfg.AdminUser != "admin" || cfg.AuditRetentionDays != 180 || cfg.AuditMaxRows != 200000 {
		t.Fatalf("policy defaults wrong: %+v", cfg)
	}
	if !cfg.Containers.Enabled || cfg.Containers.DefaultBindIP != "127.0.0.1" || cfg.Containers.Host != "" || cfg.Containers.PublicHost != "" {
		t.Fatalf("container defaults wrong: %+v", cfg.Containers)
	}
	if cfg.Registry.APIURL != "https://hub.docker.com" || cfg.Registry.TimeoutMs != 8000 {
		t.Fatalf("registry defaults wrong: %+v", cfg.Registry)
	}
	if cfg.Netflow.Host != "127.0.0.1" || cfg.Netflow.Port != nil {
		t.Fatalf("netflow defaults wrong: %+v", cfg.Netflow)
	}
	if cfg.IsDemo() != true || cfg.DemoSeedFlows() != true {
		t.Fatalf("mode helpers wrong")
	}
	if filepath.Base(cfg.DBPath) != "vantage.sqlite" || !strings.HasPrefix(cfg.DBPath, cfg.DataDir) {
		t.Fatalf("db path: %s", cfg.DBPath)
	}
}

func TestLiveValidation(t *testing.T) {
	base := func() map[string]string {
		return map[string]string{
			"DATA_DIR":                 t.TempDir(),
			"VYOS_MODE":                "live",
			"VYOS_API_URL":             "https://router.example.test",
			"VYOS_API_KEY":             "a-real-long-api-key-value",
			"DASHBOARD_ADMIN_PASSWORD": "a-real-long-admin-password",
		}
	}
	cfg, err := LoadMap(base())
	if err != nil {
		t.Fatalf("valid live config: %v", err)
	}
	if cfg.Mode != model.ModeLive || cfg.Containers.Enabled || cfg.Containers.Host != "" {
		t.Fatalf("live container integration must default to disabled: mode=%s containers=%+v", cfg.Mode, cfg.Containers)
	}
	for _, optOut := range []string{"disabled", "off", "none"} {
		env := base()
		env["PODMAN_HOST"] = optOut
		cfg, err := LoadMap(env)
		if err != nil || cfg.Containers.Enabled || cfg.Containers.Host != "" {
			t.Fatalf("explicit %q must disable containers: cfg=%+v err=%v", optOut, cfg.Containers, err)
		}
	}
	// A dedicated per-service rootless socket works without any host-wide Podman dependency.
	explicit := base()
	explicit["PODMAN_HOST"] = "unix:///run/user/999/podman/podman.sock"
	cfg, err = LoadMap(explicit)
	if err != nil || !cfg.Containers.Enabled || cfg.Containers.Host != explicit["PODMAN_HOST"] {
		t.Fatalf("explicit socket was not enabled: cfg=%+v err=%v", cfg.Containers, err)
	}
	automatic := base()
	automatic["PODMAN_HOST"] = "auto"
	cfg, err = LoadMap(automatic)
	if err != nil || !cfg.Containers.Enabled || cfg.Containers.Host == "" {
		t.Fatalf("auto should resolve to platform socket: cfg=%+v err=%v", cfg.Containers, err)
	}
	wantScheme := "unix://"
	if runtime.GOOS == "windows" {
		wantScheme = "npipe://"
	}
	if !strings.HasPrefix(cfg.Containers.Host, wantScheme) {
		t.Fatalf("%s socket expected on this platform for auto: %s", wantScheme, cfg.Containers.Host)
	}
	cases := []struct {
		name   string
		mutate func(map[string]string)
		want   string
	}{
		{"missing url", func(m map[string]string) { delete(m, "VYOS_API_URL") }, "实时模式需要设置 VYOS_API_URL 与 VYOS_API_KEY"},
		{"missing key", func(m map[string]string) { delete(m, "VYOS_API_KEY") }, "实时模式需要设置 VYOS_API_URL 与 VYOS_API_KEY"},
		{"short admin password", func(m map[string]string) { m["DASHBOARD_ADMIN_PASSWORD"] = "short" }, "至少 12 位"},
		{"plain http", func(m map[string]string) { m["VYOS_API_URL"] = "http://router.example.test" }, "拒绝通过明文 HTTP"},
		{"bad url", func(m map[string]string) { m["VYOS_API_URL"] = "://bad" }, "不是有效的 URL"},
		{"placeholder admin", func(m map[string]string) { m["DASHBOARD_ADMIN_PASSWORD"] = "use-a-long-random-password-here" }, "示例占位值"},
		{"bad mode", func(m map[string]string) { m["VYOS_MODE"] = "staging" }, "仅支持 demo 或 live"},
		{"short ingest token", func(m map[string]string) { m["INGEST_TOKEN"] = "too-short" }, "至少需要 24 个字符"},
		{"bad netflow port", func(m map[string]string) { m["NETFLOW_PORT"] = "70000" }, "1–65535"},
		{"netflow remote without allowlist", func(m map[string]string) { m["NETFLOW_PORT"] = "2055"; m["NETFLOW_HOST"] = "0.0.0.0" }, "NETFLOW_ALLOWED_SOURCES"},
		{"bad netflow source", func(m map[string]string) { m["NETFLOW_ALLOWED_SOURCES"] = "1.2.3" }, "逗号分隔的 IPv4"},
		{"bad mfa policy", func(m map[string]string) { m["MFA_ENFORCEMENT"] = "sometimes" }, "MFA_ENFORCEMENT"},
		{"bad rp id", func(m map[string]string) { m["WEBAUTHN_RP_ID"] = "https://localhost" }, "WEBAUTHN_RP_ID"},
		{"origin trailing slash", func(m map[string]string) { m["WEBAUTHN_ORIGINS"] = "http://localhost:8787/" }, "纯来源"},
		{"origin wrong scheme", func(m map[string]string) { m["WEBAUTHN_ORIGINS"] = "ftp://localhost:8787" }, "仅支持 http:// 或 https://"},
		{"bad public host", func(m map[string]string) { m["CONTAINER_PUBLIC_HOST"] = "https://router" }, "CONTAINER_PUBLIC_HOST"},
		{"bad bind ip", func(m map[string]string) { m["CONTAINER_DEFAULT_BIND_IP"] = "224.0.0.1" }, "CONTAINER_DEFAULT_BIND_IP"},
		{"bad registry scheme", func(m map[string]string) { m["DOCKER_HUB_API_URL"] = "ftp://registry.example" }, "DOCKER_HUB_API_URL"},
		{"plain remote registry", func(m map[string]string) { m["DOCKER_HUB_API_URL"] = "http://registry.example" }, "仅允许回环地址"},
		{"registry credentials in url", func(m map[string]string) { m["DOCKER_HUB_API_URL"] = "https://user:pass@registry.example" }, "DOCKER_HUB_API_URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := base()
			tc.mutate(env)
			_, err := LoadMap(env)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestDemoRemoteRules(t *testing.T) {
	_, err := LoadMap(map[string]string{"DATA_DIR": t.TempDir(), "HOST": "0.0.0.0"})
	if err == nil || !strings.Contains(err.Error(), "演示模式只允许绑定回环地址") {
		t.Fatalf("remote demo should fail: %v", err)
	}
	_, err = LoadMap(map[string]string{"DATA_DIR": t.TempDir(), "HOST": "0.0.0.0", "DEMO_ALLOW_REMOTE": "true"})
	if err == nil || !strings.Contains(err.Error(), "禁止使用内置默认密码") {
		t.Fatalf("remote demo defaults should fail: %v", err)
	}
	cfg, err := LoadMap(map[string]string{
		"DATA_DIR": t.TempDir(), "HOST": "0.0.0.0", "DEMO_ALLOW_REMOTE": "1",
		"DEMO_ADMIN_PASSWORD": "custom-admin-pass", "DEMO_OPERATOR_PASSWORD": "custom-operator-pass", "DEMO_VIEWER_PASSWORD": "custom-viewer-pass",
	})
	if err != nil {
		t.Fatalf("remote demo with custom passwords: %v", err)
	}
	if cfg.Mode != model.ModeDemo {
		t.Fatalf("expected demo")
	}
}

func TestOptionsParsing(t *testing.T) {
	cfg, err := LoadMap(map[string]string{
		"DATA_DIR": t.TempDir(), "PORT": "8799", "HOST": "localhost", "COOKIE_SECURE": "true", "TRUST_PROXY": "1",
		"CSRF_REQUIRE_HEADER": "false", "SESSION_TTL_HOURS": "0", "CONFIRM_SECONDS": "9999", "MFA_ENFORCEMENT": "ALL",
		"VANTAGE_DATA_KEY": "  abc  ", "WEBAUTHN_ENABLED": "false",
		"NETFLOW_PORT": "2055", "NETFLOW_ALLOWED_SOURCES": "10.0.0.2, 10.0.0.3",
		"PODMAN_HOST": "unix:///run/user/1000/podman/podman.sock", "CONTAINER_PUBLIC_HOST": "console.example.com",
		"CONTAINER_DEFAULT_BIND_IP": "10.1.2.3", "PLUGIN_DIR": filepath.Join(t.TempDir(), "plugins"),
		"VYOS_MODE": "vyos", "VYOS_API_URL": "https://vyos.local", "VYOS_API_KEY": "real-api-key-value", "DASHBOARD_ADMIN_PASSWORD": "real-admin-password",
	})
	if err != nil {
		t.Fatalf("LoadMap: %v", err)
	}
	// VYOS_MODE=vyos means live, so the live-only requirement above is satisfied by the provided fields.
	if cfg.Port != 8799 || cfg.Host != "localhost" || !cfg.CookieSecure || !cfg.TrustProxy || cfg.CSRFRequireHeader {
		t.Fatalf("basic overrides wrong: %+v", cfg)
	}
	if cfg.SessionTTLHours != 1 || cfg.ConfirmSeconds != 600 {
		t.Fatalf("clamps wrong ttl=%d confirm=%d", cfg.SessionTTLHours, cfg.ConfirmSeconds)
	}
	if cfg.MfaPolicy != model.MfaPolicyAll || cfg.VantageDataKey != "abc" || cfg.WebAuthn.Enabled {
		t.Fatalf("policy/key/webauthn overrides wrong")
	}
	if cfg.Netflow.Port == nil || *cfg.Netflow.Port != 2055 || len(cfg.Netflow.AllowedSources) != 2 || cfg.Netflow.AllowedSources[1] != "10.0.0.3" {
		t.Fatalf("netflow overrides wrong: %+v", cfg.Netflow)
	}
	if cfg.Containers.PublicHost != "console.example.com" || cfg.Containers.DefaultBindIP != "10.1.2.3" || cfg.Containers.Host != "unix:///run/user/1000/podman/podman.sock" {
		t.Fatalf("container overrides wrong: %+v", cfg.Containers)
	}
}

func TestDataKeyAndWebDir(t *testing.T) {
	cfg, err := LoadMap(map[string]string{
		"DATA_DIR": t.TempDir(), "VYOS_MODE": "live", "VYOS_API_URL": "https://vyos.local", "VYOS_API_KEY": "a-real-api-key", "DASHBOARD_ADMIN_PASSWORD": "a-real-admin-password",
		"DB_PATH": filepath.Join(t.TempDir(), "custom.sqlite"), "VANTAGE_WEB_DIR": t.TempDir(),
	})
	if err != nil {
		t.Fatalf("LoadMap: %v", err)
	}
	if filepath.Base(cfg.DBPath) != "custom.sqlite" {
		t.Fatalf("DB_PATH not honored: %s", cfg.DBPath)
	}
	if cfg.WebDir == "" || !filepath.IsAbs(cfg.WebDir) {
		t.Fatalf("WebDir should be absolute: %s", cfg.WebDir)
	}
}
