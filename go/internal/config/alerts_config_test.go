package config

import (
	"strings"
	"testing"
)

func TestAlertsConfigDefaultsAndOverrides(t *testing.T) {
	cfg, err := LoadMap(map[string]string{})
	if err != nil {
		t.Fatalf("LoadMap defaults: %v", err)
	}
	a := cfg.Alerts
	if a.Configured() || a.WebhookURL != "" || a.WebhookSecret != "" {
		t.Fatalf("webhook must default to disabled: %+v", a)
	}
	if a.MinSeverity != "warning" || a.MemoryPercent != 90 || a.DiskPercent != 90 || a.TemperatureC != 80 ||
		a.CooldownSeconds != 900 || a.TimeoutMs != 5000 || a.IntervalSeconds != 60 ||
		a.RetryBaseSeconds != 5 || a.RetryMaxSeconds != 300 || a.MaxAttempts != 8 {
		t.Fatalf("unexpected alert defaults: %+v", a)
	}
	if a.Instance != "Edge Network" {
		t.Errorf("instance default = %q, want ROUTER_SITE fallback", a.Instance)
	}

	cfg, err = LoadMap(map[string]string{
		"ALERT_WEBHOOK_URL":        "https://hooks.example.test/services/T000/B000/secret-path?token=abc",
		"ALERT_WEBHOOK_SECRET":     "signing-secret",
		"ALERT_MIN_SEVERITY":       "CRITICAL",
		"ALERT_MEMORY_PERCENT":     "85.5",
		"ALERT_DISK_PERCENT":       "80",
		"ALERT_TEMP_C":             "75",
		"ALERT_COOLDOWN_SECONDS":   "60",
		"ALERT_TIMEOUT_MS":         "1500",
		"ALERT_INTERVAL_SECONDS":   "30",
		"ALERT_RETRY_BASE_SECONDS": "2",
		"ALERT_RETRY_MAX_SECONDS":  "60",
		"ALERT_MAX_ATTEMPTS":       "3",
		"ALERT_INSTANCE":           "edge-prod-1",
		"ROUTER_SITE":              "Should Not Win",
	})
	if err != nil {
		t.Fatalf("LoadMap overrides: %v", err)
	}
	a = cfg.Alerts
	if !a.Configured() || a.WebhookSecret != "signing-secret" || a.MinSeverity != "critical" || a.MemoryPercent != 85.5 ||
		a.DiskPercent != 80 || a.TemperatureC != 75 || a.CooldownSeconds != 60 || a.TimeoutMs != 1500 ||
		a.IntervalSeconds != 30 || a.RetryBaseSeconds != 2 || a.RetryMaxSeconds != 60 || a.MaxAttempts != 3 || a.Instance != "edge-prod-1" {
		t.Fatalf("override mismatch: %+v", a)
	}

	// Loopback HTTP is allowed for local tests; HTTP to any other host is not.
	for _, raw := range []string{"http://127.0.0.1:9999/hook", "http://localhost:8080/hook", "http://[::1]:8080/hook", "https://example.test/hook"} {
		if _, err := LoadMap(map[string]string{"ALERT_WEBHOOK_URL": raw}); err != nil {
			t.Errorf("valid URL %q rejected: %v", raw, err)
		}
	}
}

func TestAlertsConfigValidation(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"plain http remote", map[string]string{"ALERT_WEBHOOK_URL": "http://hooks.example.test/hook"}, "必须使用 https://"},
		{"ftp scheme", map[string]string{"ALERT_WEBHOOK_URL": "ftp://hooks.example.test/hook"}, "仅支持 https://"},
		{"userinfo", map[string]string{"ALERT_WEBHOOK_URL": "https://user:pass@hooks.example.test/hook"}, "用户名或密码"},
		{"missing host", map[string]string{"ALERT_WEBHOOK_URL": "https:///hook"}, "不是有效的 URL"},
		{"bad severity", map[string]string{"ALERT_MIN_SEVERITY": "debug"}, "ALERT_MIN_SEVERITY"},
		{"memory zero", map[string]string{"ALERT_MEMORY_PERCENT": "0"}, "ALERT_MEMORY_PERCENT"},
		{"memory too high", map[string]string{"ALERT_MEMORY_PERCENT": "101"}, "超出允许范围"},
		{"memory not number", map[string]string{"ALERT_MEMORY_PERCENT": "abc"}, "必须是数字"},
		{"memory NaN", map[string]string{"ALERT_MEMORY_PERCENT": "NaN"}, "必须是数字"},
		{"disk too high", map[string]string{"ALERT_DISK_PERCENT": "101"}, "超出允许范围"},
		{"temp zero", map[string]string{"ALERT_TEMP_C": "0"}, "超出允许范围"},
		{"temp too high", map[string]string{"ALERT_TEMP_C": "250"}, "超出允许范围"},
		{"cooldown negative", map[string]string{"ALERT_COOLDOWN_SECONDS": "-1"}, "超出允许范围"},
		{"cooldown not int", map[string]string{"ALERT_COOLDOWN_SECONDS": "1.5"}, "必须是整数"},
		{"timeout low", map[string]string{"ALERT_TIMEOUT_MS": "100"}, "超出允许范围"},
		{"timeout high", map[string]string{"ALERT_TIMEOUT_MS": "60000"}, "超出允许范围"},
		{"interval low", map[string]string{"ALERT_INTERVAL_SECONDS": "1"}, "超出允许范围"},
		{"retry base zero", map[string]string{"ALERT_RETRY_BASE_SECONDS": "0"}, "超出允许范围"},
		{"retry max below base", map[string]string{"ALERT_RETRY_BASE_SECONDS": "10", "ALERT_RETRY_MAX_SECONDS": "5"}, "ALERT_RETRY_MAX_SECONDS"},
		{"max attempts zero", map[string]string{"ALERT_MAX_ATTEMPTS": "0"}, "超出允许范围"},
		{"max attempts huge", map[string]string{"ALERT_MAX_ATTEMPTS": "51"}, "超出允许范围"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := LoadMap(tc.env)
			if err == nil {
				t.Fatalf("expected configuration error, got nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.want)
			}
		})
	}
	// A disabled webhook with valid thresholds still validates.
	if _, err := LoadMap(map[string]string{"ALERT_MEMORY_PERCENT": "80", "ALERT_MIN_SEVERITY": "info"}); err != nil {
		t.Fatalf("disabled webhook with valid thresholds rejected: %v", err)
	}
}

func TestAlertsGuardSocketResolution(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"default", map[string]string{}, "/run/vantage/guardd-api.sock"},
		{"explicit alert guard socket", map[string]string{"ALERT_GUARD_SOCKET": "/run/custom/guard.sock"}, "/run/custom/guard.sock"},
		{"fallback to VANTAGE_GUARD_SOCKET", map[string]string{"VANTAGE_GUARD_SOCKET": "/run/other/guard.sock"}, "/run/other/guard.sock"},
		{"alert overrides VANTAGE", map[string]string{"ALERT_GUARD_SOCKET": "/run/a.sock", "VANTAGE_GUARD_SOCKET": "/run/b.sock"}, "/run/a.sock"},
		{"alert off disables", map[string]string{"ALERT_GUARD_SOCKET": "off", "VANTAGE_GUARD_SOCKET": "/run/other/guard.sock"}, ""},
		{"alert disabled token", map[string]string{"ALERT_GUARD_SOCKET": "disabled"}, ""},
		{"VANTAGE direct disables alerts guard read", map[string]string{"VANTAGE_GUARD_SOCKET": "direct"}, ""},
		{"VANTAGE off disables alerts guard read", map[string]string{"VANTAGE_GUARD_SOCKET": "off"}, ""},
		{"VANTAGE socket fallback when alert unset", map[string]string{"ALERT_GUARD_SOCKET": "", "VANTAGE_GUARD_SOCKET": "/run/other/guard.sock"}, "/run/other/guard.sock"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := LoadMap(tc.env)
			if err != nil {
				t.Fatalf("LoadMap: %v", err)
			}
			if cfg.Alerts.GuardSocket != tc.want {
				t.Fatalf("GuardSocket = %q, want %q", cfg.Alerts.GuardSocket, tc.want)
			}
		})
	}
	for _, bad := range []string{"relative/guard.sock", "guardd-api.sock", "/run/../etc/guard.sock", "/run/guard\n.sock", "/" + strings.Repeat("a", 210)} {
		if _, err := LoadMap(map[string]string{"ALERT_GUARD_SOCKET": bad}); err == nil {
			t.Errorf("invalid ALERT_GUARD_SOCKET %q accepted", bad)
		}
	}
}

func TestValidateWebhookURL(t *testing.T) {
	for _, raw := range []string{"", "  ", "https://hooks.example.test/hook", "http://127.0.0.1:9999/hook", "http://localhost:8080/hook", "http://[::1]:8080/hook"} {
		if err := ValidateWebhookURL(raw); err != nil {
			t.Errorf("ValidateWebhookURL(%q) = %v, want nil", raw, err)
		}
	}
	cases := map[string]string{
		"http://hooks.example.test/hook":                          "必须使用 https://",
		"ftp://hooks.example.test/hook":                           "仅支持 https://",
		"https://user:pass@hooks.example.test/hook":               "用户名或密码",
		"https:///hook":                                           "不是有效的 URL",
		"https://hooks.example.test/" + strings.Repeat("a", 2050): "过长",
	}
	for raw, want := range cases {
		err := ValidateWebhookURL(raw)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateWebhookURL(%q) = %v, want substring %q", raw, err, want)
		}
		if err != nil && (strings.Contains(err.Error(), "user:pass") || strings.Contains(err.Error(), "hooks.example.test")) {
			t.Errorf("ValidateWebhookURL error echoed the URL: %v", err)
		}
	}
}

func TestAlertsConfigValidateDirect(t *testing.T) {
	cfg := DefaultAlertsConfig()
	if cfg.Configured() {
		t.Fatal("default config must be disabled")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default Validate: %v", err)
	}
	cfg.WebhookURL = "http://example.test/hook"
	if err := cfg.Validate(); err == nil {
		t.Fatal("remote http must be rejected")
	}
	cfg.WebhookURL = "http://127.0.0.1:9999/hook?token=secret"
	cfg.WebhookSecret = "secret"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback http should validate: %v", err)
	}
}
