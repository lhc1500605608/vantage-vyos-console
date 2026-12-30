package config

import "testing"

func TestBackupGuardSocketResolution(t *testing.T) {
	cases := []struct {
		name    string
		env     map[string]string
		want    string
		wantErr bool
	}{
		{"default", map[string]string{}, "/run/vantage/guardd-api.sock", false},
		{"explicit socket", map[string]string{"VANTAGE_GUARD_SOCKET": "/run/custom/guard.sock"}, "/run/custom/guard.sock", false},
		{"off disables", map[string]string{"VANTAGE_GUARD_SOCKET": "off"}, "", false},
		{"disabled disables", map[string]string{"VANTAGE_GUARD_SOCKET": "disabled"}, "", false},
		{"none disables", map[string]string{"VANTAGE_GUARD_SOCKET": "none"}, "", false},
		{"direct disables", map[string]string{"VANTAGE_GUARD_SOCKET": "direct"}, "", false},
		{"relative rejected", map[string]string{"VANTAGE_GUARD_SOCKET": "run/guard.sock"}, "", true},
		{"dotdot rejected", map[string]string{"VANTAGE_GUARD_SOCKET": "/run/../etc/guard.sock"}, "", true},
		{"control char rejected", map[string]string{"VANTAGE_GUARD_SOCKET": "/run/guard\n.sock"}, "", true},
		{"too long rejected", map[string]string{"VANTAGE_GUARD_SOCKET": "/run/" + string(make([]byte, 220))}, "", true},
	}
	for _, tc := range cases {
		values := map[string]string{
			"VYOS_MODE":       "demo",
			"DATA_DIR":        t.TempDir(),
			"HOST":            "127.0.0.1",
			"DEMO_SEED_FLOWS": "false",
		}
		for k, v := range tc.env {
			values[k] = v
		}
		cfg, err := LoadMap(values)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("%s: expected a configuration error", tc.name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: LoadMap: %v", tc.name, err)
		}
		if cfg.BackupSocket != tc.want {
			t.Fatalf("%s: BackupSocket = %q, want %q", tc.name, cfg.BackupSocket, tc.want)
		}
	}

	// ALERT_GUARD_SOCKET only affects the alerts feed; it must never redirect
	// the backup module away from VANTAGE_GUARD_SOCKET.
	cfg, err := LoadMap(map[string]string{
		"VYOS_MODE":          "demo",
		"DATA_DIR":           t.TempDir(),
		"HOST":               "127.0.0.1",
		"DEMO_SEED_FLOWS":    "false",
		"ALERT_GUARD_SOCKET": "off",
	})
	if err != nil {
		t.Fatalf("LoadMap with ALERT_GUARD_SOCKET=off: %v", err)
	}
	if cfg.Alerts.GuardSocket != "" {
		t.Fatalf("alerts guard socket should be disabled, got %q", cfg.Alerts.GuardSocket)
	}
	if cfg.BackupSocket != "/run/vantage/guardd-api.sock" {
		t.Fatalf("backup socket must not follow ALERT_GUARD_SOCKET, got %q", cfg.BackupSocket)
	}
}
