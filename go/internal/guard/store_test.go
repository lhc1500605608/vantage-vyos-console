package guard

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"vantage/internal/vyos"
)

func TestSnapshotPromotionRotatesTenAndKeepsLatest(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	base := time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC)
	var latest SnapshotInfo
	for i := 0; i < 12; i++ {
		snapshot := vyos.Snapshot{
			Fingerprint: "fp-" + string(rune('a'+i)),
			Commands:    []byte("set interfaces ethernet eth0 description 'snap-" + string(rune('a'+i)) + "'\n"),
		}
		info, err := store.Promote(snapshot, "tx-rotation-"+string(rune('a'+i)), base.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatalf("Promote %d: %v", i, err)
		}
		latest = info
	}
	entries, err := os.ReadDir(store.SnapshotsDir)
	if err != nil {
		t.Fatal(err)
	}
	lkgFiles := []string{}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), "lkg-") && strings.HasSuffix(entry.Name(), ".boot") {
			lkgFiles = append(lkgFiles, entry.Name())
			if runtime.GOOS != "windows" {
				info, _ := entry.Info()
				if info.Mode().Perm() != 0o600 {
					t.Errorf("snapshot %s mode = %o, want 0600", entry.Name(), info.Mode().Perm())
				}
			}
		}
	}
	if len(lkgFiles) != 10 {
		t.Fatalf("retained %d lkg snapshot files, want 10: %v", len(lkgFiles), lkgFiles)
	}
	for _, old := range []string{"lkg-20261228T060000.000000000Z-rotation.boot", "lkg-20261228T060001.000000000Z-rotation.boot"} {
		if _, err := os.Stat(filepath.Join(store.SnapshotsDir, old)); !os.IsNotExist(err) {
			t.Errorf("oldest snapshot %s should have been pruned", old)
		}
	}
	list, err := store.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 10 || list[0].Name != latest.Name || list[0].Fingerprint != "fp-l" {
		t.Fatalf("unexpected retained list head=%+v len=%d", list[0], len(list))
	}
	info, data, err := store.Latest()
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != latest.Name || info.Fingerprint != "fp-l" || !strings.Contains(string(data), "snap-l") {
		t.Fatalf("Latest resolved wrong snapshot: %+v data=%q", info, data)
	}
	if runtime.GOOS != "windows" {
		target, err := os.Readlink(filepath.Join(store.SnapshotsDir, "lkg.boot"))
		if err != nil {
			t.Fatalf("lkg.boot must be a symlink on Unix: %v", err)
		}
		if target != latest.Name {
			t.Fatalf("lkg.boot -> %s, want %s", target, latest.Name)
		}
	}
}

func TestPromotePersistsNativeLoadableAndCommandsSidecar(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	native := "interfaces {\n    ethernet eth0 {\n        address \"192.0.2.2/24\"\n    }\n}\n"
	commands := "set interfaces ethernet eth0 address '192.0.2.2/24'\n"
	info, err := store.Promote(vyos.Snapshot{Fingerprint: "fp-native", Commands: []byte(commands), ConfigNative: []byte(native)}, "tx-native", time.Date(2026, 12, 28, 6, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	latest, data, err := store.Latest()
	if err != nil {
		t.Fatal(err)
	}
	if latest.Name != info.Name || string(data) != native {
		t.Fatalf(".boot must contain native loadable config, got %q", data)
	}
	sidecar, err := store.ReadLKGCommands(info.Name)
	if err != nil || string(sidecar) != commands {
		t.Fatalf("commands sidecar mismatch: %q err=%v", sidecar, err)
	}
	list, _ := store.List()
	if len(list) != 1 || list[0].Name != info.Name || list[0].Size != int64(len(native)) {
		t.Fatalf("sidecar must not be listed as a snapshot: %+v", list)
	}
	if _, err := store.ReadLKGCommands("../journal.json"); err == nil {
		t.Fatal("sidecar traversal must be rejected")
	}
}

func TestPreSnapshotNamesAndTraversalRejected(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.SavePreSnapshot("../escape", []byte("x\n")); err == nil {
		t.Fatal("traversal tx id must be rejected")
	}
	if _, err := store.SavePreSnapshot("tx-empty", nil); err == nil {
		t.Fatal("empty snapshot must be rejected")
	}
	name, err := store.SavePreSnapshot("tx-abc", []byte("set system host-name 'x'\n"))
	if err != nil {
		t.Fatal(err)
	}
	path, err := store.PreSnapshotPath(name)
	if err != nil || !strings.HasSuffix(path, name) {
		t.Fatalf("PreSnapshotPath failed: %q %v", path, err)
	}
	for _, bad := range []string{"../journal.json", "tx-pre-../x.boot", "lkg.boot", "tx-pre-.boot"} {
		if _, err := store.PreSnapshotPath(bad); err == nil {
			t.Errorf("invalid pre snapshot name %q accepted", bad)
		}
	}
	raw, _ := os.ReadFile(filepath.Join(store.SnapshotsDir, name))
	if !strings.Contains(string(raw), "host-name") {
		t.Fatal("saved pre snapshot content mismatch")
	}
}

func TestJournalCorruptionFailsClosed(t *testing.T) {
	store, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.JournalPath, []byte(`{"version":1,"state":"PROBATION"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadJournal(); err == nil || !strings.Contains(err.Error(), "corrupt") {
		t.Fatalf("expected corrupt active journal rejection, got %v", err)
	}
	if err := os.WriteFile(store.JournalPath, []byte(`{"version":1,"state":"BOGUS"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.LoadJournal(); err == nil {
		t.Fatal("unknown state must fail closed")
	}
}

func TestParseProcNetListenersIgnoresLoopbackOnly(t *testing.T) {
	sample := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0
   1: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0
   2: 00000000000000000000000001000000:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0
   3: 0100007F:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11 1 0 100 0 0 10 0
`
	listeners, err := ParseProcNetListeners(strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if len(listeners) != 4 {
		t.Fatalf("expected 4 listeners, got %+v", listeners)
	}
	ok, missing := PortsListening(listeners, []int{22, 443, 8080})
	if ok || len(missing) != 1 || missing[0] != 8080 {
		t.Fatalf("loopback-only 8080 must not count; ok=%t missing=%v", ok, missing)
	}
	ok, missing = PortsListening(listeners, []int{22, 443})
	if !ok || len(missing) != 0 {
		t.Fatalf("wildcard 22/443 should count: ok=%t missing=%v", ok, missing)
	}
	if listeners[0].Address != "::" || listeners[2].Address != "::1" || listeners[3].Address != "127.0.0.1" || !listeners[3].Loopback {
		t.Fatalf("address decoding wrong: %+v", listeners)
	}
	summary := SummarizeListeners(listeners, []int{22})
	if len(summary) != 1 || summary[0].Port != 22 {
		t.Fatalf("unexpected summary %+v", summary)
	}
}

func TestConfigValidationAndEnvironment(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Probation != 40*time.Second || cfg.ConfirmMinutes != 2 || cfg.Interface != "eth0" || len(cfg.ManagementPorts) != 2 {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	env := map[string]string{
		"VANTAGE_GUARD_INTERFACE":        "eth1",
		"VANTAGE_GUARD_MANAGEMENT_IPS":   "192.0.2.10/24, 2001:db8::10",
		"VANTAGE_GUARD_MANAGEMENT_PORTS": "22, 8443,22",
		"VANTAGE_GUARD_CONFIRM_MINUTES":  "1",
		"VANTAGE_GUARD_PROBATION":        "35s",
		"VANTAGE_GUARD_PROBE_INTERVAL":   "2s",
		"VANTAGE_GUARD_FAIL_THRESHOLD":   "4",
	}
	if err := cfg.ApplyEnv(func(key string) string { return env[key] }); err != nil {
		t.Fatal(err)
	}
	if cfg.Interface != "eth1" || len(cfg.ManagementIPs) != 2 || len(cfg.ManagementPorts) != 2 || cfg.ManagementPorts[1] != 8443 || cfg.Probation != 35*time.Second || cfg.ProbeInterval != 2*time.Second || cfg.FailThreshold != 4 {
		t.Fatalf("environment overlay failed: %+v", cfg)
	}
	if cfg.Validate() != nil {
		t.Fatalf("valid overlay rejected: %v", cfg.Validate())
	}
	bad := cfg
	bad.Probation = 51 * time.Second
	if bad.Validate() == nil {
		t.Fatal("probation ending less than 10s before native timer must be rejected")
	}
	if _, err := ParsePortList("22,notaport"); err == nil {
		t.Fatal("invalid port must fail")
	}
	if _, err := ParseIPList("999.1.1.1"); err == nil {
		t.Fatal("invalid IP must fail")
	}
	badName := cfg
	badName.Interface = "eth0; reboot"
	if badName.Validate() == nil {
		t.Fatal("interface injection must be rejected")
	}
}

func TestRedactedSetDiff(t *testing.T) {
	current := []byte("set interfaces ethernet eth0 description 'old'\nset service https api keys id vantage key 'oldsecret'\nset system host-name 'r1'\n")
	target := []byte("set interfaces ethernet eth0 description 'new'\nset service https api keys id vantage key 'newsecret'\nset system host-name 'r1'\nset interfaces loopback lo\n")
	lines, truncated := RedactedSetDiff(current, target)
	if truncated {
		t.Fatal("small diff should not be truncated")
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "- set interfaces ethernet eth0 description 'old'") || !strings.Contains(joined, "+ set interfaces ethernet eth0 description 'new'") {
		t.Fatalf("description diff missing: %s", joined)
	}
	if strings.Contains(joined, "oldsecret") || strings.Contains(joined, "newsecret") {
		t.Fatalf("secret values leaked in diff preview: %s", joined)
	}
	if !strings.Contains(joined, "+ set interfaces loopback lo") {
		t.Fatalf("added line missing: %s", joined)
	}
	if strings.Contains(joined, "system host-name 'r1'") && strings.Contains(joined, "+ set system") {
		t.Fatalf("unchanged line should not appear as addition: %s", joined)
	}
	same, _ := RedactedSetDiff(current, current)
	if len(same) != 0 {
		t.Fatalf("identical configs should have no diff: %v", same)
	}
}
