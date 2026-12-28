package ops

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const tailscaleFixture = `{
  "Version": "1.80.0-t123",
  "BackendState": "Running",
  "MagicDNSSuffix": "example.ts.net",
  "CurrentTailnet": {"Name": "example.ts.net", "MagicDNSSuffix": "example.ts.net"},
  "Health": ["warning one"],
  "AuthKey": "auth-not-leaked",
  "User": {"42": {"ID": 42, "LoginName": "ops@example.com"}},
  "Self": {
    "ID": "self-id", "PublicKey": "pubkey-not-returned", "UserID": 42,
    "TailscaleIPs": ["100.64.0.1", "fd7a::1"], "HostName": "edge", "DNSName": "edge.example.ts.net.",
    "OS": "linux", "Online": true, "KeyExpiry": "2027-01-01T00:00:00Z", "Tags": ["tag:router"],
    "RxBytes": 12, "TxBytes": 34, "PrivateKey": "must-not-leak", "LastHandshake": "0001-01-01T00:00:00Z",
    "LastSeen": "2026-12-26T10:06:00Z", "ExitNodeOption": true, "Relay": "tok", "CurAddr": "198.51.100.10:41641",
    "UnknownSecret": "unknown-not-leaked"
  },
  "Peers": {
    "a": {
      "ID": "peer-a", "HostName": "offline", "DNSName": "offline.example.ts.net.", "OS": "windows",
      "TailscaleIPs": ["100.64.0.2"], "Online": false, "LastSeen": "2026-12-26T10:00:00Z",
      "LastHandshake": "0001-01-01T00:00:00Z", "RxBytes": 1, "TxBytes": 2, "PublicKey": "peer-public-not-leaked"
    },
    "b": {
      "ID": "peer-b", "HostName": "online", "DNSName": "online.example.ts.net.", "OS": "linux",
      "TailscaleIPs": ["100.64.0.3"], "Online": true, "LastHandshake": "2026-12-26T10:05:00Z",
      "LastSeen": "2026-12-26T10:05:01Z", "RxBytes": 5, "TxBytes": 6, "ExitNode": true,
      "Relay": "tok", "CurAddr": "198.51.100.20:41641"
    }
  }
}`

func TestDemoTailscaleGolden(t *testing.T) {
	self := TailscaleNode{
		ID: "self-edge-gw", HostName: "edge-gw", DNSName: "edge-gw.lab-vantage.ts.net.",
		IPs: []string{"100.101.102.103", "fd7a:115c:a1e0::1"}, OS: "linux", Online: true,
		ExitNode: false, ExitNodeOption: true, LastSeenAt: nil, LastHandshakeAt: int64Ptr(demoEpoch - 8000),
		RxBytes: floatPtr(18420000), TxBytes: floatPtr(31980000), Relay: strPtr("tok"), CurrentAddress: strPtr("198.51.100.10:41641"),
		Tags: []string{"tag:router"}, KeyExpiryAt: int64Ptr(1804083200000),
	}
	peers := []TailscaleNode{
		{
			ID: "peer-laptop", HostName: "laptop-chen", DNSName: "laptop-chen.lab-vantage.ts.net.", IPs: []string{"100.101.102.104"}, OS: "windows",
			Online: true, LastHandshakeAt: int64Ptr(demoEpoch - 23000), RxBytes: floatPtr(7380000), TxBytes: floatPtr(12910000),
			Relay: strPtr("tok"), CurrentAddress: strPtr("198.51.100.22:51820"), Tags: []string{}, KeyExpiryAt: int64Ptr(demoEpoch + 92*86400000),
		},
		{
			ID: "peer-nas", HostName: "nas-backup", DNSName: "nas-backup.lab-vantage.ts.net.", IPs: []string{"100.101.102.118"}, OS: "linux",
			Online: true, LastHandshakeAt: int64Ptr(demoEpoch - 71000), RxBytes: floatPtr(44120000), TxBytes: floatPtr(8820000),
			Relay: strPtr("hkg"), CurrentAddress: strPtr("203.0.113.50:41641"), Tags: []string{"tag:nas"}, KeyExpiryAt: int64Ptr(demoEpoch + 41*86400000),
		},
		{
			ID: "peer-phone", HostName: "phone-lin", DNSName: "phone-lin.lab-vantage.ts.net.", IPs: []string{"100.101.102.126"}, OS: "iOS",
			Online: false, LastSeenAt: int64Ptr(demoEpoch - 3*3600000), LastHandshakeAt: int64Ptr(demoEpoch - 3*3600000),
			RxBytes: floatPtr(512000), TxBytes: floatPtr(1260000), Relay: nil, CurrentAddress: nil, Tags: []string{}, KeyExpiryAt: int64Ptr(demoEpoch + 118*86400000),
		},
	}
	want := TailscaleStatus{
		Mode: ModeDemo, Source: "demo-simulator", Simulated: true, Available: true, Version: strPtr("1.78.1-simulated"),
		BackendState: TailscaleRunning, TailnetName: strPtr("lab-vantage.ts.net"), MagicDNSSuffix: strPtr("lab-vantage.ts.net"),
		Account: strPtr("ops@lab.example"), Self: &self, Peers: peers, Health: []string{}, Error: nil,
		FetchedAt: demoEpoch, Notes: []string{"演示数据：由合成 Tailscale 状态生成，未连接真实 tailscaled 或 tailnet。"},
	}
	got := DemoTailscaleStatus(demoEpoch)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("demo tailscale mismatch\n got=%s\nwant=%s", mustJSON(t, got), mustJSON(t, want))
	}
	if again := DemoTailscaleStatus(demoEpoch); !reflect.DeepEqual(got, again) {
		t.Fatal("demo tailscale is not deterministic for a fixed clock")
	}
	runner := &recordingRunner{}
	service := NewTailscaleService(TailscaleConfig{Mode: ModeDemo, Bin: "./invalid-in-demo", Clock: fixedClock(demoEpoch), Runner: runner})
	svcResult := service.Status(context.Background())
	if !reflect.DeepEqual(svcResult, want) {
		t.Fatalf("service demo mismatch: %s", mustJSON(t, svcResult))
	}
	if runner.calls != 0 {
		t.Fatalf("demo tailscale invoked runner %d times", runner.calls)
	}
	encoded := mustJSON(t, svcResult)
	for _, forbidden := range []string{"PrivateKey", "AuthKey", "must-not-leak"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("demo JSON leaked %q: %s", forbidden, encoded)
		}
	}
	if len(svcResult.Peers) != 3 || svcResult.Self == nil || svcResult.Self.HostName != "edge-gw" {
		t.Fatalf("demo E2E fixture missing edge-gw/peers: %s", encoded)
	}
	online := 0
	for _, peer := range svcResult.Peers {
		if peer.Online {
			online++
		}
		if peer.HostName == "laptop-chen" || peer.DNSName == "laptop-chen.lab-vantage.ts.net." {
			// E2E asserts laptop-chen and lab-vantage.ts.net in the Tailscale tab.
			continue
		}
	}
	if online != 2 {
		t.Fatalf("online peers = %d, want 2", online)
	}
}

func TestTailscaleForRoleRedaction(t *testing.T) {
	original := DemoTailscaleStatus(demoEpoch)
	admin := TailscaleForRole(original, true)
	if !reflect.DeepEqual(admin, original) {
		t.Fatal("admin view must remain unredacted")
	}
	viewer := TailscaleForRole(original, false)
	if viewer.Account != nil {
		t.Fatalf("viewer account = %v, want nil", viewer.Account)
	}
	if viewer.Self == nil || viewer.Self.CurrentAddress != nil || viewer.Self.HostName != "edge-gw" {
		t.Fatalf("viewer self = %#v", viewer.Self)
	}
	if len(viewer.Peers) != 3 {
		t.Fatalf("viewer peers = %d", len(viewer.Peers))
	}
	for index, peer := range viewer.Peers {
		if peer.CurrentAddress != nil {
			t.Fatalf("viewer peer %d currentAddress = %q", index, *peer.CurrentAddress)
		}
		if peer.HostName != original.Peers[index].HostName || !reflect.DeepEqual(peer.Relay, original.Peers[index].Relay) {
			t.Fatalf("viewer peer %d lost non-sensitive data: %#v", index, peer)
		}
	}
	if original.Account == nil || *original.Account != "ops@lab.example" || original.Self.CurrentAddress == nil || original.Peers[0].CurrentAddress == nil {
		t.Fatal("redaction mutated the original status")
	}
	adminJSON := mustJSON(t, admin)
	for _, expected := range []string{"ops@lab.example", "198.51.100.", "203.0.113.50"} {
		if !strings.Contains(adminJSON, expected) {
			t.Fatalf("admin JSON missing %q", expected)
		}
	}
	viewerJSON := mustJSON(t, viewer)
	for _, forbidden := range []string{"ops@lab.example", "198.51.100.", "203.0.113.50"} {
		if strings.Contains(viewerJSON, forbidden) {
			t.Fatalf("viewer JSON leaked %q: %s", forbidden, viewerJSON)
		}
	}
	for _, expected := range []string{"edge-gw", "laptop-chen", "lab-vantage.ts.net", "100.101.102.104"} {
		if !strings.Contains(viewerJSON, expected) {
			t.Fatalf("viewer JSON missing non-sensitive %q", expected)
		}
	}
}

func TestParseTailscaleStatusFixture(t *testing.T) {
	parsed, err := ParseTailscaleStatus([]byte(tailscaleFixture), 123456)
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.Available || parsed.Simulated || parsed.Mode != ModeLive || parsed.Source != "console-host" || parsed.Error != nil || parsed.FetchedAt != 123456 {
		t.Fatalf("header fields: %#v", parsed)
	}
	if parsed.Version == nil || *parsed.Version != "1.80.0-t123" || parsed.BackendState != TailscaleRunning {
		t.Fatalf("version/backend: %#v", parsed.Version)
	}
	if parsed.Account == nil || *parsed.Account != "ops@example.com" {
		t.Fatalf("account = %v", parsed.Account)
	}
	if parsed.TailnetName == nil || *parsed.TailnetName != "example.ts.net" || parsed.MagicDNSSuffix == nil || *parsed.MagicDNSSuffix != "example.ts.net" {
		t.Fatalf("tailnet fields: %v %v", parsed.TailnetName, parsed.MagicDNSSuffix)
	}
	if !reflect.DeepEqual(parsed.Health, []string{"warning one"}) || parsed.Notes == nil || len(parsed.Notes) != 0 {
		t.Fatalf("health/notes: %#v %#v", parsed.Health, parsed.Notes)
	}
	self := parsed.Self
	if self == nil {
		t.Fatal("self is nil")
	}
	if self.ID != "self-id" || self.HostName != "edge" || self.DNSName != "edge.example.ts.net." || self.OS != "linux" || !self.Online {
		t.Fatalf("self basics: %#v", self)
	}
	if !reflect.DeepEqual(self.IPs, []string{"100.64.0.1", "fd7a::1"}) || !reflect.DeepEqual(self.Tags, []string{"tag:router"}) {
		t.Fatalf("self arrays: %#v", self)
	}
	if self.LastSeenAt != nil || self.LastHandshakeAt != nil {
		t.Fatalf("online self must not report lastSeen and zero handshake must be nil: %#v", self)
	}
	keyExpiry := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli()
	if self.KeyExpiryAt == nil || *self.KeyExpiryAt != keyExpiry {
		t.Fatalf("keyExpiry = %v, want %d", self.KeyExpiryAt, keyExpiry)
	}
	if self.RxBytes == nil || *self.RxBytes != 12 || self.TxBytes == nil || *self.TxBytes != 34 {
		t.Fatalf("self traffic: %v %v", self.RxBytes, self.TxBytes)
	}
	if self.Relay == nil || *self.Relay != "tok" || self.CurrentAddress == nil || *self.CurrentAddress != "198.51.100.10:41641" || !self.ExitNodeOption || self.ExitNode {
		t.Fatalf("self flags/path: %#v", self)
	}

	if len(parsed.Peers) != 2 || parsed.Peers[0].HostName != "online" || parsed.Peers[1].HostName != "offline" {
		t.Fatalf("peer order: %#v", parsed.Peers)
	}
	onlinePeer, offlinePeer := parsed.Peers[0], parsed.Peers[1]
	if !onlinePeer.Online || !onlinePeer.ExitNode || onlinePeer.Relay == nil || *onlinePeer.Relay != "tok" || onlinePeer.CurrentAddress == nil || *onlinePeer.CurrentAddress != "198.51.100.20:41641" {
		t.Fatalf("online peer: %#v", onlinePeer)
	}
	handshake := time.Date(2026, 12, 26, 10, 5, 0, 0, time.UTC).UnixMilli()
	if onlinePeer.LastHandshakeAt == nil || *onlinePeer.LastHandshakeAt != handshake || onlinePeer.LastSeenAt != nil {
		t.Fatalf("online timestamps: seen=%v handshake=%v", onlinePeer.LastSeenAt, onlinePeer.LastHandshakeAt)
	}
	lastSeen := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC).UnixMilli()
	if offlinePeer.Online || offlinePeer.LastHandshakeAt != nil || offlinePeer.LastSeenAt == nil || *offlinePeer.LastSeenAt != lastSeen {
		t.Fatalf("offline timestamps: %#v", offlinePeer)
	}
	if offlinePeer.Relay != nil || offlinePeer.CurrentAddress != nil || offlinePeer.ExitNode {
		t.Fatalf("offline optional fields: %#v", offlinePeer)
	}
	encoded := mustJSON(t, parsed)
	for _, forbidden := range []string{"must-not-leak", "pubkey-not-returned", "peer-public-not-leaked", "auth-not-leaked", "unknown-not-leaked", "PrivateKey", "PublicKey", "AuthKey"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("parsed status leaked %q: %s", forbidden, encoded)
		}
	}
}

func TestParseTailscaleStatusDefaultsAndBounds(t *testing.T) {
	for _, invalid := range []string{"", "null", "[]", `"text"`, "123", "{", "{} {}", "true"} {
		if _, err := ParseTailscaleStatus([]byte(invalid), 1); err == nil {
			t.Errorf("ParseTailscaleStatus(%q) accepted invalid input", invalid)
		}
	}

	empty, err := ParseTailscaleStatus([]byte(`{}`), 1)
	if err != nil {
		t.Fatal(err)
	}
	if !empty.Available || empty.BackendState != TailscaleUnknown || empty.Version != nil || empty.Account != nil || empty.Self != nil || empty.TailnetName != nil || empty.MagicDNSSuffix != nil {
		t.Fatalf("empty object defaults: %#v", empty)
	}
	if empty.Peers == nil || empty.Health == nil || empty.Notes == nil || len(empty.Peers) != 0 || len(empty.Health) != 0 || len(empty.Notes) != 0 {
		t.Fatalf("default arrays must be non-nil empty: %#v", empty)
	}

	defaultsRaw := `{
		"ClientVersion":"1.2","BackendState":"Weird","MagicDNSSuffix":"fallback.ts.net","CurrentTailnet":null,
		"Self":{"PublicKey":"abcdefghijklmnopqrstuvwxyz","HostName":"","DNSName":"","OS":"","Online":false,
		  "LastSeen":"0001-01-01T00:00:00Z","LastHandshake":"not-a-date","KeyExpiry":"2027-01-01T00:00:00+02:00",
		  "ExitNode":"yes","TailscaleIPs":["","100.64.0.1",3,null],"Tags":["tag:a","",5],"RxBytes":"12","TxBytes":1.5},
		"Peers":null,"Health":["x"]
	}`
	parsed, err := ParseTailscaleStatus([]byte(defaultsRaw), 9)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Version == nil || *parsed.Version != "1.2" || parsed.BackendState != TailscaleUnknown {
		t.Fatalf("fallback version/backend: %v %v", parsed.Version, parsed.BackendState)
	}
	if parsed.TailnetName == nil || *parsed.TailnetName != "fallback.ts.net" || parsed.MagicDNSSuffix == nil || *parsed.MagicDNSSuffix != "fallback.ts.net" {
		t.Fatalf("fallback tailnet: %v %v", parsed.TailnetName, parsed.MagicDNSSuffix)
	}
	if parsed.Account != nil || parsed.Peers == nil || len(parsed.Peers) != 0 {
		t.Fatalf("fallback account/peers: %v %#v", parsed.Account, parsed.Peers)
	}
	self := parsed.Self
	if self == nil {
		t.Fatal("self with public key fallback is nil")
	}
	if self.ID != "abcdefghijklmnop" || self.HostName != "unknown" || self.DNSName != "" || self.OS != "unknown" {
		t.Fatalf("node defaults: %#v", self)
	}
	if self.Online || self.ExitNode || self.ExitNodeOption || self.LastSeenAt != nil || self.LastHandshakeAt != nil {
		t.Fatalf("falsy booleans/timestamps: %#v", self)
	}
	if !reflect.DeepEqual(self.IPs, []string{"100.64.0.1"}) || !reflect.DeepEqual(self.Tags, []string{"tag:a"}) {
		t.Fatalf("filtered string lists: %#v %#v", self.IPs, self.Tags)
	}
	if self.RxBytes != nil || self.TxBytes == nil || *self.TxBytes != 1.5 {
		t.Fatalf("number filtering: rx=%v tx=%v", self.RxBytes, self.TxBytes)
	}
	offsetExpiry := time.Date(2026, 12, 31, 22, 0, 0, 0, time.UTC).UnixMilli()
	if self.KeyExpiryAt == nil || *self.KeyExpiryAt != offsetExpiry {
		t.Fatalf("offset expiry = %v, want %d", self.KeyExpiryAt, offsetExpiry)
	}

	healthInputs := []string{strings.Repeat("警", 200), "w1", "w2", "w3", "w4", "w5", "w6"}
	tags := make([]string, 70)
	ips := make([]string, 70)
	for index := range tags {
		tags[index] = "tag:" + itoaForTest(index)
		ips[index] = "100.64.1." + itoaForTest(index)
	}
	raw, err := json.Marshal(map[string]any{
		"BackendState": "NoState", "Health": healthInputs,
		"Self":  map[string]any{"ID": "self", "HostName": "edge", "Online": true, "Tags": tags, "TailscaleIPs": ips},
		"Peers": map[string]any{},
	})
	if err != nil {
		t.Fatal(err)
	}
	bounded, err := ParseTailscaleStatus(raw, 2)
	if err != nil {
		t.Fatal(err)
	}
	if bounded.BackendState != TailscaleNoState || len(bounded.Health) != 6 || utf8.RuneCountInString(bounded.Health[0]) != 180 || bounded.Health[1] != "w1" || bounded.Health[5] != "w5" {
		t.Fatalf("health bounds: state=%v len=%d firstRunes=%d", bounded.BackendState, len(bounded.Health), utf8.RuneCountInString(bounded.Health[0]))
	}
	if bounded.Self == nil || len(bounded.Self.Tags) != 64 || len(bounded.Self.IPs) != 64 || bounded.Self.Tags[63] != "tag:63" {
		t.Fatalf("string list bounds: %#v", bounded.Self)
	}

	states := map[string]TailscaleBackendState{
		"Running": TailscaleRunning, "Starting": TailscaleStarting, "Stopped": TailscaleStopped,
		"NeedsLogin": TailscaleNeedsLogin, "NeedsMachineAuth": TailscaleNeedsMachineAuth, "NoState": TailscaleNoState,
		"Unavailable": TailscaleUnknown, "bogus": TailscaleUnknown, "": TailscaleUnknown,
	}
	for input, want := range states {
		payload, _ := json.Marshal(map[string]string{"BackendState": input})
		got, err := ParseTailscaleStatus(payload, 1)
		if err != nil {
			t.Fatalf("state %q: %v", input, err)
		}
		if got.BackendState != want {
			t.Errorf("state %q = %q, want %q", input, got.BackendState, want)
		}
	}

	sortRaw := `{"Peers":{
		"z":{"ID":"z","HostName":"zeta","Online":true},
		"a":{"ID":"a","HostName":"alpha","Online":true},
		"off1":{"ID":"off1","HostName":"beta","Online":false},
		"off2":{"ID":"off2","HostName":"aardvark","Online":false}
	}}`
	sorted, err := ParseTailscaleStatus([]byte(sortRaw), 1)
	if err != nil {
		t.Fatal(err)
	}
	gotOrder := []string{}
	for _, peer := range sorted.Peers {
		gotOrder = append(gotOrder, peer.HostName)
	}
	if !reflect.DeepEqual(gotOrder, []string{"alpha", "zeta", "aardvark", "beta"}) {
		t.Fatalf("peer order = %q", gotOrder)
	}
}

func assertTailscaleUnavailable(t *testing.T, status TailscaleStatus, errorSubstring string) {
	t.Helper()
	if status.Mode != ModeLive || status.Source != "console-host" || status.Simulated || status.Available || status.BackendState != TailscaleUnavailable {
		t.Fatalf("unavailable flags: %#v", status)
	}
	if status.Error == nil || !strings.Contains(*status.Error, errorSubstring) {
		t.Fatalf("error = %v, want substring %q", status.Error, errorSubstring)
	}
	if status.Version != nil || status.Account != nil || status.Self != nil || status.TailnetName != nil || status.MagicDNSSuffix != nil {
		t.Fatalf("unavailable data must be empty: %#v", status)
	}
	if status.Peers == nil || status.Health == nil || status.Notes == nil || len(status.Peers) != 0 || len(status.Health) != 0 || len(status.Notes) != 1 || status.Notes[0] != tailscaleLiveNote {
		t.Fatalf("unavailable arrays/notes: %#v", status)
	}
	if status.FetchedAt != demoEpoch {
		t.Fatalf("fetchedAt = %d", status.FetchedAt)
	}
	encoded := mustJSON(t, status)
	if !strings.Contains(encoded, `"peers":[]`) || !strings.Contains(encoded, `"health":[]`) {
		t.Fatalf("empty arrays must serialize as []: %s", encoded)
	}
}

func TestTailscaleServiceLiveSuccessAndFixedArgv(t *testing.T) {
	runner := &recordingRunner{outcome: CommandOutcome{Stdout: tailscaleFixture, ExitCode: 0}}
	probed := 0
	service := NewTailscaleService(TailscaleConfig{
		Mode: ModeLive, Bin: " /opt/tailscale/bin/tailscale ", Timeout: 1234 * time.Millisecond,
		Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{"PATH": "/tmp/evil"},
		FileExists: func(string) bool { probed++; return false },
	})
	got := service.Status(context.Background())
	if runner.calls != 1 || probed != 0 {
		t.Fatalf("runner calls=%d probed=%d", runner.calls, probed)
	}
	if runner.executable != "/opt/tailscale/bin/tailscale" || !reflect.DeepEqual(runner.args, []string{"status", "--json"}) || runner.timeout != 1234*time.Millisecond {
		t.Fatalf("runner executable=%q args=%q timeout=%v", runner.executable, runner.args, runner.timeout)
	}
	if !got.Available || got.Simulated || got.Mode != ModeLive || got.Error != nil || got.BackendState != TailscaleRunning || got.FetchedAt != demoEpoch {
		t.Fatalf("live status header: %#v", got)
	}
	if got.Account == nil || *got.Account != "ops@example.com" || got.Self == nil || got.Self.HostName != "edge" || len(got.Peers) != 2 {
		t.Fatalf("live status payload: %#v", got)
	}
	if !reflect.DeepEqual(got.Notes, []string{tailscaleLiveNote}) {
		t.Fatalf("live notes = %#v", got.Notes)
	}
	encoded := mustJSON(t, got)
	for _, forbidden := range []string{"must-not-leak", "pubkey-not-returned", "auth-not-leaked"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("service leaked %q", forbidden)
		}
	}
}

func TestTailscaleServiceBareNameUsesFixedDirectories(t *testing.T) {
	seen := []string{}
	runner := &recordingRunner{outcome: CommandOutcome{Stdout: `{"BackendState":"Stopped"}`, ExitCode: 0}}
	service := NewTailscaleService(TailscaleConfig{
		Mode: ModeLive, Bin: "tailscale", Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux",
		Env: map[string]string{"PATH": "/tmp/evil"},
		FileExists: func(candidate string) bool {
			seen = append(seen, candidate)
			return candidate == "/bin/tailscale"
		},
	})
	got := service.Status(context.Background())
	if !reflect.DeepEqual(seen, []string{"/usr/bin/tailscale", "/usr/local/bin/tailscale", "/bin/tailscale"}) {
		t.Fatalf("probe order = %q", seen)
	}
	if runner.executable != "/bin/tailscale" || !got.Available || got.BackendState != TailscaleStopped || got.Error != nil {
		t.Fatalf("bare-name result runner=%q status=%#v", runner.executable, got)
	}
	if got.Version != nil || len(got.Peers) != 0 {
		t.Fatalf("minimal JSON parse: %#v", got)
	}
}

func TestTailscaleServiceUnavailableStates(t *testing.T) {
	t.Run("missing bare CLI", func(t *testing.T) {
		runner := &recordingRunner{}
		service := NewTailscaleService(TailscaleConfig{
			Mode: ModeLive, Bin: "definitely-not-installed-vantage-tailscale", Timeout: 500 * time.Millisecond,
			Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{}, FileExists: func(string) bool { return false },
		})
		status := service.Status(context.Background())
		assertTailscaleUnavailable(t, status, "未找到 tailscale")
		if runner.calls != 0 {
			t.Fatalf("missing executable still invoked runner %d times", runner.calls)
		}
	})
	t.Run("invalid configuration", func(t *testing.T) {
		for _, tc := range []struct {
			bin     string
			message string
		}{
			{"", "TAILSCALE_BIN 配置无效。"},
			{"./tailscale", "TAILSCALE_BIN 配置无效"},
			{"../bin/tailscale", "TAILSCALE_BIN 配置无效"},
			{strings.Repeat("a", 261), "TAILSCALE_BIN 配置无效。"},
			{"tailscale\n", "TAILSCALE_BIN 配置无效。"},
		} {
			runner := &recordingRunner{}
			probed := 0
			service := NewTailscaleService(TailscaleConfig{
				Mode: ModeLive, Bin: tc.bin, Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{},
				FileExists: func(string) bool { probed++; return false },
			})
			status := service.Status(context.Background())
			assertTailscaleUnavailable(t, status, tc.message)
			if runner.calls != 0 || probed != 0 {
				t.Fatalf("bin %q: runner=%d probed=%d", tc.bin, runner.calls, probed)
			}
		}
	})
	t.Run("absolute ENOENT from runner", func(t *testing.T) {
		runner := &recordingRunner{outcome: CommandOutcome{Missing: true, ExitCode: -1}, err: fs.ErrNotExist}
		service := NewTailscaleService(TailscaleConfig{
			Mode: ModeLive, Bin: "/opt/missing/tailscale", Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{},
		})
		status := service.Status(context.Background())
		assertTailscaleUnavailable(t, status, "未找到 tailscale")
		if runner.calls != 1 || runner.executable != "/opt/missing/tailscale" {
			t.Fatalf("runner calls=%d executable=%q", runner.calls, runner.executable)
		}
	})
	failures := []struct {
		name    string
		outcome CommandOutcome
		err     error
		message string
	}{
		{"timeout flag", CommandOutcome{TimedOut: true, ExitCode: -1}, context.DeadlineExceeded, "Tailscale 状态查询超时。"},
		{"permission flag", CommandOutcome{PermissionDenied: true, ExitCode: -1}, fs.ErrPermission, "无权执行 tailscale 命令或访问 tailscaled socket。"},
		{"nonzero exit", CommandOutcome{ExitCode: 1, Stderr: "failed to connect to local tailscaled"}, nil, "无法从本机 tailscaled 读取状态（需要已登录且守护进程正在运行）。"},
		{"runner error", CommandOutcome{ExitCode: 0}, errors.New("boom"), "无法从本机 tailscaled 读取状态（需要已登录且守护进程正在运行）。"},
		{"malformed JSON", CommandOutcome{Stdout: "not json", ExitCode: 0}, nil, "tailscale status 返回了无法解析的内容。"},
		{"array JSON", CommandOutcome{Stdout: "[]", ExitCode: 0}, nil, "tailscale status 返回了无法解析的内容。"},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			runner := &recordingRunner{outcome: tc.outcome, err: tc.err}
			service := NewTailscaleService(TailscaleConfig{
				Mode: ModeLive, Bin: "/opt/tailscale/bin/tailscale", Clock: fixedClock(demoEpoch), Runner: runner, Platform: "linux", Env: map[string]string{},
				FileExists: func(string) bool { t.Fatal("absolute executable must not probe filesystem"); return false },
			})
			status := service.Status(context.Background())
			assertTailscaleUnavailable(t, status, tc.message)
			if runner.calls != 1 || runner.executable != "/opt/tailscale/bin/tailscale" || !reflect.DeepEqual(runner.args, []string{"status", "--json"}) {
				t.Fatalf("runner calls=%d executable=%q args=%q", runner.calls, runner.executable, runner.args)
			}
		})
	}
}
