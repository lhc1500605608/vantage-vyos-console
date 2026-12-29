package hostfacts

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func neighborByIP(t *testing.T, facts NeighborFacts, ip string) *Neighbor {
	t.Helper()
	for i := range facts.Items {
		if facts.Items[i].IP == ip {
			return &facts.Items[i]
		}
	}
	t.Fatalf("neighbor %q not found among %d items", ip, len(facts.Items))
	return nil
}

func TestNeighborsFromFixture(t *testing.T) {
	fixture := readFixture(t, "ip-neigh.json")
	var got recordedCall
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		got = recordedCall{Executable: executable, Args: append([]string(nil), args...), Timeout: timeout}
		return okOutcome(fixture)
	})
	// The fixture FS contains proc/net/arp, which must NOT be used when ip works.
	facts := New(Options{Runner: runner, FS: fixtureFS(t)}).Neighbors(context.Background())

	if !facts.Available || facts.Truncated || len(facts.Errors) != 0 || facts.Source != "ip" {
		t.Fatalf("unexpected status: %+v source=%q", facts.SectionStatus, facts.Source)
	}
	if !isDefaultIP(got.Executable) || !slices.Equal(got.Args, []string{"-j", "neigh", "show"}) {
		t.Fatalf("unexpected invocation: %s %q", got.Executable, got.Args)
	}
	// 14 fixture entries: 1 invalid destination dropped, 1 duplicate dropped;
	// the entry with an invalid lladdr is kept without a MAC.
	if len(facts.Items) != 12 {
		t.Fatalf("got %d neighbors, want 12", len(facts.Items))
	}
	wantOrder := []string{
		"192.168.10.1", "192.168.10.101", "192.168.10.102", "192.168.10.103",
		"192.168.10.104", "192.168.10.105", "192.168.10.106", "192.168.10.200", "192.168.10.201",
		"2400:bbbb::1001", "fd7a:115c:a1e0:ab12:4843:cd96:6258:b240", "fe80::1",
	}
	for i, want := range wantOrder {
		if facts.Items[i].IP != want {
			t.Fatalf("items[%d].IP = %q, want %q (order=%v)", i, facts.Items[i].IP, want, wantOrder)
		}
	}

	n := neighborByIP(t, facts, "192.168.10.1")
	if n.Family != "ipv4" || n.MAC != "52:54:00:aa:bb:03" || n.Dev != "br0" || n.State != "REACHABLE" || n.Source != "ip" {
		t.Fatalf("192.168.10.1 unexpected: %+v", n)
	}
	if !slices.Equal(n.States, []string{"REACHABLE"}) || n.Router || n.Proxy {
		t.Fatalf("192.168.10.1 flags unexpected: %+v", n)
	}

	n = neighborByIP(t, facts, "192.168.10.101")
	if n.MAC != "aa:bb:cc:dd:ee:01" || n.State != "STALE" || !n.Router || n.Proxy {
		t.Fatalf("192.168.10.101 unexpected: %+v", n)
	}

	// Duplicate (IP, dev): the first entry (REACHABLE) wins over the STALE one.
	n = neighborByIP(t, facts, "192.168.10.102")
	if n.State != "REACHABLE" || n.MAC != "aa:bb:cc:dd:ee:02" {
		t.Fatalf("192.168.10.102 dedupe unexpected: %+v", n)
	}

	for _, tc := range []struct {
		ip    string
		state string
		mac   string
	}{
		{"192.168.10.103", "FAILED", ""},
		{"192.168.10.104", "INCOMPLETE", ""},
		{"192.168.10.105", "DELAY", "aa:bb:cc:dd:ee:05"},
		{"192.168.10.106", "PROBE", "aa:bb:cc:dd:ee:06"},
		{"192.168.10.200", "NOARP", "aa:bb:cc:dd:ee:00"},
	} {
		n := neighborByIP(t, facts, tc.ip)
		if n.State != tc.state || n.MAC != tc.mac {
			t.Errorf("%s: state=%q mac=%q, want state=%q mac=%q", tc.ip, n.State, n.MAC, tc.state, tc.mac)
		}
	}

	// IPv6 canonicalization (compressed, lower-case) and ROUTER token.
	n = neighborByIP(t, facts, "2400:bbbb::1001")
	if n.Family != "ipv6" || !n.Router || n.State != "REACHABLE" || !slices.Equal(n.States, []string{"REACHABLE", "ROUTER"}) || n.MAC != "aa:bb:cc:dd:ee:11" || n.Dev != "br0" {
		t.Fatalf("2400:bbbb::1001 unexpected: %+v", n)
	}
	if n = neighborByIP(t, facts, "fe80::1"); n.Family != "ipv6" || n.State != "STALE" || n.Dev != "eth2" || n.MAC != "02:11:22:33:44:55" {
		t.Fatalf("fe80::1 unexpected: %+v", n)
	}
	n = neighborByIP(t, facts, "fd7a:115c:a1e0:ab12:4843:cd96:6258:b240")
	if n.State != "PERMANENT" || !n.Proxy || n.Router || n.Dev != "tailscale0" {
		t.Fatalf("tailscale neighbor unexpected: %+v", n)
	}

	// Invalid lladdr is dropped, entry kept.
	if n = neighborByIP(t, facts, "192.168.10.201"); n.MAC != "" || n.State != "STALE" {
		t.Fatalf("192.168.10.201 unexpected: %+v", n)
	}
}

func TestNeighborsFallbackToProc(t *testing.T) {
	runner := missingRunner()
	facts := New(Options{Runner: runner, FS: fixtureFS(t)}).Neighbors(context.Background())
	if !facts.Available || facts.Source != "proc" || facts.Truncated {
		t.Fatalf("unexpected status: %+v source=%q", facts.SectionStatus, facts.Source)
	}
	if len(facts.Errors) != 1 || facts.Errors[0] != "ip neigh: executable not found" {
		t.Fatalf("errors = %v, want the ip failure recorded", facts.Errors)
	}
	// proc fixture: 5 valid rows (bad-line skipped).
	if len(facts.Items) != 5 {
		t.Fatalf("got %d neighbors, want 5", len(facts.Items))
	}
	wantOrder := []string{"192.168.10.101", "192.168.10.103", "192.168.10.107", "192.168.10.108", "192.168.10.109"}
	for i, want := range wantOrder {
		if facts.Items[i].IP != want {
			t.Fatalf("items[%d].IP = %q, want %q", i, facts.Items[i].IP, want)
		}
		if facts.Items[i].Source != "proc" || facts.Items[i].Family != "ipv4" {
			t.Fatalf("proc neighbor unexpected: %+v", facts.Items[i])
		}
		if facts.Items[i].States != nil {
			t.Fatalf("proc fallback must not invent NUD states: %+v", facts.Items[i])
		}
	}
	n := neighborByIP(t, facts, "192.168.10.101")
	if n.State != "COMPLETE" || n.MAC != "aa:bb:cc:dd:ee:01" || n.Dev != "br0" {
		t.Fatalf("101 unexpected: %+v", n)
	}
	n = neighborByIP(t, facts, "192.168.10.103")
	if n.State != "INCOMPLETE" || n.MAC != "" {
		t.Fatalf("103 unexpected: %+v", n)
	}
	n = neighborByIP(t, facts, "192.168.10.107")
	if n.State != "COMPLETE" || n.MAC != "aa:bb:cc:dd:ee:07" {
		t.Fatalf("107 unexpected: %+v", n)
	}
	if n = neighborByIP(t, facts, "192.168.10.108"); n.State != "COMPLETE" || n.Dev != "eth2" || n.MAC != "aa:bb:cc:dd:ee:08" {
		t.Fatalf("108 unexpected: %+v", n)
	}
	if n = neighborByIP(t, facts, "192.168.10.109"); n.State != "COMPLETE" || n.MAC != "" {
		t.Fatalf("109 unexpected (invalid MAC should be dropped, entry kept): %+v", n)
	}
}

func TestNeighborsInvalidIPJSONFallsBackToProc(t *testing.T) {
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome("{not json")
	})
	facts := New(Options{Runner: runner, FS: fixtureFS(t)}).Neighbors(context.Background())
	if !facts.Available || facts.Source != "proc" || len(facts.Items) != 5 {
		t.Fatalf("unexpected fallback result: %+v source=%q", facts.SectionStatus, facts.Source)
	}
	if len(facts.Errors) != 1 || !strings.HasPrefix(facts.Errors[0], "ip neigh: invalid JSON") {
		t.Fatalf("errors = %v", facts.Errors)
	}
}

func TestNeighborsEmptyIPResultSkipsFallback(t *testing.T) {
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome("[]")
	})
	facts := New(Options{Runner: runner, FS: fixtureFS(t)}).Neighbors(context.Background())
	if !facts.Available || facts.Source != "ip" || len(facts.Items) != 0 || facts.Items == nil || len(facts.Errors) != 0 {
		t.Fatalf("empty ip result should be available with zero entries: %+v source=%q", facts, facts.Source)
	}
}

func TestNeighborsBothSourcesUnavailable(t *testing.T) {
	facts := New(Options{Runner: missingRunner(), FS: fstest.MapFS{}}).Neighbors(context.Background())
	if facts.Available || facts.Source != "" {
		t.Fatalf("expected unavailable, got %+v source=%q", facts.SectionStatus, facts.Source)
	}
	if len(facts.Errors) != 2 || !strings.Contains(facts.Errors[0], "ip neigh") || !strings.HasPrefix(facts.Errors[1], "proc/net/arp: ") {
		t.Fatalf("errors = %v", facts.Errors)
	}
	if facts.Items == nil || len(facts.Items) != 0 {
		t.Fatalf("items = %#v, want empty non-nil", facts.Items)
	}
}

func TestNeighborsProcEmptyFile(t *testing.T) {
	runner := missingRunner()
	fsys := fstest.MapFS{"proc/net/arp": {Data: []byte("")}}
	facts := New(Options{Runner: runner, FS: fsys}).Neighbors(context.Background())
	if !facts.Available || facts.Source != "proc" || len(facts.Items) != 0 {
		t.Fatalf("empty proc file should be available with zero entries: %+v source=%q", facts, facts.Source)
	}
}

func TestNeighborsOutputLimitFallsBack(t *testing.T) {
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome(strings.Repeat(" ", MaxCommandOutputBytes+1))
	})
	facts := New(Options{Runner: runner, FS: fixtureFS(t)}).Neighbors(context.Background())
	if !facts.Available || facts.Source != "proc" || len(facts.Items) != 5 {
		t.Fatalf("over-limit ip output should fall back to proc: %+v source=%q", facts.SectionStatus, facts.Source)
	}
	if len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "output exceeded") {
		t.Fatalf("errors = %v", facts.Errors)
	}
}

func TestNeighborsCapCount(t *testing.T) {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < MaxNeighbors+20; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"dst":"10.%d.%d.%d","dev":"br0","lladdr":"aa:bb:cc:dd:ee:ff","state":["REACHABLE"]}`, i/65536, (i/256)%256, i%256)
	}
	b.WriteByte(']')
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome(b.String())
	})
	facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Neighbors(context.Background())
	if !facts.Available || !facts.Truncated || len(facts.Items) != MaxNeighbors {
		t.Fatalf("available=%v truncated=%v len=%d, want true/true/%d", facts.Available, facts.Truncated, len(facts.Items), MaxNeighbors)
	}
}

func TestNeighborStateClassification(t *testing.T) {
	cases := []struct {
		input  string
		state  string
		states []string
	}{
		{`["REACHABLE"]`, "REACHABLE", []string{"REACHABLE"}},
		{`["stale","ROUTER"]`, "STALE", []string{"STALE", "ROUTER"}},
		{`"REACHABLE"`, "REACHABLE", []string{"REACHABLE"}},
		{`["PERMANENT"]`, "PERMANENT", []string{"PERMANENT"}},
		{`["CUSTOM"]`, "CUSTOM", []string{"CUSTOM"}},
		{`[]`, "UNKNOWN", nil},
		{`null`, "UNKNOWN", nil},
	}
	for _, tc := range cases {
		state, states := classifyNeighborState(parseNeighborStates([]byte(tc.input)))
		if state != tc.state || !slices.Equal(states, tc.states) {
			t.Errorf("%s: got state=%q states=%v, want %q %v", tc.input, state, states, tc.state, tc.states)
		}
	}
}

func TestNormalizeMAC(t *testing.T) {
	cases := map[string]string{
		"AA:BB:CC:DD:EE:01": "aa:bb:cc:dd:ee:01",
		"aabbccddee02":      "aa:bb:cc:dd:ee:02",
		"aa-bb-cc-dd-ee-03": "aa:bb:cc:dd:ee:03",
		"aabb.ccdd.ee04":    "aa:bb:cc:dd:ee:04",
		"aabbccddeeff0011":  "aa:bb:cc:dd:ee:ff:00:11",
	}
	for in, want := range cases {
		got, ok := normalizeMAC(in)
		if !ok || got != want {
			t.Errorf("normalizeMAC(%q) = %q,%v want %q,true", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "zz:zz", "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:01:02", "aabbccddeeff00"} {
		if got, ok := normalizeMAC(bad); ok {
			t.Errorf("normalizeMAC(%q) = %q, want failure", bad, got)
		}
	}
}
