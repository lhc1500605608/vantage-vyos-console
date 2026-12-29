package hostfacts

import (
	"context"
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func TestSnapshotWithFixtures(t *testing.T) {
	runner, calls := fullFixtureRunner(t)
	c := New(Options{Runner: runner, FS: fixtureFS(t), Now: fixedClock(), StatFS: fixtureStatFS(t)})
	snap := c.Snapshot(context.Background())

	if !snap.CollectedAt.Equal(testNow) {
		t.Fatalf("CollectedAt = %v, want %v", snap.CollectedAt, testNow)
	}

	if !snap.Interfaces.Available || len(snap.Interfaces.Items) != 10 {
		t.Fatalf("interfaces: available=%v items=%d errors=%v", snap.Interfaces.Available, len(snap.Interfaces.Items), snap.Interfaces.Errors)
	}
	if !snap.Routes.Available || len(snap.Routes.Items) != 25 {
		t.Fatalf("routes: available=%v items=%d errors=%v", snap.Routes.Available, len(snap.Routes.Items), snap.Routes.Errors)
	}
	if snap.Health.Load == nil || snap.Health.Memory == nil || snap.Health.UptimeSeconds == nil ||
		snap.Health.Disks.Root == nil || snap.Health.Disks.Config == nil || snap.Health.EDAC == nil || snap.Health.MaxTemperatureCelsius == nil {
		t.Fatalf("health section incomplete: %+v", snap.Health)
	}
	if len(snap.Health.Errors) != 0 {
		t.Fatalf("unexpected health errors: %v", snap.Health.Errors)
	}
	if !snap.Health.Services.Available || len(snap.Health.Services.Items) != 4 {
		t.Fatalf("services: %+v", snap.Health.Services)
	}
	if !snap.Leases.Available || len(snap.Leases.Items) != 13 {
		t.Fatalf("leases: available=%v items=%d errors=%v", snap.Leases.Available, len(snap.Leases.Items), snap.Leases.Errors)
	}
	if !snap.Neighbors.Available || snap.Neighbors.Source != "ip" || len(snap.Neighbors.Items) != 12 {
		t.Fatalf("neighbors: %+v source=%q", snap.Neighbors.SectionStatus, snap.Neighbors.Source)
	}

	// Exactly the fixed command set, executed directly (never via a shell).
	if len(*calls) != 5 {
		t.Fatalf("expected 5 command invocations, got %d: %+v", len(*calls), *calls)
	}
	// Interface -> IPv4 routes -> IPv6 routes -> health (systemctl) -> neighbours.
	wantArgs := [][]string{
		interfaceArgs,
		routeArgs("ipv4"),
		routeArgs("ipv6"),
		systemctlArgsFor(DefaultServiceUnits),
		neighborArgs,
	}
	for i, call := range *calls {
		if !filepath.IsAbs(call.Executable) && !strings.HasPrefix(call.Executable, "/") {
			t.Errorf("call %d executable not absolute: %q", i, call.Executable)
		}
		base := pathBase(call.Executable)
		if base != "ip" && base != "systemctl" {
			t.Errorf("call %d unexpected executable %q", i, call.Executable)
		}
		if !slices.Equal(call.Args, wantArgs[i]) {
			t.Errorf("call %d argv = %q, want %q", i, call.Args, wantArgs[i])
		}
		if call.Timeout != DefaultCommandTimeout {
			t.Errorf("call %d timeout = %v, want %v", i, call.Timeout, DefaultCommandTimeout)
		}
	}
}

func pathBase(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	if i := strings.LastIndexByte(p, '/'); i >= 0 {
		return p[i+1:]
	}
	return p
}

func TestSnapshotMissingEverything(t *testing.T) {
	statfs := func(string) (StatFSInfo, error) { return StatFSInfo{}, errors.New("statfs unavailable") }
	c := New(Options{Runner: missingRunner(), FS: fstest.MapFS{}, Now: fixedClock(), StatFS: statfs})
	snap := c.Snapshot(context.Background())

	if snap.Interfaces.Available || snap.Interfaces.Items == nil || len(snap.Interfaces.Items) != 0 {
		t.Fatalf("interfaces = %+v", snap.Interfaces)
	}
	if snap.Routes.Available || len(snap.Routes.Errors) != 2 || snap.Routes.Items == nil {
		t.Fatalf("routes = %+v", snap.Routes)
	}
	if snap.Health.Load != nil || snap.Health.Memory != nil || snap.Health.UptimeSeconds != nil ||
		snap.Health.Disks.Root != nil || snap.Health.Disks.Config != nil || snap.Health.EDAC != nil ||
		snap.Health.MaxTemperatureCelsius != nil || snap.Health.Temperatures == nil || len(snap.Health.Temperatures) != 0 {
		t.Fatalf("health should be all unknown: %+v", snap.Health)
	}
	if snap.Health.Services.Available || snap.Health.Services.Items == nil {
		t.Fatalf("services = %+v", snap.Health.Services)
	}
	if snap.Leases.Available || len(snap.Leases.Errors) != 2 || snap.Leases.Items == nil {
		t.Fatalf("leases = %+v", snap.Leases)
	}
	if snap.Neighbors.Available || snap.Neighbors.Source != "" || len(snap.Neighbors.Errors) != 2 || snap.Neighbors.Items == nil {
		t.Fatalf("neighbors = %+v", snap.Neighbors)
	}
	if len(snap.Health.Errors) == 0 {
		t.Fatal("health errors should explain missing sources")
	}
}

func TestExecRunnerMissingBinary(t *testing.T) {
	exe := filepath.Join(t.TempDir(), "vantage-hostfacts-missing-binary")
	outcome, err := ExecRunner{}.Run(context.Background(), exe, []string{"--version"}, 2*time.Second)
	if err == nil {
		t.Fatalf("expected an error for missing binary, got outcome %+v", outcome)
	}
	if !outcome.Missing {
		t.Fatalf("Missing = false, want true (outcome=%+v err=%v)", outcome, err)
	}
	if outcome.TimedOut || outcome.PermissionDenied {
		t.Fatalf("unexpected flags in outcome: %+v", outcome)
	}
}

func TestLimitedBuffer(t *testing.T) {
	b := &limitedBuffer{limit: 5}
	n, err := b.Write([]byte("abc"))
	if n != 3 || err != nil || b.overflow || b.String() != "abc" {
		t.Fatalf("first write: n=%d err=%v overflow=%v str=%q", n, err, b.overflow, b.String())
	}
	n, err = b.Write([]byte("defgh"))
	if n != 5 || err != nil {
		t.Fatalf("second write: n=%d err=%v", n, err)
	}
	if !b.overflow || b.String() != "abcde" {
		t.Fatalf("after overflow: overflow=%v str=%q", b.overflow, b.String())
	}
	if _, err := b.Write([]byte("more")); err != nil || b.String() != "abcde" || !b.overflow {
		t.Fatalf("write after overflow changed buffer: %q", b.String())
	}
}

func TestIPPathFallback(t *testing.T) {
	var seen []string
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		seen = append(seen, executable)
		if executable == "/opt/vantage/ip1" {
			return CommandOutcome{ExitCode: -1, Missing: true}, errors.New("missing")
		}
		return okOutcome(`[{"ifname":"eth0","ifindex":2,"flags":["UP","LOWER_UP"],"operstate":"UP","mtu":1500}]`)
	})
	c := New(Options{
		Runner:  runner,
		FS:      fstest.MapFS{},
		IPPaths: []string{"relative/ip", "/opt/vantage/../ip", "/opt/vantage/ip1", "/opt/vantage/ip2"},
	})
	facts := c.Interfaces(context.Background())
	if !facts.Available || len(facts.Items) != 1 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if !slices.Equal(seen, []string{"/opt/vantage/ip1", "/opt/vantage/ip2"}) {
		t.Fatalf("candidate order/unclean paths unexpected: %v", seen)
	}
}

func TestInvalidExecutableOverridesFallBackToDefaults(t *testing.T) {
	var seen []string
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		seen = append(seen, executable)
		return okOutcome("[]")
	})
	c := New(Options{
		Runner:         runner,
		FS:             fstest.MapFS{},
		IPPaths:        []string{"ip", "relative/ip", "/usr/../bin/ip"},
		SystemctlPaths: []string{"systemctl", "/bin/../usr/bin/systemctl"},
	})
	c.Interfaces(context.Background())
	c.Services(context.Background())
	if len(seen) != 2 {
		t.Fatalf("expected 2 calls, got %v", seen)
	}
	if seen[0] != DefaultIPPaths[0] {
		t.Errorf("ip executable = %q, want default candidate %q", seen[0], DefaultIPPaths[0])
	}
	if seen[1] != DefaultSystemctlPaths[0] {
		t.Errorf("systemctl executable = %q, want default candidate %q", seen[1], DefaultSystemctlPaths[0])
	}
}

func TestCustomSystemctlPath(t *testing.T) {
	var seen string
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		seen = executable
		return okOutcome("Id=ssh.service\nLoadState=loaded\nActiveState=active\nSubState=running\n")
	})
	c := New(Options{Runner: runner, SystemctlPaths: []string{"/opt/vantage/bin/systemctl"}, ServiceUnits: []string{"ssh.service"}})
	facts := c.Services(context.Background())
	if !facts.Available || len(facts.Items) != 1 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if seen != "/opt/vantage/bin/systemctl" {
		t.Fatalf("systemctl executable = %q, want override", seen)
	}
}

func TestNewDefaults(t *testing.T) {
	c := New(Options{})
	if c.runner == nil || c.fsys == nil || c.now == nil || c.statFS == nil {
		t.Fatal("New must fill every dependency with a default")
	}
	if c.timeout != DefaultCommandTimeout {
		t.Fatalf("timeout = %v, want %v", c.timeout, DefaultCommandTimeout)
	}
	if !slices.Equal(c.ipPaths, DefaultIPPaths) || !slices.Equal(c.systemctlPaths, DefaultSystemctlPaths) {
		t.Fatalf("default executable candidates not applied: ip=%v systemctl=%v", c.ipPaths, c.systemctlPaths)
	}
	if !slices.Equal(c.leaseFiles, DefaultLeaseFiles) {
		t.Fatalf("leaseFiles = %v", c.leaseFiles)
	}
	if !slices.Equal(c.serviceUnits, DefaultServiceUnits) {
		t.Fatalf("serviceUnits = %v", c.serviceUnits)
	}
	if capped := New(Options{CommandTimeout: time.Hour}); capped.timeout != 30*time.Second {
		t.Fatalf("timeout cap = %v, want 30s", capped.timeout)
	}
	if neg := New(Options{CommandTimeout: -time.Second}); neg.timeout != DefaultCommandTimeout {
		t.Fatalf("negative timeout = %v, want default", neg.timeout)
	}
	// Defaults must not be shared mutable slices: mutating Options input after
	// New must not affect the collector.
	opts := Options{LeaseFiles: []string{"/tmp/x.csv"}}
	c2 := New(opts)
	opts.LeaseFiles[0] = "/tmp/evil.csv"
	if c2.leaseFiles[0] != "/tmp/x.csv" {
		t.Fatalf("collector shares caller slice: %v", c2.leaseFiles)
	}
}

func TestIsAbsoluteCleanPath(t *testing.T) {
	valid := []string{"/run/kea/kea-leases4.csv", "/usr/sbin/ip", "/opt/vantage/ip1", "/a/b/c.csv"}
	for _, p := range valid {
		if !isAbsoluteCleanPath(p) {
			t.Errorf("isAbsoluteCleanPath(%q) = false, want true", p)
		}
	}
	invalid := []string{"", "/", "relative", "/run/../kea.csv", "/run//kea.csv", "/run/kea/", "/run/kea/a\x00.csv", "/run/kea/a\n.csv"}
	for _, p := range invalid {
		if isAbsoluteCleanPath(p) {
			t.Errorf("isAbsoluteCleanPath(%q) = true, want false", p)
		}
	}
}

func snapshotWithStats(at time.Time, items ...Interface) Snapshot {
	return Snapshot{
		CollectedAt: at,
		Interfaces:  InterfaceFacts{SectionStatus: SectionStatus{Available: true}, Items: items},
	}
}

func rateByName(t *testing.T, rates []InterfaceRate, name string) *InterfaceRate {
	t.Helper()
	for i := range rates {
		if rates[i].Name == name {
			return &rates[i]
		}
	}
	return nil
}

func TestComputeInterfaceRates(t *testing.T) {
	prevAt := testNow
	curAt := testNow.Add(10 * time.Second)
	prev := snapshotWithStats(prevAt,
		Interface{Name: "eth0", Stats: &InterfaceStats{RxBytes: 1000, TxBytes: 2000, RxPackets: 10, TxPackets: 20}},
		Interface{Name: "eth1", Stats: &InterfaceStats{RxBytes: 5000, TxBytes: 1000, RxPackets: 5, TxPackets: 5}},
		Interface{Name: "eth3", Stats: nil},
		Interface{Name: "eth4", Stats: &InterfaceStats{RxBytes: 42, TxBytes: 43, RxPackets: 1, TxPackets: 1}},
	)
	cur := snapshotWithStats(curAt,
		Interface{Name: "eth0", Stats: &InterfaceStats{RxBytes: 11000, TxBytes: 12000, RxPackets: 110, TxPackets: 120}},
		Interface{Name: "eth1", Stats: &InterfaceStats{RxBytes: 100, TxBytes: 11000, RxPackets: 1, TxPackets: 110}},
		Interface{Name: "eth2", Stats: &InterfaceStats{RxBytes: 999, TxBytes: 999, RxPackets: 9, TxPackets: 9}},
		Interface{Name: "eth3", Stats: &InterfaceStats{RxBytes: 1, TxBytes: 1, RxPackets: 1, TxPackets: 1}},
		Interface{Name: "eth4", Stats: &InterfaceStats{RxBytes: 42, TxBytes: 43, RxPackets: 1, TxPackets: 1}},
	)
	rates := ComputeInterfaceRates(prev, cur)
	if len(rates) != 3 {
		t.Fatalf("got %d rates %+v, want eth0/eth1/eth4", len(rates), rates)
	}
	if rates[0].Name != "eth0" || rates[1].Name != "eth1" || rates[2].Name != "eth4" {
		t.Fatalf("rates not sorted by name: %+v", rates)
	}
	eth0 := rates[0]
	if eth0.ElapsedSeconds != 10 {
		t.Errorf("elapsed = %v, want 10", eth0.ElapsedSeconds)
	}
	wantFloat(t, "eth0 rx bps", eth0.RxBytesPerSecond, 1000)
	wantFloat(t, "eth0 tx bps", eth0.TxBytesPerSecond, 1000)
	wantFloat(t, "eth0 rx pps", eth0.RxPacketsPerSecond, 10)
	wantFloat(t, "eth0 tx pps", eth0.TxPacketsPerSecond, 10)

	eth1 := rates[1]
	if eth1.RxBytesPerSecond != nil {
		t.Errorf("eth1 rx bytes rate should be nil after counter reset, got %v", *eth1.RxBytesPerSecond)
	}
	if eth1.RxPacketsPerSecond != nil {
		t.Errorf("eth1 rx packet rate should be nil after counter reset, got %v", *eth1.RxPacketsPerSecond)
	}
	wantFloat(t, "eth1 tx bps", eth1.TxBytesPerSecond, 1000)
	wantFloat(t, "eth1 tx pps", eth1.TxPacketsPerSecond, 10.5)

	eth4 := rates[2]
	wantFloat(t, "eth4 unchanged rx bps", eth4.RxBytesPerSecond, 0)
	wantFloat(t, "eth4 unchanged tx bps", eth4.TxBytesPerSecond, 0)

	if empty := ComputeInterfaceRates(cur, cur); empty == nil || len(empty) != 0 {
		t.Fatalf("zero elapsed should yield empty non-nil slice, got %#v", empty)
	}
	if empty := ComputeInterfaceRates(cur, prev); empty == nil || len(empty) != 0 {
		t.Fatalf("negative elapsed should yield empty non-nil slice, got %#v", empty)
	}
	if empty := ComputeInterfaceRates(Snapshot{CollectedAt: prevAt}, Snapshot{CollectedAt: curAt}); empty == nil || len(empty) != 0 {
		t.Fatalf("no interfaces should yield empty non-nil slice, got %#v", empty)
	}
}

func TestPlatformStatFSDefaultDoesNotPanic(t *testing.T) {
	// On Windows the default StatFS reports unsupported (nil disk usage); on
	// Linux it returns real numbers for "/" or an error. Either way the call
	// must be bounded and must never fabricate zeros.
	c := New(Options{FS: fstest.MapFS{}, Runner: missingRunner()})
	health := c.Health(context.Background())
	if health.Disks.Root != nil && health.Disks.Root.TotalBytes == nil && health.Disks.Root.UsedPercent != nil {
		t.Fatalf("inconsistent disk usage: %+v", health.Disks.Root)
	}
	if runtimeIsWindows() && health.Disks.Root != nil {
		t.Fatalf("expected nil root disk usage on Windows without injected StatFS, got %+v", health.Disks.Root)
	}
	_ = os.PathSeparator
	_ = math.MaxInt
}

func runtimeIsWindows() bool { return os.PathSeparator == '\\' }
