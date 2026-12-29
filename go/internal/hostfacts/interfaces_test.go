package hostfacts

import (
	"context"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func findInterface(t *testing.T, facts InterfaceFacts, name string) *Interface {
	t.Helper()
	for i := range facts.Items {
		if facts.Items[i].Name == name {
			return &facts.Items[i]
		}
	}
	t.Fatalf("interface %q not found in %d items", name, len(facts.Items))
	return nil
}

func findAddress(t *testing.T, iface *Interface, local string) *InterfaceAddress {
	t.Helper()
	for i := range iface.Addresses {
		if iface.Addresses[i].Local == local {
			return &iface.Addresses[i]
		}
	}
	t.Fatalf("address %q not found on %s", local, iface.Name)
	return nil
}

func TestInterfacesFromFixture(t *testing.T) {
	fixture := readFixture(t, "ip-addr-show.json")
	var got recordedCall
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		got = recordedCall{Executable: executable, Args: append([]string(nil), args...), Timeout: timeout}
		return okOutcome(fixture)
	})
	c := New(Options{Runner: runner, FS: fixtureFS(t)})
	facts := c.Interfaces(context.Background())

	if !facts.Available || facts.Truncated || len(facts.Errors) != 0 {
		t.Fatalf("unexpected status: %+v", facts.SectionStatus)
	}
	if !slices.Contains(DefaultIPPaths, got.Executable) {
		t.Fatalf("ip invoked via unexpected executable %q", got.Executable)
	}
	if want := []string{"-d", "-s", "-j", "addr", "show"}; !slices.Equal(got.Args, want) {
		t.Fatalf("ip argv = %q, want %q", got.Args, want)
	}
	if got.Timeout != DefaultCommandTimeout {
		t.Fatalf("timeout = %v, want %v", got.Timeout, DefaultCommandTimeout)
	}
	if len(facts.Items) != 10 {
		t.Fatalf("got %d interfaces, want 10", len(facts.Items))
	}
	for i, item := range facts.Items {
		if item.IfIndex != i+1 {
			t.Fatalf("interfaces not sorted by ifindex: index %d has ifindex %d", i, item.IfIndex)
		}
	}

	lo := findInterface(t, facts, "lo")
	if lo.Carrier == nil || !*lo.Carrier {
		t.Fatalf("lo carrier = %v, want true from sysfs", lo.Carrier)
	}
	if lo.Up == nil || !*lo.Up {
		t.Fatalf("lo Up = %v, want true", lo.Up)
	}
	if lo.OperState != "UNKNOWN" || !lo.AdminUp || lo.MTU == nil || *lo.MTU != 65536 {
		t.Fatalf("lo fields unexpected: %+v", lo)
	}
	if len(lo.Addresses) != 2 || lo.Addresses[0].CIDR != "127.0.0.1/8" || lo.Addresses[1].CIDR != "::1/128" {
		t.Fatalf("lo addresses unexpected: %+v", lo.Addresses)
	}

	eth0 := findInterface(t, facts, "eth0")
	if eth0.Carrier == nil || !*eth0.Carrier || eth0.Up == nil || !*eth0.Up || eth0.OperState != "UP" || !eth0.AdminUp {
		t.Fatalf("eth0 link state unexpected: %+v", eth0)
	}
	if eth0.Kind != "" || eth0.LinkType != "ether" || eth0.MAC != "52:54:00:aa:bb:01" || *eth0.MTU != 1500 {
		t.Fatalf("eth0 link fields unexpected: %+v", eth0)
	}
	v4 := findAddress(t, eth0, "198.51.100.10")
	if v4.Family != "ipv4" || v4.CIDR != "198.51.100.10/24" || !v4.Dynamic || v4.Broadcast != "198.51.100.255" {
		t.Fatalf("eth0 v4 address unexpected: %+v", v4)
	}
	if v4.PrefixLen == nil || *v4.PrefixLen != 24 || v4.ValidLifeTimeSeconds == nil || *v4.ValidLifeTimeSeconds != 7200 {
		t.Fatalf("eth0 v4 lifetimes/prefix unexpected: %+v", v4)
	}
	v6 := findAddress(t, eth0, "2001:db8:1::10")
	if v6.Family != "ipv6" || v6.CIDR != "2001:db8:1::10/64" || !v6.Dynamic || !v6.MngTmpAddr || !v6.NoPrefixRte {
		t.Fatalf("eth0 v6 address unexpected: %+v", v6)
	}
	if ll := findAddress(t, eth0, "fe80::5054:ff:feaa:bb01"); ll.Scope != "link" || ll.Dynamic {
		t.Fatalf("eth0 link-local unexpected: %+v", ll)
	}
	if eth0.Stats == nil {
		t.Fatal("eth0 stats missing")
	}
	if eth0.Stats.RxBytes != 987654321 || eth0.Stats.RxErrors != 3 || eth0.Stats.RxDropped != 5 || eth0.Stats.RxMulticast != 1200 {
		t.Fatalf("eth0 rx stats unexpected: %+v", *eth0.Stats)
	}
	if eth0.Stats.TxBytes != 123456789 || eth0.Stats.TxErrors != 1 || eth0.Stats.TxDropped != 2 {
		t.Fatalf("eth0 tx stats unexpected: %+v", *eth0.Stats)
	}

	eth1 := findInterface(t, facts, "eth1")
	if eth1.Carrier == nil || *eth1.Carrier {
		t.Fatalf("eth1 carrier = %v, want false from sysfs", eth1.Carrier)
	}
	if eth1.Up == nil || *eth1.Up || eth1.AdminUp || eth1.OperState != "DOWN" {
		t.Fatalf("eth1 should be down: %+v", eth1)
	}
	if eth1.LowerUp == nil || *eth1.LowerUp {
		t.Fatalf("eth1 LowerUp = %v, want false", eth1.LowerUp)
	}
	if eth1.Addresses == nil || len(eth1.Addresses) != 0 {
		t.Fatalf("eth1 addresses = %#v, want empty non-nil", eth1.Addresses)
	}
	if eth1.Stats == nil || *eth1.Stats != (InterfaceStats{}) {
		t.Fatalf("eth1 stats = %+v, want real zero counters (not nil)", eth1.Stats)
	}

	eth2 := findInterface(t, facts, "eth2")
	if eth2.Master != "br0" || eth2.Carrier == nil || !*eth2.Carrier || eth2.Up == nil || !*eth2.Up {
		t.Fatalf("eth2 unexpected: %+v", eth2)
	}

	eth3 := findInterface(t, facts, "eth3")
	if eth3.Carrier == nil || !*eth3.Carrier || eth3.Master != "br0" {
		t.Fatalf("eth3 carrier should come from ip JSON: %+v", eth3)
	}

	br0 := findInterface(t, facts, "br0")
	if br0.Kind != "bridge" || br0.OperState != "UP" || !br0.AdminUp || br0.Master != "" {
		t.Fatalf("br0 unexpected: %+v", br0)
	}
	if len(br0.Addresses) != 3 {
		t.Fatalf("br0 has %d addresses, want 3", len(br0.Addresses))
	}
	if b := findAddress(t, br0, "192.168.10.1"); b.Family != "ipv4" || b.CIDR != "192.168.10.1/24" || b.Dynamic {
		t.Fatalf("br0 v4 address unexpected: %+v", b)
	}
	if b := findAddress(t, br0, "2400:bbbb::1"); b.CIDR != "2400:bbbb::1/64" || b.Dynamic {
		t.Fatalf("br0 v6 address unexpected: %+v", b)
	}
	// br0 uses the newer iproute2 key names (over_errors, multicast,
	// carrier_errors, collisions); eth0 above used the historic ones.
	if br0.Stats == nil || br0.Stats.RxBytes != 8421337000 || br0.Stats.RxErrors != 7 || br0.Stats.RxDropped != 9 ||
		br0.Stats.RxOverrun != 2 || br0.Stats.RxMulticast != 50000 ||
		br0.Stats.TxBytes != 9321448000 || br0.Stats.TxErrors != 2 || br0.Stats.TxDropped != 4 ||
		br0.Stats.TxCarrier != 1 || br0.Stats.TxCollisions != 3 {
		t.Fatalf("br0 stats unexpected: %+v", br0.Stats)
	}

	// PPPoE: kernel operstate is UNKNOWN and there is no carrier file, but
	// LOWER_UP is set; dynamic IPv4 (with peer) and dynamic IPv6 must appear.
	pppoe0 := findInterface(t, facts, "pppoe0")
	if pppoe0.Kind != "" || pppoe0.LinkType != "ppp" || pppoe0.OperState != "UNKNOWN" {
		t.Fatalf("pppoe0 link fields unexpected: %+v", pppoe0)
	}
	if pppoe0.Carrier != nil {
		t.Fatalf("pppoe0 carrier = %v, want nil (no carrier source)", *pppoe0.Carrier)
	}
	if pppoe0.LowerUp == nil || !*pppoe0.LowerUp || pppoe0.Up == nil || !*pppoe0.Up {
		t.Fatalf("pppoe0 should be up via LOWER_UP: %+v", pppoe0)
	}
	if pppoe0.MTU == nil || *pppoe0.MTU != 1492 || !pppoe0.AdminUp {
		t.Fatalf("pppoe0 mtu/admin unexpected: %+v", pppoe0)
	}
	pv4 := findAddress(t, pppoe0, "203.0.113.7")
	if pv4.Family != "ipv4" || pv4.CIDR != "203.0.113.7/32" || pv4.Peer != "203.0.113.1" || !pv4.Dynamic {
		t.Fatalf("pppoe0 v4 address unexpected: %+v", pv4)
	}
	if pv6 := findAddress(t, pppoe0, "240e:3b7:1234:5678:aaaa:bbbb:cccc:dddd"); !pv6.Dynamic || pv6.PrefixLen == nil || *pv6.PrefixLen != 128 {
		t.Fatalf("pppoe0 dynamic v6 address unexpected: %+v", pv6)
	}
	if pppoe0.Stats == nil || pppoe0.Stats.RxDropped != 12 || pppoe0.Stats.TxErrors != 1 || pppoe0.Stats.TxDropped != 3 {
		t.Fatalf("pppoe0 stats unexpected: %+v", pppoe0.Stats)
	}

	pppoe1 := findInterface(t, facts, "pppoe1")
	if p := findAddress(t, pppoe1, "198.51.100.20"); p.Peer != "198.51.100.1" || !p.Dynamic {
		t.Fatalf("pppoe1 v4 address unexpected: %+v", p)
	}

	ts := findInterface(t, facts, "tailscale0")
	if ts.Kind != "wireguard" || ts.LinkType != "none" || ts.MTU == nil || *ts.MTU != 1280 {
		t.Fatalf("tailscale0 link fields unexpected: %+v", ts)
	}
	if ts.Carrier != nil || ts.Up == nil || !*ts.Up {
		t.Fatalf("tailscale0 carrier/up unexpected: carrier=%v up=%v", ts.Carrier, ts.Up)
	}
	if a := findAddress(t, ts, "100.101.102.103"); a.CIDR != "100.101.102.103/32" {
		t.Fatalf("tailscale0 v4 address unexpected: %+v", a)
	}
	if a := findAddress(t, ts, "fd7a:115c:a1e0::1"); a.Family != "ipv6" || a.CIDR != "fd7a:115c:a1e0::1/128" {
		t.Fatalf("tailscale0 v6 address unexpected: %+v", a)
	}

	pod := findInterface(t, facts, "pod-hpnet")
	if pod.Kind != "veth" || pod.Master != "br0" || pod.Carrier == nil || !*pod.Carrier || pod.Up == nil || !*pod.Up {
		t.Fatalf("pod-hpnet unexpected: %+v", pod)
	}
	if pod.Addresses[0].CIDR != "192.168.50.2/16" || pod.MAC != "6a:1b:2c:3d:4e:5f" {
		t.Fatalf("pod-hpnet address/mac unexpected: %+v", pod)
	}
}

func TestInterfacesMalformedOutput(t *testing.T) {
	cases := map[string]string{
		"empty output":    "",
		"not json":        "this is not json",
		"object not list": "{}",
		"trailing junk":   "[] trailing",
		"truncated json":  `[{"ifname":"eth0"`,
	}
	for name, stdout := range cases {
		t.Run(name, func(t *testing.T) {
			runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
				return okOutcome(stdout)
			})
			facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Interfaces(context.Background())
			if facts.Available {
				t.Fatalf("malformed output should not be available: %+v", facts)
			}
			if len(facts.Errors) == 0 || !strings.HasPrefix(facts.Errors[0], "ip addr: ") {
				t.Fatalf("expected an ip addr error, got %v", facts.Errors)
			}
			if facts.Items == nil || len(facts.Items) != 0 {
				t.Fatalf("items = %#v, want empty non-nil", facts.Items)
			}
		})
	}
}

func TestInterfacesMissingBinary(t *testing.T) {
	facts := New(Options{Runner: missingRunner(), FS: fstest.MapFS{}}).Interfaces(context.Background())
	if facts.Available {
		t.Fatal("Available must be false when ip is missing")
	}
	if len(facts.Errors) != 1 || facts.Errors[0] != "ip addr: executable not found" {
		t.Fatalf("errors = %v", facts.Errors)
	}
}

func TestInterfacesNonZeroExitReportsStderr(t *testing.T) {
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return CommandOutcome{ExitCode: 2, Stderr: "RTNETLINK answers: Operation not permitted\nignored second line"}, errString("exit status 2")
	})
	facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Interfaces(context.Background())
	if facts.Available || len(facts.Errors) != 1 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if facts.Errors[0] != "ip addr: RTNETLINK answers: Operation not permitted" {
		t.Fatalf("error not sanitized to one line: %q", facts.Errors[0])
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestInterfacesPreserveUnknowns(t *testing.T) {
	// Minimal iproute2 JSON: no flags, no operstate, no mtu, no stats, no
	// carrier file. Nothing may be fabricated.
	stdout := `[{"ifname":"tun0","addr_info":[{"family":"inet","local":"10.8.0.1","prefixlen":24}]}]`
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome(stdout)
	})
	facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Interfaces(context.Background())
	if !facts.Available || len(facts.Items) != 1 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	iface := facts.Items[0]
	if iface.AdminUp || iface.LowerUp != nil || iface.Up != nil || iface.Carrier != nil {
		t.Fatalf("link state should be unknown, got adminUp=%v lowerUp=%v up=%v carrier=%v", iface.AdminUp, iface.LowerUp, iface.Up, iface.Carrier)
	}
	if iface.OperState != "" || iface.MTU != nil || iface.Stats != nil || iface.Flags != nil {
		t.Fatalf("absent fields should stay nil/empty: %+v", iface)
	}
	if len(iface.Addresses) != 1 || iface.Addresses[0].CIDR != "10.8.0.1/24" || iface.Addresses[0].Family != "ipv4" {
		t.Fatalf("addresses unexpected: %+v", iface.Addresses)
	}
}

func TestInterfacesOutputLimit(t *testing.T) {
	big := strings.Repeat(" ", MaxCommandOutputBytes+1)
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome(big)
	})
	facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Interfaces(context.Background())
	if facts.Available || !facts.Truncated {
		t.Fatalf("over-limit output should be unavailable+truncated: %+v", facts.SectionStatus)
	}
	if len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "output exceeded") {
		t.Fatalf("errors = %v", facts.Errors)
	}
}

func TestInterfacesCapCount(t *testing.T) {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < MaxInterfaces+5; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(`{"ifindex":`)
		b.WriteString(itoa(i + 1))
		b.WriteString(`,"ifname":"veth`)
		b.WriteString(itoa(i))
		b.WriteString(`"}`)
	}
	b.WriteByte(']')
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome(b.String())
	})
	facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Interfaces(context.Background())
	if !facts.Available || !facts.Truncated || len(facts.Items) != MaxInterfaces {
		t.Fatalf("available=%v truncated=%v len=%d, want true/true/%d", facts.Available, facts.Truncated, len(facts.Items), MaxInterfaces)
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits [20]byte
	pos := len(digits)
	for v > 0 {
		pos--
		digits[pos] = byte('0' + v%10)
		v /= 10
	}
	return string(digits[pos:])
}

func TestCarrierRejectsUnsafeInterfaceNames(t *testing.T) {
	// Even if a hostile fixture names an interface with path separators, the
	// carrier reader must not escape sys/class/net.
	fsys := fstest.MapFS{
		"sys/class/net/evil/carrier": {Data: []byte("1\n")},
	}
	runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
		return okOutcome(`[{"ifname":"../evil"},{"ifname":"evil"}]`)
	})
	facts := New(Options{Runner: runner, FS: fsys}).Interfaces(context.Background())
	if !facts.Available || len(facts.Items) != 2 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	byName := map[string]Interface{}
	for _, item := range facts.Items {
		byName[item.Name] = item
	}
	if byName["../evil"].Carrier != nil {
		t.Fatalf("unsafe interface name must not read carrier, got %v", *byName["../evil"].Carrier)
	}
	if byName["evil"].Carrier == nil || !*byName["evil"].Carrier {
		t.Fatalf("safe interface name should read carrier, got %v", byName["evil"].Carrier)
	}
}

func TestDeriveLinkUp(t *testing.T) {
	tr, fa := true, false
	cases := []struct {
		name      string
		carrier   *bool
		lowerUp   *bool
		operState string
		want      *bool
	}{
		{"carrier wins over lowerUp", &fa, &tr, "UP", &fa},
		{"lowerUp used when no carrier", nil, &tr, "UNKNOWN", &tr},
		{"operstate UP when nothing else", nil, nil, "UP", &tr},
		{"operstate DOWN when nothing else", nil, nil, "DOWN", &fa},
		{"operstate LOWERLAYERDOWN", nil, nil, "LOWERLAYERDOWN", &fa},
		{"operstate UNKNOWN alone stays nil", nil, nil, "UNKNOWN", nil},
	}
	for _, tc := range cases {
		got := deriveLinkUp(tc.carrier, tc.lowerUp, tc.operState)
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("%s: deriveLinkUp = %v, want %v", tc.name, got, tc.want)
		}
	}
}
