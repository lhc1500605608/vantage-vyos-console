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

func routesWhere(facts RouteFacts, pred func(Route) bool) []Route {
	out := []Route{}
	for _, route := range facts.Items {
		if pred(route) {
			out = append(out, route)
		}
	}
	return out
}

func fixtureRouteRunner(t *testing.T, v4, v6 string) (Runner, *[]recordedCall) {
	t.Helper()
	calls := []recordedCall{}
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		calls = append(calls, recordedCall{Executable: executable, Args: append([]string(nil), args...), Timeout: timeout})
		switch {
		case isDefaultIP(executable) && slices.Equal(args, routeArgs("ipv4")):
			return okOutcome(v4)
		case isDefaultIP(executable) && slices.Equal(args, routeArgs("ipv6")):
			return okOutcome(v6)
		}
		t.Errorf("unexpected command: %s %q", executable, args)
		return missingOutcome()
	})
	return runner, &calls
}

func TestRoutesFromFixture(t *testing.T) {
	runner, calls := fixtureRouteRunner(t, readFixture(t, "ip-route-v4.json"), readFixture(t, "ip-route-v6.json"))
	facts := New(Options{Runner: runner}).Routes(context.Background())

	if !facts.Available || facts.Truncated || len(facts.Errors) != 0 {
		t.Fatalf("unexpected status: %+v", facts.SectionStatus)
	}
	if len(facts.Items) != 25 {
		t.Fatalf("got %d routes, want 25", len(facts.Items))
	}
	if len(*calls) != 2 {
		t.Fatalf("expected 2 ip invocations, got %d", len(*calls))
	}
	wantArgs := [][]string{
		{"-4", "-j", "route", "show", "table", "all"},
		{"-6", "-j", "route", "show", "table", "all"},
	}
	for i, call := range *calls {
		if !slices.Contains(DefaultIPPaths, call.Executable) {
			t.Fatalf("call %d used unexpected executable %q", i, call.Executable)
		}
		if !slices.Equal(call.Args, wantArgs[i]) {
			t.Fatalf("call %d argv = %q, want %q", i, call.Args, wantArgs[i])
		}
		if call.Timeout != DefaultCommandTimeout {
			t.Fatalf("call %d timeout = %v, want %v", i, call.Timeout, DefaultCommandTimeout)
		}
	}

	originCounts := map[RouteOrigin]int{}
	for _, route := range facts.Items {
		originCounts[route.Origin]++
		switch route.Origin {
		case RouteOriginConnected, RouteOriginStatic, RouteOriginDynamic, RouteOriginKernel, RouteOriginOther:
		default:
			t.Fatalf("route %+v has unknown origin %q", route, route.Origin)
		}
		if route.Type == "" || route.Table == "" || route.Destination == "" || route.Protocol == "" {
			t.Fatalf("route missing required fields: %+v", route)
		}
	}
	wantOrigins := map[RouteOrigin]int{
		RouteOriginStatic:    8,
		RouteOriginDynamic:   4,
		RouteOriginConnected: 4,
		RouteOriginKernel:    9,
	}
	for origin, want := range wantOrigins {
		if originCounts[origin] != want {
			t.Errorf("origin %s count = %d, want %d", origin, originCounts[origin], want)
		}
	}

	// Ordering: IPv4 first, main table before local, defaults first, metric asc.
	first := facts.Items[0]
	if first.Family != "ipv4" || first.Table != "main" || !first.Default || first.Metric == nil || *first.Metric != 100 {
		t.Fatalf("first route unexpected: %+v", first)
	}
	seenV6 := false
	for _, route := range facts.Items {
		if route.Family == "ipv6" {
			seenV6 = true
		} else if seenV6 {
			t.Fatalf("IPv4 route %+v appears after IPv6 routes", route)
		}
	}
	v4MainIndices := []int{}
	v4LocalIndices := []int{}
	for i, route := range facts.Items {
		if route.Family != "ipv4" {
			continue
		}
		switch route.Table {
		case "main":
			v4MainIndices = append(v4MainIndices, i)
		case "local":
			v4LocalIndices = append(v4LocalIndices, i)
		}
	}
	if len(v4MainIndices) == 0 || len(v4LocalIndices) == 0 || v4MainIndices[len(v4MainIndices)-1] > v4LocalIndices[0] {
		t.Fatalf("v4 main routes should sort before v4 local routes")
	}

	// IPv4 default via PPPoE: static.
	pppDefault := routesWhere(facts, func(r Route) bool {
		return r.Family == "ipv4" && r.Default && r.Dev == "pppoe0" && r.Table == "main"
	})
	if len(pppDefault) != 1 {
		t.Fatalf("expected one pppoe0 default route, got %d", len(pppDefault))
	}
	r := pppDefault[0]
	if r.Origin != RouteOriginStatic || r.Protocol != "static" || r.Via != "198.51.100.1" || r.Metric == nil || *r.Metric != 100 || r.Scope != "" || r.Type != "unicast" {
		t.Fatalf("pppoe0 default unexpected: %+v", r)
	}

	// IPv4 default via DHCP.
	dhcpDefault := routesWhere(facts, func(r Route) bool {
		return r.Family == "ipv4" && r.Default && r.Protocol == "dhcp"
	})
	if len(dhcpDefault) != 1 || dhcpDefault[0].Origin != RouteOriginDynamic || dhcpDefault[0].Dev != "eth0" || *dhcpDefault[0].Metric != 200 {
		t.Fatalf("dhcp default unexpected: %+v", dhcpDefault)
	}

	// Connected IPv4 route.
	conn := routesWhere(facts, func(r Route) bool {
		return r.Family == "ipv4" && r.Destination == "192.168.10.0/24" && r.Table == "main"
	})
	if len(conn) != 1 {
		t.Fatalf("expected one connected 192.168.10.0/24 in main, got %d", len(conn))
	}
	r = conn[0]
	if r.Origin != RouteOriginConnected || r.Protocol != "kernel" || r.Scope != "link" || r.Dev != "br0" || r.Via != "" || r.PrefSrc != "192.168.10.1" || r.Metric != nil || r.Default {
		t.Fatalf("connected route unexpected: %+v", r)
	}

	// Static route.
	static := routesWhere(facts, func(r Route) bool { return r.Destination == "10.10.0.0/24" })
	if len(static) != 1 || static[0].Origin != RouteOriginStatic || static[0].Via != "192.168.10.50" || static[0].Dev != "br0" || *static[0].Metric != 50 {
		t.Fatalf("static route unexpected: %+v", static)
	}

	// Multipath default.
	multipath := routesWhere(facts, func(r Route) bool { return r.Family == "ipv4" && len(r.Nexthops) > 0 })
	if len(multipath) != 1 {
		t.Fatalf("expected one multipath route, got %d", len(multipath))
	}
	r = multipath[0]
	if r.Origin != RouteOriginStatic || !r.Default || r.Metric == nil || *r.Metric != 300 || r.Via != "" || r.Dev != "" {
		t.Fatalf("multipath route unexpected: %+v", r)
	}
	if len(r.Nexthops) != 2 {
		t.Fatalf("nexthops = %+v", r.Nexthops)
	}
	if r.Nexthops[0].Via != "192.168.10.2" || r.Nexthops[0].Dev != "br0" || r.Nexthops[0].Weight != 1 {
		t.Fatalf("nexthop[0] unexpected: %+v", r.Nexthops[0])
	}
	if r.Nexthops[1].Via != "192.168.10.3" || r.Nexthops[1].Weight != 2 {
		t.Fatalf("nexthop[1] unexpected: %+v", r.Nexthops[1])
	}

	// BGP route in a custom table.
	bgp := routesWhere(facts, func(r Route) bool { return r.Destination == "10.20.0.0/16" })
	if len(bgp) != 1 || bgp[0].Table != "100" || bgp[0].Origin != RouteOriginDynamic || bgp[0].Protocol != "bgp" || bgp[0].Dev != "br0" || bgp[0].Via != "192.168.10.9" {
		t.Fatalf("bgp route unexpected: %+v", bgp)
	}

	// Tailscale static link route.
	ts := routesWhere(facts, func(r Route) bool { return r.Dev == "tailscale0" && r.Family == "ipv4" })
	if len(ts) != 1 || ts[0].Origin != RouteOriginStatic || ts[0].Scope != "link" || ts[0].Destination != "172.16.8.0/24" {
		t.Fatalf("tailscale route unexpected: %+v", ts)
	}

	// Loopback host route stays "kernel", not "connected".
	loHost := routesWhere(facts, func(r Route) bool { return r.Family == "ipv4" && r.Destination == "127.0.0.0/8" })
	if len(loHost) != 1 || loHost[0].Origin != RouteOriginKernel || loHost[0].Scope != "host" || loHost[0].Dev != "lo" {
		t.Fatalf("loopback host route unexpected: %+v", loHost)
	}

	// Local table entries keep table/type and are "kernel".
	local := routesWhere(facts, func(r Route) bool { return r.Family == "ipv4" && r.Destination == "192.168.10.1" && r.Table == "local" })
	if len(local) != 1 || local[0].Origin != RouteOriginKernel || local[0].Type != "local" || local[0].Scope != "host" {
		t.Fatalf("local route unexpected: %+v", local)
	}
	broadcast := routesWhere(facts, func(r Route) bool { return r.Family == "ipv4" && r.Type == "broadcast" })
	if len(broadcast) != 1 || broadcast[0].Table != "local" || broadcast[0].Origin != RouteOriginKernel {
		t.Fatalf("broadcast route unexpected: %+v", broadcast)
	}

	// Unreachable and blackhole routes.
	if unreachable := routesWhere(facts, func(r Route) bool { return r.Family == "ipv4" && r.Type == "unreachable" }); len(unreachable) != 1 || unreachable[0].Origin != RouteOriginKernel || unreachable[0].Default {
		t.Fatalf("unreachable route unexpected: %+v", unreachable)
	}
	blackhole := routesWhere(facts, func(r Route) bool { return r.Family == "ipv4" && r.Type == "blackhole" })
	if len(blackhole) != 1 || blackhole[0].Origin != RouteOriginStatic || !slices.Equal(blackhole[0].Flags, []string{"linkdown"}) {
		t.Fatalf("blackhole route unexpected: %+v", blackhole)
	}

	// IPv6 default from RA: dynamic with expiry and pref.
	raDefault := routesWhere(facts, func(r Route) bool { return r.Family == "ipv6" && r.Default && r.Protocol == "ra" })
	if len(raDefault) != 1 {
		t.Fatalf("expected one IPv6 RA default, got %d", len(raDefault))
	}
	r = raDefault[0]
	if r.Origin != RouteOriginDynamic || r.Via != "fe80::1" || r.Dev != "eth0" || r.Metric == nil || *r.Metric != 1024 || r.Pref != "medium" {
		t.Fatalf("ipv6 ra default unexpected: %+v", r)
	}
	if r.ExpiresSeconds == nil || *r.ExpiresSeconds != 1795 {
		t.Fatalf("ipv6 ra expires unexpected: %v", r.ExpiresSeconds)
	}

	// IPv6 static default via canonicalized gateway.
	v6Static := routesWhere(facts, func(r Route) bool { return r.Family == "ipv6" && r.Default && r.Protocol == "static" })
	if len(v6Static) != 1 || v6Static[0].Origin != RouteOriginStatic || v6Static[0].Via != "240e:3b7:1234:5678::1" || v6Static[0].Dev != "pppoe0" {
		t.Fatalf("ipv6 static default unexpected: %+v", v6Static)
	}

	// IPv6 connected (no scope in iproute2 output for connected routes).
	v6Conn := routesWhere(facts, func(r Route) bool {
		return r.Family == "ipv6" && r.Destination == "2400:bbbb::/64" && r.Table == "main"
	})
	if len(v6Conn) != 1 || v6Conn[0].Origin != RouteOriginConnected || v6Conn[0].Dev != "br0" || v6Conn[0].Destination == "default" {
		t.Fatalf("ipv6 connected route unexpected: %+v", v6Conn)
	}
	fe80 := routesWhere(facts, func(r Route) bool { return r.Family == "ipv6" && r.Destination == "fe80::/64" && r.Table == "main" })
	if len(fe80) != 1 || fe80[0].Origin != RouteOriginConnected || fe80[0].Dev != "eth2" {
		t.Fatalf("ipv6 fe80 connected route unexpected: %+v", fe80)
	}

	// IPv6 local table and unreachable.
	v6Local := routesWhere(facts, func(r Route) bool { return r.Family == "ipv6" && r.Table == "local" })
	if len(v6Local) != 2 {
		t.Fatalf("expected 2 IPv6 local-table routes, got %d", len(v6Local))
	}
	for _, r := range v6Local {
		if r.Origin != RouteOriginKernel || r.Type != "local" || r.Dev != "br0" {
			t.Fatalf("ipv6 local route unexpected: %+v", r)
		}
	}
	if unreachable := routesWhere(facts, func(r Route) bool { return r.Family == "ipv6" && r.Type == "unreachable" }); len(unreachable) != 1 || unreachable[0].Origin != RouteOriginKernel {
		t.Fatalf("ipv6 unreachable route unexpected: %+v", unreachable)
	}
	if v6TS := routesWhere(facts, func(r Route) bool { return r.Family == "ipv6" && r.Dev == "tailscale0" }); len(v6TS) != 1 || v6TS[0].Origin != RouteOriginStatic || v6TS[0].Destination != "fd7a:115c:a1e0::/48" {
		t.Fatalf("ipv6 tailscale route unexpected: %+v", v6TS)
	}
}

func TestRoutesPartialFamilyFailure(t *testing.T) {
	v4 := readFixture(t, "ip-route-v4.json")
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		if slices.Equal(args, routeArgs("ipv6")) {
			return CommandOutcome{ExitCode: 2, Stderr: "RTNETLINK answers: Address family not supported by protocol\n"}, errString("exit status 2")
		}
		return okOutcome(v4)
	})
	facts := New(Options{Runner: runner}).Routes(context.Background())
	if !facts.Available {
		t.Fatal("IPv4 success must keep Routes available")
	}
	if len(facts.Items) != 15 {
		t.Fatalf("got %d routes, want 15 IPv4 routes", len(facts.Items))
	}
	if len(facts.Errors) != 1 || facts.Errors[0] != "ip ipv6 route: RTNETLINK answers: Address family not supported by protocol" {
		t.Fatalf("errors = %v", facts.Errors)
	}
	for _, r := range facts.Items {
		if r.Family != "ipv4" {
			t.Fatalf("unexpected family %q in partial result", r.Family)
		}
	}
}

func TestRoutesBothFamiliesFail(t *testing.T) {
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		return CommandOutcome{ExitCode: 1, Stderr: "ip: can't open netlink socket"}, errString("exit status 1")
	})
	facts := New(Options{Runner: runner}).Routes(context.Background())
	if facts.Available || len(facts.Errors) != 2 {
		t.Fatalf("unexpected facts: %+v", facts)
	}
	if facts.Items == nil || len(facts.Items) != 0 {
		t.Fatalf("items = %#v, want empty non-nil", facts.Items)
	}
}

func TestRoutesMalformedAndEmpty(t *testing.T) {
	t.Run("v4 malformed, v6 empty list", func(t *testing.T) {
		runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
			if slices.Equal(args, routeArgs("ipv6")) {
				return okOutcome("[]")
			}
			return okOutcome("this is not json")
		})
		facts := New(Options{Runner: runner}).Routes(context.Background())
		if !facts.Available || len(facts.Items) != 0 || facts.Items == nil {
			t.Fatalf("v6 empty array should be available with zero routes: %+v", facts)
		}
		if len(facts.Errors) != 1 || !strings.HasPrefix(facts.Errors[0], "ip ipv4 route: invalid JSON") {
			t.Fatalf("errors = %v", facts.Errors)
		}
	})
	t.Run("empty stdout is an error", func(t *testing.T) {
		runner := RunnerFunc(func(context.Context, string, []string, time.Duration) (CommandOutcome, error) {
			return okOutcome("   \n")
		})
		facts := New(Options{Runner: runner}).Routes(context.Background())
		if facts.Available || len(facts.Errors) != 2 {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
	t.Run("missing binary", func(t *testing.T) {
		facts := New(Options{Runner: missingRunner()}).Routes(context.Background())
		if facts.Available || len(facts.Errors) != 2 || !strings.Contains(facts.Errors[0], "executable not found") {
			t.Fatalf("unexpected facts: %+v", facts)
		}
	})
}

func TestRoutesOutputLimit(t *testing.T) {
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		if slices.Equal(args, routeArgs("ipv6")) {
			return okOutcome("[]")
		}
		return okOutcome(strings.Repeat(" ", MaxCommandOutputBytes+1))
	})
	facts := New(Options{Runner: runner}).Routes(context.Background())
	if !facts.Available || !facts.Truncated {
		t.Fatalf("available=%v truncated=%v, want true/true", facts.Available, facts.Truncated)
	}
	if len(facts.Errors) != 1 || !strings.Contains(facts.Errors[0], "output exceeded") {
		t.Fatalf("errors = %v", facts.Errors)
	}
}

func TestRoutesCapCount(t *testing.T) {
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < MaxRoutes+10; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"dst":"10.%d.%d.0/24","dev":"br0","protocol":"static"}`, i/256, i%256)
	}
	b.WriteByte(']')
	runner := RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (CommandOutcome, error) {
		if slices.Equal(args, routeArgs("ipv6")) {
			return okOutcome("[]")
		}
		return okOutcome(b.String())
	})
	facts := New(Options{Runner: runner, FS: fstest.MapFS{}}).Routes(context.Background())
	if !facts.Available || !facts.Truncated || len(facts.Items) != MaxRoutes {
		t.Fatalf("available=%v truncated=%v len=%d, want true/true/%d", facts.Available, facts.Truncated, len(facts.Items), MaxRoutes)
	}
}

func TestParseRoutesSkipsEntriesWithoutDestination(t *testing.T) {
	items, err := parseRoutesJSON([]byte(`[{"dev":"br0","protocol":"kernel"},{"dst":"10.0.0.0/8","protocol":"static","dev":"br0"}]`), "ipv4")
	if err != nil {
		t.Fatalf("parseRoutesJSON: %v", err)
	}
	if len(items) != 1 || items[0].Destination != "10.0.0.0/8" {
		t.Fatalf("items = %+v", items)
	}
}
