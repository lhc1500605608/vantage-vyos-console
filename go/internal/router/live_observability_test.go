package router

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"vantage/internal/changes"
	"vantage/internal/hostfacts"
)

// productionLiveConfigJSON mirrors the production VyOS topology: bridge br0
// with eth2/eth3 members, eth1 as a second LAN port, two PPPoE uplinks, a
// DNS/DHCP Kea layout with IPv4 and IPv6 pools, a config-only wireguard node
// and a firewall with inbound-interface rules, a managed client quarantine tag
// and a read-only IPv6 chain. tailscale0/pod-hpnet are intentionally absent:
// they are runtime-only kernel interfaces.
const productionLiveConfigJSON = `{
  "system": {"host-name": "prod-edge", "time-zone": "Asia/Shanghai"},
  "interfaces": {
    "ethernet": {
      "eth1": {"description": "LAN 接入 1", "hw-id": "52:54:00:aa:bb:02"},
      "eth2": {"description": "LAN 接入 2", "hw-id": "52:54:00:aa:bb:03"},
      "eth3": {"description": "LAN 接入 3", "hw-id": "52:54:00:aa:bb:04"}
    },
    "bridge": {
      "br0": {"address": ["192.168.10.1/24"], "description": "LAN 网桥", "member": {"interface": ["eth2", "eth3"]}}
    },
    "pppoe": {
      "pppoe0": {"description": "WAN 电信 PPPoE", "authentication": {"user": "user0", "password": "secret0"}},
      "pppoe1": {"description": "WAN 联通 PPPoE", "authentication": {"user": "user1", "password": "secret1"}}
    },
    "wireguard": {
      "wg0": {"address": ["10.88.0.1/24"], "description": "WG 备用（仅配置）", "mtu": "1420"}
    }
  },
  "firewall": {
    "ipv4": {
      "forward": {"filter": {"default-action": "drop", "rule": {
        "10": {"action": "accept", "description": "LAN 出站", "inbound-interface": {"name": "br0"}, "log": {}},
        "20": {"action": "drop", "description": "[VP:client:ep-101] 隔离终端", "source": {"address": "192.168.10.101"}, "log": {}},
        "30": {"action": "drop", "description": "手工封禁（无标记）", "source": {"address": "192.168.10.150"}},
        "40": {"action": "accept", "description": "[VP:client:disabled-client] 已停用隔离", "source": {"address": "192.168.10.151"}, "disable": {}}
      }}},
      "input": {"filter": {"default-action": "drop", "rule": {
        "5": {"action": "accept", "description": "回环", "inbound-interface": {"name": "lo"}},
        "10": {"action": "accept", "description": "DHCP", "inbound-interface": {"name": "eth3"}, "protocol": "udp", "source": {"port": "68"}, "destination": {"port": "67"}}
      }}}
    },
    "ipv6": {
      "forward": {"filter": {"default-action": "drop", "rule": {
        "10": {"action": "accept", "description": "v6 只读放行", "protocol": "tcp_udp"}
      }}}
    }
  },
  "protocols": {"static": {"route": {
    "0.0.0.0/0": {"next-hop": "198.51.100.1", "description": "默认路由"},
    "10.10.0.0/24": {"next-hop": "192.168.10.50", "description": "内网静态"}
  }}},
  "service": {
    "dhcp-server": {"shared-network-name": {
      "LAN_OFFICE": {"subnet": {"192.168.10.0/24": {
        "default-router": "192.168.10.1",
        "name-server": ["223.5.5.5", "https://dns.example/dns-query"],
        "range": {"lan": {"start": "192.168.10.100", "stop": "192.168.10.220"}},
        "lease": "86400",
        "static-mapping": {"camera": {"ip-address": "192.168.10.105", "mac": "aa:bb:cc:dd:ee:05"}}
      }}},
      "LAN_V6": {"subnet": {"2400:bbbb::/64": {
        "range": {"lan6": {"start": "2400:bbbb::1000", "stop": "2400:bbbb::1fff"}},
        "name-server": ["2400:bbbb::53"]
      }}}
    }},
    "dns": {"forwarding": {"name-server": ["223.5.5.5", "https://dns.example/dns-query", "2400:bbbb::53"]}}
  }
}`

var fixtureNow = time.Unix(1760001000, 0)

func decodeTestConfig(t *testing.T, text string) configMap {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var config configMap
	if err := dec.Decode(&config); err != nil {
		t.Fatalf("decode config fixture: %v", err)
	}
	return config
}

// fixtureFacts builds the real hostfacts collector over the package's Linux
// fixtures (iproute2 JSON, procfs/sysfs root, Kea CSVs, systemctl output).
// No host command is executed and no network/file outside testdata is touched.
func fixtureFacts(t *testing.T) *hostfacts.Collector {
	t.Helper()
	return fixtureFactsAt(t, func() time.Time { return fixtureNow })
}

func fixtureFactsAt(t *testing.T, clock func() time.Time) *hostfacts.Collector {
	t.Helper()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join("..", "hostfacts", "testdata", name))
		if err != nil {
			t.Fatalf("read hostfacts fixture %s: %v", name, err)
		}
		return string(data)
	}
	runner := hostfacts.RunnerFunc(func(ctx context.Context, executable string, args []string, timeout time.Duration) (hostfacts.CommandOutcome, error) {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(executable, "systemctl"):
			return hostfacts.CommandOutcome{Stdout: read("systemctl-show.txt")}, nil
		case joined == "-d -s -j addr show":
			return hostfacts.CommandOutcome{Stdout: read("ip-addr-show.json")}, nil
		case joined == "-4 -j route show table all":
			return hostfacts.CommandOutcome{Stdout: read("ip-route-v4.json")}, nil
		case joined == "-6 -j route show table all":
			return hostfacts.CommandOutcome{Stdout: read("ip-route-v6.json")}, nil
		case joined == "-j neigh show":
			return hostfacts.CommandOutcome{Stdout: read("ip-neigh.json")}, nil
		}
		return hostfacts.CommandOutcome{ExitCode: 1, Stderr: "unexpected command"}, fmt.Errorf("unexpected command %s", joined)
	})
	statFS := func(path string) (hostfacts.StatFSInfo, error) {
		switch path {
		case "/":
			return hostfacts.StatFSInfo{Blocks: 1000, Bfree: 600, Bavail: 500, BlockSize: 4096}, nil
		case "/config":
			return hostfacts.StatFSInfo{Blocks: 200, Bfree: 100, Bavail: 100, BlockSize: 4096}, nil
		}
		return hostfacts.StatFSInfo{}, fmt.Errorf("unexpected statfs path %q", path)
	}
	return hostfacts.New(hostfacts.Options{
		Runner: runner,
		FS:     os.DirFS(filepath.Join("..", "hostfacts", "testdata", "root")),
		Now:    clock,
		StatFS: statFS,
	})
}

func productionLive(t *testing.T, dhcpProbe DNSProbeFunc, mutate func(*LiveOptions)) *LiveService {
	t.Helper()
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	opts := LiveOptions{
		Facts:    fixtureFacts(t),
		Now:      func() time.Time { return fixtureNow },
		DNSProbe: dhcpProbe,
	}
	if opts.DNSProbe == nil {
		opts.DNSProbe = func(context.Context, string) error { return nil }
	}
	if mutate != nil {
		mutate(&opts)
	}
	return newTestLive(t, fake, opts)
}

func findInterface(t *testing.T, interfaces []InterfaceInfo, name string) InterfaceInfo {
	t.Helper()
	for _, iface := range interfaces {
		if iface.Name == name {
			return iface
		}
	}
	t.Fatalf("interface %q not found in %d entries", name, len(interfaces))
	return InterfaceInfo{}
}

func findKernelRoute(t *testing.T, routes []KernelRoute, family, destination, origin, dev string) KernelRoute {
	t.Helper()
	for _, route := range routes {
		if route.Family == family && route.Destination == destination && route.Origin == origin && route.Dev == dev {
			return route
		}
	}
	t.Fatalf("kernel route %s %s origin=%s dev=%s not found", family, destination, origin, dev)
	return KernelRoute{}
}

func findClient(t *testing.T, clients []ClientDevice, id string) ClientDevice {
	t.Helper()
	for _, client := range clients {
		if client.ID == id {
			return client
		}
	}
	t.Fatalf("client %q not found", id)
	return ClientDevice{}
}

func findService(t *testing.T, services []ServiceStatus, name string) ServiceStatus {
	t.Helper()
	for _, service := range services {
		if service.Name == name {
			return service
		}
	}
	t.Fatalf("service %q not found", name)
	return ServiceStatus{}
}

func TestLiveInterfacesMergeProductionTopology(t *testing.T) {
	live := productionLive(t, nil, nil)
	interfaces, err := live.Interfaces(context.Background())
	if err != nil {
		t.Fatalf("interfaces: %v", err)
	}
	// Configured order (br0, pppoe0, pppoe1, eth1, eth2, eth3, wg0) followed by
	// runtime-only interfaces (eth0, lo, pod-hpnet, tailscale0).
	if len(interfaces) != 11 {
		t.Fatalf("interfaces = %d, want 11", len(interfaces))
	}
	names := make([]string, 0, len(interfaces))
	for _, iface := range interfaces {
		names = append(names, iface.Name)
	}
	wantOrder := "br0,pppoe0,pppoe1,eth1,eth2,eth3,wg0,eth0,lo,pod-hpnet,tailscale0"
	if strings.Join(names, ",") != wantOrder {
		t.Fatalf("interface order = %s, want %s", strings.Join(names, ","), wantOrder)
	}

	br0 := findInterface(t, interfaces, "br0")
	if !br0.Configured || !br0.RuntimePresent || !br0.RuntimeAvailable || br0.Origin != "config+runtime" {
		t.Errorf("br0 origin flags: %+v", br0)
	}
	if br0.AddressesSource != "runtime" || len(br0.Addresses) != 3 || len(br0.ConfiguredAddresses) != 1 || br0.ConfiguredAddresses[0] != "192.168.10.1/24" {
		t.Errorf("br0 addresses mismatch: %+v", br0)
	}
	if br0.OperStatus != "up" || br0.OperState == nil || *br0.OperState != "up" || br0.Carrier == nil || !*br0.Carrier {
		t.Errorf("br0 oper state mismatch: %+v", br0)
	}
	if br0.Type != "bridge" || br0.Description != "LAN 网桥" || br0.Kind == nil || *br0.Kind != "bridge" {
		t.Errorf("br0 type/description mismatch: %+v", br0)
	}
	if br0.RxBytes == nil || *br0.RxBytes != 8421337000 || br0.TxBytes == nil || *br0.TxBytes != 9321448000 {
		t.Errorf("br0 byte counters mismatch: %+v", br0)
	}
	if br0.RxErrors == nil || *br0.RxErrors != 7 || br0.TxErrors == nil || *br0.TxErrors != 2 {
		t.Errorf("br0 error counters mismatch: %+v", br0)
	}
	if br0.RxDrops == nil || *br0.RxDrops != 9 || br0.TxDrops == nil || *br0.TxDrops != 4 {
		t.Errorf("br0 drop counters mismatch: %+v", br0)
	}
	if br0.RxPackets == nil || *br0.RxPackets != 10123456 || br0.TxPackets == nil || *br0.TxPackets != 11234567 {
		t.Errorf("br0 packet counters mismatch: %+v", br0)
	}
	if br0.MTU != 1500 || br0.RuntimeMTU == nil || *br0.RuntimeMTU != 1500 || br0.Mac == nil || *br0.Mac != "52:54:00:aa:bb:03" || br0.ConfiguredMac != nil {
		t.Errorf("br0 mtu/mac mismatch (bridge has no config hw-id, runtime MAC applies): %+v", br0)
	}
	if br0.RxBps != nil || br0.TxBps != nil {
		t.Errorf("rates without a previous snapshot must stay nil: %+v", br0)
	}
	// IPv4 + IPv6 runtime addresses, including the link-local one.
	gotFamilies := map[string]int{}
	for _, address := range br0.RuntimeAddresses {
		gotFamilies[address.Family]++
	}
	if gotFamilies["ipv4"] != 1 || gotFamilies["ipv6"] != 2 {
		t.Errorf("br0 runtime address families = %v", gotFamilies)
	}

	eth1 := findInterface(t, interfaces, "eth1")
	if !eth1.Configured || !eth1.RuntimePresent || eth1.Origin != "config+runtime" {
		t.Errorf("eth1 origin flags: %+v", eth1)
	}
	if eth1.OperStatus != "down" || eth1.OperState == nil || *eth1.OperState != "down" || eth1.Carrier == nil || *eth1.Carrier {
		t.Errorf("eth1 must be down with carrier=false: %+v", eth1)
	}
	if eth1.AdminUp {
		t.Errorf("eth1 is administratively down in the kernel fixture: %+v", eth1)
	}
	if len(eth1.RuntimeAddresses) != 0 || eth1.AddressesSource != "none" || len(eth1.Addresses) != 0 {
		t.Errorf("eth1 runtime addresses must be empty (no configured fallback while runtime is present): %+v", eth1)
	}
	eth2 := findInterface(t, interfaces, "eth2")
	if eth2.OperStatus != "up" || eth2.Carrier == nil || !*eth2.Carrier || eth2.Master == nil || *eth2.Master != "br0" {
		t.Errorf("eth2 must be up behind br0: %+v", eth2)
	}
	if eth2.RxBytes == nil || *eth2.RxBytes != 5000000000 || eth2.TxBytes == nil || *eth2.TxBytes != 8000000000 {
		t.Errorf("eth2 counters mismatch: %+v", eth2)
	}
	eth3 := findInterface(t, interfaces, "eth3")
	if eth3.OperStatus != "up" || eth3.Carrier == nil || !*eth3.Carrier || eth3.Master == nil || *eth3.Master != "br0" {
		t.Errorf("eth3 must be up behind br0: %+v", eth3)
	}

	pppoe0 := findInterface(t, interfaces, "pppoe0")
	if !pppoe0.Configured || !pppoe0.RuntimePresent || pppoe0.OperStatus != "up" {
		t.Errorf("pppoe0 must be up from LOWER_UP even though kernel operstate is UNKNOWN: %+v", pppoe0)
	}
	if pppoe0.OperState == nil || *pppoe0.OperState != "unknown" {
		t.Errorf("pppoe0 raw operState = %v", pppoe0.OperState)
	}
	if pppoe0.MTU != 1492 || pppoe0.RuntimeMTU == nil || *pppoe0.RuntimeMTU != 1492 {
		t.Errorf("pppoe0 runtime MTU must override the configured default: %+v", pppoe0)
	}
	var dynamicV4, dynamicV6 *InterfaceAddress
	for i := range pppoe0.RuntimeAddresses {
		address := &pppoe0.RuntimeAddresses[i]
		if address.Family == "ipv4" && address.Local == "203.0.113.7" {
			dynamicV4 = address
		}
		if address.Family == "ipv6" && strings.HasPrefix(address.Local, "240e:3b7:") {
			dynamicV6 = address
		}
	}
	if dynamicV4 == nil || !dynamicV4.Dynamic || dynamicV4.CIDR != "203.0.113.7/32" || dynamicV4.Peer == nil || *dynamicV4.Peer != "203.0.113.1" {
		t.Errorf("pppoe0 dynamic IPv4 mismatch: %+v", dynamicV4)
	}
	if dynamicV6 == nil || !dynamicV6.Dynamic || dynamicV6.CIDR != "240e:3b7:1234:5678:aaaa:bbbb:cccc:dddd/128" {
		t.Errorf("pppoe0 dynamic IPv6 mismatch: %+v", dynamicV6)
	}
	pppoe1 := findInterface(t, interfaces, "pppoe1")
	if pppoe1.OperStatus != "up" || len(pppoe1.RuntimeAddresses) != 1 || pppoe1.RuntimeAddresses[0].Local != "198.51.100.20" || !pppoe1.RuntimeAddresses[0].Dynamic {
		t.Errorf("pppoe1 mismatch: %+v", pppoe1)
	}

	// Config-only interface: marked as such and not reported up.
	wg0 := findInterface(t, interfaces, "wg0")
	if !wg0.Configured || wg0.RuntimePresent || !wg0.RuntimeAvailable || wg0.Origin != "config-only" {
		t.Errorf("wg0 must be config-only: %+v", wg0)
	}
	if wg0.OperStatus != "unknown" || wg0.AddressesSource != "config" || len(wg0.Addresses) != 1 || wg0.MTU != 1420 {
		t.Errorf("wg0 config-only view mismatch: %+v", wg0)
	}
	if wg0.RxBytes != nil || wg0.RxErrors != nil || wg0.OperState != nil {
		t.Errorf("wg0 runtime pointers must stay nil: %+v", wg0)
	}

	tailscale0 := findInterface(t, interfaces, "tailscale0")
	if tailscale0.Configured || !tailscale0.RuntimePresent || tailscale0.Origin != "runtime-only" {
		t.Errorf("tailscale0 must be runtime-only: %+v", tailscale0)
	}
	if tailscale0.Type != "wireguard" || tailscale0.Description != "" || tailscale0.MTU != 1280 || tailscale0.OperStatus != "up" {
		t.Errorf("tailscale0 runtime view mismatch: %+v", tailscale0)
	}
	if len(tailscale0.ConfiguredAddresses) != 0 || len(tailscale0.RuntimeAddresses) != 2 || tailscale0.AddressesSource != "runtime" {
		t.Errorf("tailscale0 addresses mismatch: %+v", tailscale0)
	}
	if tailscale0.Addresses[0] != "100.101.102.103/32" || tailscale0.Addresses[1] != "fd7a:115c:a1e0::1/128" {
		t.Errorf("tailscale0 addresses = %v", tailscale0.Addresses)
	}
	if tailscale0.Mac != nil || tailscale0.RxBytes == nil || *tailscale0.RxBytes != 512000 {
		t.Errorf("tailscale0 mac/counters mismatch: %+v", tailscale0)
	}
	podHpnet := findInterface(t, interfaces, "pod-hpnet")
	if podHpnet.Configured || podHpnet.Origin != "runtime-only" || podHpnet.Type != "veth" || podHpnet.Master == nil || *podHpnet.Master != "br0" {
		t.Errorf("pod-hpnet must be a runtime-only veth behind br0: %+v", podHpnet)
	}
	if podHpnet.AddressesSource != "runtime" || len(podHpnet.Addresses) != 1 || podHpnet.Addresses[0] != "192.168.50.2/16" {
		t.Errorf("pod-hpnet addresses mismatch: %+v", podHpnet)
	}
	if podHpnet.RxDrops == nil || *podHpnet.RxDrops != 4 || podHpnet.TxDrops == nil || *podHpnet.TxDrops != 1 {
		t.Errorf("pod-hpnet drop counters mismatch: %+v", podHpnet)
	}
	if podHpnet.RxBytes == nil || *podHpnet.RxBytes != 1234567 || podHpnet.TxBytes == nil || *podHpnet.TxBytes != 7654321 {
		t.Errorf("pod-hpnet byte counters mismatch: %+v", podHpnet)
	}
}

func TestLiveInterfacesRatesAndNoFactsFallback(t *testing.T) {
	// Two observations two seconds apart yield real rate values from hostfacts.
	now := fixtureNow
	clock := func() time.Time { return now }
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	live := newTestLive(t, fake, LiveOptions{
		Facts:    fixtureFactsAt(t, clock),
		Now:      clock,
		FactsTTL: time.Second,
	})
	if _, err := live.Interfaces(context.Background()); err != nil {
		t.Fatal(err)
	}
	// A second observation with the same fixture counters gives zero rates; the
	// important part is that rates are populated (non-nil) only once a previous
	// snapshot exists.
	now = now.Add(2 * time.Second)
	interfaces, err := live.Interfaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	br0 := findInterface(t, interfaces, "br0")
	if br0.RxBps == nil || *br0.RxBps != 0 || br0.TxBps == nil || *br0.TxBps != 0 {
		t.Errorf("br0 rates from two snapshots = %v/%v, want measured 0", br0.RxBps, br0.TxBps)
	}

	// Without a facts provider the legacy, configuration-only view is kept.
	fake2 := newFakeVyos(t)
	fake2.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	noFacts := newTestLive(t, fake2, LiveOptions{Now: func() time.Time { return fixtureNow }})
	legacy, err := noFacts.Interfaces(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(legacy) != 7 {
		t.Fatalf("legacy interfaces = %d, want 7 configured", len(legacy))
	}
	br0Legacy := findInterface(t, legacy, "br0")
	if br0Legacy.Origin != "unknown" || br0Legacy.RuntimePresent || br0Legacy.ConfiguredAddresses[0] != "192.168.10.1/24" {
		t.Errorf("no-facts interface must be config fallback marked unknown: %+v", br0Legacy)
	}
	if br0Legacy.OperStatus != "unknown" || br0Legacy.RxBytes != nil {
		t.Errorf("no-facts interface must not invent runtime state: %+v", br0Legacy)
	}
}

func TestLiveKernelRoutesProductionTopology(t *testing.T) {
	live := productionLive(t, nil, nil)
	routes, err := live.Routes(context.Background())
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	// The configured static routes stay the write model and are unchanged.
	if len(routes.Routes) != 2 || routes.Routes[0].Destination != "0.0.0.0/0" || routes.Routes[0].NextHop != "198.51.100.1" {
		t.Fatalf("configured static routes mismatch: %+v", routes.Routes)
	}
	if !routes.RouteTableAvailable || len(routes.KernelRoutes) != 25 {
		t.Fatalf("kernel routes available=%v len=%d, want 25", routes.RouteTableAvailable, len(routes.KernelRoutes))
	}
	if len(routes.KernelRouteErrors) != 0 {
		t.Errorf("unexpected kernel route errors: %v", routes.KernelRouteErrors)
	}
	for _, route := range routes.KernelRoutes {
		if route.Flags == nil || route.Nexthops == nil {
			t.Fatalf("kernel route arrays must not be nil: %+v", route)
		}
		if route.Origin == "" || route.Type == "" || route.Table == "" {
			t.Fatalf("kernel route classification incomplete: %+v", route)
		}
	}
	// IPv4 default routes: static via pppoe0, dynamic (dhcp) via eth0, and the
	// multipath static default with two nexthops.
	v4Static := findKernelRoute(t, routes.KernelRoutes, "ipv4", "default", "static", "pppoe0")
	if !v4Static.Default || v4Static.Via != "198.51.100.1" || v4Static.Metric == nil || *v4Static.Metric != 100 || v4Static.Protocol != "static" {
		t.Errorf("v4 static default mismatch: %+v", v4Static)
	}
	v4Dynamic := findKernelRoute(t, routes.KernelRoutes, "ipv4", "default", "dynamic", "eth0")
	if !v4Dynamic.Default || v4Dynamic.Via != "198.51.100.254" || v4Dynamic.Protocol != "dhcp" {
		t.Errorf("v4 dhcp default mismatch: %+v", v4Dynamic)
	}
	foundMultipath := false
	for _, route := range routes.KernelRoutes {
		if route.Family == "ipv4" && route.Destination == "default" && route.Origin == "static" && len(route.Nexthops) == 2 {
			foundMultipath = true
			if !route.Default || route.Nexthops[0].Via != "192.168.10.2" || route.Nexthops[0].Dev != "br0" || route.Nexthops[1].Weight != 2 {
				t.Errorf("multipath default mismatch: %+v", route)
			}
		}
	}
	if !foundMultipath {
		t.Errorf("multipath default route not found")
	}
	v4Connected := findKernelRoute(t, routes.KernelRoutes, "ipv4", "192.168.10.0/24", "connected", "br0")
	if v4Connected.Default || v4Connected.Protocol != "kernel" || v4Connected.Scope != "link" || v4Connected.PrefSrc != "192.168.10.1" {
		t.Errorf("v4 connected route mismatch: %+v", v4Connected)
	}
	v4StaticLAN := findKernelRoute(t, routes.KernelRoutes, "ipv4", "10.10.0.0/24", "static", "br0")
	if v4StaticLAN.Via != "192.168.10.50" || v4StaticLAN.Metric == nil || *v4StaticLAN.Metric != 50 {
		t.Errorf("v4 static LAN route mismatch: %+v", v4StaticLAN)
	}
	v4BGP := findKernelRoute(t, routes.KernelRoutes, "ipv4", "10.20.0.0/16", "dynamic", "br0")
	if v4BGP.Table != "100" || v4BGP.Protocol != "bgp" {
		t.Errorf("v4 bgp route mismatch: %+v", v4BGP)
	}
	local := findKernelRoute(t, routes.KernelRoutes, "ipv4", "192.168.10.1", "kernel", "br0")
	if local.Type != "local" || local.Table != "local" || local.Scope != "host" {
		t.Errorf("local table route mismatch: %+v", local)
	}
	blackhole := findKernelRoute(t, routes.KernelRoutes, "ipv4", "10.98.0.0/16", "static", "")
	if blackhole.Type != "blackhole" || len(blackhole.Flags) != 1 || blackhole.Flags[0] != "linkdown" {
		t.Errorf("blackhole route mismatch: %+v", blackhole)
	}
	// IPv6: dynamic default from RA, static default via pppoe0, connected
	// prefix on br0, static tailscale prefix and a kernel local table entry.
	v6RA := findKernelRoute(t, routes.KernelRoutes, "ipv6", "::/0", "dynamic", "eth0")
	if !v6RA.Default || v6RA.Via != "fe80::1" || v6RA.Protocol != "ra" || v6RA.ExpiresSeconds == nil || *v6RA.ExpiresSeconds != 1795 || v6RA.Pref != "medium" {
		t.Errorf("v6 RA default mismatch: %+v", v6RA)
	}
	v6Static := findKernelRoute(t, routes.KernelRoutes, "ipv6", "default", "static", "pppoe0")
	if !v6Static.Default || v6Static.Via != "240e:3b7:1234:5678::1" || v6Static.Metric == nil || *v6Static.Metric != 100 {
		t.Errorf("v6 static default mismatch: %+v", v6Static)
	}
	v6Connected := findKernelRoute(t, routes.KernelRoutes, "ipv6", "2400:bbbb::/64", "connected", "br0")
	if v6Connected.Default || v6Connected.Protocol != "kernel" {
		t.Errorf("v6 connected prefix mismatch: %+v", v6Connected)
	}
	v6Tailscale := findKernelRoute(t, routes.KernelRoutes, "ipv6", "fd7a:115c:a1e0::/48", "static", "tailscale0")
	if v6Tailscale.Metric == nil || *v6Tailscale.Metric != 512 {
		t.Errorf("v6 tailscale static route mismatch: %+v", v6Tailscale)
	}
	v6Local := findKernelRoute(t, routes.KernelRoutes, "ipv6", "fe80::/64", "kernel", "br0")
	if v6Local.Type != "local" || v6Local.Table != "local" {
		t.Errorf("v6 local route mismatch: %+v", v6Local)
	}

	// Without hostfacts the route table is explicitly unavailable, not empty.
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	noFacts := newTestLive(t, fake, LiveOptions{Now: func() time.Time { return fixtureNow }})
	legacy, err := noFacts.Routes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if legacy.RouteTableAvailable || legacy.KernelRoutes == nil || len(legacy.KernelRoutes) != 0 || legacy.KernelRouteErrors == nil || len(legacy.Notices) != 1 {
		t.Errorf("no-facts routes must be explicitly unavailable: %+v", legacy)
	}
}

func TestLiveHealthAndSystemFromHostfacts(t *testing.T) {
	live := productionLive(t, nil, nil)
	ctx := context.Background()
	system, err := live.System(ctx)
	if err != nil {
		t.Fatalf("system: %v", err)
	}
	health := system.Health
	// The first snapshot only establishes the /proc/stat baseline, so CPU
	// utilisation is still unknown on the first observation.
	if health.CPU != nil {
		t.Errorf("cpu utilisation on first sample must stay nil: %v", *health.CPU)
	}
	// swap 104854/2097148 kB, memory used = total - available.
	memUsedKB := float64(8126464 - 5242880)
	wantMem := memUsedKB / float64(8126464) * 100
	if health.Memory == nil || math.Abs(*health.Memory-wantMem) > 1e-6 {
		t.Errorf("memory percent = %v, want %v", health.Memory, wantMem)
	}
	wantSwap := float64(2097148-1992294) / float64(2097148) * 100
	if health.SwapPercent == nil || math.Abs(*health.SwapPercent-wantSwap) > 1e-6 {
		t.Errorf("swap percent = %v, want %v", health.SwapPercent, wantSwap)
	}
	if health.MemoryTotalBytes == nil || *health.MemoryTotalBytes != int64(8126464)*1024 {
		t.Errorf("memory total bytes = %v", health.MemoryTotalBytes)
	}
	if health.MemoryAvailableBytes == nil || *health.MemoryAvailableBytes != int64(5242880)*1024 {
		t.Errorf("memory available bytes = %v", health.MemoryAvailableBytes)
	}
	if health.MemoryUsedBytes == nil || *health.MemoryUsedBytes != int64(8126464-5242880)*1024 {
		t.Errorf("memory used bytes = %v", health.MemoryUsedBytes)
	}
	if health.SwapTotalBytes == nil || *health.SwapTotalBytes != int64(2097148)*1024 || health.SwapUsedBytes == nil || *health.SwapUsedBytes != int64(2097148-1992294)*1024 {
		t.Errorf("swap bytes mismatch: %+v", health)
	}
	if health.Load == nil || len(health.Load) != 3 || health.Load[0] != 0.42 || health.Load[1] != 0.31 || health.Load[2] != 0.25 {
		t.Errorf("load average = %v", health.Load)
	}
	if health.CPUCores == nil || *health.CPUCores != runtime.NumCPU() {
		t.Errorf("cpu cores = %v, want %d", health.CPUCores, runtime.NumCPU())
	}
	if health.Disk == nil || math.Abs(*health.Disk-40) > 1e-9 {
		t.Errorf("root disk percent = %v, want 40", health.Disk)
	}
	if len(health.Disks) != 2 || health.Disks[0].Path != "/" || health.Disks[1].Path != "/config" {
		t.Fatalf("disks = %+v", health.Disks)
	}
	if health.Disks[0].TotalBytes == nil || *health.Disks[0].TotalBytes != 1000*4096 || health.Disks[0].UsedPercent == nil || math.Abs(*health.Disks[0].UsedPercent-40) > 1e-9 {
		t.Errorf("root disk usage mismatch: %+v", health.Disks[0])
	}
	if health.Disks[1].UsedPercent == nil || math.Abs(*health.Disks[1].UsedPercent-50) > 1e-9 {
		t.Errorf("config disk usage mismatch: %+v", health.Disks[1])
	}
	if health.Temperature == nil || *health.Temperature != 52.0 || len(health.Temperatures) != 4 {
		t.Errorf("temperature readings mismatch: max=%v readings=%+v", health.Temperature, health.Temperatures)
	}
	if health.EDAC == nil || len(health.EDAC.Controllers) != 2 {
		t.Fatalf("edac = %+v", health.EDAC)
	}
	if health.EDAC.CorrectableErrors == nil || *health.EDAC.CorrectableErrors != 5 || health.EDAC.UncorrectableErrors == nil || *health.EDAC.UncorrectableErrors != 1 {
		t.Errorf("edac counters mismatch: %+v", health.EDAC)
	}
	if health.EDAC.Controllers[0].Name != "mc0" || *health.EDAC.Controllers[0].CorrectableErrors != 3 || *health.EDAC.Controllers[1].UncorrectableErrors != 1 {
		t.Errorf("edac controllers mismatch: %+v", health.EDAC.Controllers)
	}
	if health.CollectedAt == nil || *health.CollectedAt != fixtureNow.UnixMilli() {
		t.Errorf("collectedAt = %v", health.CollectedAt)
	}
	if health.Errors == nil || len(health.Errors) != 0 {
		t.Errorf("health errors = %v", health.Errors)
	}
	if system.Router.Hostname != "prod-edge" || system.Router.UptimeSeconds == nil || *system.Router.UptimeSeconds != 86412 {
		t.Errorf("router uptime/hostname mismatch: %+v", system.Router)
	}
	if len(system.Services) != 6 {
		t.Fatalf("services = %d, want 6", len(system.Services))
	}
	if svc := findService(t, system.Services, "vyos-api"); svc.Status != "running" {
		t.Errorf("vyos-api = %+v", svc)
	}
	if svc := findService(t, system.Services, "ssh"); svc.Status != "running" || !strings.Contains(svc.Detail, "ssh.service") {
		t.Errorf("ssh = %+v", svc)
	}
	dhcpSvc := findService(t, system.Services, "dhcp")
	if dhcpSvc.Status != "running" || !strings.Contains(dhcpSvc.Detail, "kea-dhcp4-server.service=running") || !strings.Contains(dhcpSvc.Detail, "kea-dhcp6-server.service=stopped") {
		t.Errorf("dhcp = %+v", dhcpSvc)
	}
	if svc := findService(t, system.Services, "dns"); svc.Status != "running" {
		t.Errorf("dns service should be running after a healthy active probe: %+v", svc)
	}
	if svc := findService(t, system.Services, "flow-collector"); svc.Status != "stopped" {
		t.Errorf("flow-collector = %+v", svc)
	}
	if !strings.Contains(strings.Join(system.Notices, " "), "只读采集") {
		t.Errorf("system notice should explain the read-only health source: %v", system.Notices)
	}

	overview, err := live.Overview(ctx, "1h")
	if err != nil {
		t.Fatalf("overview: %v", err)
	}
	if overview.Health.Memory == nil || *overview.Health.Memory != *health.Memory || overview.Router.UptimeSeconds == nil || *overview.Router.UptimeSeconds != 86412 {
		t.Errorf("overview must use the same live health/uptime data: %+v", overview.Health)
	}
	if len(overview.Interfaces) != 11 || overview.Interfaces[0].Origin != "config+runtime" {
		t.Errorf("overview interfaces must be the merged view: len=%d", len(overview.Interfaces))
	}
	if overview.Stats.OnlineClients == nil || *overview.Stats.OnlineClients != 13 {
		t.Errorf("overview online clients = %v, want 13 merged endpoints", overview.Stats.OnlineClients)
	}
	if overview.Stats.TotalClients != nil || overview.Stats.BlockedToday != nil {
		t.Errorf("overview must not invent totals/blocked stats: %+v", overview.Stats)
	}
	if overview.RecentEvents == nil || overview.TopApps == nil || overview.Traffic.Series == nil {
		t.Errorf("overview arrays must not be nil")
	}

	// No hostfacts: every metric stays nil/empty, service state is unknown
	// unless configured telemetry/capability proves otherwise.
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	noFacts := newTestLive(t, fake, LiveOptions{Now: func() time.Time { return fixtureNow }})
	legacy, err := noFacts.System(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Health.CPU != nil || legacy.Health.Memory != nil || legacy.Health.SwapPercent != nil || legacy.Health.Disk != nil || legacy.Health.Temperature != nil || legacy.Health.Load != nil || legacy.Health.EDAC != nil {
		t.Errorf("no-facts health must be nil metrics: %+v", legacy.Health)
	}
	if legacy.Health.Disks == nil || len(legacy.Health.Disks) != 0 || legacy.Health.Temperatures == nil || legacy.Health.Errors == nil || legacy.Health.CollectedAt != nil || legacy.Health.CPUCores != nil {
		t.Errorf("no-facts health arrays/ptrs mismatch: %+v", legacy.Health)
	}
	if legacy.Router.UptimeSeconds != nil {
		t.Errorf("no-facts uptime must stay nil")
	}
	if svc := findService(t, legacy.Services, "ssh"); svc.Status != "unknown" {
		t.Errorf("ssh without observation must be unknown: %+v", svc)
	}
	if svc := findService(t, legacy.Services, "dhcp"); svc.Status != "unknown" {
		t.Errorf("dhcp from config only must be unknown, not running: %+v", svc)
	}
	// The injected test probe fails, so the DNS service cannot claim running.
	if svc := findService(t, legacy.Services, "dns"); svc.Status == "running" {
		t.Errorf("dns must not be running when every probe failed: %+v", svc)
	}
}

func TestHealthFromFactsCPUAndLoadMapping(t *testing.T) {
	cpu := 42.5
	load1, load5, load15 := 1.75, 0.90, 0.35
	snap := hostfacts.Snapshot{
		CollectedAt: fixtureNow,
		Health: hostfacts.Health{
			CPU:      &cpu,
			CPUCores: 6,
			Load:     &hostfacts.LoadAverage{Load1: &load1, Load5: &load5, Load15: &load15},
		},
	}
	got := healthFromFacts(snap, true)
	if got.CPU == nil || *got.CPU != 42.5 {
		t.Fatalf("CPU = %v, want 42.5", got.CPU)
	}
	if len(got.Load) != 3 || got.Load[0] != 1.75 || got.Load[1] != 0.90 || got.Load[2] != 0.35 {
		t.Fatalf("Load = %v, want [1.75 0.9 0.35]", got.Load)
	}
	if got.CPUCores == nil || *got.CPUCores != 6 {
		t.Fatalf("CPUCores = %v, want 6", got.CPUCores)
	}

	// Idle zeros are real measurements and must remain a non-nil triple.
	zero := 0.0
	snap.Health.CPU = &zero
	snap.Health.Load = &hostfacts.LoadAverage{Load1: &zero, Load5: &zero, Load15: &zero}
	got = healthFromFacts(snap, true)
	if got.CPU == nil || *got.CPU != 0 {
		t.Fatalf("idle CPU = %v, want real 0", got.CPU)
	}
	if len(got.Load) != 3 || got.Load[0] != 0 || got.Load[1] != 0 || got.Load[2] != 0 {
		t.Fatalf("idle Load = %v, want [0 0 0]", got.Load)
	}

	// Without host facts, CPU and load must stay null rather than zero.
	if none := healthFromFacts(snap, false); none.CPU != nil || none.Load != nil {
		t.Fatalf("no-facts health = %+v, want nil CPU/load", none)
	}
}

type pollHealthFacts struct {
	mu        sync.Mutex
	snapshots []hostfacts.Snapshot
	calls     int
}

func (f *pollHealthFacts) Snapshot(context.Context) hostfacts.Snapshot {
	f.mu.Lock()
	defer f.mu.Unlock()
	index := f.calls
	if index >= len(f.snapshots) {
		index = len(f.snapshots) - 1
	}
	f.calls++
	return f.snapshots[index]
}

func TestLiveOverviewPollingReportsCPUAndLoad(t *testing.T) {
	zero := 0.0
	cpu := 37.5
	load1, load5, load15 := 1.50, 0.80, 0.40
	now := fixtureNow
	facts := &pollHealthFacts{snapshots: []hostfacts.Snapshot{
		{
			CollectedAt: now,
			Health: hostfacts.Health{
				CPUCores: 4,
				Load:     &hostfacts.LoadAverage{Load1: &zero, Load5: &zero, Load15: &zero},
			},
		},
		{
			CollectedAt: now.Add(5 * time.Second),
			Health: hostfacts.Health{
				CPU:      &cpu,
				CPUCores: 4,
				Load:     &hostfacts.LoadAverage{Load1: &load1, Load5: &load5, Load15: &load15},
			},
		},
	}}
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	live := newTestLive(t, fake, LiveOptions{
		Facts:    facts,
		Now:      func() time.Time { return now },
		FactsTTL: time.Second,
	})
	ctx := context.Background()

	first, err := live.Overview(ctx, "1h")
	if err != nil {
		t.Fatalf("first overview: %v", err)
	}
	if first.Health.CPU != nil {
		t.Fatalf("first poll CPU = %v, want nil until a delta exists", *first.Health.CPU)
	}
	if len(first.Health.Load) != 3 || first.Health.Load[0] != 0 || first.Health.Load[1] != 0 || first.Health.Load[2] != 0 {
		t.Fatalf("first poll idle load = %v, want parsed zeros", first.Health.Load)
	}

	now = now.Add(5 * time.Second)
	second, err := live.Overview(ctx, "1h")
	if err != nil {
		t.Fatalf("second overview: %v", err)
	}
	if second.Health.CPU == nil || *second.Health.CPU != 37.5 {
		t.Fatalf("second poll CPU = %v, want 37.5", second.Health.CPU)
	}
	if len(second.Health.Load) != 3 || second.Health.Load[0] != 1.5 || second.Health.Load[1] != 0.8 || second.Health.Load[2] != 0.4 {
		t.Fatalf("second poll load = %v, want [1.5 0.8 0.4]", second.Health.Load)
	}
}

func TestLiveDHCPActiveLeasesAndCapacityUnknown(t *testing.T) {
	live := productionLive(t, nil, nil)
	ctx := context.Background()
	data, err := live.DHCP(ctx)
	if err != nil {
		t.Fatalf("dhcp: %v", err)
	}
	if len(data.Pools) != 2 || len(data.Reservations) != 1 {
		t.Fatalf("configured pools/reservations changed: %d/%d", len(data.Pools), len(data.Reservations))
	}
	// Active rows only: 101,102,105,108,111 (v4; 111 is Kea's omitted-trailing-
	// columns row, defaulted to active by hostfacts) and 3 v6 rows. Declined,
	// reclaimed and past-expiry rows are excluded from the active list.
	if len(data.Leases) != 8 {
		ids := []string{}
		for _, lease := range data.Leases {
			ids = append(ids, lease.IP)
		}
		t.Fatalf("active leases = %d (%v), want 8", len(data.Leases), ids)
	}
	byIP := map[string]changes.DhcpLease{}
	for _, lease := range data.Leases {
		byIP[lease.IP] = lease
		if lease.Status != "active" {
			t.Errorf("lease %s status = %s", lease.IP, lease.Status)
		}
	}
	for _, ip := range []string{"192.168.10.103", "192.168.10.104", "192.168.10.106", "2400:bbbb::1003"} {
		if _, ok := byIP[ip]; ok {
			t.Errorf("inactive/declined lease %s must not be listed as active", ip)
		}
	}
	laptop := byIP["192.168.10.101"]
	if laptop.Hostname != "laptop-chen" || laptop.Mac != "AA:BB:CC:DD:EE:01" || laptop.PoolID != "LAN_OFFICE-192.168.10.0/24" || laptop.IsStatic || laptop.ExpiresAt == nil || *laptop.ExpiresAt != 1760003600000 {
		t.Errorf("laptop lease mismatch: %+v", laptop)
	}
	camera := byIP["192.168.10.105"]
	if camera.Hostname != "static-camera" || !camera.IsStatic || camera.ExpiresAt != nil {
		t.Errorf("static-camera lease mismatch (reservation + never expires): %+v", camera)
	}
	desktop := byIP["192.168.10.102"]
	if desktop.Hostname != "desktop,office" || desktop.Mac != "AA:BB:CC:DD:EE:02" {
		t.Errorf("desktop lease mismatch: %+v", desktop)
	}
	shortRow := byIP["192.168.10.111"]
	if shortRow.Hostname != "" || shortRow.Mac != "AA:BB:CC:DD:EE:11" || shortRow.PoolID != "LAN_OFFICE-192.168.10.0/24" || shortRow.ExpiresAt != nil {
		t.Errorf("short Kea row lease mismatch: %+v", shortRow)
	}
	v6 := byIP["2400:bbbb::1001"]
	if v6.Hostname != "thinkpad-x1" || v6.Mac != "AA:BB:CC:DD:EE:21" || v6.PoolID != "LAN_V6-2400:bbbb::/64" {
		t.Errorf("v6 lease mismatch: %+v", v6)
	}
	if _, ok := byIP["2400:bbbb::1002"]; !ok {
		t.Errorf("canonicalized v6 lease 2400:bbbb::1002 missing")
	}
	if ts := byIP["fd7a:115c:a1e0::5001"]; ts.Hostname != "ts-node" || ts.PoolID != "" || ts.Mac != "AA:BB:CC:DD:EE:25" {
		t.Errorf("tailscale v6 lease mismatch: %+v", ts)
	}
	summary := data.LeaseSummary
	if summary == nil || summary.Source != "kea" || !summary.Available || summary.Active == nil || *summary.Active != 8 || summary.Capacity == nil || *summary.Capacity != 121+4096 {
		t.Fatalf("lease summary mismatch: %+v", summary)
	}
	if summary.Expired == nil || *summary.Expired != 2 || summary.Declined == nil || *summary.Declined != 2 {
		t.Errorf("lease expired/declined counts = %v/%v, want 2/2", summary.Expired, summary.Declined)
	}
	wantUtil := float64(8) / float64(121+4096) * 100
	if summary.UtilizationPercent == nil || math.Abs(*summary.UtilizationPercent-wantUtil) > 1e-9 {
		t.Errorf("utilization = %v, want %v", summary.UtilizationPercent, wantUtil)
	}
	if summary.CollectedAt == nil || *summary.CollectedAt != fixtureNow.UnixMilli() {
		t.Errorf("lease summary collectedAt = %v", summary.CollectedAt)
	}
	if len(data.DNSUpstreams) != 3 {
		t.Fatalf("dns upstreams = %d, want 3", len(data.DNSUpstreams))
	}
	udp := data.DNSUpstreams[0]
	if udp.Address != "223.5.5.5" || udp.Protocol != "UDP" || udp.Probe != "dns" || udp.Status != "healthy" || udp.LatencyMs == nil || *udp.LatencyMs < 0 || udp.Detail != nil || udp.LastCheckedAt == nil || *udp.LastCheckedAt != fixtureNow.UnixMilli() || udp.Queries24h != nil {
		t.Errorf("udp upstream probe mismatch: %+v", udp)
	}
	doh := data.DNSUpstreams[1]
	if doh.Address != "https://dns.example/dns-query" || doh.Protocol != "DoH" || doh.Probe != "none" || doh.Status != "unknown" || doh.LatencyMs != nil || doh.Detail == nil || doh.LastCheckedAt != nil {
		t.Errorf("DoH upstream must stay unknown and unprobed: %+v", doh)
	}
	v6Upstream := data.DNSUpstreams[2]
	if v6Upstream.Address != "2400:bbbb::53" || v6Upstream.Probe != "dns" || v6Upstream.Status != "healthy" {
		t.Errorf("v6 upstream probe mismatch: %+v", v6Upstream)
	}

	// No Kea source: counts and utilization are unknown (nil), capacity is still
	// derived from configured pools, and nothing is reported as 0.
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	noFacts := newTestLive(t, fake, LiveOptions{Now: func() time.Time { return fixtureNow }})
	legacy, err := noFacts.DHCP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Leases == nil || len(legacy.Leases) != 0 {
		t.Errorf("no-facts leases must be an empty array: %+v", legacy.Leases)
	}
	ls := legacy.LeaseSummary
	if ls == nil || ls.Source != "none" || ls.Available || ls.Active != nil || ls.Expired != nil || ls.Declined != nil || ls.UtilizationPercent != nil || ls.CollectedAt != nil {
		t.Fatalf("no-facts summary must keep counts/utilization nil: %+v", ls)
	}
	if ls.Capacity == nil || *ls.Capacity != 121+4096 {
		t.Errorf("capacity from config = %v, want 4217", ls.Capacity)
	}
	// The test helper injects a failing probe; probeable upstreams are down,
	// never healthy, and keep nil latency.
	for _, upstream := range legacy.DNSUpstreams {
		if upstream.Status == "healthy" {
			t.Errorf("no probe success means no healthy upstream: %+v", upstream)
		}
		if upstream.Status == "down" && upstream.LatencyMs != nil {
			t.Errorf("failed probe must not carry a latency: %+v", upstream)
		}
	}
}

func TestPoolCapacityAndLeaseSummaryUnknowns(t *testing.T) {
	// Range sizes: inclusive arithmetic for v4, v6 and a huge v6 range that
	// cannot be represented must yield unknown (nil), not an overflowed number.
	pools := []changes.DhcpPool{
		{ID: "v4", Subnet: "192.168.10.0/24", RangeStart: "192.168.10.100", RangeEnd: "192.168.10.220"},
		{ID: "v6", Subnet: "2400:bbbb::/64", RangeStart: "2400:bbbb::1000", RangeEnd: "2400:bbbb::1fff"},
	}
	if cap := poolCapacity(pools); cap == nil || *cap != 121+4096 {
		t.Errorf("pool capacity = %v, want 4217", cap)
	}
	if cap := poolCapacity(nil); cap != nil {
		t.Errorf("no pools means unknown capacity, got %v", *cap)
	}
	if cap := poolCapacity([]changes.DhcpPool{{RangeStart: "192.168.10.220", RangeEnd: "192.168.10.100"}}); cap != nil {
		t.Errorf("inverted range must be unknown, got %v", *cap)
	}
	if cap := poolCapacity([]changes.DhcpPool{{RangeStart: "::", RangeEnd: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}}); cap != nil {
		t.Errorf("range larger than int must be unknown, got %v", *cap)
	}
	// No lease source: active is nil, utilization nil even with capacity.
	unknown := leaseSummary(leaseObservation{}, pools)
	if unknown.Active != nil || unknown.UtilizationPercent != nil || unknown.Source != "none" || unknown.Available {
		t.Errorf("unknown lease summary mismatch: %+v", unknown)
	}
	// Lease source available but no pool capacity: active 0 is real, capacity and
	// utilization stay unknown; capacity 0 must never produce 0.0% utilization.
	zeroPools := leaseSummary(leaseObservation{available: true}, nil)
	if zeroPools.Active == nil || *zeroPools.Active != 0 || zeroPools.Capacity != nil || zeroPools.UtilizationPercent != nil {
		t.Errorf("available source without pools mismatch: %+v", zeroPools)
	}
	emptyRange := leaseSummary(leaseObservation{available: true}, []changes.DhcpPool{{RangeStart: "", RangeEnd: ""}})
	if emptyRange.UtilizationPercent != nil || emptyRange.Capacity != nil {
		t.Errorf("unparseable pool must keep capacity/utilization nil: %+v", emptyRange)
	}
}

func TestLiveClientsMergedEndpointsAndQuarantineTags(t *testing.T) {
	live := productionLive(t, nil, nil)
	ctx := context.Background()
	data, err := live.Clients(ctx)
	if err != nil {
		t.Fatalf("clients: %v", err)
	}
	if !data.LeaseDataAvailable || !data.NeighborDataAvailable || data.CollectedAt == nil || *data.CollectedAt != fixtureNow.UnixMilli() {
		t.Errorf("client source flags mismatch: %+v", data)
	}
	if len(data.Clients) != 13 {
		ids := []string{}
		for _, client := range data.Clients {
			ids = append(ids, client.ID)
		}
		t.Fatalf("endpoints = %d (%v), want 13", len(data.Clients), ids)
	}
	for _, client := range data.Clients {
		if !client.Online {
			t.Errorf("merged endpoint %s must be online (present in leases/neighbours)", client.ID)
		}
		if client.Vendor != nil {
			t.Errorf("vendor is not collected and must be null: %+v", client)
		}
		if client.FirstSeen != 0 {
			t.Errorf("firstSeen must be 0 (no history fabricated): %+v", client)
		}
		if client.IPs == nil || len(client.IPs) == 0 || client.Sources == nil || len(client.Sources) == 0 {
			t.Errorf("endpoint arrays must be populated: %+v", client)
		}
		if client.ClientDevice.Vendor != "" {
			t.Errorf("legacy vendor field must stay empty for live endpoints: %+v", client.ClientDevice)
		}
	}
	// Lease + neighbour merged by MAC.
	laptop := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:01")
	if laptop.Hostname == nil || *laptop.Hostname != "laptop-chen" || laptop.Name != "laptop-chen" || laptop.IP != "192.168.10.101" || laptop.Mac != "aa:bb:cc:dd:ee:01" {
		t.Errorf("laptop endpoint mismatch: %+v", laptop)
	}
	if strings.Join(laptop.Sources, ",") != "lease,neighbor" || strings.Join(laptop.IPs, ",") != "192.168.10.101" {
		t.Errorf("laptop sources/ips mismatch: %+v", laptop)
	}
	if laptop.Interface == nil || *laptop.Interface != "br0" || laptop.LastSeenSource != "neighbor" || laptop.LastSeen != fixtureNow.UnixMilli() {
		t.Errorf("laptop observation metadata mismatch: %+v", laptop)
	}
	if laptop.DeviceType != "other" || laptop.AccessPoint != nil || laptop.SignalDbm != nil || laptop.OS != nil || laptop.Connection != "wired" {
		t.Errorf("laptop legacy classification mismatch: %+v", laptop.ClientDevice)
	}
	desktop := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:02")
	if desktop.Hostname == nil || *desktop.Hostname != "desktop,office" || strings.Join(desktop.Sources, ",") != "lease,neighbor" {
		t.Errorf("desktop merge mismatch: %+v", desktop)
	}
	camera := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:05")
	if camera.Hostname == nil || *camera.Hostname != "static-camera" || strings.Join(camera.Sources, ",") != "lease,neighbor" || camera.LastSeenSource != "neighbor" {
		t.Errorf("camera merge mismatch: %+v", camera)
	}
	// Lease-only endpoint: lastSeen is the lease cltt (no neighbour evidence).
	leaseOnly := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:08")
	if leaseOnly.Hostname == nil || *leaseOnly.Hostname != "bad-lifetime" || strings.Join(leaseOnly.Sources, ",") != "lease" || leaseOnly.Interface != nil || leaseOnly.LastSeenSource != "lease-cltt" || leaseOnly.LastSeen != 1759999990000 {
		t.Errorf("lease-only endpoint mismatch: %+v", leaseOnly)
	}
	if leaseOnly.Mac != "aa:bb:cc:dd:ee:08" || leaseOnly.IP != "192.168.10.108" {
		t.Errorf("lease-only identity mismatch: %+v", leaseOnly)
	}
	// Neighbour-only endpoint: hostname/vendor are null, observation time is lastSeen.
	neighborOnly := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:00")
	if neighborOnly.Hostname != nil || neighborOnly.Name != "192.168.10.200" || neighborOnly.IP != "192.168.10.200" || strings.Join(neighborOnly.Sources, ",") != "neighbor" {
		t.Errorf("neighbour-only endpoint mismatch: %+v", neighborOnly)
	}
	if neighborOnly.Interface == nil || *neighborOnly.Interface != "br0" || neighborOnly.LastSeenSource != "neighbor" || neighborOnly.LastSeen != fixtureNow.UnixMilli() {
		t.Errorf("neighbour-only metadata mismatch: %+v", neighborOnly)
	}
	// The short Kea row 192.168.10.111 and the v6 neighbour 2400:bbbb::1001
	// carry the same MAC, so they merge into one dual-stack endpoint; the
	// lease MAC ee:21 for the same v6 IP stays a distinct device.
	if v6 := findClient(t, data.Clients, "mac:02:11:22:33:44:55"); v6.IP != "fe80::1" || v6.Interface == nil || *v6.Interface != "eth2" || v6.Hostname != nil {
		t.Errorf("v6 link-local neighbour mismatch: %+v", v6)
	}
	mergedV6 := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:11")
	if mergedV6.IP != "192.168.10.111" || mergedV6.Hostname != nil || strings.Join(mergedV6.Sources, ",") != "lease,neighbor" || strings.Join(mergedV6.IPs, ",") != "192.168.10.111,2400:bbbb::1001" {
		t.Errorf("v6 neighbour + short lease endpoint mismatch: %+v", mergedV6)
	}
	if mergedV6.Interface == nil || *mergedV6.Interface != "br0" || mergedV6.LastSeenSource != "neighbor" {
		t.Errorf("merged v6 endpoint metadata mismatch: %+v", mergedV6)
	}
	thinkpad := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:21")
	if thinkpad.IP != "2400:bbbb::1001" || thinkpad.Hostname == nil || *thinkpad.Hostname != "thinkpad-x1" || strings.Join(thinkpad.Sources, ",") != "lease" {
		t.Errorf("v6 lease endpoint mismatch: %+v", thinkpad)
	}
	if ts := findClient(t, data.Clients, "mac:aa:bb:cc:dd:ee:25"); ts.IP != "fd7a:115c:a1e0::5001" || ts.Hostname == nil || *ts.Hostname != "ts-node" {
		t.Errorf("tailscale lease endpoint mismatch: %+v", ts)
	}

	// Quarantine markers only come from enabled [VP:client:*] rules.
	if len(data.QuarantinedIDs) != 1 || data.QuarantinedIDs[0] != "ep-101" {
		t.Errorf("quarantined ids = %v, want [ep-101] (untagged/disabled rules excluded)", data.QuarantinedIDs)
	}

	// Without facts no endpoint is invented, but tagged rules still identify
	// quarantined clients.
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	noFacts := newTestLive(t, fake, LiveOptions{Now: func() time.Time { return fixtureNow }})
	legacy, err := noFacts.Clients(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if legacy.Clients == nil || len(legacy.Clients) != 0 || legacy.LeaseDataAvailable || legacy.NeighborDataAvailable || legacy.CollectedAt != nil {
		t.Errorf("no-facts clients must be an empty, unobserved list: %+v", legacy)
	}
	if len(legacy.QuarantinedIDs) != 1 || legacy.QuarantinedIDs[0] != "ep-101" {
		t.Errorf("no-facts quarantined ids = %v", legacy.QuarantinedIDs)
	}
	if len(legacy.Notices) != 1 {
		t.Errorf("no-facts clients notice = %v", legacy.Notices)
	}
}

func TestLiveDNSProbeBoundedCachedAndInjected(t *testing.T) {
	// Mutable clock so cache expiry can be exercised deterministically.
	var clockMu sync.Mutex
	now := fixtureNow
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
	}
	var calls int64
	probe := func(ctx context.Context, server string) error {
		atomic.AddInt64(&calls, 1)
		switch server {
		case "223.5.5.5":
			return nil
		case "2400:bbbb::53":
			return errors.New("connection refused")
		}
		return fmt.Errorf("unexpected probe target %q", server)
	}
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	live := newTestLive(t, fake, LiveOptions{Now: clock, DNSProbe: probe, DNSProbeTTL: 60 * time.Second})

	first, err := live.DHCP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&calls); got != 2 {
		t.Fatalf("probe calls = %d, want 2 (one per plain-IP upstream; DoH skipped)", got)
	}
	if first.DNSUpstreams[0].Status != "healthy" || first.DNSUpstreams[0].LatencyMs == nil || first.DNSUpstreams[2].Status != "down" {
		t.Fatalf("probe results mismatch: %+v", first.DNSUpstreams)
	}
	down := first.DNSUpstreams[2]
	if down.Detail == nil || !strings.Contains(*down.Detail, "connection refused") || down.LatencyMs != nil || down.Probe != "dns" {
		t.Errorf("failed probe detail mismatch: %+v", down)
	}
	checkedAt := first.DNSUpstreams[0].LastCheckedAt
	if checkedAt == nil || *checkedAt != fixtureNow.UnixMilli() {
		t.Errorf("checkedAt = %v", checkedAt)
	}
	// Second call inside the TTL is served from cache: no new probes, same values.
	second, err := live.DHCP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&calls); got != 2 {
		t.Errorf("cached call re-probed: calls = %d", got)
	}
	if second.DNSUpstreams[0].LastCheckedAt == nil || *second.DNSUpstreams[0].LastCheckedAt != *checkedAt || second.DNSUpstreams[0].Status != "healthy" {
		t.Errorf("cached result changed: %+v", second.DNSUpstreams[0])
	}
	// After the TTL the probe runs again and refreshes the checkedAt timestamp.
	advance(61 * time.Second)
	third, err := live.DHCP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&calls); got != 4 {
		t.Errorf("probe calls after TTL = %d, want 4", got)
	}
	if third.DNSUpstreams[0].LastCheckedAt == nil || *third.DNSUpstreams[0].LastCheckedAt != fixtureNow.Add(61*time.Second).UnixMilli() {
		t.Errorf("refreshed checkedAt = %v", third.DNSUpstreams[0].LastCheckedAt)
	}
	// DoH upstreams were never probed and stay "unknown"/probe "none".
	if third.DNSUpstreams[1].Status != "unknown" || third.DNSUpstreams[1].Probe != "none" {
		t.Errorf("DoH upstream must remain unprobed: %+v", third.DNSUpstreams[1])
	}

	// A hanging resolver is bounded by DNSProbeTimeout and reports down/timeout,
	// not healthy and not a fake latency.
	var slowCalls int64
	slow := func(ctx context.Context, server string) error {
		atomic.AddInt64(&slowCalls, 1)
		<-ctx.Done()
		return ctx.Err()
	}
	fake2 := newFakeVyos(t)
	fake2.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	slowLive := newTestLive(t, fake2, LiveOptions{Now: clock, DNSProbe: slow, DNSProbeTimeout: 40 * time.Millisecond, DNSProbeTTL: 60 * time.Second})
	started := time.Now()
	slowData, err := slowLive.DHCP(context.Background())
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 2*time.Second {
		t.Errorf("bounded DNS probe took %s, expected < 2s", elapsed)
	}
	if got := atomic.LoadInt64(&slowCalls); got != 2 {
		t.Errorf("slow probe calls = %d, want 2 (concurrent, bounded)", got)
	}
	for _, index := range []int{0, 2} {
		upstream := slowData.DNSUpstreams[index]
		if upstream.Status != "down" || upstream.Detail == nil || !strings.Contains(*upstream.Detail, "超时") || upstream.LatencyMs != nil {
			t.Errorf("timed out upstream %d mismatch: %+v", index, upstream)
		}
	}
	// The timeout result is cached too: no second blocking probe on page refresh.
	if _, err := slowLive.DHCP(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt64(&slowCalls); got != 2 {
		t.Errorf("timeout result was not cached: calls = %d", got)
	}
}

func TestDNSServiceStatusSummary(t *testing.T) {
	entry := func(status string) DnsUpstream {
		return DnsUpstream{DnsUpstream: changes.DnsUpstream{Address: "192.0.2.53", Status: status}}
	}
	if status, _ := dnsServiceStatus(nil, 0); status != "unknown" {
		t.Errorf("no upstreams = %s", status)
	}
	if status, _ := dnsServiceStatus([]DnsUpstream{entry("healthy"), entry("healthy")}, 2); status != "running" {
		t.Errorf("all healthy = %s", status)
	}
	if status, _ := dnsServiceStatus([]DnsUpstream{entry("healthy"), entry("down")}, 2); status != "degraded" {
		t.Errorf("mixed healthy/down = %s", status)
	}
	if status, _ := dnsServiceStatus([]DnsUpstream{entry("down")}, 1); status != "degraded" {
		t.Errorf("all down = %s", status)
	}
	if status, _ := dnsServiceStatus([]DnsUpstream{entry("unknown")}, 1); status != "unknown" {
		t.Errorf("all unknown = %s", status)
	}
}

// TestLiveJSONContractOverHTTP serves the live API with httptest and asserts
// the stable JSON field names, null semantics and array (never null) shapes
// that the frontend consumes.
func TestLiveJSONContractOverHTTP(t *testing.T) {
	live := productionLive(t, nil, nil)
	mux := http.NewServeMux()
	writeJSON := func(w http.ResponseWriter, value any, err error) {
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(value)
	}
	mux.HandleFunc("/api/interfaces", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.Interfaces(r.Context())
		writeJSON(w, data, err)
	})
	mux.HandleFunc("/api/routes", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.Routes(r.Context())
		writeJSON(w, data, err)
	})
	mux.HandleFunc("/api/system", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.System(r.Context())
		writeJSON(w, data, err)
	})
	mux.HandleFunc("/api/overview", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.Overview(r.Context(), "24h")
		writeJSON(w, data, err)
	})
	mux.HandleFunc("/api/dhcp", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.DHCP(r.Context())
		writeJSON(w, data, err)
	})
	mux.HandleFunc("/api/clients", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.Clients(r.Context())
		writeJSON(w, data, err)
	})
	mux.HandleFunc("/api/firewall", func(w http.ResponseWriter, r *http.Request) {
		data, err := live.Firewall(r.Context())
		writeJSON(w, data, err)
	})
	server := httptest.NewServer(mux)
	defer server.Close()

	getAny := func(path string) any {
		t.Helper()
		resp, err := http.Get(server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			t.Fatalf("GET %s status %d: %s", path, resp.StatusCode, body)
		}
		dec := json.NewDecoder(resp.Body)
		dec.UseNumber()
		var out any
		if err := dec.Decode(&out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		return out
	}
	getObject := func(path string) map[string]any {
		t.Helper()
		out, ok := getAny(path).(map[string]any)
		if !ok {
			t.Fatalf("%s: want JSON object", path)
		}
		return out
	}
	asMap := func(v any, label string) map[string]any {
		t.Helper()
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s: want object, got %T", label, v)
		}
		return m
	}
	asList := func(v any, label string) []any {
		t.Helper()
		if v == nil {
			t.Fatalf("%s: array must not be null", label)
		}
		list, ok := v.([]any)
		if !ok {
			t.Fatalf("%s: want array, got %T", label, v)
		}
		return list
	}
	findByName := func(list []any, key, value string) map[string]any {
		t.Helper()
		for _, item := range list {
			m := item.(map[string]any)
			if fmt.Sprint(m[key]) == value {
				return m
			}
		}
		t.Fatalf("entry %s=%s not found", key, value)
		return nil
	}

	// ---- interfaces -------------------------------------------------------
	interfaces := asList(getAny("/api/interfaces"), "interfaces")
	if len(interfaces) != 11 {
		t.Fatalf("interfaces len = %d", len(interfaces))
	}
	br0 := findByName(interfaces, "name", "br0")
	for _, key := range []string{"name", "type", "description", "addresses", "mac", "mtu", "speedMbps", "adminUp", "operStatus", "rxBps", "txBps", "rxBytes", "txBytes", "rxErrors", "txErrors", "configured", "runtimePresent", "runtimeAvailable", "origin", "addressesSource", "configuredAddresses", "runtimeAddresses", "configuredMac", "operState", "carrier", "lowerUp", "runtimeMTU", "master", "kind", "rxPackets", "txPackets", "rxDrops", "txDrops", "rxOverrun", "txOverrun"} {
		if _, ok := br0[key]; !ok {
			t.Errorf("interface JSON missing %q", key)
		}
	}
	if br0["origin"] != "config+runtime" || br0["addressesSource"] != "runtime" || br0["operStatus"] != "up" || br0["operState"] != "up" || br0["carrier"] != true {
		t.Errorf("br0 JSON values mismatch: %+v", br0)
	}
	runtimeAddresses := asList(br0["runtimeAddresses"], "br0.runtimeAddresses")
	if len(runtimeAddresses) != 3 {
		t.Fatalf("br0 runtimeAddresses len = %d", len(runtimeAddresses))
	}
	address := asMap(runtimeAddresses[0], "br0.runtimeAddresses[0]")
	for _, key := range []string{"family", "cidr", "local", "prefixLen", "peer", "scope", "label", "dynamic", "deprecated", "tentative", "dadFailed", "validLifeTimeSeconds", "preferredLifeTimeSeconds"} {
		if _, ok := address[key]; !ok {
			t.Errorf("runtime address JSON missing %q", key)
		}
	}
	if address["dynamic"] != false || address["peer"] != nil {
		t.Errorf("br0 first address values mismatch: %+v", address)
	}
	tailscale := findByName(interfaces, "name", "tailscale0")
	if tailscale["origin"] != "runtime-only" || tailscale["configured"] != false || tailscale["runtimePresent"] != true || tailscale["type"] != "wireguard" || tailscale["mtu"] != json.Number("1280") {
		t.Errorf("tailscale0 JSON mismatch: %+v", tailscale)
	}
	if len(asList(tailscale["configuredAddresses"], "tailscale.configuredAddresses")) != 0 {
		t.Errorf("tailscale configuredAddresses should be []")
	}
	pppoe0 := findByName(interfaces, "name", "pppoe0")
	pppoeAddr := asMap(asList(pppoe0["runtimeAddresses"], "pppoe0.runtimeAddresses")[0], "pppoe0 address")
	if pppoeAddr["dynamic"] != true || pppoeAddr["peer"] != "203.0.113.1" || pppoeAddr["family"] != "ipv4" {
		t.Errorf("pppoe0 dynamic address JSON mismatch: %+v", pppoeAddr)
	}
	wg0 := findByName(interfaces, "name", "wg0")
	if wg0["origin"] != "config-only" || wg0["runtimePresent"] != false || wg0["operState"] != nil || wg0["rxBytes"] != nil || wg0["carrier"] != nil {
		t.Errorf("wg0 config-only JSON mismatch: %+v", wg0)
	}

	// ---- routes -----------------------------------------------------------
	routes := getObject("/api/routes")
	if routes["routeTableAvailable"] != true {
		t.Errorf("routeTableAvailable = %v", routes["routeTableAvailable"])
	}
	staticRoutes := asList(routes["routes"], "routes.routes")
	kernelRoutes := asList(routes["kernelRoutes"], "routes.kernelRoutes")
	if len(staticRoutes) != 2 || len(kernelRoutes) != 25 {
		t.Fatalf("route arrays len = %d/%d", len(staticRoutes), len(kernelRoutes))
	}
	if len(asList(routes["kernelRouteErrors"], "routes.kernelRouteErrors")) != 0 {
		t.Errorf("kernelRouteErrors should be []")
	}
	var v4Default map[string]any
	for _, item := range kernelRoutes {
		route := item.(map[string]any)
		for _, key := range []string{"family", "table", "destination", "default", "type", "protocol", "origin", "scope", "dev", "via", "prefSrc", "metric", "pref", "expiresSeconds", "mtu", "flags", "nexthops"} {
			if _, ok := route[key]; !ok {
				t.Errorf("kernelRoute JSON missing %q", key)
			}
		}
		asList(route["flags"], "kernelRoute.flags")
		asList(route["nexthops"], "kernelRoute.nexthops")
		if route["family"] == "ipv4" && route["destination"] == "default" && route["origin"] == "static" && route["dev"] == "pppoe0" {
			v4Default = route
		}
	}
	if v4Default == nil || v4Default["default"] != true || v4Default["via"] != "198.51.100.1" || v4Default["metric"] != json.Number("100") {
		t.Errorf("v4 default route JSON mismatch: %+v", v4Default)
	}
	v6DefaultFound := false
	for _, item := range kernelRoutes {
		route := item.(map[string]any)
		if route["family"] == "ipv6" && route["destination"] == "::/0" && route["origin"] == "dynamic" && route["protocol"] == "ra" && route["default"] == true {
			v6DefaultFound = true
		}
	}
	if !v6DefaultFound {
		t.Errorf("ipv6 dynamic default missing from JSON")
	}

	// ---- system / overview health -----------------------------------------
	system := getObject("/api/system")
	health := asMap(system["health"], "system.health")
	if v, ok := health["cpu"]; !ok || v != nil {
		t.Errorf("health.cpu must be present and null: %v", v)
	}
	for _, key := range []string{"memory", "disk", "temperature", "load", "cpuCores", "memoryTotalBytes", "memoryUsedBytes", "memoryAvailableBytes", "swapTotalBytes", "swapUsedBytes", "swapPercent", "disks", "temperatures", "edac", "collectedAt", "errors"} {
		if _, ok := health[key]; !ok {
			t.Errorf("health JSON missing %q", key)
		}
	}
	if len(asList(health["load"], "health.load")) != 3 || len(asList(health["disks"], "health.disks")) != 2 || len(asList(health["temperatures"], "health.temperatures")) != 4 {
		t.Errorf("health arrays mismatch: %+v", health)
	}
	asList(health["errors"], "health.errors")
	if health["swapPercent"] == nil || health["memory"] == nil || health["collectedAt"] == nil || health["edac"] == nil {
		t.Errorf("health values missing: %+v", health)
	}
	ram := asMap(system["router"], "system.router")
	if ram["uptimeSeconds"] != json.Number("86412") || ram["hostname"] != "prod-edge" {
		t.Errorf("router meta JSON mismatch: %+v", ram)
	}
	services := asList(system["services"], "system.services")
	if len(services) != 6 {
		t.Fatalf("services len = %d", len(services))
	}
	dnsService := findByName(services, "name", "dns")
	if dnsService["status"] != "running" {
		t.Errorf("dns service JSON mismatch: %+v", dnsService)
	}
	overview := getObject("/api/overview")
	overviewHealth := asMap(overview["health"], "overview.health")
	if overviewHealth["memory"] == nil || overviewHealth["swapPercent"] == nil || overviewHealth["collectedAt"] == nil {
		t.Errorf("overview health must be populated: %+v", overviewHealth)
	}
	if len(asList(overview["interfaces"], "overview.interfaces")) != 11 {
		t.Errorf("overview.interfaces must be merged")
	}
	stats := asMap(overview["stats"], "overview.stats")
	if stats["onlineClients"] != json.Number("13") || stats["totalClients"] != nil || stats["blockedToday"] != nil {
		t.Errorf("overview stats JSON mismatch: %+v", stats)
	}
	asList(overview["recentEvents"], "overview.recentEvents")
	asList(overview["topApps"], "overview.topApps")
	asList(overview["traffic"].(map[string]any)["series"], "overview.traffic.series")

	// ---- dhcp -------------------------------------------------------------
	dhcp := getObject("/api/dhcp")
	if len(asList(dhcp["pools"], "dhcp.pools")) != 2 || len(asList(dhcp["leases"], "dhcp.leases")) != 8 || len(asList(dhcp["reservations"], "dhcp.reservations")) != 1 || len(asList(dhcp["dnsUpstreams"], "dhcp.dnsUpstreams")) != 3 {
		t.Errorf("dhcp arrays mismatch")
	}
	summary := asMap(dhcp["leaseSummary"], "dhcp.leaseSummary")
	for _, key := range []string{"source", "available", "active", "expired", "declined", "capacity", "utilizationPercent", "collectedAt"} {
		if _, ok := summary[key]; !ok {
			t.Errorf("leaseSummary JSON missing %q", key)
		}
	}
	if summary["source"] != "kea" || summary["available"] != true || summary["active"] != json.Number("8") || summary["capacity"] != json.Number("4217") || summary["utilizationPercent"] == nil {
		t.Errorf("leaseSummary JSON mismatch: %+v", summary)
	}
	lease := asMap(asList(dhcp["leases"], "dhcp.leases")[0], "dhcp.leases[0]")
	for _, key := range []string{"id", "hostname", "ip", "mac", "poolId", "status", "expiresAt", "isStatic"} {
		if _, ok := lease[key]; !ok {
			t.Errorf("lease JSON missing %q", key)
		}
	}
	if lease["ip"] != "192.168.10.101" || lease["mac"] != "AA:BB:CC:DD:EE:01" || lease["poolId"] != "LAN_OFFICE-192.168.10.0/24" || lease["status"] != "active" || lease["isStatic"] != false {
		t.Errorf("lease JSON mismatch: %+v", lease)
	}
	upstreams := asList(dhcp["dnsUpstreams"], "dhcp.dnsUpstreams")
	udp := asMap(upstreams[0], "dnsUpstreams[0]")
	for _, key := range []string{"address", "protocol", "latencyMs", "status", "queries24h", "probe", "detail", "lastCheckedAt"} {
		if _, ok := udp[key]; !ok {
			t.Errorf("dnsUpstream JSON missing %q", key)
		}
	}
	if udp["protocol"] != "UDP" || udp["probe"] != "dns" || udp["status"] != "healthy" || udp["latencyMs"] == nil || udp["detail"] != nil || udp["lastCheckedAt"] == nil || udp["queries24h"] != nil {
		t.Errorf("dnsUpstream JSON mismatch: %+v", udp)
	}
	doh := asMap(upstreams[1], "dnsUpstreams[1]")
	if doh["protocol"] != "DoH" || doh["probe"] != "none" || doh["status"] != "unknown" || doh["latencyMs"] != nil || doh["detail"] == nil {
		t.Errorf("DoH upstream JSON mismatch: %+v", doh)
	}

	// ---- clients ----------------------------------------------------------
	clients := getObject("/api/clients")
	clientList := asList(clients["clients"], "clients.clients")
	if len(clientList) != 13 || clients["leaseDataAvailable"] != true || clients["neighborDataAvailable"] != true || clients["collectedAt"] == nil {
		t.Errorf("clients JSON envelope mismatch: len=%d %+v", len(clientList), clients)
	}
	first := asMap(clientList[0], "clients[0]")
	for _, key := range []string{"id", "name", "hostname", "ip", "mac", "vendor", "deviceType", "connection", "accessPoint", "signalDbm", "online", "firstSeen", "lastSeen", "uploadBytes", "downloadBytes", "os", "ips", "sources", "interface", "lastSeenSource"} {
		if _, ok := first[key]; !ok {
			t.Errorf("client JSON missing %q", key)
		}
	}
	if first["hostname"] != nil || first["vendor"] != nil || first["name"] != "192.168.10.1" || first["sources"].([]any)[0] != "neighbor" || first["online"] != true {
		t.Errorf("neighbour-only client JSON mismatch: %+v", first)
	}
	var laptopJSON map[string]any
	for _, item := range clientList {
		client := item.(map[string]any)
		if client["id"] == "mac:aa:bb:cc:dd:ee:01" {
			laptopJSON = client
		}
		if _, ok := client["hostname"]; !ok {
			t.Errorf("client JSON missing hostname key")
		}
	}
	if laptopJSON == nil || laptopJSON["hostname"] != "laptop-chen" || laptopJSON["vendor"] != nil || laptopJSON["interface"] != "br0" || laptopJSON["lastSeenSource"] != "neighbor" {
		t.Errorf("laptop client JSON mismatch: %+v", laptopJSON)
	}
	if q := asList(clients["quarantinedIds"], "clients.quarantinedIds"); len(q) != 1 || q[0] != "ep-101" {
		t.Errorf("quarantinedIds JSON mismatch: %v", q)
	}

	// ---- firewall pass-through (F1 fields, IPv6 read-only, old data compat) --
	firewall := getObject("/api/firewall")
	chains := asMap(firewall["chains"], "firewall.chains")
	forward := asMap(chains["forward"], "firewall.chains.forward")
	if forward["defaultAction"] != "drop" {
		t.Errorf("forward defaultAction = %v", forward["defaultAction"])
	}
	rules := asList(forward["rules"], "forward.rules")
	rule10 := findByName(rules, "id", "10")
	for _, key := range []string{"family", "inboundInterface", "inboundInterfaceGroup", "connectionState", "limitRate", "limitBurst", "icmpType", "icmpCode", "icmpTypeName", "readOnly", "readOnlyReason", "unsupported"} {
		if _, ok := rule10[key]; !ok {
			t.Errorf("firewall rule JSON missing F1 field %q", key)
		}
	}
	if rule10["inboundInterface"] != "br0" || rule10["family"] != "ipv4" {
		t.Errorf("rule 10 F1 fields mismatch: %+v", rule10)
	}
	rule20 := findByName(rules, "id", "20")
	if rule20["managedBy"] != "client" || rule20["clientId"] != "ep-101" {
		t.Errorf("rule 20 client tag mismatch: %+v", rule20)
	}
	rule30 := findByName(rules, "id", "30")
	if rule30["managedBy"] != nil || rule30["clientId"] != nil || rule30["groupId"] != nil {
		t.Errorf("untagged rule must not be labelled managed: %+v", rule30)
	}
	ipv6 := asMap(forward["ipv6"], "forward.ipv6")
	if ipv6["configured"] != true || ipv6["readOnly"] != false || ipv6["defaultAction"] != "drop" {
		t.Errorf("IPv6 chain mismatch: %+v", ipv6)
	}
	v6Rules := asList(ipv6["rules"], "forward.ipv6.rules")
	if len(v6Rules) != 1 {
		t.Fatalf("IPv6 rules len = %d", len(v6Rules))
	}
	v6Rule := asMap(v6Rules[0], "forward.ipv6.rules[0]")
	if v6Rule["family"] != "ipv6" || v6Rule["readOnly"] != false || v6Rule["readOnlyReason"] != nil || v6Rule["unsupported"] == nil {
		t.Errorf("IPv6 writable rule fields mismatch: %+v", v6Rule)
	}
}
