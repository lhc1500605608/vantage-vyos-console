package router

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"vantage/internal/changes"
	"vantage/internal/vyos"
)

const liveConfigFixture = `{
  "system": {"host-name": "edge-live", "time-zone": "Asia/Shanghai"},
  "interfaces": {
    "ethernet": {
      "eth0": {"address": ["203.0.113.42/24"], "description": "WAN · 电信", "hw-id": "52:54:00:11:22:33", "mtu": "1500", "speed": "1000"},
      "eth1": {"address": "10.10.10.1/24", "description": "LAN", "disable": {}}
    },
    "wireguard": {
      "wg0": {
        "address": ["10.88.0.1/24"], "port": "51820", "mtu": "1420", "description": "WG 远程接入", "private-key": "PRIVATE_KEY",
        "peer": {
          "laptop": {"public-key": "PUBKEY_A", "allowed-ips": ["10.88.0.2/32"], "address": "198.51.100.10", "port": "51820", "persistent-keepalive": "25", "description": "Laptop"},
          "branch": {"public-key": "PUBKEY_B", "allowed-ips": "10.88.0.3/32", "host-name": "vpn.example.test", "port": "51821", "preshared-key": "secret-psk", "disable": {}}
        }
      }
    }
  },
  "firewall": {
    "ipv4": {
      "forward": {
        "filter": {
          "default-action": "drop",
          "rule": {
            "10": {"action": "accept", "description": "LAN to WAN", "protocol": "tcp", "source": {"address": "10.10.10.0/24"}, "destination": {"port": "443"}, "log": {}},
            "20": {"action": "drop", "description": "[VP:sec:grp-1] 安全封禁 · 测试", "source": {"address": "203.0.113.184"}, "log": {}},
            "30": {"action": "accept", "description": "对象引用", "source": {"group": {"network-group": "OFFICE_NETS"}}, "destination": {"group": {"port-group": "WEB_PORTS"}}, "protocol": "tcp_udp"},
            "40": {"action": "reject", "description": "disabled", "disable": {}, "source": {"address": "10.0.0.0/8", "port": "123"}},
            "50": {"action": "accept", "description": "tagged accept (forged)", "source": {"group": {"mac-group": "PRINTFARM_MACS"}}},
            "60": {"action": "continue", "description": "unsupported action"}
          }
        }
      },
      "input": {"filter": {"rule": {"10": {"action": "drop", "description": "[VP:sec:grp-1] 安全封禁 · 测试", "source": {"address": "203.0.113.184"}}}}},
      "output": {}
    },
    "group": {
      "network-group": {"OFFICE_NETS": {"description": "办公网", "network": ["10.10.10.0/24", "10.88.0.0/24"]}},
      "port-group": {"WEB_PORTS": {"description": "Web", "port": ["80", "443"]}},
      "mac-group": {"PRINTFARM_MACS": {"mac-address": ["A8:60:B6:1C:4E:31"]}},
      "address-group": {"ADMINS": {"address": ["10.10.10.50"]}}
    }
  },
  "nat": {
    "destination": {"rule": {
      "10": {"description": "NAS RDP", "protocol": "tcp", "inbound-interface": {"name": "eth0"}, "destination": {"port": "3389"}, "translation": {"address": "10.10.10.20", "port": "3389"}},
      "20": {"description": "Web", "protocol": "tcp", "inbound-interface": "eth0", "destination": {"port": "8443"}, "translation": {"address": "172.16.30.10"}, "source": {"address": "203.0.113.0/24"}}
    }},
    "source": {"rule": {"100": {"outbound-interface": {"name": "eth0"}, "translation": {"address": "masquerade"}}}}
  },
  "protocols": {"static": {"route": {
      "0.0.0.0/0": {"next-hop": "203.0.113.1", "description": "默认"},
      "10.30.0.0/24": {"next-hop": {"10.10.10.5": {}}, "disable": {}}
  }}},
  "service": {
    "dhcp-server": {"shared-network-name": {"LAN_OFFICE": {"subnet": {"10.10.10.0/24": {"default-router": "10.10.10.1", "name-server": ["10.10.10.1", "223.5.5.5"], "range": {"lan-office": {"start": "10.10.10.100", "stop": "10.10.10.220"}}, "lease": "86400", "static-mapping": {"finance-nas": {"ip-address": "10.10.10.20", "mac": "24:5e:be:0a:11:8c"}, "legacy": {"ip-address": "10.10.10.21", "mac-address": "aa:bb:cc:dd:ee:ff"}}}}}}},
    "dns": {"forwarding": {"name-server": ["223.5.5.5", "https://dns.example/dns-query"]}}
  }
}`

func decodeLiveConfig(t *testing.T, privKey string) configMap {
	t.Helper()
	text := strings.Replace(liveConfigFixture, "PRIVATE_KEY", privKey, 1)
	dec := json.NewDecoder(bytes.NewReader([]byte(text)))
	dec.UseNumber()
	var config configMap
	if err := dec.Decode(&config); err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	return config
}

func TestParseInterfacesLive(t *testing.T) {
	config := decodeLiveConfig(t, "")
	ifaces := parseInterfaces(config)
	if len(ifaces) != 3 {
		t.Fatalf("interfaces = %d, want 3", len(ifaces))
	}
	if ifaces[0].Name != "eth0" || ifaces[1].Name != "eth1" || ifaces[2].Name != "wg0" {
		t.Fatalf("unexpected order: %s %s %s", ifaces[0].Name, ifaces[1].Name, ifaces[2].Name)
	}
	eth0 := ifaces[0]
	if eth0.Type != "ethernet" || eth0.Description != "WAN · 电信" || len(eth0.Addresses) != 1 || eth0.Addresses[0] != "203.0.113.42/24" {
		t.Errorf("eth0 mismatch: %+v", eth0)
	}
	if eth0.Mac == nil || *eth0.Mac != "52:54:00:11:22:33" || eth0.MTU != 1500 || eth0.SpeedMbps == nil || *eth0.SpeedMbps != 1000 || !eth0.AdminUp || eth0.OperStatus != "unknown" {
		t.Errorf("eth0 field mismatch: %+v", eth0)
	}
	if eth0.RxBps != nil || eth0.RxBytes != nil || eth0.RxErrors != nil {
		t.Errorf("live runtime counters must be nil")
	}
	eth1 := ifaces[1]
	if eth1.AdminUp || eth1.OperStatus != "down" || eth1.SpeedMbps != nil || len(eth1.Addresses) != 1 || eth1.Addresses[0] != "10.10.10.1/24" {
		t.Errorf("eth1 mismatch: %+v", eth1)
	}
	wg0 := ifaces[2]
	if wg0.Type != "wireguard" || wg0.MTU != 1420 || wg0.Mac != nil || wg0.Description != "WG 远程接入" {
		t.Errorf("wg0 mismatch: %+v", wg0)
	}
}

func TestParseWireGuardLive(t *testing.T) {
	pub, priv, err := changes.GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	config := decodeLiveConfig(t, priv)
	wg := parseWireGuard(config, changes.ModeLive)
	if wg.Mode != "live" || len(wg.Interfaces) != 1 || len(wg.Notices) != 1 {
		t.Fatalf("unexpected wireguard envelope: %+v", wg)
	}
	iface := wg.Interfaces[0]
	if iface.Name != "wg0" || !iface.Enabled || !iface.PrivateKeyConfigured || iface.PublicKey == nil || *iface.PublicKey != pub {
		t.Fatalf("unexpected interface: %+v (want pub %s)", iface, pub)
	}
	if iface.ListenPort == nil || *iface.ListenPort != 51820 || iface.MTU == nil || *iface.MTU != 1420 || len(iface.Addresses) != 1 {
		t.Fatalf("unexpected listen/mtu/addresses: %+v", iface)
	}
	if len(iface.Peers) != 2 || iface.Peers[0].Name != "branch" || iface.Peers[1].Name != "laptop" {
		t.Fatalf("peers not sorted: %+v", iface.Peers)
	}
	branch := iface.Peers[0]
	if branch.Endpoint == nil || *branch.Endpoint != "vpn.example.test:51821" || !branch.PresharedKeyConfigured || branch.Enabled || len(branch.AllowedIPs) != 1 || branch.AllowedIPs[0] != "10.88.0.3/32" {
		t.Errorf("branch peer mismatch: %+v", branch)
	}
	laptop := iface.Peers[1]
	if laptop.Endpoint == nil || *laptop.Endpoint != "198.51.100.10:51820" || laptop.PersistentKeepalive == nil || *laptop.PersistentKeepalive != 25 || !laptop.Enabled || laptop.PresharedKeyConfigured || laptop.LatestHandshakeAt != nil || laptop.RxBytes != nil {
		t.Errorf("laptop peer mismatch: %+v", laptop)
	}
	if laptop.Description != "Laptop" || laptop.PublicKey != "PUBKEY_A" {
		t.Errorf("laptop description/key mismatch: %+v", laptop)
	}
	// A private key that fails validation leaves publicKey null rather than failing the parse.
	badConfig := decodeLiveConfig(t, "not-a-valid-key")
	bad := parseWireGuard(badConfig, changes.ModeLive)
	if bad.Interfaces[0].PrivateKeyConfigured != true || bad.Interfaces[0].PublicKey != nil {
		t.Errorf("invalid private key should leave publicKey nil: %+v", bad.Interfaces[0])
	}
}

func TestParseFirewallAndAliasesLive(t *testing.T) {
	config := decodeLiveConfig(t, "")
	chains, notices := parseFirewall(config)
	if len(notices) != 1 || !strings.Contains(notices[0], "规则 forward #60") || !strings.Contains(notices[0], "continue") {
		t.Fatalf("unexpected notices: %v", notices)
	}
	fwd := chains[changes.ChainForward]
	if fwd.DefaultAction != "drop" || len(fwd.Rules) != 6 {
		t.Fatalf("forward chain: default=%s rules=%d", fwd.DefaultAction, len(fwd.Rules))
	}
	ids := []int{}
	for _, rule := range fwd.Rules {
		ids = append(ids, rule.ID)
	}
	if ids[0] != 10 || ids[1] != 20 || ids[2] != 30 || ids[3] != 40 || ids[4] != 50 || ids[5] != 60 {
		t.Fatalf("rule ids: %v", ids)
	}
	r10 := fwd.Rules[0]
	if r10.Description != "LAN to WAN" || r10.Action != "accept" || r10.Protocol == nil || *r10.Protocol != "tcp" || r10.Source == nil || *r10.Source != "10.10.10.0/24" ||
		r10.SourcePort != nil || r10.Destination != nil || r10.DestinationPort == nil || *r10.DestinationPort != "443" || !r10.Log || !r10.Enabled {
		t.Errorf("rule 10 mismatch: %+v", r10)
	}
	if r10.Hits != nil || r10.Bytes != nil || r10.CreatedAt != nil || r10.ManagedBy != nil || r10.ClientID != nil || r10.GroupID != nil {
		t.Errorf("rule 10 live metadata must be nil: %+v", r10)
	}
	r20 := fwd.Rules[1]
	if r20.Description != "安全封禁 · 测试" || r20.ManagedBy == nil || *r20.ManagedBy != "security" || r20.GroupID == nil || *r20.GroupID != "grp-1" || r20.ClientID != nil || r20.Source == nil || *r20.Source != "203.0.113.184" || r20.Action != "drop" || !r20.Log {
		t.Errorf("rule 20 tag parsing failed: %+v", r20)
	}
	r30 := fwd.Rules[2]
	if r30.SourceGroup == nil || r30.SourceGroup.Type != "network" || r30.SourceGroup.Name != "OFFICE_NETS" || r30.DestinationPortGroup == nil || r30.DestinationPortGroup.Type != "port" || r30.DestinationPortGroup.Name != "WEB_PORTS" || r30.SourcePortGroup != nil || r30.DestinationGroup != nil {
		t.Errorf("rule 30 alias refs mismatch: %+v", r30)
	}
	if r30.Source != nil || r30.DestinationPort != nil {
		t.Errorf("rule 30 direct fields should be nil: %+v", r30)
	}
	r40 := fwd.Rules[3]
	if r40.Enabled || r40.Action != "reject" || r40.SourcePort == nil || *r40.SourcePort != "123" || r40.DestinationPort != nil {
		t.Errorf("rule 40 mismatch: %+v", r40)
	}
	r50 := fwd.Rules[4]
	if r50.SourceGroup == nil || r50.SourceGroup.Type != "mac" || r50.SourceGroup.Name != "PRINTFARM_MACS" || r50.ManagedBy != nil {
		t.Errorf("rule 50 forged tag handling mismatch: %+v", r50)
	}
	// Unsupported actions are no longer dropped: they stay visible but locked.
	r60 := fwd.Rules[5]
	if r60.Action != "continue" || !r60.ReadOnly || r60.ReadOnlyReason == nil || !strings.Contains(*r60.ReadOnlyReason, "continue") || !containsStringList(r60.Unsupported, "action:continue") || r60.Family != changes.FirewallFamilyIPv4 {
		t.Errorf("rule 60 must be shown read-only: %+v", r60)
	}
	if r10.ReadOnly || r10.ReadOnlyReason != nil || r10.Family != changes.FirewallFamilyIPv4 || len(r10.Unsupported) != 0 || r10.ConnectionState == nil || len(r10.ConnectionState) != 0 {
		t.Errorf("writable rule 10 metadata mismatch: %+v", r10)
	}
	if fwd.IPv6 == nil || fwd.IPv6.Configured || !fwd.IPv6.ReadOnly || fwd.IPv6.DefaultAction != "accept" || len(fwd.IPv6.Rules) != 0 {
		t.Errorf("empty ipv6 mirror mismatch: %+v", fwd.IPv6)
	}

	input := chains[changes.ChainInput]
	if input.DefaultAction != "accept" || len(input.Rules) != 1 {
		t.Fatalf("input chain: %+v", input)
	}
	if input.Rules[0].ManagedBy == nil || *input.Rules[0].ManagedBy != "security" {
		t.Errorf("input rule tag missing")
	}
	if len(chains[changes.ChainOutput].Rules) != 0 || chains[changes.ChainOutput].DefaultAction != "accept" {
		t.Errorf("output chain should be empty accept")
	}

	blocks := activeBlocksFromChains(chains)
	if len(blocks) != 1 {
		t.Fatalf("blocks = %d, want 1", len(blocks))
	}
	block := blocks[0]
	if block.GroupID != "grp-1" || block.IP != "203.0.113.184" || block.Reason != "测试" || len(block.Rules) != 2 || block.Degraded || block.Warning != nil || block.CreatedAt != nil {
		t.Errorf("unexpected active block: %+v", block)
	}
	if block.Rules[0].Chain != "forward" || block.Rules[0].ID != 20 || block.Rules[1].Chain != "input" || block.Rules[1].ID != 10 {
		t.Errorf("unexpected active block rules: %+v", block.Rules)
	}

	aliases := parseFirewallAliases(config)
	if len(aliases) != 4 {
		t.Fatalf("aliases = %d, want 4", len(aliases))
	}
	names := []string{}
	for _, alias := range aliases {
		names = append(names, alias.Name)
	}
	if strings.Join(names, ",") != "ADMINS,OFFICE_NETS,PRINTFARM_MACS,WEB_PORTS" {
		t.Fatalf("aliases not sorted: %v", names)
	}
	byName := map[string]changes.FirewallAlias{}
	for _, alias := range aliases {
		byName[alias.Name] = alias
	}
	if a := byName["OFFICE_NETS"]; a.Type != "network" || a.Description != "办公网" || strings.Join(a.Members, ",") != "10.10.10.0/24,10.88.0.0/24" || a.CreatedAt != nil {
		t.Errorf("OFFICE_NETS alias mismatch: %+v", a)
	}
	if a := byName["ADMINS"]; a.Type != "address" || len(a.Members) != 1 || a.Members[0] != "10.10.10.50" {
		t.Errorf("ADMINS alias mismatch: %+v", a)
	}
	if a := byName["WEB_PORTS"]; a.Type != "port" || len(a.Members) != 2 {
		t.Errorf("WEB_PORTS alias mismatch: %+v", a)
	}
	if a := byName["PRINTFARM_MACS"]; a.Type != "mac" || a.Members[0] != "A8:60:B6:1C:4E:31" {
		t.Errorf("PRINTFARM_MACS alias mismatch: %+v", a)
	}
	if got := liveAliasUsageCount(chains, "OFFICE_NETS"); got != 1 {
		t.Errorf("OFFICE_NETS usedBy = %d, want 1", got)
	}
	if got := liveAliasUsageCount(chains, "ADMINS"); got != 0 {
		t.Errorf("ADMINS usedBy = %d, want 0", got)
	}

	// A block missing its input rule is reported as degraded.
	degraded := changes.FirewallSet{
		changes.ChainForward: {Name: "forward", DefaultAction: "drop", Rules: []changes.FirewallRule{fwd.Rules[1]}},
		changes.ChainInput:   emptyLiveChain("input"),
		changes.ChainOutput:  emptyLiveChain("output"),
	}
	bad := activeBlocksFromChains(degraded)
	if len(bad) != 1 || !bad[0].Degraded || bad[0].Warning == nil || !strings.Contains(*bad[0].Warning, "缺少 input 链") {
		t.Errorf("degraded block not detected: %+v", bad)
	}
}

func TestParseNatRoutesDhcpLive(t *testing.T) {
	config := decodeLiveConfig(t, "")
	rules, masquerade := parseNat(config)
	if len(rules) != 2 {
		t.Fatalf("nat rules = %d, want 2", len(rules))
	}
	r10 := rules[0]
	if r10.ID != 10 || r10.Description != "NAS RDP" || r10.Protocol != "tcp" || r10.InboundInterface != "eth0" || r10.ExternalPort != 3389 || r10.InternalAddress != "10.10.10.20" || r10.InternalPort != 3389 || r10.SourceCidr != nil || !r10.Enabled || r10.Hits != nil || r10.CreatedAt != nil {
		t.Errorf("nat rule 10 mismatch: %+v", r10)
	}
	r20 := rules[1]
	if r20.ID != 20 || r20.InboundInterface != "eth0" || r20.ExternalPort != 8443 || r20.InternalPort != 8443 || r20.SourceCidr == nil || *r20.SourceCidr != "203.0.113.0/24" {
		t.Errorf("nat rule 20 mismatch: %+v", r20)
	}
	if !masquerade.Enabled || masquerade.InterfaceName == nil || *masquerade.InterfaceName != "eth0" {
		t.Errorf("masquerade mismatch: %+v", masquerade)
	}

	routes := parseRoutes(config)
	if len(routes) != 2 {
		t.Fatalf("routes = %d", len(routes))
	}
	if routes[0].Destination != "0.0.0.0/0" || routes[0].NextHop != "203.0.113.1" || routes[0].Description != "默认" || !routes[0].Enabled {
		t.Errorf("route 0 mismatch: %+v", routes[0])
	}
	if routes[1].Destination != "10.30.0.0/24" || routes[1].NextHop != "10.10.10.5" || routes[1].Description != "静态路由" || routes[1].Enabled || routes[1].CreatedAt != nil {
		t.Errorf("route 1 mismatch: %+v", routes[1])
	}

	dhcp := parseDhcp(config)
	if len(dhcp.Pools) != 1 {
		t.Fatalf("pools = %d", len(dhcp.Pools))
	}
	pool := dhcp.Pools[0]
	if pool.ID != "LAN_OFFICE-10.10.10.0/24" || pool.NetworkName != "LAN_OFFICE" || pool.Subnet != "10.10.10.0/24" || pool.RangeStart != "10.10.10.100" || pool.RangeEnd != "10.10.10.220" || pool.Gateway != "10.10.10.1" || pool.LeaseTimeSeconds != 86400 || strings.Join(pool.DNSServers, ",") != "10.10.10.1,223.5.5.5" {
		t.Errorf("pool mismatch: %+v", pool)
	}
	if len(dhcp.Reservations) != 2 {
		t.Fatalf("reservations = %d", len(dhcp.Reservations))
	}
	if res := dhcp.Reservations[0]; res.ID != "finance-nas" || res.Hostname != "finance-nas" || res.IP != "10.10.10.20" || res.Mac != "24:5E:BE:0A:11:8C" || res.Subnet != "10.10.10.0/24" || res.CreatedAt != nil {
		t.Errorf("reservation 0 mismatch: %+v", res)
	}
	if res := dhcp.Reservations[1]; res.ID != "legacy" || res.Mac != "AA:BB:CC:DD:EE:FF" {
		t.Errorf("reservation 1 mismatch: %+v", res)
	}
	if len(dhcp.DNSUpstreams) != 2 || dhcp.DNSUpstreams[0].Address != "223.5.5.5" || dhcp.DNSUpstreams[0].Protocol != "UDP" || dhcp.DNSUpstreams[0].Status != "unknown" || dhcp.DNSUpstreams[0].LatencyMs != nil {
		t.Errorf("dns upstreams mismatch: %+v", dhcp.DNSUpstreams)
	}

	reserved := reservedIDsFromConfig(config)
	if len(reserved.FirewallRules["forward"]) != 6 || reserved.FirewallRules["forward"][5] != 60 {
		t.Errorf("reserved forward rules should include unsupported rule 60: %v", reserved.FirewallRules["forward"])
	}
	if len(reserved.FirewallRules["input"]) != 1 || len(reserved.FirewallRules["output"]) != 0 {
		t.Errorf("unexpected reserved ids: %+v", reserved.FirewallRules)
	}
	if len(reserved.NatRuleIDs) != 2 || len(reserved.RouteDestinations) != 2 {
		t.Errorf("unexpected reserved nat/routes: %+v", reserved)
	}
}

func TestDHCPMacLeafForVersion(t *testing.T) {
	cases := map[string]string{
		"VyOS 1.5 · Circinus": "mac-address",
		"VyOS 1.4.2":          "mac-address",
		"VyOS 2026.11":        "mac",
		"2026.01":             "mac",
		"":                    "mac",
	}
	for version, want := range cases {
		if got := DHCPMacLeafFor(version); got != want {
			t.Errorf("DHCPMacLeafFor(%q) = %q, want %q", version, got, want)
		}
	}
}

func TestConfigFingerprint(t *testing.T) {
	config := decodeLiveConfig(t, "")
	fp, err := ConfigFingerprint(config)
	if err != nil {
		t.Fatal(err)
	}
	if len(fp) != 64 {
		t.Fatalf("fingerprint length = %d", len(fp))
	}
	// Same config decoded again (different map iteration order) yields the same hash.
	again := decodeLiveConfig(t, "")
	fp2, _ := ConfigFingerprint(again)
	if fp != fp2 {
		t.Fatalf("fingerprint not deterministic: %s != %s", fp, fp2)
	}
	// Cross-check with the guard/vyos canonicalization implementation.
	raw, _ := json.Marshal(config)
	canonical, err := vyos.FingerprintJSON(raw)
	if err != nil {
		t.Fatalf("vyos.FingerprintJSON: %v", err)
	}
	if fp != canonical {
		t.Fatalf("router fingerprint %s differs from vyos canonical fingerprint %s", fp, canonical)
	}
	// Empty container nodes are pruned, so adding an empty output filter does not change the hash.
	modified := decodeLiveConfig(t, "")
	modified["firewall"].(map[string]any)["ipv4"].(map[string]any)["output"] = map[string]any{"filter": map[string]any{}}
	fp3, _ := ConfigFingerprint(modified)
	if fp3 != fp {
		t.Fatalf("empty containers should not change fingerprint")
	}
	// Presence leaves such as `log: {}` and `disable: {}` do change the hash.
	modified2 := decodeLiveConfig(t, "")
	delete(modified2["firewall"].(map[string]any)["ipv4"].(map[string]any)["forward"].(map[string]any)["filter"].(map[string]any)["rule"].(map[string]any)["10"].(map[string]any), "log")
	fp4, _ := ConfigFingerprint(modified2)
	if fp4 == fp {
		t.Fatalf("removing presence leaf log must change fingerprint")
	}
	// String escaping matches JSON.stringify (no HTML escaping).
	esc := map[string]any{"description": "<tag> & 'quote' \"double\" \\slash"}
	hashA, err := ConfigFingerprint(esc)
	if err != nil {
		t.Fatal(err)
	}
	rawEsc, _ := json.Marshal(esc)
	hashB, err := vyos.FingerprintJSON(rawEsc)
	if err != nil {
		t.Fatal(err)
	}
	if hashA != hashB {
		t.Fatalf("string escaping mismatch")
	}
}
