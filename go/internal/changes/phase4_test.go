package changes

import (
	"encoding/json"
	"strings"
	"testing"

	"vantage/internal/vyos"
)

func toVyosChanges(ops []VyosOp) []vyos.Change {
	out := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		c := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			c.Value = *op.Value
		}
		out = append(out, c)
	}
	return out
}

func TestPhase4DhcpPoolAndDnsHostMappingPassGuarddAllowlist(t *testing.T) {
	ctx := PrepareContext{
		Mode: ModeLive,
		DHCP: PrepareDHCP{
			Pools:        []DhcpPool{},
			Reservations: []DhcpReservation{},
			HostMappings: []StaticHostMapping{},
		},
	}

	rawPool := json.RawMessage(`{
		"type": "dhcp.pool.upsert",
		"payload": {
			"networkName": "LAN_MAIN",
			"subnet": "192.168.50.0/24",
			"rangeStart": "192.168.50.100",
			"rangeEnd": "192.168.50.220",
			"gateway": "192.168.50.1",
			"dnsServers": ["192.168.50.1", "223.5.5.5"],
			"leaseTimeSeconds": 43200
		}
	}`)
	prep, err := PrepareChange(ctx, rawPool, 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange dhcp.pool.upsert: %v", err)
	}
	ops, err := OperationsForAction(prep.Action, OperationDialect{})
	if err != nil {
		t.Fatalf("OperationsForAction: %v", err)
	}
	// V2 regression: generated DHCP pool ops MUST pass vyos.ValidateChanges!
	if err := vyos.ValidateChanges(toVyosChanges(ops)); err != nil {
		t.Fatalf("dhcp.pool.upsert ops rejected by guardd allowlist: %v", err)
	}

	rawDNS := json.RawMessage(`{
		"type": "dns.host_mapping.upsert",
		"payload": {
			"hostname": "nas.lan",
			"ip": "192.168.50.10",
			"aliases": ["files.lan"]
		}
	}`)
	prepDNS, err := PrepareChange(ctx, rawDNS, 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange dns.host_mapping.upsert: %v", err)
	}
	dnsOps, err := OperationsForAction(prepDNS.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	// V2 regression: generated static-host-mapping ops MUST pass vyos.ValidateChanges!
	if err := vyos.ValidateChanges(toVyosChanges(dnsOps)); err != nil {
		t.Fatalf("dns.host_mapping.upsert ops rejected by guardd allowlist: %v", err)
	}

	// Negative allowlist checks: other system/service/nat-source subtrees MUST stay blocked!
	negatives := [][]vyos.Change{
		{{Action: vyos.ActionSet, Path: []string{"system", "host-name"}, Value: "evil"}},
		{{Action: vyos.ActionSet, Path: []string{"system", "login", "user", "vyos"}, Value: "x"}},
		{{Action: vyos.ActionSet, Path: []string{"nat", "source", "rule", "9000", "translation", "address"}, Value: "1.2.3.4"}},
		{{Action: vyos.ActionSet, Path: []string{"nat", "source", "rule", "9000", "description"}, Value: "untagged rule"}},
	}
	for i, bad := range negatives {
		if err := vyos.ValidateChanges(bad); err == nil {
			t.Fatalf("negative allowlist case %d unexpectedly passed: %+v", i, bad)
		}
	}
}

func TestPhase4NatWizardCollisionAvoidanceLifecycleAndSwap(t *testing.T) {
	protoTCP := "tcp"
	dst80 := "80"
	dst443 := "443"
	ctx := PrepareContext{
		Mode: ModeLive,
		Interfaces: []InterfaceInfo{
			{Name: "eth0", Type: "ethernet"},
			{Name: "eth1", Type: "ethernet"},
		},
		Firewall: FirewallSet{
			ChainForward: &FirewallChainState{
				Name:          ChainForward,
				DefaultAction: "drop",
				Rules: []FirewallRule{
					{ID: 10, Family: FirewallFamilyIPv4, Description: "Allow HTTP", Action: "accept", Protocol: &protoTCP, DestinationPort: &dst80, Enabled: true},
					{ID: 20, Family: FirewallFamilyIPv4, Description: "Allow HTTPS", Action: "accept", Protocol: &protoTCP, DestinationPort: &dst443, Enabled: true},
				},
			},
		},
		NatRules: []NatRule{},
		// V3 regression: pre-occupy SNAT #9000 to verify collision avoidance picks #9010.
		SourceNatRules: []SourceNatRule{
			{ID: 9000, Description: "Existing Admin SNAT", Enabled: true},
		},
	}

	rawWiz := json.RawMessage(`{
		"type": "nat.port_forward.wizard",
		"payload": {
			"description": "Plex 媒体服务",
			"protocol": "tcp_udp",
			"inboundInterface": "eth0",
			"externalPort": 32400,
			"internalAddress": "192.168.10.50",
			"internalPort": 32400,
			"autoFirewall": true,
			"hairpinNat": true,
			"lanInterface": "eth1",
			"lanCidr": "192.168.10.0/24",
			"wanAddress": "203.0.113.10"
		}
	}`)
	prepWiz, err := PrepareChange(ctx, rawWiz, 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange nat.port_forward.wizard: %v", err)
	}
	wizOps, err := OperationsForAction(prepWiz.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	// V3 regression: wizard ops (including Hairpin SNAT) MUST pass guardd allowlist!
	if err := vyos.ValidateChanges(toVyosChanges(wizOps)); err != nil {
		t.Fatalf("nat.port_forward.wizard ops rejected by guardd allowlist: %v", err)
	}
	diffWiz, _ := DiffForAction(prepWiz.Action, OperationDialect{})
	for _, want := range []string{
		"nat destination rule 10 protocol 'tcp_udp'",
		"firewall ipv4 forward filter rule 30 description '[VP:dnat:10] Plex 媒体服务'",
		"nat destination rule 20 description '[VP:dnat:10] Hairpin · Plex 媒体服务'",
		"nat source rule 9010 description '[VP:dnat:10] Hairpin · Plex 媒体服务'",
		"nat source rule 9010 translation address 'masquerade'",
	} {
		if !strings.Contains(diffWiz, want) {
			t.Errorf("wizard diff missing %q:\n%s", want, diffWiz)
		}
	}

	// V4 regression: deleting DNAT #10 MUST cascade-delete companion FW #30, Hairpin DNAT #20, and Hairpin SNAT #9010!
	ctxAfter := ctx
	ctxAfter.NatRules = []NatRule{
		{ID: 10, Description: "Plex 媒体服务", Protocol: "tcp_udp", InboundInterface: "eth0", ExternalPort: 32400, InternalAddress: "192.168.10.50", InternalPort: 32400, Enabled: true},
		{ID: 20, Description: "[VP:dnat:10] Hairpin · Plex 媒体服务", Protocol: "tcp_udp", InboundInterface: "eth1", ExternalPort: 32400, InternalAddress: "192.168.10.50", InternalPort: 32400, Enabled: true},
	}
	ctxAfter.SourceNatRules = append(ctxAfter.SourceNatRules, SourceNatRule{ID: 9010, Description: "[VP:dnat:10] Hairpin · Plex 媒体服务", Enabled: true})
	ctxAfter.Firewall[ChainForward].Rules = append(ctxAfter.Firewall[ChainForward].Rules, FirewallRule{
		ID: 30, Family: FirewallFamilyIPv4, Description: "[VP:dnat:10] Plex 媒体服务", Action: "accept", Enabled: true,
	})

	prepDel, err := PrepareChange(ctxAfter, json.RawMessage(`{"type":"nat.rule.delete","payload":{"id":10}}`), 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange nat.rule.delete: %v", err)
	}
	delOps, err := OperationsForAction(prepDel.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vyos.ValidateChanges(toVyosChanges(delOps)); err != nil {
		t.Fatalf("cascade nat.rule.delete rejected by guardd allowlist: %v", err)
	}
	if len(delOps) != 4 {
		t.Fatalf("expected 4 cascade delete ops (dnat #10, hairpin dnat #20, hairpin snat #9010, fw #30), got %d: %+v", len(delOps), delOps)
	}

	// V7 regression: spoofed [VP:schedule: and [VP:dnat: descriptions MUST be rejected!
	for _, spoof := range []string{"[VP:schedule:ip:198.51.100.1] fake", "[VP:dnat:10] fake", "[VP:client:c1] fake", "[VP:sec:g1] fake"} {
		if _, err := validateDescription(spoof); err == nil {
			t.Fatalf("spoofed managed prefix %q was not rejected", spoof)
		}
	}

	// Swap test
	prepSwap, err := PrepareChange(ctx, json.RawMessage(`{"type":"firewall.rule.swap","payload":{"chain":"forward","family":"ipv4","firstId":10,"secondId":20}}`), 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange firewall.rule.swap: %v", err)
	}
	swapOps, err := OperationsForAction(prepSwap.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vyos.ValidateChanges(toVyosChanges(swapOps)); err != nil {
		t.Fatalf("firewall.rule.swap ops rejected by guardd allowlist: %v", err)
	}
}

func TestRetestR1LastDhcpPoolDeletesServiceAndR2LegacyCompanionCleanup(t *testing.T) {
	// R1: Deleting the ONLY DHCP pool across all shared networks must emit `delete service dhcp-server`
	// so VyOS does not reject an empty `service dhcp-server` block on commit.
	ctxOne := PrepareContext{
		Mode: ModeLive,
		DHCP: PrepareDHCP{
			Pools: []DhcpPool{
				{ID: "LAN-192.168.50.0/24", NetworkName: "LAN", Subnet: "192.168.50.0/24", RangeStart: "192.168.50.10", RangeEnd: "192.168.50.50", Gateway: "192.168.50.1", LeaseTimeSeconds: 86400},
			},
		},
	}
	prepLast, err := PrepareChange(ctxOne, json.RawMessage(`{"type":"dhcp.pool.delete","payload":{"networkName":"LAN","subnet":"192.168.50.0/24"}}`), 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange last dhcp.pool.delete: %v", err)
	}
	lastOps, err := OperationsForAction(prepLast.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if len(lastOps) != 1 || lastOps[0].Op != "delete" || strings.Join(lastOps[0].Path, " ") != "service dhcp-server" {
		t.Fatalf("expected single `delete service dhcp-server` op, got: %+v", lastOps)
	}
	if err := vyos.ValidateChanges(toVyosChanges(lastOps)); err != nil {
		t.Fatalf("delete service dhcp-server rejected by guardd allowlist: %v", err)
	}
	// Negative: setting `service dhcp-server` root must remain blocked.
	if err := vyos.ValidateChanges([]vyos.Change{{Action: vyos.ActionSet, Path: []string{"service", "dhcp-server"}, Value: "x"}}); err == nil {
		t.Fatalf("expected set service dhcp-server to be rejected")
	}

	// When another shared network exists, deleting one shared network only deletes its shared-network-name.
	ctxTwo := ctxOne
	ctxTwo.DHCP.Pools = append(ctxTwo.DHCP.Pools, DhcpPool{
		ID: "GUEST-192.168.60.0/24", NetworkName: "GUEST", Subnet: "192.168.60.0/24", RangeStart: "192.168.60.10", RangeEnd: "192.168.60.50", Gateway: "192.168.60.1", LeaseTimeSeconds: 86400,
	})
	prepOneOfTwo, err := PrepareChange(ctxTwo, json.RawMessage(`{"type":"dhcp.pool.delete","payload":{"networkName":"LAN","subnet":"192.168.50.0/24"}}`), 1800000000000)
	if err != nil {
		t.Fatal(err)
	}
	oneOfTwoOps, err := OperationsForAction(prepOneOfTwo.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if len(oneOfTwoOps) != 1 || strings.Join(oneOfTwoOps[0].Path, " ") != "service dhcp-server shared-network-name LAN" {
		t.Fatalf("expected delete shared-network-name LAN, got: %+v", oneOfTwoOps)
	}

	// R2: Deleting a pre-hardening DNAT rule must also cascade-delete legacy `DNAT #<id> 放行 · ...` forward rules.
	ctxLegacy := PrepareContext{
		Mode: ModeLive,
		NatRules: []NatRule{
			{ID: 10, Description: "Legacy Web", Protocol: "tcp", InboundInterface: "eth0", ExternalPort: 8080, InternalAddress: "192.168.50.10", InternalPort: 80, Enabled: true},
		},
		Firewall: FirewallSet{
			ChainForward: &FirewallChainState{
				Name:          ChainForward,
				DefaultAction: "drop",
				Rules: []FirewallRule{
					{ID: 40, Family: FirewallFamilyIPv4, Description: "DNAT #10 放行 · Legacy Web", Action: "accept", Enabled: true},
					{ID: 50, Family: FirewallFamilyIPv4, Description: "Unrelated rule", Action: "accept", Enabled: true},
				},
			},
		},
	}
	prepLegacyDel, err := PrepareChange(ctxLegacy, json.RawMessage(`{"type":"nat.rule.delete","payload":{"id":10}}`), 1800000000000)
	if err != nil {
		t.Fatal(err)
	}
	legacyOps, err := OperationsForAction(prepLegacyDel.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyOps) != 2 {
		t.Fatalf("expected 2 delete ops (DNAT #10 + legacy FW #40), got %d: %+v", len(legacyOps), legacyOps)
	}
	if err := vyos.ValidateChanges(toVyosChanges(legacyOps)); err != nil {
		t.Fatalf("legacy cascade delete rejected by allowlist: %v", err)
	}
}
