package changes

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestPhase4DhcpPoolAndDnsHostMapping(t *testing.T) {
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
	diff, err := DiffForAction(prep.Action, OperationDialect{})
	if err != nil {
		t.Fatalf("DiffForAction: %v", err)
	}
	for _, want := range []string{
		"subnet-id '1'",
		"lease '43200'",
		"range 0 start '192.168.50.100'",
		"range 0 stop '192.168.50.220'",
		"option default-router '192.168.50.1'",
		"option name-server '223.5.5.5'",
	} {
		if !strings.Contains(diff, want) {
			t.Errorf("pool diff missing %q:\n%s", want, diff)
		}
	}
	if len(ops) != 7 {
		t.Fatalf("expected 7 ops for pool create, got %d", len(ops))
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
	diffDNS, err := DiffForAction(prepDNS.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diffDNS, "system static-host-mapping host-name nas.lan inet '192.168.50.10'") ||
		!strings.Contains(diffDNS, "system static-host-mapping host-name nas.lan alias 'files.lan'") {
		t.Fatalf("unexpected dns host mapping diff:\n%s", diffDNS)
	}
}

func TestPhase4NatWizardAndFirewallSwap(t *testing.T) {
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
	diffWiz, err := DiffForAction(prepWiz.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"nat destination rule 10 inbound-interface name 'eth0'",
		"nat destination rule 10 protocol 'tcp_udp'",
		"firewall ipv4 forward filter rule 30 action 'accept'",
		"firewall ipv4 forward filter rule 30 destination address '192.168.10.50'",
		"nat destination rule 20 inbound-interface name 'eth1'",
		"nat source rule 9010 translation address 'masquerade'",
	} {
		if !strings.Contains(diffWiz, want) {
			t.Errorf("wizard diff missing %q:\n%s", want, diffWiz)
		}
	}

	rawSwap := json.RawMessage(`{
		"type": "firewall.rule.swap",
		"payload": {
			"chain": "forward",
			"family": "ipv4",
			"firstId": 10,
			"secondId": 20
		}
	}`)
	prepSwap, err := PrepareChange(ctx, rawSwap, 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange firewall.rule.swap: %v", err)
	}
	diffSwap, err := DiffForAction(prepSwap.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(diffSwap, "- delete firewall ipv4 forward filter rule 10") ||
		!strings.Contains(diffSwap, "+ set firewall ipv4 forward filter rule 10 description 'Allow HTTPS'") ||
		!strings.Contains(diffSwap, "+ set firewall ipv4 forward filter rule 20 description 'Allow HTTP'") {
		t.Fatalf("unexpected swap diff:\n%s", diffSwap)
	}
}
