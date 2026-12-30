package router

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseWanLoadBalancingOfficialShape(t *testing.T) {
	const fixture = `{"load-balancing":{"wan":{
		"disable-source-nat":{},
		"sticky-connections":{"inbound":{}},
		"flush-connections":{},
		"hook":{"script-name":"/config/scripts/private-hook.sh"},
		"interface-health":{
			"eth0":{"nexthop":"dhcp","failure-count":"2","success-count":"3","test":{"0":{"type":"ping","target":"1.1.1.1","resp-time":"2"}}},
			"pppoe1":{"nexthop":"203.0.113.1","test":{"0":{"type":"ttl","ttl-limit":"3"},"1":{"type":"script","test-script":"/config/scripts/private-probe.sh"}}}
		},
		"rule":{
			"1":{"description":"LAN balanced","inbound-interface":"br0","interface":{"pppoe0":{"weight":"2"},"pppoe1":{"weight":"1"}},"source":{"address":["10.233.0.0/16"],"group":{"network-group":["LAN_NETS"]}},"destination":{"port":["443"],"group":{"port-group":["WEB"]}},"protocol":"tcp","failover":{},"limit":{"rate":"100","burst":"20","period":"second","threshold":"above"}},
			"2":{"description":"Excluded tracing","inbound-interface":"br0","interface":{"pppoe1":{}},"exclude":{},"per-packet-balancing":{},"mystery":{"secret":"must-not-leak"}}
		}
	}}}`
	got := parseWanLoadBalancing(decodeTestConfig(t, fixture))
	if !got.ReadOnly || !got.Configured || !got.DisableSourceNat || !got.StickyConnectionsInbound || !got.FlushConnections {
		t.Fatalf("global LB flags mismatch: %+v", got)
	}
	if len(got.InterfaceHealth) != 2 || got.InterfaceHealth[0].Interface != "eth0" || got.InterfaceHealth[1].Interface != "pppoe1" {
		t.Fatalf("health order mismatch: %+v", got.InterfaceHealth)
	}
	h0, h1 := got.InterfaceHealth[0], got.InterfaceHealth[1]
	if h0.Nexthop != "dhcp" || h0.FailureCount == nil || *h0.FailureCount != 2 || h0.SuccessCount == nil || *h0.SuccessCount != 3 || len(h0.Tests) != 1 || h0.Tests[0].Type != "ping" || h0.Tests[0].Target != "1.1.1.1" || *h0.Tests[0].RespTimeSec != 2 {
		t.Fatalf("eth0 health mismatch: %+v", h0)
	}
	if len(h1.Tests) != 2 || h1.Tests[0].Type != "ttl" || h1.Tests[0].TTLLimit == nil || *h1.Tests[0].TTLLimit != 3 || h1.Tests[1].Type != "script" || !h1.Tests[1].Script {
		t.Fatalf("pppoe1 tests mismatch: %+v", h1.Tests)
	}
	if len(got.Rules) != 2 {
		t.Fatalf("rules=%d", len(got.Rules))
	}
	r1, r2 := got.Rules[0], got.Rules[1]
	if r1.ID != 1 || r1.Description != "LAN balanced" || r1.InboundInterface != "br0" || r1.Protocol != "tcp" || !r1.Failover || r1.Exclude || r1.PerPacketBalancing {
		t.Fatalf("rule1 basics mismatch: %+v", r1)
	}
	if len(r1.Interfaces) != 2 || r1.Interfaces[0].Interface != "pppoe0" || r1.Interfaces[0].Weight == nil || *r1.Interfaces[0].Weight != 2 || r1.Interfaces[1].Interface != "pppoe1" || *r1.Interfaces[1].Weight != 1 {
		t.Fatalf("rule1 paths mismatch: %+v", r1.Interfaces)
	}
	if len(r1.Source.Addresses) != 1 || r1.Source.Addresses[0] != "10.233.0.0/16" || len(r1.Source.Groups) != 1 || r1.Source.Groups[0] != "network-group:LAN_NETS" || len(r1.Destination.Ports) != 1 || r1.Destination.Ports[0] != "443" || len(r1.Destination.Groups) != 1 {
		t.Fatalf("rule1 match mismatch: %+v destination=%+v", r1.Source, r1.Destination)
	}
	if r1.Limit == nil || r1.Limit.Rate != "100" || r1.Limit.Burst != "20" || r1.Limit.Period != "second" || r1.Limit.Threshold != "above" {
		t.Fatalf("rule1 limit mismatch: %+v", r1.Limit)
	}
	if r2.ID != 2 || !r2.Exclude || !r2.PerPacketBalancing || len(r2.Interfaces) != 1 || r2.Interfaces[0].Interface != "pppoe1" {
		t.Fatalf("rule2 mismatch: %+v", r2)
	}
	if len(r2.Unsupported) == 0 || len(got.Unsupported) == 0 {
		t.Fatalf("unsupported attributes must be documented without exposing values: rule=%v top=%v", r2.Unsupported, got.Unsupported)
	}
	raw, _ := json.Marshal(got)
	for _, secret := range []string{"private-hook.sh", "private-probe.sh", "must-not-leak"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("load-balancing JSON leaked non-modeled values: %q", secret)
		}
	}
	empty := parseWanLoadBalancing(decodeTestConfig(t, `{}`))
	if empty.Configured || !empty.ReadOnly || empty.Rules == nil || empty.InterfaceHealth == nil || empty.Unsupported == nil {
		t.Fatalf("empty LB projection not well formed: %+v", empty)
	}
}
