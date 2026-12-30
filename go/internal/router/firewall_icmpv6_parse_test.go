package router

import (
	"strings"
	"testing"

	"vantage/internal/changes"
)

func TestParseModernIPv6ICMPv6IsModeledButStillReadOnly(t *testing.T) {
	rule := parseFirewallRuleNode(changes.FirewallFamilyIPv6, 3010, map[string]any{
		"action": "accept", "description": "modern icmpv6", "protocol": "ipv6-icmp",
		"icmpv6": map[string]any{"type-name": "echo-request"},
	})
	if strVal(rule.Protocol) != "ipv6-icmp" || strVal(rule.IcmpTypeName) != "echo-request" || rule.IcmpType != nil || rule.IcmpCode != nil {
		t.Fatalf("modern icmpv6 condition not modeled: %+v", rule)
	}
	if len(rule.Unsupported) != 0 {
		t.Fatalf("valid modern IPv6 rule should not be marked with unsupported codes: %v", rule.Unsupported)
	}
	if !rule.ReadOnly || rule.ReadOnlyReason == nil || *rule.ReadOnlyReason != changes.IPv6ReadOnlyReason || rule.Family != changes.FirewallFamilyIPv6 {
		t.Fatalf("modern IPv6 rule must remain strictly read-only: %+v", rule)
	}
	opsAction := changes.NewAction(changes.ActFirewallRuleAdd, changes.FirewallRuleAddPayload{Rule: changes.ActionFirewallRule{Chain: changes.ChainInput, FirewallRule: rule}})
	if _, err := changes.OperationsForAction(opsAction, changes.OperationDialect{}); err == nil {
		t.Fatalf("read-only modern IPv6 rule must never produce write operations")
	}

	numeric := parseFirewallRuleNode(changes.FirewallFamilyIPv6, 3020, map[string]any{
		"action": "drop", "protocol": "ipv6-icmp", "icmpv6": map[string]any{"type": "128", "code": "0"},
		"limit": map[string]any{"rate": "5/minute", "burst": "10"},
	})
	if strVal(numeric.IcmpType) != "128" || strVal(numeric.IcmpCode) != "0" || numeric.IcmpTypeName != nil || strVal(numeric.LimitRate) != "5/minute" || len(numeric.Unsupported) != 0 {
		t.Fatalf("numeric modern icmpv6 conditions mismatch: %+v", numeric)
	}
	if !numeric.ReadOnly || numeric.ReadOnlyReason == nil || *numeric.ReadOnlyReason != changes.IPv6ReadOnlyReason {
		t.Fatalf("numeric IPv6 rule must remain read-only: %+v", numeric)
	}

	// Legacy configured icmp node remains accepted for display compatibility.
	legacy := parseFirewallRuleNode(changes.FirewallFamilyIPv6, 3030, map[string]any{
		"action": "accept", "protocol": "ipv6-icmp", "icmp": map[string]any{"type-name": "echo-request"},
	})
	if strVal(legacy.IcmpTypeName) != "echo-request" || len(legacy.Unsupported) != 0 || !legacy.ReadOnly {
		t.Fatalf("legacy icmp shape mismatch: %+v", legacy)
	}
}

func TestParseICMPv6FamilySeparationAndAmbiguity(t *testing.T) {
	// icmpv6 is not the IPv4 writable ICMP model and must stay visibly locked.
	v4 := parseFirewallRuleNode(changes.FirewallFamilyIPv4, 30, map[string]any{
		"action": "accept", "protocol": "icmpv6", "icmpv6": map[string]any{"type-name": "echo-request"},
	})
	if v4.IcmpTypeName != nil || !v4.ReadOnly || !containsStringList(v4.Unsupported, "leaf:icmpv6") || !containsStringList(v4.Unsupported, "protocol:icmpv6") {
		t.Fatalf("icmpv6 in IPv4 context must be locked and unsupported: %+v", v4)
	}
	both := parseFirewallRuleNode(changes.FirewallFamilyIPv6, 3040, map[string]any{
		"action": "accept", "protocol": "ipv6-icmp",
		"icmp": map[string]any{"type": "128"}, "icmpv6": map[string]any{"type-name": "echo-request"},
	})
	if !containsStringList(both.Unsupported, "icmp:ambiguous") || strVal(both.IcmpType) != "128" || !both.ReadOnly {
		t.Fatalf("ambiguous dual ICMP nodes must be flagged without dropping parsed values: %+v", both)
	}
	bad := parseFirewallRuleNode(changes.FirewallFamilyIPv6, 3050, map[string]any{
		"action": "accept", "protocol": "ipv6-icmp", "icmpv6": map[string]any{"type-name": "INVALID TYPE"},
	})
	if !containsStringList(bad.Unsupported, "icmpv6.type-name:INVALID TYPE") || !bad.ReadOnly {
		t.Fatalf("invalid modern icmpv6 value should be diagnosed with its actual node: %+v", bad)
	}
}

func TestParseFirewallModernICMPv6ThroughFullChain(t *testing.T) {
	config := decodeTestConfig(t, `{"firewall":{"ipv6":{"forward":{"filter":{"default-action":"drop","rule":{"10":{"action":"accept","description":"allow echo","protocol":"ipv6-icmp","icmpv6":{"type-name":"echo-request"}}}}}}}}`)
	chains, notices := parseFirewall(config)
	v6 := chains[changes.ChainForward].IPv6
	if v6 == nil || len(v6.Rules) != 1 || strVal(v6.Rules[0].IcmpTypeName) != "echo-request" || len(v6.Rules[0].Unsupported) != 0 {
		t.Fatalf("modern ICMPv6 chain projection mismatch: %+v", v6)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "IPv6") || !strings.Contains(notices[0], "只读") {
		t.Fatalf("expected only the read-only IPv6 notice, got %v", notices)
	}
	if len(chains[changes.ChainForward].Rules) != 0 {
		t.Fatalf("modern IPv6 rule must not enter IPv4 writable rules")
	}
}
