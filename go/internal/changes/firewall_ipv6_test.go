package changes

import (
	"encoding/json"
	"strings"
	"testing"

	"vantage/internal/vyos"
)

func ipv6Rule(fields FirewallRule) FirewallRule {
	r := ruleWith(fields)
	r.Family = FirewallFamilyIPv6
	if r.ConnectionState == nil {
		r.ConnectionState = []string{}
	}
	if r.Unsupported == nil {
		r.Unsupported = []string{}
	}
	return r
}

func ipv6FirewallContext(t *testing.T) *PrepareContext {
	t.Helper()
	ctx := baseContext()
	ctx.Mode = ModeLive
	ctx.Firewall[ChainInput] = &FirewallChainState{
		Name: ChainInput, DefaultAction: "drop",
		Rules: []FirewallRule{prodRule(FirewallRule{ID: 10, Description: "IPv4 输入", Action: "accept"})},
		IPv6: &FirewallIPv6Chain{Configured: true, DefaultAction: "drop", Rules: []FirewallRule{
			ipv6Rule(FirewallRule{ID: 10, Description: "IPv6 已存在", Action: "accept"}),
			ipv6Rule(FirewallRule{ID: 20, Description: "IPv6 TCP", Action: "accept", Protocol: Ptr("tcp"), InboundInterface: Ptr("lo")}),
		}},
	}
	ctx.Firewall[ChainForward] = &FirewallChainState{Name: ChainForward, DefaultAction: "drop", Rules: []FirewallRule{}, IPv6: &FirewallIPv6Chain{Configured: false, DefaultAction: "accept", Rules: []FirewallRule{}}}
	ctx.Firewall[ChainOutput] = &FirewallChainState{Name: ChainOutput, DefaultAction: "accept", Rules: []FirewallRule{}, IPv6: &FirewallIPv6Chain{Configured: true, DefaultAction: "accept", Rules: []FirewallRule{}}}
	return ctx
}

func vyosWhitelistCheck(t *testing.T, ops []VyosOp) {
	t.Helper()
	converted := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		converted = append(converted, change)
	}
	if err := vyos.ValidateChanges(converted); err != nil {
		t.Fatalf("operations rejected by guard allowlist: %v\n%+v", err, ops)
	}
}

func prepareFirewallJSON(t *testing.T, ctx *PrepareContext, typ string, payload map[string]any) (*PreparedChange, error) {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": typ, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	return PrepareChange(*ctx, raw, 1000)
}

func TestIPv6FirewallAddTCPICMPAndValidation(t *testing.T) {
	ctx := ipv6FirewallContext(t)
	prepared, err := prepareFirewallJSON(t, ctx, ActFirewallRuleAdd, map[string]any{
		"chain": "forward", "family": "ipv6", "description": "LAN Web", "action": "accept", "protocol": "tcp",
		"source": "FD2D:B:25B1:0:0:0:0:0/64", "destination": "fd2d:b:25b1::190", "destinationPort": "8080", "log": false,
	})
	if err != nil {
		t.Fatalf("prepare IPv6 TCP add: %v", err)
	}
	var add FirewallRuleAddPayload
	if err := prepared.Action.Decode(&add); err != nil {
		t.Fatal(err)
	}
	if add.Rule.ID != 10 || add.Rule.Family != FirewallFamilyIPv6 || add.Rule.ReadOnly || strDeref(add.Rule.Source) != "fd2d:b:25b1::/64" {
		t.Fatalf("unexpected IPv6 rule: %+v", add.Rule)
	}
	if !strings.Contains(prepared.Title, "IPv6") {
		t.Fatalf("IPv6 add title missing family: %q", prepared.Title)
	}
	joined := strings.Join(opsText(prepared.Operations), "\n")
	for _, want := range []string{
		"set firewall ipv6 forward filter rule 10 action = accept",
		"set firewall ipv6 forward filter rule 10 protocol = tcp",
		"set firewall ipv6 forward filter rule 10 source address = fd2d:b:25b1::/64",
		"set firewall ipv6 forward filter rule 10 destination address = fd2d:b:25b1::190",
		"set firewall ipv6 forward filter rule 10 destination port = 8080",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("IPv6 ops missing %q:\n%s", want, joined)
		}
	}
	if !strings.Contains(prepared.Diff, "+ set firewall ipv6 forward filter rule 10") {
		t.Errorf("IPv6 diff missing:\n%s", prepared.Diff)
	}
	vyosWhitelistCheck(t, prepared.Operations)

	icmp, err := prepareFirewallJSON(t, ctx, ActFirewallRuleAdd, map[string]any{
		"chain": "input", "family": "ipv6", "description": "Echo", "action": "accept", "protocol": "ipv6-icmp",
		"icmpTypeName": "echo-request", "inboundInterface": "lo", "log": false,
	})
	if err != nil {
		t.Fatalf("prepare IPv6 ICMPv6 add: %v", err)
	}
	joined = strings.Join(opsText(icmp.Operations), "\n")
	if !strings.Contains(joined, "set firewall ipv6 input filter rule 30 protocol = ipv6-icmp") || !strings.Contains(joined, "set firewall ipv6 input filter rule 30 icmpv6 type-name = echo-request") || strings.Contains(joined, " icmp type") {
		t.Fatalf("IPv6 ICMPv6 node mismatch:\n%s", joined)
	}
	vyosWhitelistCheck(t, icmp.Operations)

	invalid := []map[string]any{
		{"chain": "input", "family": "ipv6", "description": "bad v4", "action": "drop", "protocol": "any", "source": "10.0.0.1", "log": false},
		{"chain": "input", "family": "ipv6", "description": "bad cidr", "action": "drop", "protocol": "any", "destination": "fd00::1/129", "log": false},
		{"chain": "input", "family": "ipv6", "description": "bad icmp", "action": "drop", "protocol": "icmp", "log": false},
		{"chain": "input", "family": "ipv6", "description": "bad icmp", "action": "drop", "protocol": "ipv6-icmp", "icmpType": "999", "log": false},
		{"chain": "input", "family": "ipv4", "description": "bad v6 proto", "action": "drop", "protocol": "ipv6-icmp", "log": false},
		{"chain": "input", "family": "ipv6", "description": "bad group", "action": "drop", "protocol": "tcp", "sourceGroup": map[string]any{"type": "network-group", "name": "OFFICE"}, "log": false},
		{"chain": "input", "family": "ipv6", "description": "bad port group", "action": "drop", "protocol": "tcp", "destinationPortGroup": map[string]any{"type": "port-group", "name": "WEB"}, "log": false},
		{"chain": "input", "family": "ipv6", "description": "bad zone", "action": "drop", "protocol": "any", "source": "fe80::1%eth0", "log": false},
		{"chain": "input", "family": "ipv7", "description": "bad family", "action": "drop", "protocol": "any", "log": false},
	}
	for _, payload := range invalid {
		if _, err := prepareFirewallJSON(t, ctx, ActFirewallRuleAdd, payload); err == nil {
			t.Errorf("invalid IPv6 draft accepted: %+v", payload)
		}
	}
}

func TestIPv6FirewallEditToggleDeleteDefaultAndIsolation(t *testing.T) {
	ctx := ipv6FirewallContext(t)
	edit, err := prepareFirewallJSON(t, ctx, ActFirewallRuleEdit, map[string]any{
		"chain": "input", "family": "ipv6", "id": 10, "description": "IPv6 修改", "action": "drop", "protocol": "tcp_udp", "source": "fd2d:b:25b1::190/64", "destination": "fd2d:b:25b1::/64", "destinationPort": "8443", "inboundInterface": "eth0", "connectionState": []string{"new", "established"}, "limitRate": "10/second", "limitBurst": 20, "log": true,
	})
	if err != nil {
		t.Fatalf("prepare IPv6 edit: %v", err)
	}
	var editPayload FirewallRuleEditPayload
	if err := edit.Action.Decode(&editPayload); err != nil {
		t.Fatal(err)
	}
	if editPayload.Rule.Family != FirewallFamilyIPv6 || editPayload.Rule.ID != 10 || editPayload.Previous.Family != FirewallFamilyIPv6 || editPayload.Rule.Source == nil || *editPayload.Rule.Source != "fd2d:b:25b1::/64" {
		t.Fatalf("unexpected IPv6 edit payload: %+v", editPayload)
	}
	rows := opsText(edit.Operations)
	if len(rows) == 0 || rows[0] != "delete firewall ipv6 input filter rule 10" {
		t.Fatalf("IPv6 edit must replace only its own family rule: %v", rows)
	}
	joined := strings.Join(rows, "\n")
	if !strings.Contains(joined, "set firewall ipv6 input filter rule 10 action = drop") || !strings.Contains(joined, "set firewall ipv6 input filter rule 10 log") || strings.Contains(joined, "firewall ipv4") {
		t.Fatalf("IPv6 edit ops mismatch:\n%s", joined)
	}
	vyosWhitelistCheck(t, edit.Operations)

	toggle, err := prepareFirewallJSON(t, ctx, ActFirewallRuleToggle, map[string]any{"chain": "input", "family": "ipv6", "id": 20, "enabled": false})
	if err != nil {
		t.Fatalf("prepare IPv6 toggle: %v", err)
	}
	if rows := opsText(toggle.Operations); len(rows) != 1 || rows[0] != "set firewall ipv6 input filter rule 20 disable" {
		t.Fatalf("unexpected IPv6 toggle ops: %v", rows)
	}
	vyosWhitelistCheck(t, toggle.Operations)

	deleteIt, err := prepareFirewallJSON(t, ctx, ActFirewallRuleDelete, map[string]any{"chain": "input", "family": "ipv6", "id": 20})
	if err != nil {
		t.Fatalf("prepare IPv6 delete: %v", err)
	}
	if rows := opsText(deleteIt.Operations); len(rows) != 1 || rows[0] != "delete firewall ipv6 input filter rule 20" {
		t.Fatalf("unexpected IPv6 delete ops: %v", rows)
	}
	vyosWhitelistCheck(t, deleteIt.Operations)

	defaultAction, err := prepareFirewallJSON(t, ctx, ActFirewallDefaultSet, map[string]any{"chain": "output", "family": "ipv6", "defaultAction": "drop"})
	if err != nil {
		t.Fatalf("prepare IPv6 default action: %v", err)
	}
	if rows := opsText(defaultAction.Operations); len(rows) != 1 || rows[0] != "set firewall ipv6 output filter default-action = drop" {
		t.Fatalf("unexpected IPv6 default ops: %v", rows)
	}
	if defaultAction.Risk != "high" || !strings.Contains(defaultAction.Title, "IPv6") {
		t.Fatalf("IPv6 default drop risk/title mismatch: %+v", defaultAction)
	}
	vyosWhitelistCheck(t, defaultAction.Operations)

	// Legacy payloads without family only reach IPv4 rules, even with a shared ID.
	legacy, err := prepareFirewallJSON(t, ctx, ActFirewallRuleToggle, map[string]any{"chain": "input", "id": 10, "enabled": false})
	if err != nil {
		t.Fatalf("legacy IPv4 toggle should still work: %v", err)
	}
	if rows := opsText(legacy.Operations); len(rows) != 1 || rows[0] != "set firewall ipv4 input filter rule 10 disable" {
		t.Fatalf("legacy toggle must stay in IPv4 family: %v", rows)
	}
	if _, err := prepareFirewallJSON(t, ctx, ActFirewallRuleEdit, map[string]any{"chain": "input", "id": 10, "description": "legacy", "action": "accept", "protocol": "any", "log": false}); err != nil {
		t.Fatalf("legacy IPv4 edit should still work: %v", err)
	}
	if _, err := prepareFirewallJSON(t, ctx, ActFirewallRuleDelete, map[string]any{"chain": "input", "family": "ipv4", "id": 20}); err == nil {
		t.Fatalf("IPv6 id20 must not resolve in IPv4 namespace")
	}
}

func TestIPv6FirewallUnsupportedRulesStayLocked(t *testing.T) {
	ctx := ipv6FirewallContext(t)
	ctx.Firewall[ChainForward].IPv6.Rules = []FirewallRule{
		{ID: 30, Family: FirewallFamilyIPv6, Description: "带对象组的 IPv6", Action: "accept", Enabled: true, Protocol: Ptr("tcp"), SourceGroup: &FirewallAliasRef{Type: AliasTypeNetwork, Name: "OFFICE"}, Unsupported: []string{"source.group"}, ConnectionState: []string{}},
		{ID: 40, Family: FirewallFamilyIPv6, Description: "未知条件", Action: "continue", Enabled: true, Protocol: Ptr("ipv6-icmp"), IcmpTypeName: Ptr("echo-request"), Unsupported: []string{"action:continue"}, ReadOnly: true, ConnectionState: []string{}},
	}
	for _, id := range []int{30, 40} {
		_, err := prepareFirewallJSON(t, ctx, ActFirewallRuleEdit, map[string]any{"chain": "forward", "family": "ipv6", "id": id, "description": "篡改", "action": "accept", "protocol": "tcp", "log": false})
		wantAppError(t, err, 409, ErrorReadOnlyRule)
		_, err = prepareFirewallJSON(t, ctx, ActFirewallRuleToggle, map[string]any{"chain": "forward", "family": "ipv6", "id": id, "enabled": false})
		wantAppError(t, err, 409, ErrorReadOnlyRule)
		_, err = prepareFirewallJSON(t, ctx, ActFirewallRuleDelete, map[string]any{"chain": "forward", "family": "ipv6", "id": id})
		wantAppError(t, err, 409, ErrorReadOnlyRule)
	}
	// Direct operation generation also refuses unsupported IPv6 rules.
	rule := ctx.Firewall[ChainForward].IPv6.Rules[0]
	action := NewAction(ActFirewallRuleAdd, FirewallRuleAddPayload{Rule: ActionFirewallRule{Chain: ChainForward, FirewallRule: rule}})
	if _, err := OperationsForAction(action, OperationDialect{}); err == nil {
		t.Fatalf("unsupported IPv6 group rule must not generate operations")
	}
	if _, err := DiffForAction(action, OperationDialect{}); err == nil {
		t.Fatalf("unsupported IPv6 group rule must not generate diff")
	}
	// Demo/legacy payloads without an IPv6 model cannot opt into IPv6 writes.
	ctx.Firewall[ChainForward].IPv6 = nil
	_, err := prepareFirewallJSON(t, ctx, ActFirewallRuleAdd, map[string]any{"chain": "forward", "family": "ipv6", "description": "无模型", "action": "accept", "protocol": "any", "log": false})
	wantAppError(t, err, 409, "IPV6_UNSUPPORTED")
}

func TestVyOSAllowlistIPv6FirewallNarrowPaths(t *testing.T) {
	allowed := [][]string{
		{"firewall", "ipv6", "input", "filter", "rule", "10", "action"},
		{"firewall", "ipv6", "forward", "filter", "default-action"},
		{"firewall", "ipv6", "output", "filter", "rule", "20", "icmpv6", "type-name"},
	}
	for _, path := range allowed {
		if err := vyos.ValidateChanges([]vyos.Change{{Action: "set", Path: path, Value: "accept"}}); err != nil {
			t.Errorf("IPv6 path rejected %v: %v", path, err)
		}
	}
	rejected := [][]string{
		{"firewall", "ipv6", "input", "filter"},
		{"firewall", "ipv6", "invalid", "filter", "rule", "10", "action"},
		{"firewall", "inet6", "input", "filter", "rule", "10", "action"},
		{"firewall", "ipv6", "group", "network-group", "X"},
		{"firewall", "ipv6", "input", "filter", "rule", "0", "action"},
	}
	for _, path := range rejected {
		if err := vyos.ValidateChanges([]vyos.Change{{Action: "set", Path: path, Value: "accept"}}); err == nil {
			t.Errorf("non-whitelisted IPv6 path accepted: %v", path)
		}
	}
}
