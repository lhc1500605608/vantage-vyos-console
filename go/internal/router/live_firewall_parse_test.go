package router

import (
	"bytes"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"vantage/internal/changes"
	"vantage/internal/vyos"
)

const prodFirewallFixture = `{
  "firewall": {
    "ipv4": {
      "input": {
        "filter": {
          "default-action": "drop",
          "rule": {
            "1": {"action": "accept", "description": "允许回环", "inbound-interface": {"name": "lo"}},
            "5": {"action": "accept", "description": "允许 eth3 DHCP", "inbound-interface": {"name": "eth3"}, "protocol": "udp", "source": {"port": "67"}, "destination": {"port": "68"}},
            "10": {"action": "accept", "description": "允许 br0 管理", "inbound-interface": {"name": "br0"}},
            "20": {"action": "accept", "description": "办公网访问", "source": {"address": "10.10.10.50", "group": {"network-group": "OFFICE_NETS"}}},
            "30": {"action": "accept", "description": "允许 ICMP 诊断", "protocol": "icmp", "state": {"connection-state": ["established", "related"]}, "limit": {"rate": "10/second", "burst": "20"}},
            "40": {"action": "accept", "description": "pppoe1 Web", "inbound-interface": {"name": "pppoe1"}, "protocol": "tcp", "destination": {"port": ["80", "443"]}},
            "50": {"action": "accept", "description": "带 time 条件", "inbound-interface": {"name": "br0"}, "time": {"weekly": {"monday": {"start": "08:00", "stop": "18:00"}}}},
            "60": {"action": "accept", "description": "legacy state", "inbound-interface": {"name": "eth3"}, "state": {"established": {"enable": {}}, "related": {}}},
            "70": {"action": "accept", "description": "多地址来源", "source": {"address": ["10.0.0.1", "10.0.0.2"]}},
            "80": {"action": "accept", "description": "接口组放行", "inbound-interface": {"group": "LAN"}},
            "90": {"action": "accept", "description": "数值协议", "protocol": "17", "source": {"address": "10.0.0.5"}}
          }
        }
      },
      "forward": {
        "filter": {
          "default-action": "drop",
          "rule": {
            "10": {"action": "accept", "description": "对象引用", "source": {"group": {"network-group": "OFFICE_NETS"}}, "protocol": "tcp_udp", "destination": {"port": "443"}}
          }
        }
      }
    },
    "ipv6": {
      "input": {"filter": {"default-action": "drop", "rule": {
        "1010": {"action": "accept", "description": "v6 loopback", "inbound-interface": {"name": "lo"}},
        "1020": {"action": "drop", "description": "v6 unsupported", "source": {"address": "2001:db8::/32"}, "hop-limit": {"gte": "1"}}
      }}},
      "forward": {"filter": {"default-action": "drop", "rule": {
        "2010": {"action": "accept", "description": "v6 web", "inbound-interface": {"name": "br0"}, "protocol": "tcp", "destination": {"port": "443", "group": {"port-group": "WEB_PORTS"}}, "source": {"group": {"network-group": "OFFICE_NETS"}}, "state": {"connection-state": "established"}, "limit": {"rate": "10/second", "burst": "20"}}
      }}},
      "output": {"filter": {"default-action": "accept", "rule": {
        "3010": {"action": "accept", "description": "v6 icmp", "protocol": "ipv6-icmp", "icmp": {"type-name": "echo-request"}}
      }}}
    },
    "group": {
      "network-group": {"OFFICE_NETS": {"description": "办公网", "network": ["10.10.10.0/24"]}},
      "port-group": {"WEB_PORTS": {"description": "Web", "port": ["80", "443"]}}
    }
  }
}`

func decodeProdFirewallConfig(t *testing.T) configMap {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader([]byte(prodFirewallFixture)))
	dec.UseNumber()
	var config configMap
	if err := dec.Decode(&config); err != nil {
		t.Fatalf("decode production firewall fixture: %v", err)
	}
	return config
}

func containsStringList(list []string, needle string) bool {
	for _, item := range list {
		if item == needle {
			return true
		}
	}
	return false
}

func ruleByID(t *testing.T, rules []changes.FirewallRule, id int) changes.FirewallRule {
	t.Helper()
	for _, rule := range rules {
		if rule.ID == id {
			return rule
		}
	}
	t.Fatalf("rule #%d not found in %d rules", id, len(rules))
	return changes.FirewallRule{}
}

func TestParseProductionIPv4AndIPv6Firewall(t *testing.T) {
	config := decodeProdFirewallConfig(t)
	chains, notices := parseFirewall(config)

	input := chains[changes.ChainInput]
	if input.DefaultAction != "drop" {
		t.Fatalf("input default-action = %q, want drop", input.DefaultAction)
	}
	if len(input.Rules) != 11 {
		t.Fatalf("input rules = %d, want 11 (no rule may be silently skipped): %+v", len(input.Rules), input.Rules)
	}
	for i, want := range []int{1, 5, 10, 20, 30, 40, 50, 60, 70, 80, 90} {
		if input.Rules[i].ID != want {
			t.Fatalf("input rule[%d] id = %d, want %d", i, input.Rules[i].ID, want)
		}
	}

	// rule1 loopback accept
	r1 := ruleByID(t, input.Rules, 1)
	if r1.Action != "accept" || r1.Description != "允许回环" || strVal(r1.InboundInterface) != "lo" || r1.InboundInterfaceGroup != nil ||
		r1.ReadOnly || r1.ReadOnlyReason != nil || r1.Family != changes.FirewallFamilyIPv4 || len(r1.Unsupported) != 0 {
		t.Errorf("rule1 mismatch: %+v", r1)
	}
	// rule5 eth3 DHCP udp68
	r5 := ruleByID(t, input.Rules, 5)
	if strVal(r5.Protocol) != "udp" || strVal(r5.InboundInterface) != "eth3" || strVal(r5.SourcePort) != "67" || strVal(r5.DestinationPort) != "68" || r5.ReadOnly {
		t.Errorf("rule5 mismatch: %+v", r5)
	}
	// rule10 br0 accept
	r10 := ruleByID(t, input.Rules, 10)
	if r10.Action != "accept" || strVal(r10.InboundInterface) != "br0" || r10.ReadOnly {
		t.Errorf("rule10 mismatch: %+v", r10)
	}
	// rule20 source group/address
	r20 := ruleByID(t, input.Rules, 20)
	if strVal(r20.Source) != "10.10.10.50" || r20.SourceGroup == nil || r20.SourceGroup.Type != changes.AliasTypeNetwork || r20.SourceGroup.Name != "OFFICE_NETS" || r20.ReadOnly {
		t.Errorf("rule20 mismatch: %+v sourceGroup=%+v", r20, r20.SourceGroup)
	}
	// rule30 icmp limit burst20 rate10/s with connection-state
	r30 := ruleByID(t, input.Rules, 30)
	if strVal(r30.Protocol) != "icmp" || strVal(r30.LimitRate) != "10/second" || r30.LimitBurst == nil || *r30.LimitBurst != 20 ||
		strings.Join(r30.ConnectionState, ",") != "established,related" || r30.ReadOnly {
		t.Errorf("rule30 mismatch: %+v", r30)
	}
	// rule40 pppoe1 tcp80,443
	r40 := ruleByID(t, input.Rules, 40)
	if strVal(r40.Protocol) != "tcp" || strVal(r40.InboundInterface) != "pppoe1" || strVal(r40.DestinationPort) != "80,443" || r40.ReadOnly {
		t.Errorf("rule40 mismatch: %+v", r40)
	}
	if r40.ConnectionState == nil || r40.Unsupported == nil {
		t.Errorf("new slices must be [] not nil: %+v", r40)
	}

	// Unsupported rules stay visible, locked, with readable reasons.
	r50 := ruleByID(t, input.Rules, 50)
	if !r50.ReadOnly || r50.ReadOnlyReason == nil || !strings.Contains(*r50.ReadOnlyReason, "leaf:time") || !containsStringList(r50.Unsupported, "leaf:time") || strVal(r50.InboundInterface) != "br0" {
		t.Errorf("rule50 must be read-only with time reason: %+v", r50)
	}
	r60 := ruleByID(t, input.Rules, 60)
	if r60.ReadOnly || strings.Join(r60.ConnectionState, ",") != "established,related" || strVal(r60.InboundInterface) != "eth3" {
		t.Errorf("legacy state rule60 must be writable with states preserved: %+v", r60)
	}
	r70 := ruleByID(t, input.Rules, 70)
	if !r70.ReadOnly || !containsStringList(r70.Unsupported, "source.address:multiple") || strVal(r70.Source) != "10.0.0.1, 10.0.0.2" {
		t.Errorf("multi-address rule70 must be read-only and kept for display: %+v", r70)
	}
	r80 := ruleByID(t, input.Rules, 80)
	if r80.ReadOnly || strVal(r80.InboundInterfaceGroup) != "LAN" || r80.InboundInterface != nil {
		t.Errorf("interface-group rule80 mismatch: %+v", r80)
	}
	r90 := ruleByID(t, input.Rules, 90)
	if !r90.ReadOnly || strVal(r90.Protocol) != "17" || !containsStringList(r90.Unsupported, "protocol:17") {
		t.Errorf("numeric-protocol rule90 must be read-only: %+v", r90)
	}

	// Notices: one per unsupported rule in either family; lossless IPv6 rules are writable.
	if len(notices) != 5 {
		t.Fatalf("notices = %d, want 5: %v", len(notices), notices)
	}
	joinedNotices := strings.Join(notices, "\n")
	for _, want := range []string{"规则 input #50", "leaf:time", "规则 input #70", "source.address:multiple", "规则 input #90", "protocol:17", "规则 forward #2010", "source.group", "destination.port-group", "规则 input #1020", "leaf:hop-limit"} {
		if !strings.Contains(joinedNotices, want) {
			t.Errorf("notices missing %q:\n%s", want, joinedNotices)
		}
	}

	// IPv4 forward chain still parses.
	forward := chains[changes.ChainForward]
	if forward.DefaultAction != "drop" || len(forward.Rules) != 1 || forward.Rules[0].ID != 10 || forward.Rules[0].ReadOnly {
		t.Fatalf("forward chain mismatch: %+v", forward)
	}

	// IPv6 filters use the same lossless model; only unsupported rules are locked.
	v6input := input.IPv6
	if v6input == nil || !v6input.Configured || v6input.ReadOnly || v6input.DefaultAction != "drop" || len(v6input.Rules) != 2 {
		t.Fatalf("ipv6 input mismatch: %+v", v6input)
	}
	v6r1010 := ruleByID(t, v6input.Rules, 1010)
	if v6r1010.ReadOnly || v6r1010.ReadOnlyReason != nil || len(v6r1010.Unsupported) != 0 || v6r1010.Family != changes.FirewallFamilyIPv6 || strVal(v6r1010.InboundInterface) != "lo" || v6r1010.Action != "accept" {
		t.Errorf("lossless IPv6 rule 1010 mismatch: %+v", v6r1010)
	}
	v6r1020 := ruleByID(t, v6input.Rules, 1020)
	if !v6r1020.ReadOnly || strVal(v6r1020.Source) != "2001:db8::/32" || !containsStringList(v6r1020.Unsupported, "leaf:hop-limit") {
		t.Errorf("ipv6 rule 1020 mismatch: %+v", v6r1020)
	}

	v6forward := forward.IPv6
	if v6forward == nil || !v6forward.Configured || v6forward.DefaultAction != "drop" || len(v6forward.Rules) != 1 {
		t.Fatalf("ipv6 forward mismatch: %+v", v6forward)
	}
	v6r2010 := v6forward.Rules[0]
	if !v6r2010.ReadOnly || v6r2010.ReadOnlyReason == nil || !containsStringList(v6r2010.Unsupported, "source.group") || !containsStringList(v6r2010.Unsupported, "destination.port-group") || v6r2010.Family != changes.FirewallFamilyIPv6 || strVal(v6r2010.InboundInterface) != "br0" || strVal(v6r2010.Protocol) != "tcp" ||
		strVal(v6r2010.DestinationPort) != "443" || v6r2010.DestinationPortGroup == nil || v6r2010.DestinationPortGroup.Name != "WEB_PORTS" ||
		v6r2010.SourceGroup == nil || v6r2010.SourceGroup.Name != "OFFICE_NETS" ||
		strings.Join(v6r2010.ConnectionState, ",") != "established" || strVal(v6r2010.LimitRate) != "10/second" || v6r2010.LimitBurst == nil || *v6r2010.LimitBurst != 20 {
		t.Errorf("ipv6 forward rule 2010 mismatch: %+v", v6r2010)
	}

	v6output := chains[changes.ChainOutput].IPv6
	if v6output == nil || !v6output.Configured || v6output.ReadOnly || v6output.DefaultAction != "accept" || len(v6output.Rules) != 1 {
		t.Fatalf("ipv6 output mismatch: %+v", v6output)
	}
	v6r3010 := v6output.Rules[0]
	if v6r3010.ReadOnly || v6r3010.ReadOnlyReason != nil || strVal(v6r3010.Protocol) != "ipv6-icmp" || strVal(v6r3010.IcmpTypeName) != "echo-request" || len(v6r3010.Unsupported) != 0 {
		t.Errorf("ipv6 output rule 3010 mismatch: %+v", v6r3010)
	}

	// Alias usage counts IPv6 references too (delete protection relies on it).
	// OFFICE_NETS: IPv4 input rule20 + IPv4 forward rule10 + IPv6 forward rule2010.
	if got := liveAliasUsageCount(chains, "OFFICE_NETS"); got != 3 {
		t.Errorf("OFFICE_NETS usedBy = %d, want 3 (two IPv4 + one IPv6 rule)", got)
	}
	if got := liveAliasUsageCount(chains, "WEB_PORTS"); got != 1 {
		t.Errorf("WEB_PORTS usedBy = %d, want 1 (IPv6 rule only)", got)
	}
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func mustCompact(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func vyosWhitelistCheck(t *testing.T, ops []changes.VyosOp) {
	t.Helper()
	out := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		out = append(out, change)
	}
	if err := vyos.ValidateChanges(out); err != nil {
		t.Fatalf("operations rejected by guard allowlist: %v\n%+v", err, ops)
	}
}

// TestLiveProductionFirewallPrepare exercises the full live path: parsed
// production config -> PrepareChange. Writable rules can be edited losslessly;
// unsupported/IPv6 rules cannot be mutated even when the UI is bypassed.
func TestLiveProductionFirewallPrepare(t *testing.T) {
	config := decodeProdFirewallConfig(t)
	chains, _ := parseFirewall(config)
	aliases := parseFirewallAliases(config)
	ctx := changes.PrepareContext{
		Mode:            changes.ModeLive,
		Interfaces:      []changes.InterfaceInfo{{Name: "lo", Type: "loopback", AdminUp: true}, {Name: "eth3", Type: "ethernet", AdminUp: true}, {Name: "br0", Type: "bridge", AdminUp: true}, {Name: "pppoe1", Type: "pppoe", AdminUp: true}},
		Firewall:        chains,
		FirewallAliases: aliases,
		Reserved:        reservedIDsFromConfig(config),
	}
	prepare := func(t *testing.T, typ string, payload map[string]any) (*changes.PreparedChange, error) {
		t.Helper()
		raw := mustCompact(t, map[string]any{"type": typ, "payload": payload})
		return changes.PrepareChange(ctx, []byte(raw), 2000)
	}

	// rule40 edit keeps pppoe1 + multi-port 80,443 and passes the allowlist.
	edit40, err := prepare(t, changes.ActFirewallRuleEdit, map[string]any{
		"id": 40, "chain": "input", "description": "pppoe1 Web", "action": "accept", "protocol": "tcp",
		"inboundInterface": "pppoe1", "destinationPort": "80,443", "log": false,
	})
	if err != nil {
		t.Fatalf("edit rule40 failed: %v", err)
	}
	wantOps := map[string]string{
		"firewall ipv4 input filter rule 40 inbound-interface name": "pppoe1",
		"firewall ipv4 input filter rule 40 protocol":               "tcp",
		"firewall ipv4 input filter rule 40 destination port":       "80,443",
	}
	gotOps := map[string]string{}
	for _, op := range edit40.Operations {
		if op.Value != nil {
			gotOps[strings.Join(op.Path, " ")] = *op.Value
		}
	}
	for path, value := range wantOps {
		if gotOps[path] != value {
			t.Errorf("edit40 missing op %q = %q; got %q\n%+v", path, value, gotOps[path], edit40.Operations)
		}
	}
	if !strings.Contains(edit40.Diff, "~ set firewall ipv4 input filter rule 40 inbound-interface name 'pppoe1'") ||
		!strings.Contains(edit40.Diff, "~ set firewall ipv4 input filter rule 40 destination port '80,443'") {
		t.Errorf("edit40 diff missing preserved conditions:\n%s", edit40.Diff)
	}
	if edit40.Operations[0].Op != "delete" || strings.Join(edit40.Operations[0].Path, " ") != "firewall ipv4 input filter rule 40" {
		t.Errorf("edit40 must replace rule atomically: %+v", edit40.Operations[0])
	}
	vyosWhitelistCheck(t, edit40.Operations)
	for _, op := range edit40.Operations {
		if len(op.Path) >= 2 && op.Path[1] == "ipv6" {
			t.Errorf("unexpected ipv6 write op: %+v", op)
		}
	}

	// rule30 edit keeps state + limit rate/burst.
	edit30, err := prepare(t, changes.ActFirewallRuleEdit, map[string]any{
		"id": 30, "chain": "input", "description": "允许 ICMP 诊断", "action": "accept", "protocol": "icmp",
		"connectionState": []string{"established", "related"}, "limitRate": "10/second", "limitBurst": 20, "log": false,
	})
	if err != nil {
		t.Fatalf("edit rule30 failed: %v", err)
	}
	got30 := map[string][]string{}
	for _, op := range edit30.Operations {
		if op.Value != nil {
			key := strings.Join(op.Path, " ")
			got30[key] = append(got30[key], *op.Value)
		}
	}
	if strings.Join(got30["firewall ipv4 input filter rule 30 state connection-state"], ",") != "established,related" {
		t.Errorf("edit30 state ops mismatch: %v", got30)
	}
	if strings.Join(got30["firewall ipv4 input filter rule 30 limit rate"], ",") != "10/second" || strings.Join(got30["firewall ipv4 input filter rule 30 limit burst"], ",") != "20" {
		t.Errorf("edit30 limit ops mismatch: %v", got30)
	}
	vyosWhitelistCheck(t, edit30.Operations)

	// rule60 legacy state rule is writable and round-trips as connection-state.
	edit60, err := prepare(t, changes.ActFirewallRuleEdit, map[string]any{
		"id": 60, "chain": "input", "description": "legacy state", "action": "accept", "protocol": "any",
		"inboundInterface": "eth3", "connectionState": []string{"established", "related"}, "log": false,
	})
	if err != nil {
		t.Fatalf("edit rule60 failed: %v", err)
	}
	if !strings.Contains(edit60.Diff, "~ set firewall ipv4 input filter rule 60 state connection-state 'established'") ||
		!strings.Contains(edit60.Diff, "~ set firewall ipv4 input filter rule 60 inbound-interface name 'eth3'") {
		t.Errorf("edit60 lost legacy state/interface:\n%s", edit60.Diff)
	}
	vyosWhitelistCheck(t, edit60.Operations)

	// Read-only IPv4 rules: edit/toggle/delete are refused with READ_ONLY_RULE.
	for _, id := range []int{50, 70, 90} {
		t.Run("locked#"+strconv.Itoa(id), func(t *testing.T) {
			_, err := prepare(t, changes.ActFirewallRuleEdit, map[string]any{
				"id": id, "chain": "input", "description": "绕过界面篡改", "action": "accept", "protocol": "any", "inboundInterface": "br0", "log": false,
			})
			wantReadOnlyError(t, err)
			_, err = prepare(t, changes.ActFirewallRuleToggle, map[string]any{"chain": "input", "id": id, "enabled": false})
			wantReadOnlyError(t, err)
			_, err = prepare(t, changes.ActFirewallRuleDelete, map[string]any{"chain": "input", "id": id})
			wantReadOnlyError(t, err)
		})
	}

	// Omitting family keeps the legacy IPv4 namespace, so IDs that exist only in
	// the IPv6 chain are not found instead of being silently mutated in IPv4.
	for _, id := range []int{1010, 1020} {
		_, err := prepare(t, changes.ActFirewallRuleEdit, map[string]any{
			"id": id, "chain": "input", "description": "篡改 IPv6", "action": "accept", "protocol": "any", "inboundInterface": "br0", "log": false,
		})
		wantAppErrorCode(t, err, 404, "NOT_FOUND")
		_, err = prepare(t, changes.ActFirewallRuleToggle, map[string]any{"chain": "input", "id": id, "enabled": false})
		wantAppErrorCode(t, err, 404, "NOT_FOUND")
		_, err = prepare(t, changes.ActFirewallRuleDelete, map[string]any{"chain": "input", "id": id})
		wantAppErrorCode(t, err, 404, "NOT_FOUND")
	}
	// IPv6 rules remain intact after all rejected attempts.
	after, _ := parseFirewall(config)
	if got := len(after[changes.ChainInput].IPv6.Rules); got != 2 {
		t.Fatalf("ipv6 input rules changed: %d", got)
	}

	// Alias deletion is blocked when only an IPv6 rule references the group.
	_, err = prepare(t, changes.ActFirewallAliasDelete, map[string]any{"name": "WEB_PORTS"})
	wantAppErrorCode(t, err, 409, "ALIAS_IN_USE")
	_, err = prepare(t, changes.ActFirewallAliasDelete, map[string]any{"name": "OFFICE_NETS"})
	wantAppErrorCode(t, err, 409, "ALIAS_IN_USE")

	// A fresh rule with no id reservation collision (IPv6 ids are separate)
	// is allocated after the highest IPv4 id, never overwriting a read-only rule.
	add, err := prepare(t, changes.ActFirewallRuleAdd, map[string]any{
		"chain": "input", "description": "新增回环规则", "action": "accept", "protocol": "any", "inboundInterface": "lo", "log": false,
	})
	if err != nil {
		t.Fatalf("add failed: %v", err)
	}
	if add.Title != "新增防火墙规则 #100" {
		t.Errorf("new rule title = %q, want 新增防火墙规则 #100", add.Title)
	}
	vyosWhitelistCheck(t, add.Operations)
}

func wantReadOnlyError(t *testing.T, err error) {
	t.Helper()
	wantAppErrorCode(t, err, 409, changes.ErrorReadOnlyRule)
}

func wantAppErrorCode(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d/%s, got nil", status, code)
	}
	appErr, ok := err.(*changes.AppError)
	if !ok {
		t.Fatalf("expected *changes.AppError, got %T: %v", err, err)
	}
	if appErr.Status != status || appErr.Code != code {
		t.Fatalf("expected %d/%s, got %d/%s (%s)", status, code, appErr.Status, appErr.Code, appErr.Message)
	}
}
