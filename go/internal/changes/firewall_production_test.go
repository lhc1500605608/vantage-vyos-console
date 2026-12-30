package changes

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"vantage/internal/vyos"
)

// prodRule fills the zero-value protection metadata for a writable production
// rule the way live_parse does.
func prodRule(fields FirewallRule) FirewallRule {
	r := ruleWith(fields)
	r.Family = FirewallFamilyIPv4
	if r.ConnectionState == nil {
		r.ConnectionState = []string{}
	}
	if r.Unsupported == nil {
		r.Unsupported = []string{}
	}
	return r
}

// productionContext models the production input chain shapes this wave protects:
// input default drop, rule1 loopback accept, rule5 eth3 DHCP udp68,
// rule10 br0 accept, rule20 source group/address, rule30 icmp limit burst20
// rate10/s, rule40 pppoe1 tcp80,443.
func productionContext() *PrepareContext {
	ctx := baseContext()
	ctx.Firewall[ChainInput] = &FirewallChainState{Name: ChainInput, DefaultAction: "drop", Rules: []FirewallRule{
		prodRule(FirewallRule{ID: 1, Description: "允许回环", Action: "accept", InboundInterface: Ptr("lo")}),
		prodRule(FirewallRule{ID: 5, Description: "允许 eth3 DHCP", Action: "accept", Protocol: Ptr("udp"), InboundInterface: Ptr("eth3"), SourcePort: Ptr("67"), DestinationPort: Ptr("68")}),
		prodRule(FirewallRule{ID: 10, Description: "允许 br0 管理", Action: "accept", InboundInterface: Ptr("br0")}),
		prodRule(FirewallRule{ID: 20, Description: "办公网访问", Action: "accept", Source: Ptr("10.10.10.50"), SourceGroup: &FirewallAliasRef{Type: AliasTypeNetwork, Name: "OFFICE_NETS"}}),
		prodRule(FirewallRule{ID: 30, Description: "允许 ICMP 诊断", Action: "accept", Protocol: Ptr("icmp"), ConnectionState: []string{"established", "related"}, LimitRate: Ptr("10/second"), LimitBurst: Ptr(20)}),
		prodRule(FirewallRule{ID: 40, Description: "pppoe1 Web", Action: "accept", Protocol: Ptr("tcp"), InboundInterface: Ptr("pppoe1"), DestinationPort: Ptr("80,443")}),
	}}
	return ctx
}

func firewallEditInput(t *testing.T, chain string, id int, draft map[string]any) string {
	t.Helper()
	payload := map[string]any{"id": id, "chain": chain, "log": false}
	for k, v := range draft {
		payload[k] = v
	}
	raw, err := json.Marshal(map[string]any{"type": ActFirewallRuleEdit, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func firewallAddInput(t *testing.T, draft map[string]any) string {
	t.Helper()
	payload := map[string]any{"chain": ChainInput, "description": "新生产规则", "action": "accept", "protocol": "any", "log": false}
	for k, v := range draft {
		payload[k] = v
	}
	raw, err := json.Marshal(map[string]any{"type": ActFirewallRuleAdd, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func opsText(ops []VyosOp) []string {
	out := make([]string, 0, len(ops))
	for _, op := range ops {
		line := op.Op + " " + strings.Join(op.Path, " ")
		if op.Value != nil {
			line += " = " + *op.Value
		}
		out = append(out, line)
	}
	return out
}

func hasOp(ops []VyosOp, wantPath, wantValue string) bool {
	for _, op := range ops {
		match := false
		if wantValue == "\x00delete" {
			match = op.Op == "delete" && strings.Join(op.Path, " ") == wantPath && op.Value == nil
		} else if wantValue == "\x00flag" {
			match = op.Op == "set" && strings.Join(op.Path, " ") == wantPath && op.Value == nil
		} else {
			match = op.Op == "set" && strings.Join(op.Path, " ") == wantPath && op.Value != nil && *op.Value == wantValue
		}
		if match {
			return true
		}
	}
	return false
}

// assertOpsWhitelisted feeds generated operations through the same validation
// the guard engine applies before anything can reach the router.
func assertOpsWhitelisted(t *testing.T, ops []VyosOp) {
	t.Helper()
	vyosChanges := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		vyosChanges = append(vyosChanges, change)
	}
	if err := vyos.ValidateChanges(vyosChanges); err != nil {
		t.Fatalf("generated operations rejected by guard allowlist: %v\nops: %v", err, opsText(ops))
	}
}

// assertDiffMatchesOps checks that every diff line corresponds 1:1 and in order
// to an operation (edit emits a header line in place of the whole-rule delete).
func assertDiffMatchesOps(t *testing.T, diff string, ops []VyosOp, skipLeadingOps int, headerContains string) {
	t.Helper()
	lines := []string{}
	for _, line := range strings.Split(diff, "\n") {
		if len(line) > 2 && line[1] == ' ' && (strings.HasPrefix(line[2:], "set ") || strings.HasPrefix(line[2:], "delete ")) {
			lines = append(lines, line)
		}
	}
	remaining := ops[skipLeadingOps:]
	if len(lines) != len(remaining) {
		t.Fatalf("diff lines (%d) != operations (%d)\ndiff:\n%s\nops:\n%s", len(lines), len(remaining), diff, strings.Join(opsText(ops), "\n"))
	}
	for i, op := range ops[skipLeadingOps:] {
		expected := op.Op + " " + strings.Join(op.Path, " ")
		if op.Value != nil {
			expected += " " + quoteValue(*op.Value)
		}
		if lines[i][2:] != expected {
			t.Fatalf("diff line %d = %q, want operation %q", i, lines[i], expected)
		}
		if lines[i][0] != '+' && lines[i][0] != '~' && lines[i][0] != '-' {
			t.Fatalf("diff line %d has unexpected marker: %q", i, lines[i])
		}
	}
	if skipLeadingOps > 0 {
		if headerContains != "" && !strings.Contains(diff, headerContains) {
			t.Fatalf("edit diff missing replacement header %q:\n%s", headerContains, diff)
		}
		// The edit must start by removing the whole old rule node so no old
		// leaf can survive the rebuild.
		if ops[0].Op != "delete" {
			t.Fatalf("edit must start with a delete operation, got %v", opsText(ops))
		}
	}
}

func TestProductionFirewallRulesEditPreservesAllConditions(t *testing.T) {
	ctx := productionContext()
	if got := ctx.Firewall[ChainInput].DefaultAction; got != "drop" {
		t.Fatalf("production input default-action = %q, want drop", got)
	}
	cases := []struct {
		name      string
		id        int
		draft     map[string]any
		wantPaths [][2]string
		check     func(t *testing.T, rule FirewallRule, previous FirewallRule)
	}{
		{
			name:  "rule1 loopback accept",
			id:    1,
			draft: map[string]any{"description": "允许回环", "action": "accept", "protocol": "any", "inboundInterface": "lo"},
			wantPaths: [][2]string{
				{"firewall ipv4 input filter rule 1 inbound-interface name", "lo"},
				{"firewall ipv4 input filter rule 1 action", "accept"},
			},
			check: func(t *testing.T, rule, previous FirewallRule) {
				if strDeref(rule.InboundInterface) != "lo" || strDeref(previous.InboundInterface) != "lo" {
					t.Errorf("rule1 inbound-interface lost: rule=%v previous=%v", rule.InboundInterface, previous.InboundInterface)
				}
			},
		},
		{
			name:  "rule5 eth3 DHCP udp68",
			id:    5,
			draft: map[string]any{"description": "允许 eth3 DHCP", "action": "accept", "protocol": "udp", "inboundInterface": "eth3", "sourcePort": "67", "destinationPort": "68"},
			wantPaths: [][2]string{
				{"firewall ipv4 input filter rule 5 protocol", "udp"},
				{"firewall ipv4 input filter rule 5 inbound-interface name", "eth3"},
				{"firewall ipv4 input filter rule 5 source port", "67"},
				{"firewall ipv4 input filter rule 5 destination port", "68"},
			},
		},
		{
			name:      "rule10 br0 accept",
			id:        10,
			draft:     map[string]any{"description": "允许 br0 管理", "action": "accept", "protocol": "any", "inboundInterface": "br0"},
			wantPaths: [][2]string{{"firewall ipv4 input filter rule 10 inbound-interface name", "br0"}},
		},
		{
			name:  "rule20 source group and address",
			id:    20,
			draft: map[string]any{"description": "办公网访问", "action": "accept", "protocol": "any", "source": "10.10.10.50", "sourceGroup": map[string]any{"type": "network", "name": "OFFICE_NETS"}},
			wantPaths: [][2]string{
				{"firewall ipv4 input filter rule 20 source address", "10.10.10.50"},
				{"firewall ipv4 input filter rule 20 source group network-group", "OFFICE_NETS"},
			},
		},
		{
			name:  "rule30 icmp limit burst20 rate10/s state",
			id:    30,
			draft: map[string]any{"description": "允许 ICMP 诊断", "action": "accept", "protocol": "icmp", "connectionState": []string{"established", "related"}, "limitRate": "10/second", "limitBurst": 20},
			wantPaths: [][2]string{
				{"firewall ipv4 input filter rule 30 protocol", "icmp"},
				{"firewall ipv4 input filter rule 30 state connection-state", "established"},
				{"firewall ipv4 input filter rule 30 state connection-state", "related"},
				{"firewall ipv4 input filter rule 30 limit rate", "10/second"},
				{"firewall ipv4 input filter rule 30 limit burst", "20"},
			},
			check: func(t *testing.T, rule, previous FirewallRule) {
				if strings.Join(rule.ConnectionState, ",") != "established,related" || strings.Join(previous.ConnectionState, ",") != "established,related" {
					t.Errorf("rule30 state lost: rule=%v previous=%v", rule.ConnectionState, previous.ConnectionState)
				}
				if strDeref(rule.LimitRate) != "10/second" || rule.LimitBurst == nil || *rule.LimitBurst != 20 {
					t.Errorf("rule30 limit lost: rate=%v burst=%v", rule.LimitRate, rule.LimitBurst)
				}
				if strDeref(previous.LimitRate) != "10/second" || previous.LimitBurst == nil || *previous.LimitBurst != 20 {
					t.Errorf("rule30 previous limit lost: rate=%v burst=%v", previous.LimitRate, previous.LimitBurst)
				}
			},
		},
		{
			name:  "rule40 pppoe1 tcp 80,443",
			id:    40,
			draft: map[string]any{"description": "pppoe1 Web", "action": "accept", "protocol": "tcp", "inboundInterface": "pppoe1", "destinationPort": "80,443"},
			wantPaths: [][2]string{
				{"firewall ipv4 input filter rule 40 protocol", "tcp"},
				{"firewall ipv4 input filter rule 40 inbound-interface name", "pppoe1"},
				{"firewall ipv4 input filter rule 40 destination port", "80,443"},
			},
			check: func(t *testing.T, rule, previous FirewallRule) {
				if strDeref(rule.DestinationPort) != "80,443" || strDeref(previous.DestinationPort) != "80,443" {
					t.Errorf("rule40 multi-port lost: rule=%v previous=%v", rule.DestinationPort, previous.DestinationPort)
				}
				if strDeref(rule.InboundInterface) != "pppoe1" {
					t.Errorf("rule40 inbound-interface lost: %v", rule.InboundInterface)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prepared := mustPrepare(t, ctx, firewallEditInput(t, ChainInput, tc.id, tc.draft), 1000)
			if prepared.Kind != ActFirewallRuleEdit || prepared.Title != "修改防火墙规则 #"+itoa(tc.id) {
				t.Fatalf("unexpected kind/title: %s / %s", prepared.Kind, prepared.Title)
			}
			// Edit replaces the whole rule atomically: delete first, then every
			// modeled leaf (including inbound-interface/state/limit/ports).
			if prepared.Operations[0].Op != "delete" || strings.Join(prepared.Operations[0].Path, " ") != "firewall ipv4 input filter rule "+itoa(tc.id) {
				t.Fatalf("edit must start with whole-rule delete, got: %v", opsText(prepared.Operations))
			}
			for _, want := range tc.wantPaths {
				if !hasOp(prepared.Operations, want[0], want[1]) {
					t.Errorf("operations missing %q = %q:\n%s", want[0], want[1], strings.Join(opsText(prepared.Operations), "\n"))
				}
				draftValue := want[1]
				line := "~ set " + want[0] + " " + quoteValue(draftValue)
				if !strings.Contains(prepared.Diff, line) {
					t.Errorf("diff missing %q:\n%s", line, prepared.Diff)
				}
			}
			assertOpsWhitelisted(t, prepared.Operations)
			assertDiffMatchesOps(t, prepared.Diff, prepared.Operations, 1, "~ 修改防火墙规则 #"+itoa(tc.id)+"（管理面入站，原地替换全部匹配条件）")

			var payload FirewallRuleEditPayload
			if err := prepared.Action.Decode(&payload); err != nil {
				t.Fatalf("decode edit payload: %v", err)
			}
			if payload.Rule.Chain != ChainInput || payload.Previous.Chain != ChainInput {
				t.Errorf("chain not carried: %+v", payload)
			}
			if payload.Rule.Family != FirewallFamilyIPv4 || payload.Rule.ReadOnly || payload.Rule.ReadOnlyReason != nil || len(payload.Rule.Unsupported) != 0 {
				t.Errorf("edited rule must stay writable: %+v", payload.Rule)
			}
			if payload.Rule.ConnectionState == nil || payload.Rule.Unsupported == nil {
				t.Errorf("new slices must be non-nil in action payload: %+v", payload.Rule)
			}
			if tc.check != nil {
				tc.check(t, payload.Rule.FirewallRule, payload.Previous.FirewallRule)
			}
		})
	}
}

func itoa(v int) string { return strconv.Itoa(v) }

func TestProductionFirewallRuleAddExpressesNewConditions(t *testing.T) {
	ctx := productionContext()
	// Next free rule ID after 1,5,10,20,30,40 is 50.
	prepared := mustPrepare(t, ctx, firewallAddInput(t, map[string]any{
		"description": "pppoe1 对外 Web", "action": "accept", "protocol": "tcp",
		"inboundInterface": "pppoe1", "destinationPort": "80,443",
		"connectionState": []string{"new", "established"},
		"limitRate":       "10/second", "limitBurst": 20, "log": true,
	}), 1000)
	if prepared.Kind != ActFirewallRuleAdd || prepared.Title != "新增防火墙规则 #50" {
		t.Fatalf("unexpected add: %s / %s", prepared.Kind, prepared.Title)
	}
	wants := [][2]string{
		{"firewall ipv4 input filter rule 50 action", "accept"},
		{"firewall ipv4 input filter rule 50 description", "pppoe1 对外 Web"},
		{"firewall ipv4 input filter rule 50 protocol", "tcp"},
		{"firewall ipv4 input filter rule 50 inbound-interface name", "pppoe1"},
		{"firewall ipv4 input filter rule 50 destination port", "80,443"},
		{"firewall ipv4 input filter rule 50 state connection-state", "new"},
		{"firewall ipv4 input filter rule 50 state connection-state", "established"},
		{"firewall ipv4 input filter rule 50 limit rate", "10/second"},
		{"firewall ipv4 input filter rule 50 limit burst", "20"},
		{"firewall ipv4 input filter rule 50 log", "\x00flag"},
	}
	for _, want := range wants {
		if !hasOp(prepared.Operations, want[0], want[1]) {
			t.Errorf("add ops missing %q = %q:\n%s", want[0], want[1], strings.Join(opsText(prepared.Operations), "\n"))
		}
	}
	if len(prepared.Operations) != len(wants) {
		t.Errorf("add ops count = %d, want %d:\n%s", len(prepared.Operations), len(wants), strings.Join(opsText(prepared.Operations), "\n"))
	}
	assertOpsWhitelisted(t, prepared.Operations)
	assertDiffMatchesOps(t, prepared.Diff, prepared.Operations, 0, "")
	for _, line := range []string{
		"+ set firewall ipv4 input filter rule 50 inbound-interface name 'pppoe1'",
		"+ set firewall ipv4 input filter rule 50 destination port '80,443'",
		"+ set firewall ipv4 input filter rule 50 state connection-state 'established'",
		"+ set firewall ipv4 input filter rule 50 limit rate '10/second'",
		"+ set firewall ipv4 input filter rule 50 limit burst '20'",
	} {
		if !strings.Contains(prepared.Diff, line) {
			t.Errorf("add diff missing %q:\n%s", line, prepared.Diff)
		}
	}
	var payload FirewallRuleAddPayload
	if err := prepared.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	rule := payload.Rule.FirewallRule
	if strDeref(rule.InboundInterface) != "pppoe1" || strDeref(rule.DestinationPort) != "80,443" || strings.Join(rule.ConnectionState, ",") != "new,established" ||
		strDeref(rule.LimitRate) != "10/second" || rule.LimitBurst == nil || *rule.LimitBurst != 20 || !rule.Log || !rule.Enabled ||
		rule.Family != FirewallFamilyIPv4 || rule.ReadOnly || rule.ReadOnlyReason != nil || len(rule.Unsupported) != 0 {
		t.Errorf("add payload mismatch: %+v", rule)
	}

	// inbound-interface group form
	group := mustPrepare(t, ctx, firewallAddInput(t, map[string]any{
		"description": "接口组放行", "action": "accept", "protocol": "any", "inboundInterfaceGroup": "LAN",
	}), 1000)
	if !hasOp(group.Operations, "firewall ipv4 input filter rule 50 inbound-interface group", "LAN") {
		t.Errorf("group add missing inbound-interface group op:\n%s", strings.Join(opsText(group.Operations), "\n"))
	}
	if !strings.Contains(group.Diff, "+ set firewall ipv4 input filter rule 50 inbound-interface group 'LAN'") {
		t.Errorf("group add diff missing inbound-interface group:\n%s", group.Diff)
	}
	assertOpsWhitelisted(t, group.Operations)
	assertDiffMatchesOps(t, group.Diff, group.Operations, 0, "")

	// ICMP type/code/type-name numeric conditions
	icmp := mustPrepare(t, ctx, firewallAddInput(t, map[string]any{
		"description": "ICMP 诊断", "action": "accept", "protocol": "icmp", "icmpType": "8", "icmpCode": "0", "icmpTypeName": "echo-request",
	}), 1000)
	for _, want := range [][2]string{
		{"firewall ipv4 input filter rule 50 icmp type", "8"},
		{"firewall ipv4 input filter rule 50 icmp code", "0"},
		{"firewall ipv4 input filter rule 50 icmp type-name", "echo-request"},
	} {
		if !hasOp(icmp.Operations, want[0], want[1]) {
			t.Errorf("icmp ops missing %q = %q:\n%s", want[0], want[1], strings.Join(opsText(icmp.Operations), "\n"))
		}
	}
	assertOpsWhitelisted(t, icmp.Operations)
	assertDiffMatchesOps(t, icmp.Diff, icmp.Operations, 0, "")
}

func TestFirewallDraftNewFieldValidation(t *testing.T) {
	ctx := productionContext()
	cases := []struct {
		name  string
		draft map[string]any
	}{
		{"bad interface name", map[string]any{"inboundInterface": "br 0"}},
		{"interface name leading dash", map[string]any{"inboundInterface": "-eth0"}},
		{"interface name too long", map[string]any{"inboundInterface": strings.Repeat("a", 65)}},
		{"bad interface group", map[string]any{"inboundInterfaceGroup": "1LAN"}},
		{"both interface and group", map[string]any{"inboundInterface": "br0", "inboundInterfaceGroup": "LAN"}},
		{"bad connection state", map[string]any{"connectionState": []string{"established", "bogus"}}},
		{"bad limit rate", map[string]any{"limitRate": "10/sec"}},
		{"zero limit rate", map[string]any{"limitRate": "0/second"}},
		{"burst without rate", map[string]any{"limitBurst": 20}},
		{"zero burst", map[string]any{"limitRate": "10/second", "limitBurst": 0}},
		{"negative burst", map[string]any{"limitRate": "10/second", "limitBurst": -1}},
		{"huge burst", map[string]any{"limitRate": "10/second", "limitBurst": 1000001}},
		{"icmp on tcp", map[string]any{"protocol": "tcp", "icmpType": "8"}},
		{"icmp code without type", map[string]any{"protocol": "icmp", "icmpCode": "0"}},
		{"icmp type out of range", map[string]any{"protocol": "icmp", "icmpType": "256"}},
		{"icmp type non-numeric", map[string]any{"protocol": "icmp", "icmpType": "echo-request"}},
		{"bad icmp type-name", map[string]any{"protocol": "icmp", "icmpTypeName": "Echo Request"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.draft["protocol"] == nil {
				tc.draft["protocol"] = "any"
			}
			raw := firewallAddInput(t, tc.draft)
			_, err := PrepareChange(*ctx, []byte(raw), 1000)
			wantAppError(t, err, 400, "VALIDATION_ERROR")
		})
	}
	// State values are normalized (trim/lowercase) and de-duplicated.
	ok := mustPrepare(t, ctx, firewallAddInput(t, map[string]any{
		"protocol": "tcp", "connectionState": []string{" Established ", "established", "RELATED"},
	}), 1000)
	var payload FirewallRuleAddPayload
	if err := ok.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(payload.Rule.ConnectionState, ","); got != "established,related" {
		t.Errorf("connectionState normalization = %q", got)
	}
}

func TestFirewallReadOnlyRulesRejectedDefensively(t *testing.T) {
	ctx := productionContext()
	reason := "规则包含当前控制台无法无损重建的配置（leaf:time），已锁定为只读，请在 VyOS 中直接维护。"
	ctx.Firewall[ChainInput].Rules = append(ctx.Firewall[ChainInput].Rules,
		FirewallRule{ID: 100, Description: "带 time 条件", Action: "accept", Enabled: true, Family: FirewallFamilyIPv4, ReadOnly: true, ReadOnlyReason: &reason, Unsupported: []string{"leaf:time"}, ConnectionState: []string{}},
		FirewallRule{ID: 110, Description: "不支持的动作", Action: "continue", Enabled: true, Family: FirewallFamilyIPv4, Unsupported: []string{"action:continue"}, ConnectionState: []string{}},
		FirewallRule{ID: 120, Description: "误入 IPv4 上下文的 IPv6 规则", Action: "accept", Enabled: true, Family: FirewallFamilyIPv6, ConnectionState: []string{}},
		FirewallRule{ID: 130, Description: "同时带 name/group 的回环", Action: "accept", Enabled: true, Family: FirewallFamilyIPv4, InboundInterface: Ptr("br0"), InboundInterfaceGroup: Ptr("LAN"), ConnectionState: []string{}},
		FirewallRule{ID: 140, Description: "只有 burst 的 limit", Action: "accept", Enabled: true, Family: FirewallFamilyIPv4, LimitBurst: Ptr(20), ConnectionState: []string{}},
	)
	ctx.Firewall[ChainInput].Rules = append(ctx.Firewall[ChainInput].Rules,
		FirewallRule{ID: 150, Description: "disabled 只读规则", Action: "accept", Enabled: false, Family: FirewallFamilyIPv4, ReadOnly: true, Unsupported: []string{"leaf:time"}, ConnectionState: []string{}},
	)
	validEdit := map[string]any{"description": "篡改只读规则", "action": "accept", "protocol": "any", "inboundInterface": "br0"}
	for _, id := range []int{100, 110, 120, 130, 140} {
		t.Run("edit#"+itoa(id), func(t *testing.T) {
			_, err := PrepareChange(*ctx, []byte(firewallEditInput(t, ChainInput, id, validEdit)), 1000)
			wantAppError(t, err, 409, ErrorReadOnlyRule)
		})
		t.Run("toggle#"+itoa(id), func(t *testing.T) {
			_, err := PrepareChange(*ctx, []byte(`{"type":"firewall.rule.toggle","payload":{"chain":"input","id":`+itoa(id)+`,"enabled":false}}`), 1000)
			wantAppError(t, err, 409, ErrorReadOnlyRule)
		})
		t.Run("delete#"+itoa(id), func(t *testing.T) {
			_, err := PrepareChange(*ctx, []byte(`{"type":"firewall.rule.delete","payload":{"chain":"input","id":`+itoa(id)+`}}`), 1000)
			wantAppError(t, err, 409, ErrorReadOnlyRule)
		})
	}
	// Even a disabled read-only rule may not be re-enabled or deleted.
	for _, body := range []string{
		`{"type":"firewall.rule.toggle","payload":{"chain":"input","id":150,"enabled":true}}`,
		`{"type":"firewall.rule.delete","payload":{"chain":"input","id":150}}`,
	} {
		_, err := PrepareChange(*ctx, []byte(body), 1000)
		wantAppError(t, err, 409, ErrorReadOnlyRule)
	}

	// Direct operation/diff generation refuses read-only rules even when the
	// preparation layer is bypassed.
	readOnly := FirewallRule{ID: 100, Description: "带 time 条件", Action: "accept", Enabled: true, Family: FirewallFamilyIPv4, ReadOnly: true, ReadOnlyReason: &reason, Unsupported: []string{"leaf:time"}}
	editAction := NewAction(ActFirewallRuleEdit, FirewallRuleEditPayload{
		Rule:     ActionFirewallRule{Chain: ChainInput, FirewallRule: readOnly},
		Previous: ActionFirewallRule{Chain: ChainInput, FirewallRule: readOnly},
	})
	if _, err := OperationsForAction(editAction, OperationDialect{}); err == nil {
		t.Fatalf("OperationsForAction must refuse read-only rules")
	}
	if _, err := DiffForAction(editAction, OperationDialect{}); err == nil {
		t.Fatalf("DiffForAction must refuse read-only rules")
	}
	ipv6Add := NewAction(ActFirewallRuleAdd, FirewallRuleAddPayload{Rule: ActionFirewallRule{Chain: ChainInput, FirewallRule: FirewallRule{ID: 77, Description: "v6", Action: "accept", Family: FirewallFamilyIPv6}}})
	ipv6Ops, err := OperationsForAction(ipv6Add, OperationDialect{})
	if err != nil {
		t.Fatalf("writable IPv6 rule must generate operations: %v", err)
	}
	if len(ipv6Ops) == 0 || ipv6Ops[0].Op != "set" || strings.Join(ipv6Ops[0].Path[:5], " ") != "firewall ipv6 input filter rule" {
		t.Fatalf("unexpected IPv6 operations: %#v", ipv6Ops)
	}

	if err := vyos.ValidateChanges([]vyos.Change{{Action: "set", Path: []string{"firewall", "ipv6", "input", "filter", "rule", "10", "action"}, Value: "accept"}}); err != nil {
		t.Fatalf("guard allowlist must allow the narrow firewall ipv6 filter surface: %v", err)
	}
}

func TestFirewallAllActionsMatchGuardAllowlistAndDiff(t *testing.T) {
	ctx := productionContext()
	// A disposable writable rule for toggle/delete.
	ctx.Firewall[ChainInput].Rules = append(ctx.Firewall[ChainInput].Rules,
		prodRule(FirewallRule{ID: 90, Description: "临时规则", Action: "accept", Protocol: Ptr("tcp"), InboundInterface: Ptr("br0"), DestinationPort: Ptr("8080")}),
	)

	edit := mustPrepare(t, ctx, firewallEditInput(t, ChainInput, 30, map[string]any{
		"description": "允许 ICMP 诊断", "action": "accept", "protocol": "icmp",
		"connectionState": []string{"established", "related"}, "limitRate": "10/second", "limitBurst": 20,
	}), 1000)
	add := mustPrepare(t, ctx, firewallAddInput(t, map[string]any{
		"description": "pppoe1 对外 Web", "action": "accept", "protocol": "tcp", "inboundInterface": "pppoe1", "destinationPort": "80,443",
	}), 1000)
	disable := mustPrepare(t, ctx, `{"type":"firewall.rule.toggle","payload":{"chain":"input","id":90,"enabled":false}}`, 1000)
	enable := mustPrepare(t, ctx, `{"type":"firewall.rule.delete","payload":{"chain":"input","id":90}}`, 1000)
	defaultSet := mustPrepare(t, ctx, `{"type":"firewall.chain.default.set","payload":{"chain":"forward","defaultAction":"accept"}}`, 1000)
	aliasAdd := mustPrepare(t, ctx, `{"type":"firewall.alias.add","payload":{"name":"TMP_PORTS","type":"port","description":"临时端口","members":["80","443"]}}`, 1000)
	aliasUpdate := mustPrepare(t, ctx, `{"type":"firewall.alias.update","payload":{"name":"WEB_PORTS","type":"port","description":"Web 端口","members":["80","443","8080-8443","9000"]}}`, 1000)
	aliasDelete := mustPrepare(t, ctx, `{"type":"firewall.alias.delete","payload":{"name":"PRINTFARM_MACS"}}`, 1000)

	prepared := []struct {
		name string
		p    *PreparedChange
		skip int
	}{
		{"edit", edit, 1},
		{"add", add, 0},
		{"toggle disable", disable, 0},
		{"delete", enable, 0},
		{"default set", defaultSet, 0},
		{"alias add", aliasAdd, 0},
		{"alias update", aliasUpdate, 0},
		{"alias delete", aliasDelete, 0},
	}
	for _, item := range prepared {
		t.Run(item.name, func(t *testing.T) {
			assertOpsWhitelisted(t, item.p.Operations)
			assertDiffMatchesOps(t, item.p.Diff, item.p.Operations, item.skip, "")
			for _, op := range item.p.Operations {
				if len(op.Path) >= 2 && op.Path[0] == "firewall" && op.Path[1] == "ipv6" {
					t.Errorf("generated IPv6 write operation: %v", opsText([]VyosOp{op}))
				}
			}
		})
	}
	// Toggle/delete on the disposable rule must keep its inbound-interface and
	// port in the model (the diff names the exact rule being changed).
	if !strings.Contains(disable.Diff, "~ 禁用防火墙规则 #90（管理面入站）") || !strings.Contains(enable.Diff, "- delete firewall ipv4 input filter rule 90") {
		t.Errorf("unexpected toggle/delete diff:\n%s\n%s", disable.Diff, enable.Diff)
	}
	// Generated edit for rule 30 explicitly re-sets every production condition.
	for _, want := range []string{
		"~ set firewall ipv4 input filter rule 30 state connection-state 'established'",
		"~ set firewall ipv4 input filter rule 30 state connection-state 'related'",
		"~ set firewall ipv4 input filter rule 30 limit rate '10/second'",
		"~ set firewall ipv4 input filter rule 30 limit burst '20'",
	} {
		if !strings.Contains(edit.Diff, want) {
			t.Errorf("edit diff missing %q:\n%s", want, edit.Diff)
		}
	}
}
