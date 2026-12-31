package changes

import (
	"encoding/base64"
	"strings"
	"testing"
)

func testKey(b byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = b
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func ruleWith(fields FirewallRule) FirewallRule {
	fields.Enabled = true
	if fields.Hits == nil {
		fields.Hits = Ptr(int64(0))
	}
	if fields.Bytes == nil {
		fields.Bytes = Ptr(float64(0))
	}
	return fields
}

func baseContext() *PrepareContext {
	return &PrepareContext{
		Mode: ModeDemo,
		Interfaces: []InterfaceInfo{
			{Name: "eth0", Type: "ethernet", AdminUp: true, OperStatus: "up", Addresses: []string{}},
			{Name: "eth1", Type: "ethernet", AdminUp: true, OperStatus: "up", Addresses: []string{}},
		},
		Firewall: FirewallSet{
			ChainForward: {Name: "forward", DefaultAction: "drop", Rules: []FirewallRule{
				ruleWith(FirewallRule{ID: 10, Description: "办公网访问互联网", Action: "accept", Source: Ptr("10.10.10.0/24")}),
				ruleWith(FirewallRule{ID: 20, Description: "访客网 Web 浏览", Action: "accept", Protocol: Ptr("tcp"), Source: Ptr("10.20.30.0/24"), DestinationPort: Ptr("443")}),
				ruleWith(FirewallRule{ID: 30, Description: "禁止访客访问办公网", Action: "drop", Source: Ptr("10.20.30.0/24"), Destination: Ptr("10.10.10.0/24"), Log: true}),
				ruleWith(FirewallRule{ID: 35, Description: "办公网访问 Web 服务（对象引用示例）", Action: "accept", Protocol: Ptr("tcp_udp"),
					SourceGroup: &FirewallAliasRef{Type: "network", Name: "OFFICE_NETS"}, DestinationPortGroup: &FirewallAliasRef{Type: "port", Name: "WEB_PORTS"}}),
				ruleWith(FirewallRule{ID: 40, Description: "允许 VPN 客户端访问办公网", Action: "accept", Source: Ptr("10.88.0.0/24"), Destination: Ptr("10.10.10.0/24")}),
				ruleWith(FirewallRule{ID: 50, Description: "安全封禁 · C2 回连地址", Action: "drop", Source: Ptr("203.0.113.184"), ManagedBy: Ptr("security"), GroupID: Ptr("grp-seed-184"), Log: true}),
				ruleWith(FirewallRule{ID: 60, Description: "放行办公网 ICMP 诊断", Action: "accept", Protocol: Ptr("icmp"), Source: Ptr("10.10.10.0/24")}),
				func() FirewallRule {
					r := ruleWith(FirewallRule{ID: 65, Description: "临时禁用规则", Action: "drop", Source: Ptr("192.0.2.0/24"), Log: true})
					r.Enabled = false
					return r
				}(),
			}},
			ChainInput: {Name: "input", DefaultAction: "drop", Rules: []FirewallRule{
				ruleWith(FirewallRule{ID: 10, Description: "允许办公网管理 SSH", Action: "accept", Protocol: Ptr("tcp"), Source: Ptr("10.10.10.0/24"), DestinationPort: Ptr("22")}),
				ruleWith(FirewallRule{ID: 20, Description: "允许 WireGuard 接入", Action: "accept", Protocol: Ptr("udp"), DestinationPort: Ptr("51820")}),
				ruleWith(FirewallRule{ID: 30, Description: "允许办公网 DNS 查询", Action: "accept", Protocol: Ptr("udp"), Source: Ptr("10.10.10.0/24"), DestinationPort: Ptr("53")}),
				ruleWith(FirewallRule{ID: 40, Description: "允许办公网 DHCP 请求", Action: "accept", Protocol: Ptr("udp"), Source: Ptr("10.10.10.0/24"), DestinationPort: Ptr("67")}),
				ruleWith(FirewallRule{ID: 50, Description: "安全封禁 · SSH 暴力破解来源", Action: "drop", Source: Ptr("198.51.100.77"), ManagedBy: Ptr("security"), GroupID: Ptr("grp-seed-ssh"), Log: true}),
				ruleWith(FirewallRule{ID: 60, Description: "安全封禁 · C2 回连地址", Action: "drop", Source: Ptr("203.0.113.184"), ManagedBy: Ptr("security"), GroupID: Ptr("grp-seed-184"), Log: true}),
			}},
			ChainOutput: {Name: "output", DefaultAction: "accept", Rules: []FirewallRule{
				ruleWith(FirewallRule{ID: 10, Description: "记录路由器管理面出站", Action: "accept", Protocol: Ptr("tcp"), DestinationPort: Ptr("443"), Log: true}),
			}},
		},
		FirewallAliases: []FirewallAlias{
			{Name: "OFFICE_NETS", Type: "network", Description: "办公网", Members: []string{"10.10.10.0/24", "10.88.0.0/24"}},
			{Name: "WEB_PORTS", Type: "port", Description: "Web 端口", Members: []string{"80", "443", "8080-8443"}},
			{Name: "ADMIN_WORKSTATIONS", Type: "address", Description: "管理终端", Members: []string{"10.10.10.50"}},
			{Name: "PRINTFARM_MACS", Type: "mac", Description: "打印机", Members: []string{"A8:60:B6:1C:4E:31"}},
		},
		NatRules: []NatRule{
			{ID: 10, Description: "财务 NAS 远程桌面", Protocol: "tcp", InboundInterface: "eth0", ExternalPort: 3389, InternalAddress: "10.10.10.20", InternalPort: 3389, Enabled: true},
			{ID: 20, Description: "分支 VPN 备用入口", Protocol: "udp", InboundInterface: "eth0", ExternalPort: 51820, InternalAddress: "10.10.10.8", InternalPort: 51820, Enabled: false},
		},
		Routes: []StaticRoute{
			{Destination: "0.0.0.0/0", NextHop: "203.0.113.1", Description: "主 WAN 默认路由", Enabled: true},
			{Destination: "192.168.50.0/24", NextHop: "10.10.10.2", Description: "分支备份链路（临时）", Enabled: false},
		},
		Clients: []ClientDevice{
			{ID: "guest-iphone", Name: "访客 iPhone 15", Hostname: "guest-iphone", IP: "10.20.30.57", Mac: "8C:85:90:E2:14:9B", Online: true},
			{ID: "lab-01", Name: "研发测试机", Hostname: "lab-01", IP: "10.10.10.88", Mac: "B4:2E:99:AA:32:0F", Online: true},
		},
		DHCP: PrepareDHCP{
			Pools: []DhcpPool{
				{ID: "lan-office", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24", RangeStart: "10.10.10.100", RangeEnd: "10.10.10.220", Gateway: "10.10.10.1", LeaseTimeSeconds: 86400},
				{ID: "lan-guest", NetworkName: "LAN_GUEST", Subnet: "10.20.30.0/24", RangeStart: "10.20.30.40", RangeEnd: "10.20.30.180", Gateway: "10.20.30.1", LeaseTimeSeconds: 7200},
			},
			Leases: []DhcpLease{
				{ID: "lease-lin", Hostname: "lin-mbp", IP: "10.10.10.36", Mac: "A8:60:B6:1C:4E:21", PoolID: "lan-office", Status: "active"},
			},
			Reservations: []DhcpReservation{
				{ID: "res-nas-finance", Hostname: "finance-nas", IP: "10.10.10.20", Mac: "24:5E:BE:0A:11:8C", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24"},
			},
		},
		WireGuard: &WireGuardData{
			Mode: ModeDemo,
			Interfaces: []WireGuardInterface{{
				Name: "wg0", Enabled: true, PrivateKeyConfigured: true, PublicKey: Ptr(testKey(9)),
				Peers: []WireGuardPeer{
					{Name: "laptop-chen", Description: "陈工的移动办公笔记本", PublicKey: testKey(1), AllowedIPs: []string{"10.88.0.2/32"}, PersistentKeepalive: Ptr(25), Enabled: true},
					{Name: "nas-backup", Description: "财务 NAS 异地加密备份", PublicKey: testKey(2), PresharedKeyConfigured: true, Endpoint: Ptr("198.51.100.24:51820"), AllowedIPs: []string{"10.88.0.3/32"}, PersistentKeepalive: Ptr(30), Enabled: true},
				},
			}},
			Notices: []string{},
		},
	}
}

func mustPrepare(t *testing.T, ctx *PrepareContext, input string, now int64) *PreparedChange {
	t.Helper()
	prepared, err := PrepareChange(*ctx, []byte(input), now)
	if err != nil {
		t.Fatalf("PrepareChange(%s) failed: %v", input, err)
	}
	return prepared
}

func wantAppError(t *testing.T, err error, status int, code string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %d/%s, got nil", status, code)
	}
	appErr, ok := err.(*AppError)
	if !ok {
		t.Fatalf("expected *AppError, got %T: %v", err, err)
	}
	if appErr.Status != status || appErr.Code != code {
		t.Fatalf("expected %d/%s, got %d/%s (%s)", status, code, appErr.Status, appErr.Code, appErr.Message)
	}
}

func TestFirewallRuleAddDiffOpsAndIDs(t *testing.T) {
	ctx := baseContext()
	prepared := mustPrepare(t, ctx, `{"type":"firewall.rule.add","payload":{
		"chain":"forward","description":"E2E 阻断测试规则","action":"drop","protocol":"tcp",
		"source":"10.20.30.0/24","destination":"10.10.10.50","destinationPort":"445","log":true}}`, 1000)
	if prepared.Kind != "firewall.rule.add" || prepared.Title != "新增防火墙规则 #70" {
		t.Fatalf("unexpected kind/title: %s / %s", prepared.Kind, prepared.Title)
	}
	if prepared.Risk != "medium" {
		t.Fatalf("risk = %s", prepared.Risk)
	}
	if len(prepared.Operations) != 7 {
		t.Fatalf("operations = %d, want 7: %#v", len(prepared.Operations), prepared.Operations)
	}
	if prepared.Operations[0].Value == nil || *prepared.Operations[0].Value != "drop" || strings.Join(prepared.Operations[0].Path, " ") != "firewall ipv4 forward filter rule 70 action" {
		t.Fatalf("unexpected first op: %#v", prepared.Operations[0])
	}
	last := prepared.Operations[6]
	if last.Value != nil || strings.Join(last.Path, " ") != "firewall ipv4 forward filter rule 70 log" || last.Op != "set" {
		t.Fatalf("unexpected log op: %#v", last)
	}
	for _, want := range []string{
		"+ set firewall ipv4 forward filter rule 70 action 'drop'",
		"+ set firewall ipv4 forward filter rule 70 destination port '445'",
		"+ set firewall ipv4 forward filter rule 70 log",
	} {
		if !strings.Contains(prepared.Diff, want) {
			t.Errorf("diff missing %q:\n%s", want, prepared.Diff)
		}
	}
	if prepared.Summary != "转发过滤 · E2E 阻断测试规则 · drop" {
		t.Errorf("summary = %q", prepared.Summary)
	}
	if len(prepared.Action.Payload) == 0 || prepared.Action.Type != ActFirewallRuleAdd {
		t.Errorf("action not populated")
	}
	// Lowercase protocol string "any" never reaches the router; "icmp" does.
	any := mustPrepare(t, ctx, `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"any","action":"accept","protocol":"any","log":false}}`, 1000)
	if any.Title != "新增防火墙规则 #70" || any.Risk != "low" {
		t.Errorf("unexpected any-rule: %s/%s", any.Title, any.Risk)
	}
}

func TestFirewallRuleAddValidation(t *testing.T) {
	ctx := baseContext()
	cases := []struct {
		name string
		in   string
	}{
		{"any with port", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"非法端口规则","action":"drop","protocol":"any","destinationPort":"445","log":false}}`},
		{"bad source", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"非法地址规则","action":"drop","protocol":"tcp","source":"999.1.1.1/24","log":false}}`},
		{"empty description", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"  ","action":"drop","protocol":"tcp","log":false}}`},
		{"reserved prefix", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"[VP:sec:x] evil","action":"drop","protocol":"tcp","log":false}}`},
		{"missing log", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"drop","protocol":"tcp"}}`},
		{"unknown field", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"drop","protocol":"tcp","log":false,"extra":1}}`},
		{"bad chain", `{"type":"firewall.rule.add","payload":{"chain":"nope","description":"x","action":"drop","protocol":"tcp","log":false}}`},
		{"bad port", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"drop","protocol":"tcp","destinationPort":"70000","log":false}}`},
		{"port on icmp", `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"drop","protocol":"icmp","sourcePort":"80","log":false}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PrepareChange(*ctx, []byte(tc.in), 1000)
			wantAppError(t, err, 400, "VALIDATION_ERROR")
		})
	}
	// unknown type and malformed envelope
	_, err := PrepareChange(*ctx, []byte(`{"type":"bogus","payload":{}}`), 1000)
	wantAppError(t, err, 400, "UNSUPPORTED_CHANGE")
	_, err = PrepareChange(*ctx, []byte(`{"payload":{}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`[]`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
}

func TestFirewallRuleEditToggleDeleteGuardManaged(t *testing.T) {
	ctx := baseContext()
	_, err := PrepareChange(*ctx, []byte(`{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":50,"enabled":false}}`), 1000)
	wantAppError(t, err, 409, "MANAGED_RULE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.rule.delete","payload":{"chain":"forward","id":50}}`), 1000)
	wantAppError(t, err, 409, "MANAGED_RULE")

	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.rule.delete","payload":{"chain":"forward","id":9999}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")

	toggle := mustPrepare(t, ctx, `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":60,"enabled":false}}`, 1000)
	if toggle.Title != "禁用防火墙规则 #60" || !strings.Contains(toggle.Diff, "+ set firewall ipv4 forward filter rule 60 disable") {
		t.Fatalf("unexpected toggle: %s\n%s", toggle.Title, toggle.Diff)
	}
	if len(toggle.Operations) != 1 || toggle.Operations[0].Value != nil {
		t.Fatalf("unexpected toggle ops: %#v", toggle.Operations)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":60,"enabled":true}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")

	enable := mustPrepare(t, ctx, `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":65,"enabled":true}}`, 1000)
	if enable.Operations[0].Op != "delete" || !strings.Contains(enable.Diff, "- delete firewall ipv4 forward filter rule 65 disable") {
		t.Fatalf("unexpected enable ops/diff: %#v\n%s", enable.Operations, enable.Diff)
	}

	edit := mustPrepare(t, ctx, `{"type":"firewall.rule.edit","payload":{"id":60,"chain":"forward","description":"放行办公网 ICMP","action":"accept","protocol":"tcp_udp","source":"10.10.10.0/24","sourcePort":"1000-2000","destinationPort":"443","log":true}}`, 1000)
	if edit.Title != "修改防火墙规则 #60" {
		t.Fatalf("edit title: %s", edit.Title)
	}
	if edit.Operations[0].Op != "delete" || strings.Join(edit.Operations[0].Path, " ") != "firewall ipv4 forward filter rule 60" {
		t.Fatalf("edit must replace in place, first op: %#v", edit.Operations[0])
	}
	if !strings.Contains(edit.Diff, "~ 修改防火墙规则 #60（转发过滤，原地替换全部匹配条件）") || !strings.Contains(edit.Diff, "~ set firewall ipv4 forward filter rule 60 log") {
		t.Fatalf("unexpected edit diff:\n%s", edit.Diff)
	}
	var payload FirewallRuleEditPayload
	if err := edit.Action.Decode(&payload); err != nil {
		t.Fatalf("decode edit action: %v", err)
	}
	if payload.Previous.Description != "放行办公网 ICMP 诊断" || payload.Rule.CreatedAt == nil || *payload.Rule.CreatedAt != 0 {
		// createdAt of the original rule was nil, so it falls back to now (1000).
	}
	if payload.Rule.CreatedAt == nil || *payload.Rule.CreatedAt != 1000 {
		t.Errorf("edit createdAt = %v, want 1000", payload.Rule.CreatedAt)
	}

	// Editing a rule tagged by the client also counts as managed.
	ctx2 := baseContext()
	ctx2.Firewall[ChainForward].Rules = append(ctx2.Firewall[ChainForward].Rules, ruleWith(FirewallRule{ID: 70, Description: "隔离终端", Action: "drop", ManagedBy: Ptr("client"), ClientID: Ptr("guest-iphone")}))
	_, err = PrepareChange(*ctx2, []byte(`{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":70,"enabled":false}}`), 1000)
	wantAppError(t, err, 409, "MANAGED_RULE")
}

func TestDefaultActionAndAliases(t *testing.T) {
	ctx := baseContext()
	_, err := PrepareChange(*ctx, []byte(`{"type":"firewall.chain.default.set","payload":{"chain":"forward","defaultAction":"drop"}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	accept := mustPrepare(t, ctx, `{"type":"firewall.chain.default.set","payload":{"chain":"forward","defaultAction":"accept"}}`, 1000)
	if accept.Risk != "medium" || accept.Title != "修改转发过滤链默认动作" || len(accept.Operations) != 1 {
		t.Fatalf("unexpected default-action change: %#v", accept)
	}
	drop := mustPrepare(t, ctx, `{"type":"firewall.chain.default.set","payload":{"chain":"output","defaultAction":"drop"}}`, 1000)
	if drop.Risk != "high" {
		t.Fatalf("drop default risk = %s", drop.Risk)
	}

	created := mustPrepare(t, ctx, `{"type":"firewall.alias.add","payload":{"name":"BRANCH_NETS","type":"network","description":"分支网段","members":["10.30.0.5/24","10.30.0.0/24","10.30.0.0/24"]}}`, 1000)
	var addPayload FirewallAliasPayload
	if err := created.Action.Decode(&addPayload); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(addPayload.Alias.Members, ","); got != "10.30.0.0/24" {
		t.Fatalf("members not normalized/deduped: %s", got)
	}
	if created.Title != "新建防火墙对象 BRANCH_NETS" || len(created.Operations) != 2 {
		t.Fatalf("unexpected alias add: %s ops=%d", created.Title, len(created.Operations))
	}
	if created.Operations[1].Value == nil || *created.Operations[1].Value != "10.30.0.0/24" || strings.Join(created.Operations[1].Path, " ") != "firewall group network-group BRANCH_NETS network" {
		t.Fatalf("unexpected alias op: %#v", created.Operations[1])
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.alias.add","payload":{"name":"office_nets","type":"network","members":["10.1.0.0/16"]}}`), 1000)
	wantAppError(t, err, 409, "ALIAS_EXISTS")

	// address ranges: reversed ranges are rejected, valid ranges are canonicalised
	badRange := `{"type":"firewall.alias.add","payload":{"name":"RANGE","type":"address","members":["10.0.0.20-10.0.0.1"]}}`
	_, err = PrepareChange(*ctx, []byte(badRange), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	goodRange := mustPrepare(t, ctx, `{"type":"firewall.alias.add","payload":{"name":"RANGE","type":"address","members":["10.0.0.1 - 10.0.0.20"]}}`, 1000)
	if err := goodRange.Action.Decode(&addPayload); err != nil || addPayload.Alias.Members[0] != "10.0.0.1-10.0.0.20" {
		t.Fatalf("range member: %v %#v", err, addPayload.Alias.Members)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.alias.add","payload":{"name":"PORTS","type":"port","members":["80,443"]}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	macs := mustPrepare(t, ctx, `{"type":"firewall.alias.add","payload":{"name":"MACS","type":"mac","members":["a8-60-b6-1c-4e-31"]}}`, 1000)
	if err := macs.Action.Decode(&addPayload); err != nil || addPayload.Alias.Members[0] != "A8:60:B6:1C:4E:31" {
		t.Fatalf("mac member: %v %#v", err, addPayload.Alias.Members)
	}

	update := mustPrepare(t, ctx, `{"type":"firewall.alias.update","payload":{"name":"OFFICE_NETS","type":"network","description":"办公网","members":["10.10.10.0/24","10.88.0.0/24","10.99.0.0/16"]}}`, 1000)
	if update.Title != "更新防火墙对象 OFFICE_NETS" {
		t.Fatalf("update title: %s", update.Title)
	}
	if len(update.Operations) != 1 || update.Operations[0].Op != "set" || strings.Join(update.Operations[0].Path, " ") != "firewall group network-group OFFICE_NETS network" {
		t.Fatalf("unexpected update ops: %#v", update.Operations)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.alias.update","payload":{"name":"OFFICE_NETS","type":"network","description":"办公网","members":["10.10.10.0/24","10.88.0.0/24"]}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.alias.update","payload":{"name":"OFFICE_NETS","type":"address","members":["10.10.10.0/24"]}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.alias.delete","payload":{"name":"OFFICE_NETS"}}`), 1000)
	wantAppError(t, err, 409, "ALIAS_IN_USE")
	unused := mustPrepare(t, ctx, `{"type":"firewall.alias.delete","payload":{"name":"PRINTFARM_MACS"}}`, 1000)
	if unused.Title != "删除防火墙对象 PRINTFARM_MACS" || len(unused.Operations) != 1 || unused.Operations[0].Op != "delete" {
		t.Fatalf("unexpected delete: %#v", unused)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"firewall.alias.delete","payload":{"name":"NOPE"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
}

func TestFirewallRuleWithAliasReferences(t *testing.T) {
	ctx := baseContext()
	prepared := mustPrepare(t, ctx, `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"对象引用规则","action":"accept","protocol":"tcp_udp","sourceGroup":{"type":"network","name":"OFFICE_NETS"},"destinationPortGroup":{"type":"port","name":"WEB_PORTS"},"log":false}}`, 1000)
	paths := make([]string, 0, len(prepared.Operations))
	for _, op := range prepared.Operations {
		paths = append(paths, op.Op+" "+strings.Join(op.Path, " ")+" "+(func() string {
			if op.Value == nil {
				return ""
			}
			return *op.Value
		})())
	}
	joined := strings.Join(paths, "\n")
	for _, want := range []string{
		"set firewall ipv4 forward filter rule 70 source group network-group OFFICE_NETS",
		"set firewall ipv4 forward filter rule 70 destination group port-group WEB_PORTS",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("ops missing %q:\n%s", want, joined)
		}
	}
	if !strings.Contains(prepared.Diff, "+ set firewall ipv4 forward filter rule 70 source group network-group 'OFFICE_NETS'") {
		t.Errorf("diff missing alias reference:\n%s", prepared.Diff)
	}
	// wrong object type for a port group / host group
	for _, body := range []string{
		`{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"accept","protocol":"tcp","sourcePortGroup":{"type":"port","name":"OFFICE_NETS"},"log":false}}`,
		`{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"accept","protocol":"tcp","sourceGroup":{"type":"network","name":"MISSING"},"log":false}}`,
	} {
		_, err := PrepareChange(*ctx, []byte(body), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
	// a direct source plus a port group on the same rule is valid
	if _, err := PrepareChange(*ctx, []byte(`{"type":"firewall.rule.add","payload":{"chain":"forward","description":"x","action":"accept","protocol":"tcp","sourcePortGroup":{"type":"port","name":"WEB_PORTS"},"source":"10.0.0.0/8","log":false}}`), 1000); err != nil {
		t.Errorf("valid combination rejected: %v", err)
	}
}

func TestNatRoutesInterfaceChanges(t *testing.T) {
	ctx := baseContext()
	_, err := PrepareChange(*ctx, []byte(`{"type":"nat.rule.add","payload":{"description":"冲突映射","protocol":"tcp","inboundInterface":"eth0","externalPort":3389,"internalAddress":"10.10.10.99","internalPort":3389}}`), 1000)
	wantAppError(t, err, 409, "PORT_CONFLICT")
	_, err = PrepareChange(*ctx, []byte(`{"type":"nat.rule.add","payload":{"description":"错误接口","protocol":"tcp","inboundInterface":"eth99","externalPort":9000,"internalAddress":"10.10.10.99","internalPort":80}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	// disabled rule on the same port does not conflict
	nat := mustPrepare(t, ctx, `{"type":"nat.rule.add","payload":{"description":"测试 HTTPS 映射","protocol":"tcp","inboundInterface":"eth0","externalPort":9443,"internalAddress":"10.10.10.20","internalPort":443,"sourceCidr":"203.0.113.77/24"}}`, 1000)
	if nat.Title != "新增端口转发 #30" {
		t.Fatalf("nat title = %s", nat.Title)
	}
	if nat.Summary != "eth0 :9443/TCP → 10.10.10.20:443" {
		t.Fatalf("nat summary = %q", nat.Summary)
	}
	var natPayload NatRulePayload
	if err := nat.Action.Decode(&natPayload); err != nil {
		t.Fatal(err)
	}
	if natPayload.Rule.SourceCidr == nil || *natPayload.Rule.SourceCidr != "203.0.113.0/24" {
		t.Fatalf("sourceCidr not normalized: %#v", natPayload.Rule.SourceCidr)
	}
	if len(nat.Operations) != 7 {
		t.Fatalf("nat ops = %d: %#v", len(nat.Operations), nat.Operations)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"nat.rule.add","payload":{"description":"坏地址","protocol":"tcp","inboundInterface":"eth0","externalPort":9444,"internalAddress":"999.1.1.1","internalPort":443}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"nat.rule.toggle","payload":{"id":10,"enabled":true}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	off := mustPrepare(t, ctx, `{"type":"nat.rule.toggle","payload":{"id":10,"enabled":false}}`, 1000)
	if off.Operations[0].Op != "set" || strings.Join(off.Operations[0].Path, " ") != "nat destination rule 10 disable" {
		t.Fatalf("unexpected nat toggle: %#v", off.Operations)
	}
	del := mustPrepare(t, ctx, `{"type":"nat.rule.delete","payload":{"id":20}}`, 1000)
	if del.Title != "删除端口转发 #20" || del.Operations[0].Op != "delete" {
		t.Fatalf("unexpected nat delete: %#v", del)
	}

	_, err = PrepareChange(*ctx, []byte(`{"type":"route.add","payload":{"destination":"10.30.0.0/24","nextHop":"not-an-ip"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	route := mustPrepare(t, ctx, `{"type":"route.add","payload":{"destination":"10.30.0.5/24","nextHop":"10.10.10.254","description":"E2E 测试网段"}}`, 1000)
	if route.Title != "新增静态路由 10.30.0.0/24" {
		t.Fatalf("route title = %s", route.Title)
	}
	if len(route.Operations) != 2 || route.Operations[0].Value == nil || *route.Operations[0].Value != "10.10.10.254" {
		t.Fatalf("unexpected route ops: %#v", route.Operations)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"route.add","payload":{"destination":"192.168.50.0/24","nextHop":"10.10.10.253"}}`), 1000)
	wantAppError(t, err, 409, "ROUTE_EXISTS")
	_, err = PrepareChange(*ctx, []byte(`{"type":"route.add","payload":{"destination":"10.30.0.10/24","nextHop":"224.0.0.1"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	routeOn := mustPrepare(t, ctx, `{"type":"route.toggle","payload":{"destination":"192.168.50.0/24","enabled":true}}`, 1000)
	if routeOn.Operations[0].Op != "delete" || !strings.Contains(routeOn.Diff, "- delete protocols static route 192.168.50.0/24 disable") {
		t.Fatalf("unexpected route toggle: %#v\n%s", routeOn.Operations, routeOn.Diff)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"route.delete","payload":{"destination":"1.2.3.0/24"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	routeDel := mustPrepare(t, ctx, `{"type":"route.delete","payload":{"destination":"192.168.50.0/24"}}`, 1000)
	if routeDel.Title != "删除静态路由 192.168.50.0/24" {
		t.Fatalf("route delete title: %s", routeDel.Title)
	}

	iface := mustPrepare(t, ctx, `{"type":"interface.description.set","payload":{"name":"eth1","description":"LAN · 办公核心"}}`, 1000)
	if iface.Title != "修改接口 eth1 描述" || !strings.Contains(iface.Diff, "set interfaces ethernet eth1 description 'LAN · 办公核心'") {
		t.Fatalf("unexpected iface change: %s\n%s", iface.Title, iface.Diff)
	}
	if iface.Operations[0].Op != "set" || strings.Join(iface.Operations[0].Path, " ") != "interfaces ethernet eth1 description" {
		t.Fatalf("unexpected iface ops: %#v", iface.Operations)
	}
	if iface.Risk != "high" || !strings.Contains(iface.Summary, "释放并续租") || !strings.Contains(iface.Summary, "SSH/HTTP 会短暂中断") {
		t.Fatalf("ethernet description change must expose high disruption risk: %+v", iface)
	}
	ctx.Interfaces[1].Description = "LAN · 办公核心"
	clear := mustPrepare(t, ctx, `{"type":"interface.description.set","payload":{"name":"eth1","description":""}}`, 1000)
	if clear.Operations[0].Op != "delete" || !strings.HasPrefix(clear.Summary, "清空接口描述") || clear.Risk != "high" {
		t.Fatalf("unexpected clear change: %#v %s", clear.Operations, clear.Summary)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"interface.description.set","payload":{"name":"eth9","description":"x"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
}

func TestClientAndSecurityChanges(t *testing.T) {
	ctx := baseContext()
	block := mustPrepare(t, ctx, `{"type":"client.block","payload":{"clientId":"guest-iphone"}}`, 1000)
	if block.Title != "隔离终端 访客 iPhone 15" || block.Risk != "medium" {
		t.Fatalf("unexpected client block: %s/%s", block.Title, block.Risk)
	}
	var blockPayload ClientBlockPayload
	if err := block.Action.Decode(&blockPayload); err != nil {
		t.Fatal(err)
	}
	if blockPayload.Rule.ID != 70 || blockPayload.Rule.Chain != "forward" || blockPayload.Rule.Source == nil || *blockPayload.Rule.Source != "10.20.30.57" || blockPayload.Rule.ManagedBy == nil || *blockPayload.Rule.ManagedBy != "client" || !blockPayload.Rule.Log {
		t.Fatalf("unexpected client rule: %#v", blockPayload.Rule)
	}
	if len(block.Operations) != 4 {
		t.Fatalf("client block ops = %d, want action/description/source/log", len(block.Operations))
	}
	if block.Operations[1].Value == nil || *block.Operations[1].Value != "[VP:client:guest-iphone] 隔离终端 · 访客 iPhone 15" {
		got := "<nil>"
		if block.Operations[1].Value != nil {
			got = *block.Operations[1].Value
		}
		t.Fatalf("managed description tag missing: got %q op=%#v", got, block.Operations[1])
	}
	_, err := PrepareChange(*ctx, []byte(`{"type":"client.unblock","payload":{"clientId":"guest-iphone"}}`), 1000)
	wantAppError(t, err, 409, "NOT_BLOCKED")
	_, err = PrepareChange(*ctx, []byte(`{"type":"client.block","payload":{"clientId":"nope"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")

	live := baseContext()
	live.Mode = ModeLive
	liveBlock := mustPrepare(t, live, `{"type":"client.block","payload":{"clientId":"guest-iphone"}}`, 1000)
	if liveBlock.Kind != ActClientBlock || len(liveBlock.Operations) != 4 {
		t.Fatalf("live client block should use the managed forward rule: %+v", liveBlock)
	}

	_, err = PrepareChange(*ctx, []byte(`{"type":"security.block_source","payload":{"ip":"not-an-ip","reason":"测试"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	src := mustPrepare(t, ctx, `{"type":"security.block_source","payload":{"ip":"203.0.113.77","reason":"持续扫描","eventId":"evt-003"}}`, 1000)
	if src.Title != "封禁威胁源 203.0.113.77" || len(src.Operations) != 8 {
		t.Fatalf("unexpected source block: %s ops=%d", src.Title, len(src.Operations))
	}
	var sourcePayload SecurityBlockSourcePayload
	if err := src.Action.Decode(&sourcePayload); err != nil {
		t.Fatal(err)
	}
	if len(sourcePayload.Rules) != 2 || sourcePayload.Rules[0].Chain != "forward" || sourcePayload.Rules[1].Chain != "input" {
		t.Fatalf("unexpected source rules: %#v", sourcePayload.Rules)
	}
	if sourcePayload.Rules[0].ID != 70 || sourcePayload.Rules[1].ID != 70 {
		t.Fatalf("unexpected allocated ids: %d %d", sourcePayload.Rules[0].ID, sourcePayload.Rules[1].ID)
	}
	if !strings.HasPrefix(sourcePayload.GroupID, "sec-") || len(sourcePayload.GroupID) != 12 {
		t.Fatalf("unexpected group id: %s", sourcePayload.GroupID)
	}
	if sourcePayload.EventID != "evt-003" {
		t.Fatalf("event id not carried: %q", sourcePayload.EventID)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"security.block_source","payload":{"ip":"203.0.113.184","reason":"重复封禁"}}`), 1000)
	wantAppError(t, err, 409, "ALREADY_BLOCKED")
	unblock := mustPrepare(t, ctx, `{"type":"security.unblock_source","payload":{"groupId":"grp-seed-ssh"}}`, 1000)
	if unblock.Title != "解除封禁 198.51.100.77" {
		t.Fatalf("unblock title: %s", unblock.Title)
	}
	var unblockPayload SecurityUnblockSourcePayload
	if err := unblock.Action.Decode(&unblockPayload); err != nil {
		t.Fatal(err)
	}
	if len(unblockPayload.Rules) != 1 || unblockPayload.Rules[0].Chain != "input" || unblockPayload.Rules[0].ID != 50 {
		t.Fatalf("unexpected unblock rules: %#v", unblockPayload.Rules)
	}
	if len(unblock.Operations) != 1 || unblock.Operations[0].Op != "delete" {
		t.Fatalf("unexpected unblock ops: %#v", unblock.Operations)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"security.unblock_source","payload":{"groupId":"missing"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
}

func TestDhcpReservations(t *testing.T) {
	ctx := baseContext()
	base := `"hostname":"test-nas","mac":"A8:60:B6:1C:4E:99","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"`
	_, err := PrepareChange(*ctx, []byte(`{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.150","mac":"ZZ:ZZ"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.36"}}`), 1000)
	wantAppError(t, err, 409, "LEASE_CONFLICT")
	_, err = PrepareChange(*ctx, []byte(`{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.1"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.20.30.50"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	added := mustPrepare(t, ctx, `{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.150"}}`, 1000)
	if added.Title != "添加静态地址分配 test-nas" {
		t.Fatalf("title = %s", added.Title)
	}
	var payload DhcpReservationPayload
	if err := added.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(payload.Reservation.ID, "res-") || payload.Reservation.Mac != "A8:60:B6:1C:4E:99" {
		t.Fatalf("unexpected reservation: %#v", payload.Reservation)
	}
	if !strings.Contains(added.Diff, "+ set service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping res-") || !strings.Contains(added.Diff, "mac 'A8:60:B6:1C:4E:99'") {
		t.Fatalf("unexpected dhcp diff:\n%s", added.Diff)
	}
	// A second add with the same IP (different mac) collides once the first reservation exists.
	ctx.DHCP.Reservations = append(ctx.DHCP.Reservations, payload.Reservation)
	_, err = PrepareChange(*ctx, []byte(`{"type":"dhcp.reservation.add","payload":{`+base+`,"ip":"10.10.10.150","mac":"A8:60:B6:1C:4E:98"}}`), 1000)
	wantAppError(t, err, 409, "IP_RESERVED")
	deleted := mustPrepare(t, ctx, `{"type":"dhcp.reservation.delete","payload":{"id":"res-nas-finance"}}`, 1000)
	if deleted.Title != "删除静态地址分配 finance-nas" || len(deleted.Operations) != 1 || deleted.Operations[0].Op != "delete" {
		t.Fatalf("unexpected delete: %#v", deleted)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"dhcp.reservation.delete","payload":{"id":"res-nope"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
}

func TestWireGuardPeerLifecycle(t *testing.T) {
	ctx := baseContext()
	newKey := testKey(7)
	add := mustPrepare(t, ctx, `{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"phone-li","description":"李的手机","publicKey":"`+newKey+`","allowedIps":["10.88.0.5/32"],"endpoint":"vpn.example.test:51820","persistentKeepalive":25}}`, 1000)
	if add.Title != "添加 WireGuard 对等端 phone-li" || add.Risk != "medium" {
		t.Fatalf("unexpected add: %s/%s", add.Title, add.Risk)
	}
	var peerPayload WireGuardPeerPayload
	if err := add.Action.Decode(&peerPayload); err != nil {
		t.Fatal(err)
	}
	if peerPayload.Interface != "wg0" || peerPayload.Peer.Name != "phone-li" || peerPayload.Peer.Endpoint == nil || *peerPayload.Peer.Endpoint != "vpn.example.test:51820" || peerPayload.Peer.PersistentKeepalive == nil || *peerPayload.Peer.PersistentKeepalive != 25 {
		t.Fatalf("unexpected peer: %#v", peerPayload.Peer)
	}
	ops := ""
	for _, op := range add.Operations {
		ops += op.Op + " " + strings.Join(op.Path, " ") + "\n"
	}
	for _, want := range []string{
		"set interfaces wireguard wg0 peer phone-li public-key",
		"set interfaces wireguard wg0 peer phone-li allowed-ips",
		"set interfaces wireguard wg0 peer phone-li description",
		"set interfaces wireguard wg0 peer phone-li host-name",
		"set interfaces wireguard wg0 peer phone-li port",
		"set interfaces wireguard wg0 peer phone-li persistent-keepalive",
	} {
		if !strings.Contains(ops, want) {
			t.Errorf("missing op %q in:\n%s", want, ops)
		}
	}
	// IPv4 endpoint uses the `address` leaf; IPv6 is bracketed/canonicalised.
	ipAdd := mustPrepare(t, ctx, `{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"branch","publicKey":"`+testKey(8)+`","allowedIps":["10.88.0.6/32","fd00:0:0::2/128"],"endpoint":"198.51.100.9:51820"}}`, 1000)
	if err := ipAdd.Action.Decode(&peerPayload); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(peerPayload.Peer.AllowedIPs, ","); got != "10.88.0.6/32,fd00::2/128" {
		t.Fatalf("allowedIps not normalized: %s", got)
	}
	foundAddress := false
	for _, op := range ipAdd.Operations {
		if op.Op == "set" && strings.Join(op.Path, " ") == "interfaces wireguard wg0 peer branch address" && op.Value != nil && *op.Value == "198.51.100.9" {
			foundAddress = true
		}
	}
	if !foundAddress {
		t.Errorf("IPv4 endpoint should use address leaf: %#v", ipAdd.Operations)
	}
	v6 := mustPrepare(t, ctx, `{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"branch6","publicKey":"`+testKey(10)+`","allowedIps":["fd00::3/128"],"endpoint":"[FD00:0:0::1]:51820"}}`, 1000)
	if err := v6.Action.Decode(&peerPayload); err != nil {
		t.Fatal(err)
	}
	if peerPayload.Peer.Endpoint == nil || *peerPayload.Peer.Endpoint != "[fd00::1]:51820" {
		t.Fatalf("IPv6 endpoint not canonicalised: %v", peerPayload.Peer.Endpoint)
	}

	_, err := PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"laptop-chen","publicKey":"`+newKey+`","allowedIps":["10.88.0.5/32"]}}`), 1000)
	wantAppError(t, err, 409, "WIREGUARD_PEER_EXISTS")
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"dupkey","publicKey":"`+testKey(1)+`","allowedIps":["10.88.0.5/32"]}}`), 1000)
	wantAppError(t, err, 409, "WIREGUARD_KEY_CONFLICT")
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"badkey","publicKey":"not-a-key","allowedIps":["10.88.0.5/32"]}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"badcidr","publicKey":"`+newKey+`","allowedIps":["10.88.0.5"]}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.add","payload":{"interface":"wg0","name":"badendpoint","publicKey":"`+newKey+`","allowedIps":["10.88.0.5/32"],"endpoint":"vpn.example.test"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.add","payload":{"interface":"wg9","name":"x","publicKey":"`+newKey+`","allowedIps":["10.88.0.5/32"]}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")

	// Edit: change endpoint + keepalive + allowed IPs on nas-backup; psk flag and runtime fields preserved.
	edit := mustPrepare(t, ctx, `{"type":"wireguard.peer.edit","payload":{"interface":"wg0","name":"nas-backup","description":"财务 NAS 异地加密备份","publicKey":"`+testKey(2)+`","allowedIps":["10.88.0.3/32","10.88.0.4/32"],"endpoint":"198.51.100.25:51821","persistentKeepalive":0}}`, 1000)
	if edit.Title != "修改 WireGuard 对等端 nas-backup" {
		t.Fatalf("edit title = %s", edit.Title)
	}
	var editPayload WireGuardPeerEditPayload
	if err := edit.Action.Decode(&editPayload); err != nil {
		t.Fatal(err)
	}
	if !editPayload.Peer.PresharedKeyConfigured || editPayload.Peer.PersistentKeepalive != nil {
		t.Fatalf("edit must preserve psk and drop zero keepalive: %#v", editPayload.Peer)
	}
	editOps := ""
	for _, op := range edit.Operations {
		editOps += op.Op + " " + strings.Join(op.Path, " ") + "\n"
	}
	for _, want := range []string{
		"delete interfaces wireguard wg0 peer nas-backup address",
		"delete interfaces wireguard wg0 peer nas-backup port",
		"delete interfaces wireguard wg0 peer nas-backup persistent-keepalive",
		"set interfaces wireguard wg0 peer nas-backup allowed-ips",
		"set interfaces wireguard wg0 peer nas-backup address",
	} {
		if !strings.Contains(editOps, want) {
			t.Errorf("missing edit op %q in:\n%s", want, editOps)
		}
	}
	if strings.Contains(editOps, "public-key") {
		t.Errorf("unchanged public key should not be rewritten:\n%s", editOps)
	}
	if !strings.Contains(edit.Diff, "~ 修改 WireGuard 对等端 nas-backup（接口 wg0）") || !strings.Contains(edit.Diff, "- delete interfaces wireguard wg0 peer nas-backup address") {
		t.Errorf("unexpected edit diff:\n%s", edit.Diff)
	}
	// NO_CHANGE and key conflict
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.edit","payload":{"interface":"wg0","name":"nas-backup","description":"财务 NAS 异地加密备份","publicKey":"`+testKey(2)+`","allowedIps":["10.88.0.3/32"],"endpoint":"198.51.100.24:51820","persistentKeepalive":30}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.edit","payload":{"interface":"wg0","name":"nas-backup","publicKey":"`+testKey(1)+`","allowedIps":["10.88.0.3/32"]}}`), 1000)
	wantAppError(t, err, 409, "WIREGUARD_KEY_CONFLICT")

	del := mustPrepare(t, ctx, `{"type":"wireguard.peer.delete","payload":{"interface":"wg0","name":"nas-backup"}}`, 1000)
	if del.Title != "删除 WireGuard 对等端 nas-backup" || del.Risk != "high" || len(del.Operations) != 1 || !strings.Contains(del.Summary, "含预共享密钥") {
		t.Fatalf("unexpected peer delete: %#v", del)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"wireguard.peer.delete","payload":{"interface":"wg0","name":"missing"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
}

func TestDHCPDialectAndDeleteOps(t *testing.T) {
	res := DhcpReservation{ID: "res-1", Hostname: "x", IP: "10.10.10.50", Mac: "A8:60:B6:1C:4E:21", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24"}
	action := NewAction(ActDhcpReservationAdd, DhcpReservationPayload{Reservation: res})
	ops, err := OperationsForAction(action, OperationDialect{DHCPMacLeaf: "mac-address"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 2 || strings.Join(ops[1].Path, " ") != "service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping res-1 mac-address" {
		t.Fatalf("unexpected dialect ops: %#v", ops)
	}
	diff, err := DiffForAction(action, OperationDialect{DHCPMacLeaf: "mac-address"})
	if err != nil || !strings.Contains(diff, "mac-address 'A8:60:B6:1C:4E:21'") {
		t.Fatalf("unexpected dialect diff: %v\n%s", err, diff)
	}
	ops, err = OperationsForAction(action, OperationDialect{})
	if err != nil || strings.Join(ops[1].Path, " ") != "service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping res-1 mac" {
		t.Fatalf("default dialect should use mac: %v %#v", err, ops)
	}
}

func TestWireGuardKeyDerivation(t *testing.T) {
	pub, priv, err := GenerateWireGuardKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if !ValidateWireGuardKey(pub) || !ValidateWireGuardKey(priv) {
		t.Fatalf("generated keys invalid: %q %q", pub, priv)
	}
	derived, err := DeriveWireGuardPublicKey(priv)
	if err != nil || derived != pub {
		t.Fatalf("derive mismatch: %v %q != %q", err, derived, pub)
	}
	if ValidateWireGuardKey("") || ValidateWireGuardKey(base64.StdEncoding.EncodeToString(make([]byte, 32))) {
		t.Fatal("empty and all-zero keys must be rejected")
	}
}
