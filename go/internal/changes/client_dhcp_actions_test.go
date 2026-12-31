package changes

import (
	"fmt"
	"strings"
	"testing"

	"vantage/internal/vyos"
)

func clientActionVyosChanges(ops []VyosOp) []vyos.Change {
	out := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		out = append(out, change)
	}
	return out
}

func mustValidateClientOps(t *testing.T, ops []VyosOp) {
	t.Helper()
	if err := vyos.ValidateChanges(clientActionVyosChanges(ops)); err != nil {
		t.Fatalf("guard allowlist rejected operations: %v\n%#v", err, ops)
	}
}

func TestLiveClientBlockValidatesTargetAndDuplicates(t *testing.T) {
	target := ClientDevice{ID: "target", Name: "Target", Hostname: "target", IP: "10.20.30.57", Mac: "8C:85:90:E2:14:9B", Online: true}
	cases := []struct {
		name   string
		ip     string
		mutate func(*PrepareContext)
		status int
		code   string
	}{
		{name: "empty ip", ip: "", status: 400, code: "VALIDATION_ERROR"},
		{name: "invalid ip", ip: "not-an-ip", status: 400, code: "VALIDATION_ERROR"},
		{name: "cidr not host", ip: "10.20.30.57/24", status: 400, code: "VALIDATION_ERROR"},
		{name: "unspecified", ip: "0.0.0.0", status: 400, code: "VALIDATION_ERROR"},
		{name: "multicast", ip: "224.0.0.1", status: 400, code: "VALIDATION_ERROR"},
		{name: "limited broadcast", ip: "255.255.255.255", status: 400, code: "VALIDATION_ERROR"},
		{name: "pool network", ip: "10.20.30.0", status: 400, code: "VALIDATION_ERROR"},
		{name: "pool broadcast", ip: "10.20.30.255", status: 400, code: "VALIDATION_ERROR"},
		{name: "dhcp gateway", ip: "10.10.10.1", status: 409, code: "PROTECTED_TARGET"},
		{name: "interface address", ip: "10.20.30.5", mutate: func(ctx *PrepareContext) {
			ctx.Interfaces[0].Addresses = []string{"10.20.30.5/24"}
		}, status: 409, code: "PROTECTED_TARGET"},
		{name: "management ip", ip: "192.0.2.10", mutate: func(ctx *PrepareContext) {
			ctx.InterfaceGuard.ManagementIPs = []string{"192.0.2.10"}
		}, status: 409, code: "PROTECTED_TARGET"},
		{name: "ipv6 interface address", ip: "fd00::1", mutate: func(ctx *PrepareContext) {
			ctx.Interfaces[0].Addresses = []string{"fd00::1/64"}
			if ctx.Firewall[ChainForward].IPv6 == nil {
				ctx.Firewall[ChainForward].IPv6 = &FirewallIPv6Chain{Configured: true, Rules: []FirewallRule{}}
			}
		}, status: 409, code: "PROTECTED_TARGET"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := baseContext()
			ctx.Mode = ModeLive
			client := target
			client.IP = tc.ip
			ctx.Clients = append(ctx.Clients, client)
			if tc.mutate != nil {
				tc.mutate(ctx)
			}
			_, err := PrepareChange(*ctx, []byte(`{"type":"client.block","payload":{"clientId":"target"}}`), 1000)
			wantAppError(t, err, tc.status, tc.code)
		})
	}

	ctx := baseContext()
	ctx.Mode = ModeLive
	blocked := mustPrepare(t, ctx, `{"type":"client.block","payload":{"clientId":"guest-iphone"}}`, 1000)
	if blocked.Risk != "medium" {
		t.Fatalf("client block risk = %s, want medium", blocked.Risk)
	}
	var payload ClientBlockPayload
	if err := blocked.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Rule.Family != FirewallFamilyIPv4 || payload.Rule.Chain != ChainForward || payload.Rule.ID != 70 ||
		payload.Rule.Source == nil || *payload.Rule.Source != "10.20.30.57" ||
		payload.Rule.ManagedBy == nil || *payload.Rule.ManagedBy != "client" ||
		payload.Rule.ClientID == nil || *payload.Rule.ClientID != "guest-iphone" ||
		payload.Rule.Action != "drop" || !payload.Rule.Log {
		t.Fatalf("unexpected live client rule: %+v", payload.Rule)
	}
	mustValidateClientOps(t, blocked.Operations)

	ctx.Firewall[ChainForward].Rules = append(ctx.Firewall[ChainForward].Rules, payload.Rule.FirewallRule)
	_, err := PrepareChange(*ctx, []byte(`{"type":"client.block","payload":{"clientId":"guest-iphone"}}`), 1000)
	wantAppError(t, err, 409, "ALREADY_BLOCKED")
}

func TestClientBlockIPv6AndManagedUnblock(t *testing.T) {
	ctx := baseContext()
	ctx.Mode = ModeLive
	ctx.Firewall[ChainForward].IPv6 = &FirewallIPv6Chain{Configured: true, Rules: []FirewallRule{}}
	ctx.Clients = append(ctx.Clients, ClientDevice{
		ID: "mac:aa:bb:cc:dd:ee:21", Name: "thinkpad-x1", Hostname: "thinkpad-x1",
		IP: "2400:bbbb::1001", Mac: "aa:bb:cc:dd:ee:21", Online: true,
	})
	prepared := mustPrepare(t, ctx, `{"type":"client.block","payload":{"clientId":"mac:aa:bb:cc:dd:ee:21"}}`, 1000)
	var payload ClientBlockPayload
	if err := prepared.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Rule.Family != FirewallFamilyIPv6 || payload.Rule.Chain != ChainForward || payload.Rule.ID != 10 ||
		payload.Rule.Source == nil || *payload.Rule.Source != "2400:bbbb::1001" || payload.Rule.Action != "drop" || !payload.Rule.Log {
		t.Fatalf("unexpected IPv6 client rule: %+v", payload.Rule)
	}
	if !strings.Contains(prepared.Diff, "+ set firewall ipv6 forward filter rule 10 source address '2400:bbbb::1001'") ||
		!strings.Contains(prepared.Diff, "[VP:client:mac:aa:bb:cc:dd:ee:21]") {
		t.Fatalf("unexpected IPv6 block diff:\n%s", prepared.Diff)
	}
	mustValidateClientOps(t, prepared.Operations)

	ctx.Firewall[ChainForward].IPv6.Rules = append(ctx.Firewall[ChainForward].IPv6.Rules, payload.Rule.FirewallRule)
	_, err := PrepareChange(*ctx, []byte(`{"type":"client.block","payload":{"clientId":"mac:aa:bb:cc:dd:ee:21"}}`), 1000)
	wantAppError(t, err, 409, "ALREADY_BLOCKED")

	unblock := mustPrepare(t, ctx, `{"type":"client.unblock","payload":{"clientId":"mac:aa:bb:cc:dd:ee:21"}}`, 1000)
	var unblockPayload ClientUnblockPayload
	if err := unblock.Action.Decode(&unblockPayload); err != nil {
		t.Fatal(err)
	}
	if unblockPayload.RuleID != 0 || len(unblockPayload.Rules) != 1 ||
		unblockPayload.Rules[0] != (ClientRuleRef{Chain: ChainForward, ID: 10, Family: FirewallFamilyIPv6}) {
		t.Fatalf("unexpected IPv6 unblock payload: %+v", unblockPayload)
	}
	if len(unblock.Operations) != 1 || strings.Join(unblock.Operations[0].Path, " ") != "firewall ipv6 forward filter rule 10" {
		t.Fatalf("unexpected IPv6 unblock ops: %#v", unblock.Operations)
	}
	if unblock.Diff != "- delete firewall ipv6 forward filter rule 10" {
		t.Fatalf("unexpected IPv6 unblock diff: %q", unblock.Diff)
	}
	mustValidateClientOps(t, unblock.Operations)

	unsupported := baseContext()
	unsupported.Clients = append(unsupported.Clients, ClientDevice{ID: "v6-only", Name: "v6-only", IP: "fd00::57"})
	_, err = PrepareChange(*unsupported, []byte(`{"type":"client.block","payload":{"clientId":"v6-only"}}`), 1000)
	wantAppError(t, err, 409, "IPV6_UNSUPPORTED")

	multi := baseContext()
	multi.Firewall[ChainForward].Rules = append(multi.Firewall[ChainForward].Rules, FirewallRule{
		ID: 70, Description: "隔离终端", Action: "drop", Source: Ptr("10.20.30.57"), Log: true,
		ManagedBy: Ptr("client"), ClientID: Ptr("guest-iphone"), Enabled: true, Family: FirewallFamilyIPv4,
	})
	multi.Firewall[ChainForward].IPv6 = &FirewallIPv6Chain{Configured: true, Rules: []FirewallRule{{
		ID: 10, Description: "隔离终端", Action: "drop", Source: Ptr("2400:bbbb::1001"), Log: true,
		ManagedBy: Ptr("client"), ClientID: Ptr("guest-iphone"), Enabled: true, Family: FirewallFamilyIPv6,
	}}}
	multi.Firewall[ChainInput].Rules = append(multi.Firewall[ChainInput].Rules, FirewallRule{
		ID: 80, Description: "已停用旧隔离", Action: "drop", Source: Ptr("10.20.30.57"),
		ManagedBy: Ptr("client"), ClientID: Ptr("guest-iphone"), Enabled: false, Family: FirewallFamilyIPv4,
	})
	multi.Firewall[ChainForward].Rules = append(multi.Firewall[ChainForward].Rules, FirewallRule{
		ID: 90, Description: "非托管规则", Action: "drop", Source: Ptr("10.20.30.57"), Enabled: true, Family: FirewallFamilyIPv4,
	})
	removed := mustPrepare(t, multi, `{"type":"client.unblock","payload":{"clientId":"guest-iphone"}}`, 1000)
	var removedPayload ClientUnblockPayload
	if err := removed.Action.Decode(&removedPayload); err != nil {
		t.Fatal(err)
	}
	if len(removedPayload.Rules) != 3 || removedPayload.RuleID != 70 {
		t.Fatalf("multi-rule unblock payload = %+v", removedPayload)
	}
	if len(removed.Operations) != 3 {
		t.Fatalf("multi-rule unblock ops = %#v", removed.Operations)
	}
	joined := ""
	for _, op := range removed.Operations {
		if op.Op != "delete" {
			t.Fatalf("unexpected unblock op: %#v", op)
		}
		joined += strings.Join(op.Path, " ") + "\n"
	}
	for _, want := range []string{
		"firewall ipv4 forward filter rule 70",
		"firewall ipv6 forward filter rule 10",
		"firewall ipv4 input filter rule 80",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("multi-rule unblock missing %q:\n%s", want, joined)
		}
	}
	mustValidateClientOps(t, removed.Operations)

	legacy := Action{Type: ActClientUnblock, Payload: []byte(`{"clientId":"guest-iphone","ruleId":70}`)}
	legacyOps, err := OperationsForAction(legacy, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if len(legacyOps) != 1 || strings.Join(legacyOps[0].Path, " ") != "firewall ipv4 forward filter rule 70" {
		t.Fatalf("legacy unblock ops = %#v", legacyOps)
	}
	legacyDiff, err := DiffForAction(legacy, OperationDialect{})
	if err != nil || legacyDiff != "- delete firewall ipv4 forward filter rule 70" {
		t.Fatalf("legacy unblock diff = %q, err=%v", legacyDiff, err)
	}
	mustValidateClientOps(t, legacyOps)
}

func TestDhcpReservationUpdateAndDialects(t *testing.T) {
	ctx := baseContext()
	updated := mustPrepare(t, ctx, `{"type":"dhcp.reservation.update","payload":{
		"id":"res-nas-finance","hostname":"finance-nas","ip":"10.10.10.21",
		"mac":"24:5e:be:0a:11:8c","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`, 1000)
	if updated.Kind != ActDhcpReservationUpdate || updated.Risk != "medium" {
		t.Fatalf("unexpected update metadata: %s/%s", updated.Kind, updated.Risk)
	}
	var payload DhcpReservationUpdatePayload
	if err := updated.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Previous.ID != "res-nas-finance" || payload.Reservation.ID != "res-nas-finance" ||
		payload.Reservation.IP != "10.10.10.21" || payload.Reservation.Mac != "24:5E:BE:0A:11:8C" {
		t.Fatalf("unexpected update payload: %+v", payload)
	}
	if len(updated.Operations) != 2 || !strings.HasSuffix(strings.Join(updated.Operations[1].Path, " "), "static-mapping res-nas-finance mac") {
		t.Fatalf("unexpected same-path update ops: %#v", updated.Operations)
	}
	mustValidateClientOps(t, updated.Operations)

	for _, dialect := range []OperationDialect{{}, {DHCPMacLeaf: "mac-address"}} {
		leaf := dialect.dhcpMacLeaf()
		ops, err := OperationsForAction(updated.Action, dialect)
		if err != nil {
			t.Fatal(err)
		}
		if len(ops) != 2 || !strings.HasSuffix(strings.Join(ops[1].Path, " "), "static-mapping res-nas-finance "+leaf) {
			t.Fatalf("unexpected %s update ops: %#v", leaf, ops)
		}
		mustValidateClientOps(t, ops)
		diff, err := DiffForAction(updated.Action, dialect)
		if err != nil || !strings.Contains(diff, leaf+" '24:5E:BE:0A:11:8C'") {
			t.Fatalf("unexpected %s update diff: %v\n%s", leaf, err, diff)
		}
	}

	added := mustPrepare(t, ctx, `{"type":"dhcp.reservation.add","payload":{
		"hostname":"new-nas","ip":"10.10.10.150","mac":"A8:60:B6:1C:4E:99",
		"networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`, 1000)
	for _, dialect := range []OperationDialect{{}, {DHCPMacLeaf: "mac-address"}} {
		ops, err := OperationsForAction(added.Action, dialect)
		if err != nil {
			t.Fatal(err)
		}
		if ops[1].Path[len(ops[1].Path)-1] != dialect.dhcpMacLeaf() {
			t.Fatalf("unexpected mac leaf: %#v", ops[1].Path)
		}
		mustValidateClientOps(t, ops)
	}

	live := baseContext()
	live.Mode = ModeLive
	live.DHCP.Reservations = []DhcpReservation{{
		ID: "finance-nas", Hostname: "finance-nas", IP: "10.10.10.20",
		Mac: "24:5E:BE:0A:11:8C", NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24",
	}}
	moved := mustPrepare(t, live, `{"type":"dhcp.reservation.update","payload":{
		"id":"finance-nas","hostname":"finance-nas-2","ip":"10.10.10.20",
		"mac":"24:5E:BE:0A:11:8C","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`, 1000)
	var movedPayload DhcpReservationUpdatePayload
	if err := moved.Action.Decode(&movedPayload); err != nil {
		t.Fatal(err)
	}
	if movedPayload.Previous.ID != "finance-nas" || movedPayload.Reservation.ID != "finance-nas-2" {
		t.Fatalf("live mapping id should follow hostname: %+v", movedPayload)
	}
	if len(moved.Operations) != 3 || moved.Operations[0].Op != "delete" ||
		!strings.HasSuffix(strings.Join(moved.Operations[0].Path, " "), "static-mapping finance-nas") ||
		!strings.HasSuffix(strings.Join(moved.Operations[1].Path, " "), "static-mapping finance-nas-2 ip-address") {
		t.Fatalf("unexpected renamed mapping ops: %#v", moved.Operations)
	}
	if !strings.Contains(moved.Diff, "- delete service dhcp-server shared-network-name LAN_OFFICE subnet 10.10.10.0/24 static-mapping finance-nas") {
		t.Fatalf("renamed mapping diff missing delete:\n%s", moved.Diff)
	}
	mustValidateClientOps(t, moved.Operations)

	_, err := PrepareChange(*live, []byte(`{"type":"dhcp.reservation.update","payload":{
		"id":"finance-nas","hostname":"finance-nas","ip":"10.10.10.20",
		"mac":"24:5E:BE:0A:11:8C","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
}

func TestDhcpReservationUpdateValidationAndConflicts(t *testing.T) {
	ctx := baseContext()
	ctx.DHCP.Reservations = append(ctx.DHCP.Reservations, DhcpReservation{
		ID: "other-res", Hostname: "other", IP: "10.10.10.40", Mac: "AA:BB:CC:DD:EE:10",
		NetworkName: "LAN_OFFICE", Subnet: "10.10.10.0/24",
	})
	base := `"id":"res-nas-finance","hostname":"finance-nas","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"`
	cases := []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{name: "ip reserved", body: `{` + base + `,"ip":"10.10.10.40","mac":"24:5E:BE:0A:11:8C"}`, status: 409, code: "IP_RESERVED"},
		{name: "mac reserved", body: `{` + base + `,"ip":"10.10.10.21","mac":"AA:BB:CC:DD:EE:10"}`, status: 409, code: "MAC_RESERVED"},
		{name: "hostname reserved", body: `{"id":"res-nas-finance","hostname":"other","ip":"10.10.10.21","mac":"24:5E:BE:0A:11:8C","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}`, status: 409, code: "HOSTNAME_RESERVED"},
		{name: "active lease", body: `{` + base + `,"ip":"10.10.10.36","mac":"24:5E:BE:0A:11:8C"}`, status: 409, code: "LEASE_CONFLICT"},
		{name: "gateway", body: `{` + base + `,"ip":"10.10.10.1","mac":"24:5E:BE:0A:11:8C"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "broadcast", body: `{` + base + `,"ip":"10.10.10.255","mac":"24:5E:BE:0A:11:8C"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "other subnet", body: `{` + base + `,"ip":"10.20.30.50","mac":"24:5E:BE:0A:11:8C"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "bad hostname", body: `{"id":"res-nas-finance","hostname":"bad_name","ip":"10.10.10.21","mac":"24:5E:BE:0A:11:8C","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "bad mac", body: `{` + base + `,"ip":"10.10.10.21","mac":"ZZ:ZZ"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "missing id", body: `{"hostname":"finance-nas","ip":"10.10.10.21","mac":"24:5E:BE:0A:11:8C","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "missing mac", body: `{"id":"res-nas-finance","hostname":"finance-nas","ip":"10.10.10.21","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "extra field", body: `{` + base + `,"ip":"10.10.10.21","mac":"24:5E:BE:0A:11:8C","extra":true}`, status: 400, code: "VALIDATION_ERROR"},
		{name: "unknown reservation", body: `{"id":"missing","hostname":"finance-nas","ip":"10.10.10.21","mac":"24:5E:BE:0A:11:8C","networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}`, status: 404, code: "NOT_FOUND"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			input := fmt.Sprintf(`{"type":"dhcp.reservation.update","payload":%s}`, tc.body)
			_, err := PrepareChange(*ctx, []byte(input), 1000)
			wantAppError(t, err, tc.status, tc.code)
		})
	}
}
