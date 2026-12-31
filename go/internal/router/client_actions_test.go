package router

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"vantage/internal/changes"
	"vantage/internal/vyos"
)

func newFixtureLive(t *testing.T) (*LiveService, *fakeVyos) {
	t.Helper()
	fake := newFakeVyos(t)
	fake.setConfig(decodeTestConfig(t, productionLiveConfigJSON))
	live := newTestLive(t, fake, LiveOptions{
		Facts: fixtureFacts(t),
		Now:   func() time.Time { return fixtureNow },
	})
	return live, fake
}

func fixtureFirewallRules(config configMap, family, chain string) configMap {
	return asObj(asObj(asObj(asObj(asObj(config["firewall"])[family])[chain])["filter"])["rule"])
}

func validateRouterOps(t *testing.T, ops []changes.VyosOp) {
	t.Helper()
	if err := vyos.ValidateChanges(opsToVyosChanges(ops)); err != nil {
		t.Fatalf("guard allowlist rejected operations: %v\n%#v", err, ops)
	}
}

func TestLiveClientBlockAndUnblockWorkflow(t *testing.T) {
	live, fake := newFixtureLive(t)
	ctx := context.Background()
	clientID := "mac:aa:bb:cc:dd:ee:01"

	prepared, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"client.block","payload":{"clientId":"`+clientID+`"}}`))
	if err != nil {
		t.Fatalf("prepare live block: %v", err)
	}
	if prepared.Title != "隔离终端 laptop-chen" || prepared.Risk != "medium" {
		t.Fatalf("unexpected live block metadata: %s/%s", prepared.Title, prepared.Risk)
	}
	var blockPayload changes.ClientBlockPayload
	if err := prepared.Action.Decode(&blockPayload); err != nil {
		t.Fatal(err)
	}
	if blockPayload.Rule.ID != 50 || blockPayload.Rule.Family != changes.FirewallFamilyIPv4 ||
		blockPayload.Rule.Chain != changes.ChainForward || blockPayload.Rule.Action != "drop" ||
		blockPayload.Rule.Source == nil || *blockPayload.Rule.Source != "192.168.10.101" ||
		blockPayload.Rule.ManagedBy == nil || *blockPayload.Rule.ManagedBy != "client" ||
		blockPayload.Rule.ClientID == nil || *blockPayload.Rule.ClientID != clientID || !blockPayload.Rule.Log {
		t.Fatalf("unexpected live block rule: %+v", blockPayload.Rule)
	}
	validateRouterOps(t, prepared.Operations)
	if !strings.Contains(prepared.Diff, "[VP:client:"+clientID+"]") {
		t.Fatalf("review diff must expose the managed tag:\n%s", prepared.Diff)
	}
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"client.unblock","payload":{"clientId":"`+clientID+`"}}`))
	wantLiveAppErr(t, err, 409, "NOT_BLOCKED")

	fixtureFirewallRules(fake.config, "ipv4", "forward")["50"] = map[string]any{
		"action":      "drop",
		"description": changes.RouterRuleDescription(blockPayload.Rule.FirewallRule),
		"source":      map[string]any{"address": *blockPayload.Rule.Source},
		"log":         map[string]any{},
	}
	clients, err := live.Clients(ctx)
	if err != nil {
		t.Fatalf("clients after block: %v", err)
	}
	foundQuarantined := false
	for _, id := range clients.QuarantinedIDs {
		if id == clientID {
			foundQuarantined = true
		}
	}
	if !foundQuarantined {
		t.Fatalf("live client %s missing from quarantinedIds: %v", clientID, clients.QuarantinedIDs)
	}
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"client.block","payload":{"clientId":"`+clientID+`"}}`))
	wantLiveAppErr(t, err, 409, "ALREADY_BLOCKED")

	unblock, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"client.unblock","payload":{"clientId":"`+clientID+`"}}`))
	if err != nil {
		t.Fatalf("prepare live unblock: %v", err)
	}
	var unblockPayload changes.ClientUnblockPayload
	if err := unblock.Action.Decode(&unblockPayload); err != nil {
		t.Fatal(err)
	}
	if len(unblockPayload.Rules) != 1 || unblockPayload.Rules[0] != (changes.ClientRuleRef{Chain: changes.ChainForward, ID: 50, Family: changes.FirewallFamilyIPv4}) {
		t.Fatalf("unexpected live unblock payload: %+v", unblockPayload)
	}
	if len(unblock.Operations) != 1 || unblock.Operations[0].Op != "delete" ||
		strings.Join(unblock.Operations[0].Path, " ") != "firewall ipv4 forward filter rule 50" {
		t.Fatalf("unexpected live unblock ops: %#v", unblock.Operations)
	}
	validateRouterOps(t, unblock.Operations)
}

func TestLiveIPv6ClientBlockAndQuarantineDetection(t *testing.T) {
	live, fake := newFixtureLive(t)
	ctx := context.Background()
	clientID := "mac:aa:bb:cc:dd:ee:21"

	prepared, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"client.block","payload":{"clientId":"`+clientID+`"}}`))
	if err != nil {
		t.Fatalf("prepare live IPv6 block: %v", err)
	}
	var blockPayload changes.ClientBlockPayload
	if err := prepared.Action.Decode(&blockPayload); err != nil {
		t.Fatal(err)
	}
	if blockPayload.Rule.ID != 20 || blockPayload.Rule.Family != changes.FirewallFamilyIPv6 ||
		blockPayload.Rule.Source == nil || *blockPayload.Rule.Source != "2400:bbbb::1001" ||
		blockPayload.Rule.Action != "drop" || !blockPayload.Rule.Log || blockPayload.Rule.Chain != changes.ChainForward {
		t.Fatalf("unexpected IPv6 block rule: %+v", blockPayload.Rule)
	}
	validateRouterOps(t, prepared.Operations)
	for _, op := range prepared.Operations {
		if strings.HasPrefix(strings.Join(op.Path, " "), "firewall ipv4") {
			t.Fatalf("IPv6 block must not emit IPv4 rules: %#v", op)
		}
	}
	if !strings.Contains(prepared.Diff, "+ set firewall ipv6 forward filter rule 20 source address '2400:bbbb::1001'") {
		t.Fatalf("unexpected IPv6 block diff:\n%s", prepared.Diff)
	}

	fixtureFirewallRules(fake.config, "ipv6", "forward")["20"] = map[string]any{
		"action":      "drop",
		"description": changes.RouterRuleDescription(blockPayload.Rule.FirewallRule),
		"source":      map[string]any{"address": *blockPayload.Rule.Source},
		"log":         map[string]any{},
	}
	clients, err := live.Clients(ctx)
	if err != nil {
		t.Fatalf("clients after IPv6 block: %v", err)
	}
	found := false
	for _, id := range clients.QuarantinedIDs {
		if id == clientID {
			found = true
		}
	}
	if !found {
		t.Fatalf("IPv6 managed rule not reported in quarantinedIds: %v", clients.QuarantinedIDs)
	}
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"client.block","payload":{"clientId":"`+clientID+`"}}`))
	wantLiveAppErr(t, err, 409, "ALREADY_BLOCKED")

	unblock, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"client.unblock","payload":{"clientId":"`+clientID+`"}}`))
	if err != nil {
		t.Fatalf("prepare live IPv6 unblock: %v", err)
	}
	if len(unblock.Operations) != 1 || strings.Join(unblock.Operations[0].Path, " ") != "firewall ipv6 forward filter rule 20" {
		t.Fatalf("unexpected IPv6 unblock ops: %#v", unblock.Operations)
	}
	validateRouterOps(t, unblock.Operations)
}

func TestLiveDhcpReservationUpdateUsesObservedLeases(t *testing.T) {
	live := productionLive(t, nil, nil)
	ctx := context.Background()

	_, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"dhcp.reservation.add","payload":{
		"hostname":"lease-conflict","ip":"192.168.10.101","mac":"aa:bb:cc:dd:ee:99",
		"networkName":"LAN_OFFICE","subnet":"192.168.10.0/24"}}`))
	wantLiveAppErr(t, err, 409, "LEASE_CONFLICT")

	updated, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"dhcp.reservation.update","payload":{
		"id":"camera","hostname":"camera","ip":"192.168.10.150","mac":"aa:bb:cc:dd:ee:05",
		"networkName":"LAN_OFFICE","subnet":"192.168.10.0/24"}}`))
	if err != nil {
		t.Fatalf("prepare live reservation update: %v", err)
	}
	var updatePayload changes.DhcpReservationUpdatePayload
	if err := updated.Action.Decode(&updatePayload); err != nil {
		t.Fatal(err)
	}
	if updatePayload.Previous.ID != "camera" || updatePayload.Reservation.ID != "camera" ||
		updatePayload.Reservation.IP != "192.168.10.150" || updatePayload.Reservation.Mac != "AA:BB:CC:DD:EE:05" {
		t.Fatalf("unexpected live update payload: %+v", updatePayload)
	}
	if len(updated.Operations) != 2 {
		t.Fatalf("same-path update should set two leaves: %#v", updated.Operations)
	}
	validateRouterOps(t, updated.Operations)
	if !strings.Contains(updated.Diff, "static-mapping camera ip-address '192.168.10.150'") ||
		!strings.Contains(updated.Diff, "static-mapping camera mac 'AA:BB:CC:DD:EE:05'") {
		t.Fatalf("unexpected live update diff:\n%s", updated.Diff)
	}

	moved, err := live.PrepareChange(ctx, json.RawMessage(`{"type":"dhcp.reservation.update","payload":{
		"id":"camera","hostname":"camera-new","ip":"192.168.10.150","mac":"aa:bb:cc:dd:ee:05",
		"networkName":"LAN_OFFICE","subnet":"192.168.10.0/24"}}`))
	if err != nil {
		t.Fatalf("prepare live reservation rename: %v", err)
	}
	if len(moved.Operations) != 3 || moved.Operations[0].Op != "delete" ||
		strings.Join(moved.Operations[0].Path, " ") != "service dhcp-server shared-network-name LAN_OFFICE subnet 192.168.10.0/24 static-mapping camera" ||
		!strings.HasSuffix(strings.Join(moved.Operations[1].Path, " "), "static-mapping camera-new ip-address") {
		t.Fatalf("unexpected live rename ops: %#v", moved.Operations)
	}
	validateRouterOps(t, moved.Operations)

	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"dhcp.reservation.update","payload":{
		"id":"camera","hostname":"camera","ip":"192.168.10.101","mac":"aa:bb:cc:dd:ee:05",
		"networkName":"LAN_OFFICE","subnet":"192.168.10.0/24"}}`))
	wantLiveAppErr(t, err, 409, "LEASE_CONFLICT")
	_, err = live.PrepareChange(ctx, json.RawMessage(`{"type":"dhcp.reservation.update","payload":{
		"id":"camera","hostname":"camera","ip":"192.168.10.105","mac":"aa:bb:cc:dd:ee:05",
		"networkName":"LAN_OFFICE","subnet":"192.168.10.0/24"}}`))
	wantLiveAppErr(t, err, 409, "NO_CHANGE")
}

func TestDemoDhcpReservationUpdateApplied(t *testing.T) {
	env := newTestEnv(t, 90)
	ctx := context.Background()
	update := env.stage(t, `{"type":"dhcp.reservation.update","payload":{
		"id":"res-nas-finance","hostname":"finance-nas","ip":"10.10.10.219","mac":"24:5E:BE:0A:11:8C",
		"networkName":"LAN_OFFICE","subnet":"10.10.10.0/24"}}`)
	if update.Kind != changes.ActDhcpReservationUpdate {
		t.Fatalf("unexpected change kind: %s", update.Kind)
	}
	env.applyAndConfirm(t, update.ID)
	data, err := env.demo.DHCP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, reservation := range data.Reservations {
		if reservation.ID == "res-nas-finance" {
			found = true
			if reservation.IP != "10.10.10.219" || reservation.Hostname != "finance-nas" {
				t.Fatalf("reservation not updated: %+v", reservation)
			}
		}
	}
	if !found {
		t.Fatalf("updated reservation missing from demo DHCP")
	}
	for _, lease := range data.Leases {
		if lease.IP == "10.10.10.20" && lease.IsStatic {
			t.Fatalf("old reservation IP should no longer be marked static: %+v", lease)
		}
	}
}
