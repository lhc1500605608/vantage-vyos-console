package changes

import (
	"encoding/json"
	"strings"
	"testing"

	"vantage/internal/vyos"
)

func TestWanLoadBalancingAndPPPoeDistancePassGuarddAllowlist(t *testing.T) {
	ctx := PrepareContext{
		Mode: ModeLive,
		Interfaces: []InterfaceInfo{
			{Name: "br0", Type: "bridge"},
			{Name: "pppoe0", Type: "pppoe"},
			{Name: "pppoe1", Type: "pppoe"},
		},
	}

	// 1. PPPoE default-route-distance
	prepDist, err := PrepareChange(ctx, json.RawMessage(`{"type":"pppoe.distance.set","payload":{"name":"pppoe0","distance":10}}`), 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange pppoe.distance.set: %v", err)
	}
	distOps, err := OperationsForAction(prepDist.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vyos.ValidateChanges(toVyosChanges(distOps)); err != nil {
		t.Fatalf("pppoe.distance.set rejected by guardd allowlist: %v", err)
	}

	// 2. Dual-WAN weighted load balancing
	prepLB, err := PrepareChange(ctx, json.RawMessage(`{
		"type": "wan.load_balancing.upsert",
		"payload": {
			"mode": "weighted",
			"inboundInterface": "br0",
			"stickyInbound": true,
			"disableSourceNat": false,
			"interfaces": [
				{"interface": "pppoe0", "weight": 1, "nexthop": "dhcp", "pingTarget": "223.5.5.5", "failureCount": 3, "successCount": 2},
				{"interface": "pppoe1", "weight": 2, "nexthop": "dhcp", "pingTarget": "119.29.29.29", "failureCount": 3, "successCount": 2}
			]
		}
	}`), 1800000000000)
	if err != nil {
		t.Fatalf("PrepareChange wan.load_balancing.upsert: %v", err)
	}
	lbOps, err := OperationsForAction(prepLB.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vyos.ValidateChanges(toVyosChanges(lbOps)); err != nil {
		t.Fatalf("wan.load_balancing.upsert rejected by guardd allowlist: %v", err)
	}
	diff, _ := DiffForAction(prepLB.Action, OperationDialect{})
	for _, want := range []string{
		"load-balancing wan sticky-connections inbound",
		"load-balancing wan interface-health pppoe0 nexthop 'dhcp'",
		"load-balancing wan interface-health pppoe1 test 10 target '119.29.29.29'",
		"load-balancing wan rule 10 interface pppoe1 weight '2'",
	} {
		if !strings.Contains(diff, want) {
			t.Errorf("diff missing %q:\n%s", want, diff)
		}
	}

	// 3. Delete WAN load balancing
	prepDel, err := PrepareChange(ctx, json.RawMessage(`{"type":"wan.load_balancing.delete","payload":{}}`), 1800000000000)
	if err != nil {
		t.Fatal(err)
	}
	delOps, err := OperationsForAction(prepDel.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if err := vyos.ValidateChanges(toVyosChanges(delOps)); err != nil {
		t.Fatalf("wan.load_balancing.delete rejected by guardd allowlist: %v", err)
	}

	// 4. Negative check: user-defined custom scripts in load-balancing MUST stay blocked!
	bad := []vyos.Change{{
		Action: vyos.ActionSet,
		Path:   []string{"load-balancing", "wan", "interface-health", "pppoe0", "test", "10", "type"},
		Value:  "user-defined",
	}}
	if err := vyos.ValidateChanges(bad); err == nil {
		t.Fatalf("user-defined script test type unexpectedly passed allowlist")
	}
}
