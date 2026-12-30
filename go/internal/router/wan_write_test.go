package router

import (
	"encoding/json"
	"strings"
	"testing"

	"vantage/internal/changes"
	"vantage/internal/vyos"
)

func TestLivePreparePPPoeEditUsesRedactedConfigAndGuardedOps(t *testing.T) {
	svc := wanLiveForTest(t, wanProductionConfigJSON, nil)
	input := []byte(`{"type":"pppoe.session.edit","payload":{"name":"pppoe1","description":"联通备用（维护窗口）","enabled":true,"mtu":1450}}`)
	prepared, err := svc.PrepareChange(t.Context(), input)
	if err != nil {
		t.Fatalf("PrepareChange: %v", err)
	}
	if prepared.Kind != changes.ActPPPoeSessionEdit || prepared.Risk != "high" || prepared.Summary != "说明、MTU、启用状态" {
		t.Fatalf("prepared mismatch: %+v", prepared)
	}
	raw, err := json.Marshal(prepared)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range wanForbiddenSecrets {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("prepared PPPoE edit leaked non-modeled or credential value %q", secret)
		}
	}
	var payload changes.PPPoeSessionEditPayload
	if err := prepared.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Previous.Name != "pppoe1" || payload.Previous.Enabled || payload.Previous.Description == "" || payload.Previous.MTU == nil || *payload.Previous.MTU != 1492 {
		t.Fatalf("previous session fields mismatch: %+v", payload.Previous)
	}
	if !payload.Session.Enabled || payload.Session.MTU == nil || *payload.Session.MTU != 1450 || payload.Session.Description != "联通备用（维护窗口）" {
		t.Fatalf("next session fields mismatch: %+v", payload.Session)
	}
	ops, err := changes.OperationsForAction(prepared.Action, changes.OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 3 {
		t.Fatalf("operations = %+v, want description+mtu+enable", ops)
	}
	wire := make([]vyos.Change, 0, len(ops))
	for _, op := range ops {
		path := strings.Join(op.Path, " ")
		if !strings.HasPrefix(path, "interfaces pppoe pppoe1 ") || strings.Contains(path, "authentication") || strings.Contains(path, "source-interface") {
			t.Fatalf("unexpected op path: %s", path)
		}
		change := vyos.Change{Action: op.Op, Path: op.Path}
		if op.Value != nil {
			change.Value = *op.Value
		}
		wire = append(wire, change)
	}
	if err := vyos.ValidateChanges(wire); err != nil {
		t.Fatalf("guard validator rejected generated PPPoE ops: %v", err)
	}
}

func TestLivePreparePPPoeMtuBelowConfiguredMRURejected(t *testing.T) {
	config := `{"interfaces":{"pppoe":{"pppoe0":{"source-interface":"eth0","description":"WAN1-Mobile","mtu":"1492","mru":"1492","authentication":{"username":"private-user","password":"private-pass"}}}}}`
	svc := wanLiveForTest(t, config, nil)
	_, err := svc.PrepareChange(t.Context(), []byte(`{"type":"pppoe.session.edit","payload":{"name":"pppoe0","description":"WAN1-Mobile","enabled":true,"mtu":1480}}`))
	if err == nil || !strings.Contains(err.Error(), "MRU 1492") {
		t.Fatalf("production-shaped explicit MRU must reject lower MTU in preflight, got %v", err)
	}
	_, err = svc.PrepareChange(t.Context(), []byte(`{"type":"pppoe.session.edit","payload":{"name":"pppoe0","description":"WAN1-Mobile","enabled":true,"mtu":1500}}`))
	if err == nil || !strings.Contains(err.Error(), "不支持在线改 MTU") {
		t.Fatalf("enabled production-shaped session must reject online MTU changes, got %v", err)
	}
	data, err := svc.Wan(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	session := wanSessionByName(t, data.Sessions, "pppoe0")
	if session.MRU == nil || *session.MRU != 1492 {
		t.Fatalf("read-only MRU observation missing: %+v", session)
	}
	if strings.Contains(mustJSON(t, data), "private-") {
		t.Fatalf("MRU projection must not leak credentials")
	}
}

func TestLivePreparePPPoeEditRejectsForgedCredentialFields(t *testing.T) {
	svc := wanLiveForTest(t, wanProductionConfigJSON, nil)
	for _, field := range []string{"password", "username", "authentication", "defaultRoute", "sourceInterface"} {
		input := []byte(`{"type":"pppoe.session.edit","payload":{"name":"pppoe0","description":"x","enabled":true,"mtu":1492,"` + field + `":"forged-secret-value"}}`)
		_, err := svc.PrepareChange(t.Context(), input)
		if err == nil {
			t.Fatalf("forged credential/unknown field %q accepted", field)
		}
		if strings.Contains(err.Error(), "forged-secret-value") {
			t.Fatalf("error leaked forged value: %v", err)
		}
	}
	_, err := svc.PrepareChange(t.Context(), []byte(`{"type":"pppoe.session.edit","payload":{"name":"pppoe9","description":"x","enabled":true,"mtu":1492}}`))
	if err == nil || !strings.Contains(err.Error(), "未找到") {
		t.Fatalf("missing session should be rejected clearly: %v", err)
	}
}
