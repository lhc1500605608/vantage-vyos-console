package changes

import (
	"encoding/json"
	"strings"
	"testing"
)

func pppoeWriteContext() *PrepareContext {
	ctx := baseContext()
	ctx.PPPoeSessions = []PPPoeSessionSettings{
		{Name: "pppoe0", Description: "电信主用", Enabled: true, MTU: Ptr(1492)},
		{Name: "pppoe1", Description: "联通备用", Enabled: false, MTU: Ptr(1492)},
	}
	return ctx
}

func pppoeEditInput(t *testing.T, payload map[string]any) []byte {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"type": ActPPPoeSessionEdit, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func pppoeDraft(name, description string, enabled bool, mtu any) map[string]any {
	return map[string]any{"name": name, "description": description, "enabled": enabled, "mtu": mtu}
}

func TestPPPoeSessionEditOnlyEmitsWritableMetadataLeaves(t *testing.T) {
	ctx := pppoeWriteContext()
	prepared, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "  电信主用（办公）  ", false, 1400)), 1700000000000)
	if err != nil {
		t.Fatalf("PrepareChange: %v", err)
	}
	if prepared.Kind != ActPPPoeSessionEdit || prepared.Risk != "high" || !strings.Contains(prepared.Title, "pppoe0") || prepared.Summary != "说明、MTU、启用状态" {
		t.Fatalf("unexpected prepared record: %+v", prepared)
	}
	var payload PPPoeSessionEditPayload
	if err := prepared.Action.Decode(&payload); err != nil {
		t.Fatal(err)
	}
	if payload.Previous.Name != "pppoe0" || payload.Previous.Description != "电信主用" || !payload.Previous.Enabled || !intPtrEqual(payload.Previous.MTU, Ptr(1492)) {
		t.Fatalf("previous snapshot mismatch: %+v", payload.Previous)
	}
	if payload.Session.Description != "电信主用（办公）" || payload.Session.Enabled || payload.Session.MTU == nil || *payload.Session.MTU != 1400 {
		t.Fatalf("next snapshot mismatch: %+v", payload.Session)
	}
	wantOps := []VyosOp{
		{Op: "set", Path: []string{"interfaces", "pppoe", "pppoe0", "description"}, Value: Ptr("电信主用（办公）")},
		{Op: "set", Path: []string{"interfaces", "pppoe", "pppoe0", "mtu"}, Value: Ptr("1400")},
		{Op: "set", Path: []string{"interfaces", "pppoe", "pppoe0", "disable"}},
	}
	if len(prepared.Operations) != len(wantOps) {
		t.Fatalf("operations = %+v, want %+v", prepared.Operations, wantOps)
	}
	for i, want := range wantOps {
		got := prepared.Operations[i]
		if got.Op != want.Op || strings.Join(got.Path, " ") != strings.Join(want.Path, " ") || strDeref(got.Value) != strDeref(want.Value) {
			t.Errorf("op[%d] = %+v, want %+v", i, got, want)
		}
		if len(got.Path) != 4 || got.Path[0] != "interfaces" || got.Path[1] != "pppoe" {
			t.Errorf("op[%d] outside constrained pppoe leaves: %+v", i, got)
		}
	}
	ops, err := OperationsForAction(prepared.Action, OperationDialect{})
	if err != nil || len(ops) != len(wantOps) {
		t.Fatalf("OperationsForAction = %+v, %v", ops, err)
	}
	diff, err := DiffForAction(prepared.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"认证配置不变", "~ set interfaces pppoe pppoe0 description '电信主用（办公）'", "~ set interfaces pppoe pppoe0 mtu 1400", "+ set interfaces pppoe pppoe0 disable"} {
		if !strings.Contains(diff, want) {
			t.Errorf("diff missing %q:\n%s", want, diff)
		}
	}
	for _, forbidden := range []string{"authentication", "password", "username", "source-interface", "address", "ipv6", "default-route"} {
		if strings.Contains(diff, forbidden) {
			t.Errorf("diff unexpectedly references %q:\n%s", forbidden, diff)
		}
	}
}

func TestPPPoeSessionEditRiskAndLeafChanges(t *testing.T) {
	ctx := pppoeWriteContext()
	cases := []struct {
		name, payloadName, desc string
		enabled                 bool
		mtu                     any
		risk, title             string
		wantOps                 []string
	}{
		{"description only", "pppoe0", "新说明", true, 1492, "low", "更新 PPPoE 会话 pppoe0", []string{"set interfaces pppoe pppoe0 description 新说明"}},
		{"clear description", "pppoe0", "", true, 1492, "low", "更新 PPPoE 会话 pppoe0", []string{"delete interfaces pppoe pppoe0 description"}},
		{"clear mtu on disabled session", "pppoe1", "联通备用", false, nil, "medium", "更新 PPPoE 会话 pppoe1", []string{"delete interfaces pppoe pppoe1 mtu"}},
		{"enable backup", "pppoe1", "联通备用", true, 1492, "high", "更新 PPPoE 会话 pppoe1", []string{"delete interfaces pppoe pppoe1 disable"}},
		{"disable primary", "pppoe0", "电信主用", false, 1492, "high", "更新 PPPoE 会话 pppoe0", []string{"set interfaces pppoe pppoe0 disable"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			prepared, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft(tc.payloadName, tc.desc, tc.enabled, tc.mtu)), 1000)
			if err != nil {
				t.Fatal(err)
			}
			if prepared.Risk != tc.risk || prepared.Title != tc.title {
				t.Errorf("risk/title = %s/%s, want %s/%s", prepared.Risk, prepared.Title, tc.risk, tc.title)
			}
			if len(prepared.Operations) != len(tc.wantOps) {
				t.Fatalf("operations = %+v", prepared.Operations)
			}
			for i, op := range prepared.Operations {
				got := op.Op + " " + strings.Join(op.Path, " ")
				if op.Value != nil {
					got += " " + *op.Value
				}
				if got != tc.wantOps[i] {
					t.Errorf("op[%d] = %q, want %q", i, got, tc.wantOps[i])
				}
			}
			diff, err := DiffForAction(prepared.Action, OperationDialect{})
			if err != nil || diff == "" {
				t.Fatalf("DiffForAction: %q, %v", diff, err)
			}
		})
	}
}

func TestPPPoeSessionEditRejectsNoChangeMissingUnsupportedAndInvalid(t *testing.T) {
	ctx := pppoeWriteContext()
	_, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", " 电信主用 ", true, 1492)), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	_, err = PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe9", "不存在", true, 1492)), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	_, err = PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("eth0", "非法接口", true, 1492)), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe00000", "非法名称", true, 1492)), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")

	for _, mtu := range []any{575, 9001, -1, 0, "1492", 1492.5} {
		_, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", true, mtu)), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
	for _, desc := range []string{strings.Repeat("长", 61), "bad\nline", "bad\x00nul"} {
		_, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", desc, true, 1492)), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
	}
	for _, boundary := range []int{576, 9000} {
		if _, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "边界", false, boundary)), 1000); err != nil {
			t.Errorf("mtu %d should be accepted: %v", boundary, err)
		}
	}
	// Credential or unknown fields must never be accepted as part of this draft.
	for _, field := range []string{"password", "username", "authentication", "sourceInterface", "defaultRoute", "ipv6Enabled"} {
		draft := pppoeDraft("pppoe0", "尝试修改凭据", true, 1492)
		draft[field] = "never-echo-this-secret"
		_, err := PrepareChange(*ctx, pppoeEditInput(t, draft), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
		if err != nil && strings.Contains(err.Error(), "never-echo-this-secret") {
			t.Fatalf("rejection echoed a secret value: %v", err)
		}
	}
	missing := map[string]any{"name": "pppoe0", "description": "缺少mtu", "enabled": true}
	_, err = PrepareChange(*ctx, pppoeEditInput(t, missing), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	// There is no add/delete action in the narrow slice.
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.session.add","payload":{"name":"pppoe2"}}`), 1000)
	wantAppError(t, err, 400, "UNSUPPORTED_CHANGE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.session.delete","payload":{"name":"pppoe0"}}`), 1000)
	wantAppError(t, err, 409, "SESSION_ENABLED")
	// Disabled sessions are deletable, but only through guarded deletion.
	prepared, err := PrepareChange(*ctx, []byte(`{"type":"pppoe.session.delete","payload":{"name":"pppoe1"}}`), 1000)
	if err != nil || prepared.Kind != ActPPPoeSessionDelete || len(prepared.Operations) != 1 || prepared.Operations[0].Op != "delete" || len(prepared.Operations[0].Path) != 3 {
		t.Fatalf("disabled delete prepare mismatch: %+v %v", prepared, err)
	}
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.session.delete","payload":{"name":"pppoe9"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.session.delete","payload":{"name":"pppoe1","extra":true}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
}

func TestPPPoePairedMtuMruOnlyForDisabledSession(t *testing.T) {
	ctx := pppoeWriteContext()
	ctx.PPPoeSessions[1].MRU = Ptr(1492)
	input := func(name string, mtu, mru int) []byte {
		raw, _ := json.Marshal(map[string]any{"type": ActPPPoeMTUSet, "payload": map[string]any{"name": name, "mtu": mtu, "mru": mru}})
		return raw
	}
	_, err := PrepareChange(*ctx, input("pppoe0", 1480, 1480), 1000)
	wantAppError(t, err, 409, "SESSION_ENABLED")
	prepared, err := PrepareChange(*ctx, input("pppoe1", 1480, 1480), 1000)
	if err != nil || prepared.Kind != ActPPPoeMTUSet || prepared.Risk != "medium" || len(prepared.Operations) != 2 {
		t.Fatalf("disabled paired MTU/MRU prepare mismatch: %+v %v", prepared, err)
	}
	if *prepared.Operations[0].Value != "1480" || *prepared.Operations[1].Value != "1480" || prepared.Operations[0].Path[3] != "mtu" || prepared.Operations[1].Path[3] != "mru" {
		t.Fatalf("paired operations mismatch: %+v", prepared.Operations)
	}
	diff, err := DiffForAction(prepared.Action, OperationDialect{})
	if err != nil || !strings.Contains(diff, "set interfaces pppoe pppoe1 mtu 1480") || !strings.Contains(diff, "set interfaces pppoe pppoe1 mru 1480") {
		t.Fatalf("paired diff mismatch: %s %v", diff, err)
	}
	_, err = PrepareChange(*ctx, input("pppoe1", 1400, 1492), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, input("pppoe1", 1492, 1492), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.mtu.set","payload":{"name":"pppoe1","mtu":1480,"mru":1480,"extra":1}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
}

func TestPPPoeActiveSessionCannotChangeMtuOnline(t *testing.T) {
	ctx := pppoeWriteContext()
	// pppoe0 is enabled and pppoe1 disabled. Increasing above MRU is still
	// forbidden while active because VyOS updates the kernel MTU in place
	// without restarting pppd/renegotiating MRU.
	_, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", true, 1500)), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	if err == nil || !strings.Contains(err.Error(), "不支持在线改 MTU") {
		t.Fatalf("active online MTU must be rejected with explicit safety reason: %v", err)
	}
	// Lowering while keeping enabled is rejected by the same online rule.
	_, err = PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", true, 1400)), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	// Disabling in the same atomic change permits MTU adjustment; final pppd
	// configuration is disabled and applied after the commit.
	prepared, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", false, 1480)), 1000)
	if err != nil {
		t.Fatalf("disable + MTU in one change should be accepted for a stopped session: %v", err)
	}
	if prepared.Risk != "high" || len(prepared.Operations) != 2 || prepared.Operations[0].Path[3] != "mtu" || prepared.Operations[1].Path[3] != "disable" {
		t.Fatalf("disable+MTU operations mismatch: risk=%s ops=%+v", prepared.Risk, prepared.Operations)
	}
	// A disabled session may be edited, including MTU, before a later enable.
	prepared, err = PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe1", "联通备用", false, 1400)), 1000)
	if err != nil || prepared.Risk != "medium" || len(prepared.Operations) != 1 {
		t.Fatalf("disabled session MTU edit mismatch: prepared=%+v err=%v", prepared, err)
	}
}

func TestPPPoeMtuCannotGoBelowExplicitMRU(t *testing.T) {
	ctx := pppoeWriteContext()
	ctx.PPPoeSessions[0].MRU = Ptr(1492)
	ctx.PPPoeSessions[0].Enabled = false
	_, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", true, 1480)), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	if err == nil || !strings.Contains(err.Error(), "MRU 1492") {
		t.Fatalf("error must explain explicit MRU constraint: %v", err)
	}
	// Equal to the existing value is a no-op, not an MRU validation error.
	_, err = PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", false, 1492)), 1000)
	wantAppError(t, err, 409, "NO_CHANGE")
	// Increasing above the explicit MRU remains representable for a disabled session.
	preparedHigher, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "电信主用", false, 1500)), 1000)
	if err != nil {
		t.Fatalf("MTU 1500 should pass preflight when explicit MRU is 1492: %v", err)
	}
	if len(preparedHigher.Operations) != 1 || preparedHigher.Operations[0].Path[3] != "mtu" {
		t.Fatalf("MTU change operation must touch only mtu, never MRU: %+v", preparedHigher.Operations)
	}
	// Explicit MRU context must never enter the persisted action payload/JSON.
	prepared, err := PrepareChange(*ctx, pppoeEditInput(t, pppoeDraft("pppoe0", "新说明", false, 1492)), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(prepared.Action.Payload), "mru") || strings.Contains(string(prepared.Action.Payload), `"MRU"`) {
		t.Fatalf("read-only MRU context leaked into action payload: %s", prepared.Action.Payload)
	}
}

func TestPPPoeSessionOperationsDefendAgainstForgedActions(t *testing.T) {
	previous := PPPoeSessionSettings{Name: "pppoe0", Enabled: true}
	next := previous
	next.Description = "changed"
	action := NewAction(ActPPPoeSessionEdit, PPPoeSessionEditPayload{Session: next, Previous: previous})
	ops, err := OperationsForAction(action, OperationDialect{})
	if err != nil || len(ops) != 1 || ops[0].Value == nil || *ops[0].Value != "changed" {
		t.Fatalf("valid action failed: %+v %v", ops, err)
	}
	forged := []PPPoeSessionEditPayload{
		{Session: PPPoeSessionSettings{Name: "eth0"}, Previous: previous},
		{Session: PPPoeSessionSettings{Name: "pppoe1"}, Previous: previous},
		{Session: previous, Previous: previous},
	}
	for i, payload := range forged {
		rawAction := NewAction(ActPPPoeSessionEdit, payload)
		if _, err := OperationsForAction(rawAction, OperationDialect{}); err == nil {
			t.Errorf("forged[%d] should be refused", i)
		}
		if _, err := DiffForAction(rawAction, OperationDialect{}); err == nil {
			t.Errorf("forged[%d] diff should be refused", i)
		}
	}
}
