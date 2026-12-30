package changes

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func pppoeCreateContext() *PrepareContext {
	ctx := pppoeWriteContext()
	ctx.Interfaces = []InterfaceInfo{{Name: "eth0"}, {Name: "eth1"}, {Name: "pppoe0"}}
	ctx.HasSecret = func(name string) (bool, error) {
		switch name {
		case "mobile_user_ref", "mobile_pass_ref":
			return true, nil
		case "vault_error_ref":
			return false, errors.New("vault unavailable")
		default:
			return false, nil
		}
	}
	return ctx
}

func createInput(t *testing.T, extra map[string]any) []byte {
	t.Helper()
	payload := map[string]any{"name": "pppoe2", "description": "新建备用会话", "sourceInterface": "eth0", "usernameSecret": "mobile_user_ref", "passwordSecret": "mobile_pass_ref"}
	for k, v := range extra {
		payload[k] = v
	}
	raw, err := json.Marshal(map[string]any{"type": ActPPPoeSessionCreate, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPPPoeCreateStoresOnlyVaultReferencesAndResolvesAtApply(t *testing.T) {
	prepared, err := PrepareChange(*pppoeCreateContext(), createInput(t, map[string]any{"mtu": 1492, "mru": 1492}), 1000)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Kind != ActPPPoeSessionCreate || prepared.Risk != "medium" || !strings.Contains(prepared.Title, "pppoe2") {
		t.Fatalf("unexpected prepared create: %+v", prepared)
	}
	payloadText := string(prepared.Action.Payload)
	for _, want := range []string{`"usernameSecret":"mobile_user_ref"`, `"passwordSecret":"mobile_pass_ref"`} {
		if !strings.Contains(payloadText, want) {
			t.Fatalf("action missing secret reference %s: %s", want, payloadText)
		}
	}
	for _, forbidden := range []string{"pure-secret-username", "pure-secret-password", `"password":`, `"username":`, "authentication\":"} {
		if strings.Contains(payloadText, forbidden) {
			t.Fatalf("action payload persisted credential field/value %q: %s", forbidden, payloadText)
		}
	}
	for _, op := range prepared.Operations {
		if op.Value != nil && strings.Contains(*op.Value, "pure-secret-") {
			t.Fatalf("staged placeholder operations persisted plaintext: %+v", op)
		}
	}
	diff, err := DiffForAction(prepared.Action, OperationDialect{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(diff, "pure-secret-") || !strings.Contains(diff, "${SECRET:mobile_user_ref}") || !strings.Contains(diff, "${SECRET:mobile_pass_ref}") {
		t.Fatalf("diff not redacted correctly:\n%s", diff)
	}
	if _, err := OperationsForAction(prepared.Action, OperationDialect{}); err == nil {
		t.Fatalf("plain OperationsForAction must refuse unresolved secret-backed create")
	}
	var seen []string
	ops, err := OperationsForActionWithSecrets(prepared.Action, OperationDialect{}, func(name string) (string, error) {
		seen = append(seen, name)
		if name == "mobile_user_ref" {
			return "pure-secret-username", nil
		}
		return "pure-secret-password", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(seen, ",") != "mobile_user_ref,mobile_pass_ref" || len(ops) != 7 {
		t.Fatalf("resolver calls=%v ops=%+v", seen, ops)
	}
	want := map[string]string{
		"interfaces pppoe pppoe2 source-interface":        "eth0",
		"interfaces pppoe pppoe2 authentication username": "pure-secret-username",
		"interfaces pppoe pppoe2 authentication password": "pure-secret-password",
		"interfaces pppoe pppoe2 description":             "新建备用会话",
		"interfaces pppoe pppoe2 mtu":                     "1492",
		"interfaces pppoe pppoe2 mru":                     "1492",
	}
	foundDisable := false
	for _, op := range ops {
		path := strings.Join(op.Path, " ")
		if path == "interfaces pppoe pppoe2 disable" {
			foundDisable = true
			if op.Value != nil || op.Op != "set" {
				t.Fatalf("disable must be valueless set: %+v", op)
			}
			continue
		}
		expected, ok := want[path]
		if !ok || op.Value == nil || *op.Value != expected {
			t.Fatalf("unexpected operation %+v", op)
		}
		delete(want, path)
	}
	if !foundDisable || len(want) != 0 {
		t.Fatalf("missing disable=%v or operations=%v", foundDisable, want)
	}
}

func TestPPPoeAuthReferenceReplacementOnlyForDisabledSession(t *testing.T) {
	ctx := pppoeCreateContext()
	input := []byte(`{"type":"pppoe.authentication.set","payload":{"name":"pppoe1","usernameSecret":"mobile_user_ref","passwordSecret":"mobile_pass_ref"}}`)
	prepared, err := PrepareChange(*ctx, input, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if prepared.Kind != ActPPPoeAuthSet || prepared.Risk != "medium" || len(prepared.Operations) != 2 || strings.Contains(string(prepared.Action.Payload), "pure-secret") {
		t.Fatalf("unexpected prepared auth replacement: %+v", prepared)
	}
	if _, err := OperationsForAction(prepared.Action, OperationDialect{}); err == nil {
		t.Fatalf("unresolved auth replacement must not execute")
	}
	ops, err := OperationsForActionWithSecrets(prepared.Action, OperationDialect{}, func(name string) (string, error) {
		if name == "mobile_user_ref" {
			return "new-user-value", nil
		}
		return "new-pass-value", nil
	})
	if err != nil || len(ops) != 2 || *ops[0].Value != "new-user-value" || *ops[1].Value != "new-pass-value" || ops[0].Path[3] != "authentication" || ops[1].Path[3] != "authentication" {
		t.Fatalf("resolved auth replacement mismatch: %+v %v", ops, err)
	}
	diff, _ := DiffForAction(prepared.Action, OperationDialect{})
	if strings.Contains(diff, "new-user-value") || strings.Contains(diff, "new-pass-value") || !strings.Contains(diff, "${SECRET:mobile_user_ref}") || !strings.Contains(diff, "${SECRET:mobile_pass_ref}") {
		t.Fatalf("auth replacement diff not redacted: %s", diff)
	}
	// Enabled session is refused before any secret resolution.
	enabled := []byte(`{"type":"pppoe.authentication.set","payload":{"name":"pppoe0","usernameSecret":"mobile_user_ref","passwordSecret":"mobile_pass_ref"}}`)
	_, err = PrepareChange(*ctx, enabled, 1000)
	wantAppError(t, err, 409, "SESSION_ENABLED")
	// Missing session, same refs, missing Vault ref, extra plaintext field.
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.authentication.set","payload":{"name":"pppoe9","usernameSecret":"mobile_user_ref","passwordSecret":"mobile_pass_ref"}}`), 1000)
	wantAppError(t, err, 404, "NOT_FOUND")
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.authentication.set","payload":{"name":"pppoe1","usernameSecret":"mobile_user_ref","passwordSecret":"mobile_user_ref"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.authentication.set","payload":{"name":"pppoe1","usernameSecret":"missing_ref","passwordSecret":"mobile_pass_ref"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
	_, err = PrepareChange(*ctx, []byte(`{"type":"pppoe.authentication.set","payload":{"name":"pppoe1","usernameSecret":"mobile_user_ref","passwordSecret":"mobile_pass_ref","password":"must-not-accept"}}`), 1000)
	wantAppError(t, err, 400, "VALIDATION_ERROR")
}

func TestPPPoeCreatePreflightValidationAndVaultFailures(t *testing.T) {
	ctx := pppoeCreateContext()
	badCases := []struct {
		name   string
		extra  map[string]any
		status int
		code   string
	}{
		{"existing session", map[string]any{"name": "pppoe0"}, 409, "ALREADY_EXISTS"},
		{"bad name", map[string]any{"name": "eth2"}, 400, "VALIDATION_ERROR"},
		{"missing source", map[string]any{"sourceInterface": "eth9"}, 400, "VALIDATION_ERROR"},
		{"pppoe source forbidden", map[string]any{"sourceInterface": "pppoe0"}, 400, "VALIDATION_ERROR"},
		{"missing username secret", map[string]any{"usernameSecret": "missing_ref"}, 400, "VALIDATION_ERROR"},
		{"missing password secret", map[string]any{"passwordSecret": "missing_ref"}, 400, "VALIDATION_ERROR"},
		{"same secret names", map[string]any{"passwordSecret": "mobile_user_ref"}, 400, "VALIDATION_ERROR"},
		{"bad secret syntax", map[string]any{"usernameSecret": "../bad"}, 400, "VALIDATION_ERROR"},
		{"vault unavailable", map[string]any{"usernameSecret": "vault_error_ref"}, 503, "VAULT_UNAVAILABLE"},
		{"mru above mtu", map[string]any{"mtu": 1400, "mru": 1492}, 400, "VALIDATION_ERROR"},
		{"mtu out of range", map[string]any{"mtu": 575}, 400, "VALIDATION_ERROR"},
		{"long description", map[string]any{"description": strings.Repeat("长", 61)}, 400, "VALIDATION_ERROR"},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := PrepareChange(*ctx, createInput(t, tc.extra), 1000)
			wantAppError(t, err, tc.status, tc.code)
		})
	}
	for _, field := range []string{"password", "username", "authentication", "enabled", "ipv6"} {
		draft := map[string]any{field: "must-never-be-in-create-draft"}
		_, err := PrepareChange(*ctx, createInput(t, draft), 1000)
		wantAppError(t, err, 400, "VALIDATION_ERROR")
		if err != nil && strings.Contains(err.Error(), "must-never-be-in-create-draft") {
			t.Fatalf("rejected field value leaked: %v", err)
		}
	}
	prepared, err := PrepareChange(*ctx, createInput(t, nil), 1000)
	if err != nil {
		t.Fatal(err)
	}
	_, err = OperationsForActionWithSecrets(prepared.Action, OperationDialect{}, func(name string) (string, error) {
		return "", errors.New("secret missing at apply")
	})
	wantAppError(t, err, 409, "SECRET_UNAVAILABLE")
	if err != nil && strings.Contains(err.Error(), "secret missing at apply") {
		t.Fatalf("resolver error detail leaked: %v", err)
	}
	if _, err := OperationsForActionWithSecrets(prepared.Action, OperationDialect{}, nil); err == nil {
		t.Fatalf("nil resolver must fail closed")
	}
}
