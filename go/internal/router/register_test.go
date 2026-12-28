package router

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

func newTestHTTPServer(t *testing.T, extra map[string]string) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	env := map[string]string{
		"VYOS_MODE":           "demo",
		"DATA_DIR":            dir,
		"CSRF_REQUIRE_HEADER": "false",
		"DEMO_SIMULATION":     "false",
		"DEMO_SEED_FLOWS":     "true",
		"VANTAGE_WEB_DIR":     filepath.Join(dir, "web"),
	}
	for key, value := range extra {
		env[key] = value
	}
	cfg, err := config.LoadMap(env)
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	if err := Register(srv); err != nil {
		_ = srv.Close()
		t.Fatalf("Register: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close()
	})
	jar, _ := cookiejar.New(nil)
	return ts, &http.Client{Jar: jar}
}

func doRequest(t *testing.T, client *http.Client, method, url string, body any) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != nil {
		switch v := body.(type) {
		case string:
			reader = strings.NewReader(v)
		case []byte:
			reader = bytes.NewReader(v)
		default:
			raw, err := json.Marshal(v)
			if err != nil {
				t.Fatal(err)
			}
			reader = bytes.NewReader(raw)
		}
	}
	req, err := http.NewRequest(method, url, reader)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func mustStatus(t *testing.T, got, want int, body []byte, what string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: status %d, want %d; body: %s", what, got, want, body)
	}
}

func loginAs(t *testing.T, client *http.Client, base, username, password string) {
	t.Helper()
	status, body := doRequest(t, client, http.MethodPost, base+"/api/auth/login", map[string]string{"username": username, "password": password})
	mustStatus(t, status, 200, body, "login "+username)
}

func decodeMap(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return out
}

func jsonInt(v float64) string {
	raw, _ := json.Marshal(int64(v))
	return string(raw)
}

func errorCode(t *testing.T, raw []byte) string {
	t.Helper()
	env := decodeMap(t, raw)
	errObj, _ := env["error"].(map[string]any)
	code, _ := errObj["code"].(string)
	return code
}

func TestRegisterHTTPDemoReadsAndWorkflow(t *testing.T) {
	ts, client := newTestHTTPServer(t, nil)
	base := ts.URL

	// Unauthenticated API reads are rejected by the outer middleware.
	status, body := doRequest(t, client, http.MethodGet, base+"/api/overview", nil)
	mustStatus(t, status, 401, body, "anonymous overview")

	loginAs(t, client, base, "admin", "admin")

	status, body = doRequest(t, client, http.MethodGet, base+"/api/overview?range=1h", nil)
	mustStatus(t, status, 200, body, "overview")
	overview := decodeMap(t, body)
	if overview["mode"] != "demo" {
		t.Errorf("overview mode = %v", overview["mode"])
	}
	traffic := overview["traffic"].(map[string]any)
	if traffic["range"] != "1h" || len(traffic["series"].([]any)) != 31 {
		t.Errorf("unexpected traffic: range=%v points=%d", traffic["range"], len(traffic["series"].([]any)))
	}
	stats := overview["stats"].(map[string]any)
	if stats["onlineClients"].(float64) != 12 || stats["totalClients"].(float64) != 14 {
		t.Errorf("unexpected stats: %v", stats)
	}
	topApps, _ := overview["topApps"].([]any)
	if len(topApps) == 0 {
		t.Errorf("topApps should be populated from telemetry insights")
	}
	if _, ok := stats["activeSessions"].(float64); !ok {
		t.Errorf("activeSessions should be numeric: %v", stats["activeSessions"])
	}
	if len(overview["interfaces"].([]any)) != 6 || len(overview["recentEvents"].([]any)) != 4 {
		t.Errorf("unexpected overview collections")
	}

	status, body = doRequest(t, client, http.MethodGet, base+"/api/firewall", nil)
	mustStatus(t, status, 200, body, "firewall")
	fw := decodeMap(t, body)
	forward := fw["chains"].(map[string]any)["forward"].(map[string]any)
	if forward["defaultAction"] != "drop" || len(forward["rules"].([]any)) != 7 || len(fw["aliases"].([]any)) != 4 {
		t.Errorf("unexpected firewall payload")
	}
	if _, ok := decodeMap(t, body)["totalHits"].(float64); !ok {
		t.Errorf("totalHits should be numeric in demo")
	}

	checks := []struct {
		path string
		want int
	}{
		{"/api/interfaces", 6},
		{"/api/routes", 0},
		{"/api/nat", 0},
		{"/api/clients", 0},
		{"/api/dhcp", 0},
		{"/api/security", 0},
		{"/api/system", 0},
		{"/api/vpn/wireguard", 0},
		{"/api/changes", 0},
	}
	for _, check := range checks {
		status, body = doRequest(t, client, http.MethodGet, base+check.path, nil)
		mustStatus(t, status, 200, body, check.path)
		if !json.Valid(body) {
			t.Errorf("%s returned invalid JSON", check.path)
		}
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/interfaces", nil)
	var ifaces []map[string]any
	if err := json.Unmarshal(body, &ifaces); err != nil || len(ifaces) != 6 {
		t.Fatalf("interfaces: %v len=%d", err, len(ifaces))
	}
	if ifaces[0]["name"] != "eth0" || ifaces[0]["description"] != "WAN · 电信千兆" {
		t.Errorf("unexpected eth0: %v", ifaces[0])
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/security", nil)
	sec := decodeMap(t, body)
	if len(sec["events"].([]any)) != 8 || len(sec["activeBlocks"].([]any)) != 2 || len(sec["controls"].([]any)) != 6 {
		t.Errorf("unexpected security payload")
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/system", nil)
	sys := decodeMap(t, body)
	storage := sys["storage"].(map[string]any)
	if storage["confirmSeconds"].(float64) != 90 || storage["retentionDays"].(float64) != 30 {
		t.Errorf("unexpected system storage: %v", storage)
	}
	if storage["flowRecords"].(float64) <= 0 {
		t.Errorf("demo telemetry should have seeded flows; flowRecords=%v", storage["flowRecords"])
	}

	status, body = doRequest(t, client, http.MethodGet, base+"/api/search?q=nas", nil)
	mustStatus(t, status, 200, body, "search")
	search := decodeMap(t, body)
	if len(search["clients"].([]any)) == 0 || len(search["flows"].([]any)) == 0 {
		t.Errorf("search should hit clients and flows: %v", search)
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/search?q=", nil)
	mustStatus(t, status, 200, body, "empty search")
	empty := decodeMap(t, body)
	for _, key := range []string{"clients", "rules", "routes", "flows"} {
		if arr, ok := empty[key].([]any); !ok || len(arr) != 0 {
			t.Errorf("empty search %s = %v", key, empty[key])
		}
	}

	// Audit routes mounted by Register (telemetry) return the seeded flows.
	status, body = doRequest(t, client, http.MethodGet, base+"/api/audit/flows?range=24h&pageSize=5", nil)
	mustStatus(t, status, 200, body, "audit flows")
	flows := decodeMap(t, body)
	if len(flows["items"].([]any)) != 5 || flows["total"].(float64) <= 0 {
		t.Errorf("unexpected audit flows: total=%v items=%d", flows["total"], len(flows["items"].([]any)))
	}

	// Running config (admin only) is audited.
	status, body = doRequest(t, client, http.MethodGet, base+"/api/config/running", nil)
	mustStatus(t, status, 200, body, "config running")
	cfgResp := decodeMap(t, body)
	if text, _ := cfgResp["text"].(string); !strings.Contains(text, "set system host-name 'edge-gw-01'") {
		t.Errorf("unexpected running config text")
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/admin/audit?pageSize=50", nil)
	mustStatus(t, status, 200, body, "admin audit")
	auditPage := decodeMap(t, body)
	foundSnapshotAudit := false
	for _, raw := range auditPage["items"].([]any) {
		if raw.(map[string]any)["action"] == "config.snapshot.read" {
			foundSnapshotAudit = true
		}
	}
	if !foundSnapshotAudit {
		t.Errorf("config.snapshot.read audit entry missing")
	}

	// Stage -> apply -> confirm through HTTP.
	firewallInput := `{"type":"firewall.rule.add","payload":{"chain":"forward","description":"E2E 阻断测试规则","action":"drop","protocol":"tcp","source":"10.20.30.0/24","destination":"10.10.10.50","destinationPort":"445","log":true}}`
	status, body = doRequest(t, client, http.MethodPost, base+"/api/changes", firewallInput)
	mustStatus(t, status, 201, body, "stage change")
	staged := decodeMap(t, body)["change"].(map[string]any)
	if staged["title"] != "新增防火墙规则 #70" || staged["status"] != "staged" || staged["operationsCount"].(float64) != 7 {
		t.Fatalf("unexpected staged change: %v", staged)
	}
	changeID := staged["id"].(string)

	status, body = doRequest(t, client, http.MethodPost, base+"/api/changes", `{"type":"firewall.rule.toggle","payload":{"chain":"forward","id":30,"enabled":false}}`)
	mustStatus(t, status, 409, body, "stage while staged")
	if code := errorCode(t, body); code != "CHANGE_IN_PROGRESS" {
		t.Errorf("expected CHANGE_IN_PROGRESS, got %s", code)
	}

	status, body = doRequest(t, client, http.MethodPost, base+"/api/changes/"+changeID+"/apply", map[string]any{})
	mustStatus(t, status, 200, body, "apply change")
	applied := decodeMap(t, body)["change"].(map[string]any)
	if applied["status"] != "pending_confirm" || applied["confirmDeadline"].(float64) <= 0 {
		t.Fatalf("unexpected applied change: %v", applied)
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/firewall", nil)
	mustStatus(t, status, 200, body, "firewall after apply")
	forward = decodeMap(t, body)["chains"].(map[string]any)["forward"].(map[string]any)
	if len(forward["rules"].([]any)) != 8 {
		t.Errorf("applied rule not visible: rules=%d", len(forward["rules"].([]any)))
	}
	status, body = doRequest(t, client, http.MethodPost, base+"/api/changes/"+changeID+"/confirm", map[string]any{})
	mustStatus(t, status, 200, body, "confirm change")
	confirmed := decodeMap(t, body)
	if confirmed["change"].(map[string]any)["status"] != "applied" {
		t.Errorf("unexpected confirm response: %v", confirmed)
	}
	if warnings, ok := confirmed["warnings"].([]any); !ok || len(warnings) != 0 {
		t.Errorf("warnings must be an empty array: %v", confirmed["warnings"])
	}
	status, body = doRequest(t, client, http.MethodPost, base+"/api/changes/"+changeID+"/confirm", map[string]any{})
	mustStatus(t, status, 409, body, "confirm twice")
	if code := errorCode(t, body); code != "INVALID_STATE" {
		t.Errorf("expected INVALID_STATE, got %s", code)
	}

	status, body = doRequest(t, client, http.MethodGet, base+"/api/changes", nil)
	mustStatus(t, status, 200, body, "changes state")
	state := decodeMap(t, body)
	if len(state["staged"].([]any)) != 0 || state["pendingConfirm"] != nil || len(state["history"].([]any)) != 1 || state["confirmSeconds"].(float64) != 90 {
		t.Errorf("unexpected changes state: %v", state)
	}

	// Security event resolution.
	status, body = doRequest(t, client, http.MethodPost, base+"/api/security/events/evt-003/resolve", map[string]any{"resolved": true})
	mustStatus(t, status, 200, body, "resolve event")
	if decodeMap(t, body)["ok"] != true {
		t.Errorf("resolve response missing ok")
	}
	status, body = doRequest(t, client, http.MethodGet, base+"/api/security", nil)
	sec = decodeMap(t, body)
	resolved := false
	for _, raw := range sec["events"].([]any) {
		event := raw.(map[string]any)
		if event["id"] == "evt-003" {
			resolved = event["resolved"].(bool)
		}
	}
	if !resolved {
		t.Errorf("event not resolved via HTTP")
	}
	status, body = doRequest(t, client, http.MethodPost, base+"/api/security/events/evt-003/resolve", map[string]any{})
	mustStatus(t, status, 400, body, "resolve without resolved")
	status, body = doRequest(t, client, http.MethodPost, base+"/api/security/events/evt-nope/resolve", map[string]any{"resolved": true})
	mustStatus(t, status, 404, body, "resolve missing event")
	if code := errorCode(t, body); code != "NOT_FOUND" {
		t.Errorf("expected NOT_FOUND, got %s", code)
	}

	// Audit trail includes the change workflow entries.
	status, body = doRequest(t, client, http.MethodGet, base+"/api/admin/audit?pageSize=100", nil)
	mustStatus(t, status, 200, body, "admin audit after workflow")
	actions := map[string]bool{}
	for _, raw := range decodeMap(t, body)["items"].([]any) {
		actions[raw.(map[string]any)["action"].(string)] = true
	}
	for _, want := range []string{"change.staged", "change.applied", "change.confirmed", "security.event.resolved", "config.snapshot.read"} {
		if !actions[want] {
			t.Errorf("audit missing %s", want)
		}
	}

	// Unknown /api route stays 404 JSON.
	status, body = doRequest(t, client, http.MethodGet, base+"/api/nope", nil)
	mustStatus(t, status, 404, body, "unknown api")
}

func TestRegisterHTTPRolesAndPermissions(t *testing.T) {
	ts, client := newTestHTTPServer(t, nil)
	base := ts.URL

	// Viewer: can read, cannot stage/apply/resolve/discard/config.
	viewer := &http.Client{Jar: client.Jar}
	_ = viewer
	loginAs(t, client, base, "viewer", "view-demo")
	status, body := doRequest(t, client, http.MethodGet, base+"/api/overview", nil)
	mustStatus(t, status, 200, body, "viewer overview")
	status, body = doRequest(t, client, http.MethodGet, base+"/api/config/running", nil)
	mustStatus(t, status, 403, body, "viewer config running")
	status, body = doRequest(t, client, http.MethodPost, base+"/api/changes", `{"type":"route.add","payload":{"destination":"10.30.0.0/24","nextHop":"10.10.10.254"}}`)
	mustStatus(t, status, 403, body, "viewer stage")
	status, body = doRequest(t, client, http.MethodPost, base+"/api/security/events/evt-003/resolve", map[string]any{"resolved": true})
	mustStatus(t, status, 403, body, "viewer resolve")

	// Operator: may stage, but changes.apply is not a default operator permission.
	operator, _ := cookiejar.New(nil)
	opClient := &http.Client{Jar: operator}
	loginAs(t, opClient, base, "operator", "ops-demo")
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes", `{"type":"route.add","payload":{"destination":"10.30.0.0/24","nextHop":"10.10.10.254","description":"操作员路由"}}`)
	mustStatus(t, status, 201, body, "operator stage")
	opStageID := decodeMap(t, body)["change"].(map[string]any)["id"].(string)
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes/"+opStageID+"/apply", map[string]any{})
	mustStatus(t, status, 403, body, "operator apply without changes.apply")
	if code := errorCode(t, body); code != "FORBIDDEN" {
		t.Errorf("expected FORBIDDEN, got %s", code)
	}
	// Operator may discard their own staged change.
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes/"+opStageID+"/discard", map[string]any{})
	mustStatus(t, status, 200, body, "operator discard own change")
	if decodeMap(t, body)["change"].(map[string]any)["status"] != "discarded" {
		t.Errorf("discard did not update status")
	}

	// Admin grants changes.apply to the operator; the operator can then stage, apply and confirm.
	adminJar, _ := cookiejar.New(nil)
	adminClient := &http.Client{Jar: adminJar}
	loginAs(t, adminClient, base, "admin", "admin")
	status, body = doRequest(t, adminClient, http.MethodGet, base+"/api/admin/users", nil)
	mustStatus(t, status, 200, body, "list users")
	var operatorID float64
	for _, raw := range decodeMap(t, body)["users"].([]any) {
		user := raw.(map[string]any)
		if user["username"] == "operator" {
			operatorID = user["id"].(float64)
		}
	}
	if operatorID == 0 {
		t.Fatalf("operator user not found")
	}
	status, body = doRequest(t, adminClient, http.MethodPut, base+"/api/admin/users/"+jsonInt(operatorID)+"/permissions", map[string]any{"permissions": []string{"changes.apply"}})
	mustStatus(t, status, 200, body, "grant changes.apply")
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes", `{"type":"route.add","payload":{"destination":"10.31.0.0/24","nextHop":"10.10.10.254","description":"操作员路由"}}`)
	mustStatus(t, status, 201, body, "operator stage after grant")
	opStageID = decodeMap(t, body)["change"].(map[string]any)["id"].(string)
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes/"+opStageID+"/apply", map[string]any{})
	mustStatus(t, status, 200, body, "operator apply")
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes/"+opStageID+"/confirm", map[string]any{})
	mustStatus(t, status, 200, body, "operator confirm")

	// Admin stages; operator cannot discard it, admin can.
	status, body = doRequest(t, adminClient, http.MethodPost, base+"/api/changes", `{"type":"route.delete","payload":{"destination":"10.31.0.0/24"}}`)
	mustStatus(t, status, 201, body, "admin stage")
	adminStageID := decodeMap(t, body)["change"].(map[string]any)["id"].(string)
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes/"+adminStageID+"/discard", map[string]any{})
	mustStatus(t, status, 403, body, "operator discard admin change")
	if code := errorCode(t, body); code != "FORBIDDEN" {
		t.Errorf("expected FORBIDDEN, got %s", code)
	}
	status, body = doRequest(t, adminClient, http.MethodPost, base+"/api/changes/"+adminStageID+"/discard", map[string]any{})
	mustStatus(t, status, 200, body, "admin discard own change")
	if decodeMap(t, body)["change"].(map[string]any)["status"] != "discarded" {
		t.Errorf("discard did not update status")
	}
	status, body = doRequest(t, opClient, http.MethodPost, base+"/api/changes/chg-missing/apply", map[string]any{})
	mustStatus(t, status, 404, body, "apply missing change")
	if code := errorCode(t, body); code != "NOT_FOUND" {
		t.Errorf("expected NOT_FOUND, got %s", code)
	}
	// Viewer list of changes still works and reflects history.
	status, body = doRequest(t, client, http.MethodGet, base+"/api/changes", nil)
	mustStatus(t, status, 200, body, "viewer changes state")
	if len(decodeMap(t, body)["history"].([]any)) < 2 {
		t.Errorf("expected history entries")
	}
}
