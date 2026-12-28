package ops

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

type opsTestApp struct {
	server *httpapi.Server
	http   *httptest.Server
}

func startOpsTestApp(t *testing.T) *opsTestApp {
	t.Helper()
	cfg, err := config.LoadMap(map[string]string{
		"VYOS_MODE":       "demo",
		"DATA_DIR":        t.TempDir(),
		"HOST":            "127.0.0.1",
		"DEMO_SEED_FLOWS": "false",
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	server, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	if err := RegisterRoutes(server); err != nil {
		_ = server.Close()
		t.Fatalf("RegisterRoutes: %v", err)
	}
	ts := httptest.NewServer(server)
	t.Cleanup(func() {
		ts.Close()
		_ = server.Close()
	})
	return &opsTestApp{server: server, http: ts}
}

func (a *opsTestApp) login(t *testing.T, username, password string) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar, Timeout: 15 * time.Second}
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, username, password)
	status, raw := a.do(t, client, http.MethodPost, "/api/auth/login", body)
	if status != http.StatusOK {
		t.Fatalf("login %s status=%d body=%s", username, status, raw)
	}
	return client
}

func (a *opsTestApp) do(t *testing.T, client *http.Client, method, path, body string) (int, []byte) {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, a.http.URL+path, reader)
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodGet {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Vantage-Client", "web")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, raw
}

func decodeOpsError(t *testing.T, raw []byte) modelErrorEnvelope {
	t.Helper()
	var envelope modelErrorEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatalf("decode error envelope %q: %v", raw, err)
	}
	return envelope
}

type modelErrorEnvelope struct {
	Error struct {
		Code    string         `json:"code"`
		Message string         `json:"message"`
		Details map[string]any `json:"details"`
	} `json:"error"`
}

type auditPage struct {
	Items []struct {
		ActorName string  `json:"actorName"`
		Action    string  `json:"action"`
		Target    string  `json:"target"`
		Result    string  `json:"result"`
		Detail    *string `json:"detail"`
	} `json:"items"`
}

func fetchAudit(t *testing.T, app *opsTestApp, admin *http.Client) auditPage {
	t.Helper()
	status, raw := app.do(t, admin, http.MethodGet, "/api/admin/audit?pageSize=100", "")
	if status != http.StatusOK {
		t.Fatalf("audit status=%d body=%s", status, raw)
	}
	var page auditPage
	if err := json.Unmarshal(raw, &page); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	return page
}

func TestHTTPDemoEndpointsAndRBAC(t *testing.T) {
	app := startOpsTestApp(t)
	admin := app.login(t, "admin", "admin")
	operator := app.login(t, "operator", "ops-demo")
	viewer := app.login(t, "viewer", "view-demo")
	anonymous := &http.Client{Timeout: 15 * time.Second}

	// Viewers may read Tailscale but cannot run probes or send magic packets.
	for _, tc := range []struct{ path, body string }{
		{"/api/diagnostics/ping", `{"host":"192.0.2.10"}`},
		{"/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21"}`},
	} {
		status, raw := app.do(t, viewer, http.MethodPost, tc.path, tc.body)
		if status != http.StatusForbidden {
			t.Fatalf("viewer %s status=%d body=%s", tc.path, status, raw)
		}
		envelope := decodeOpsError(t, raw)
		if envelope.Error.Code != "FORBIDDEN" {
			t.Fatalf("viewer error code = %q", envelope.Error.Code)
		}
	}

	status, raw := app.do(t, anonymous, http.MethodGet, "/api/tailscale", "")
	if status != http.StatusUnauthorized {
		t.Fatalf("anonymous tailscale status=%d body=%s", status, raw)
	}
	if envelope := decodeOpsError(t, raw); envelope.Error.Code != "UNAUTHENTICATED" {
		t.Fatalf("anonymous error code = %q", envelope.Error.Code)
	}

	// Ping, DNS, TCP and traceroute all accept operator calls with deterministic demo data.
	status, raw = app.do(t, operator, http.MethodPost, "/api/diagnostics/ping", `{"host":"192.0.2.10","count":3}`)
	if status != http.StatusOK {
		t.Fatalf("ping status=%d body=%s", status, raw)
	}
	var ping DiagnosticResult
	if err := json.Unmarshal(raw, &ping); err != nil {
		t.Fatal(err)
	}
	if ping.Kind != DiagnosticPing || ping.Target != "192.0.2.10" || !ping.OK || !ping.Simulated || ping.Mode != ModeDemo || ping.Source != "demo-simulator" {
		t.Fatalf("ping result: %#v", ping)
	}
	if ping.StartedAt <= 0 || len(ping.Lines) != 3 || !strings.Contains(ping.Lines[0], "icmp_seq=1") || fieldValue(ping, "平均 RTT") == "" {
		t.Fatalf("ping output: %#v", ping)
	}
	if !strings.Contains(string(raw), `"simulated":true`) || !strings.Contains(string(raw), `"durationMs":`) || !strings.Contains(string(raw), `"error":null`) {
		t.Fatalf("ping JSON contract keys missing: %s", raw)
	}

	status, raw = app.do(t, operator, http.MethodPost, "/api/diagnostics/dns", `{"hostname":"nas.finance.example","type":"A"}`)
	if status != http.StatusOK {
		t.Fatalf("dns status=%d body=%s", status, raw)
	}
	var dns DiagnosticResult
	if err := json.Unmarshal(raw, &dns); err != nil {
		t.Fatal(err)
	}
	if !dns.OK || !dns.Simulated || dns.Kind != DiagnosticDNS || len(dns.Lines) != 2 || !strings.HasPrefix(dns.Lines[0], "203.0.113.") || !strings.HasPrefix(dns.Lines[1], "203.0.113.") {
		t.Fatalf("dns result: %#v", dns)
	}

	status, raw = app.do(t, operator, http.MethodPost, "/api/diagnostics/tcp", `{"host":"192.0.2.10","port":443}`)
	if status != http.StatusOK {
		t.Fatalf("tcp status=%d body=%s", status, raw)
	}
	var tcp DiagnosticResult
	if err := json.Unmarshal(raw, &tcp); err != nil {
		t.Fatal(err)
	}
	if !tcp.OK || !tcp.Simulated || tcp.Target != "192.0.2.10:443" || !strings.Contains(tcp.Summary, "可以建立 TCP 连接") {
		t.Fatalf("tcp result: %#v", tcp)
	}

	status, raw = app.do(t, operator, http.MethodPost, "/api/diagnostics/traceroute", `{"host":"192.0.2.10","maxHops":8}`)
	if status != http.StatusOK {
		t.Fatalf("traceroute status=%d body=%s", status, raw)
	}
	var trace DiagnosticResult
	if err := json.Unmarshal(raw, &trace); err != nil {
		t.Fatal(err)
	}
	if !trace.OK || !trace.Simulated || trace.Kind != DiagnosticTraceroute || len(trace.Lines) < 2 {
		t.Fatalf("traceroute result: %#v", trace)
	}

	// Admin is also allowed on operator routes.
	status, raw = app.do(t, admin, http.MethodPost, "/api/diagnostics/ping", `{"host":"192.0.2.10","count":1}`)
	if status != http.StatusOK {
		t.Fatalf("admin ping status=%d body=%s", status, raw)
	}

	status, raw = app.do(t, operator, http.MethodPost, "/api/tools/wol", `{"mac":"a8-60-b6-1c-4e-21"}`)
	if status != http.StatusOK {
		t.Fatalf("wol status=%d body=%s", status, raw)
	}
	var wol WolResult
	if err := json.Unmarshal(raw, &wol); err != nil {
		t.Fatal(err)
	}
	wantWOL := WolResult{
		MAC: "A8:60:B6:1C:4E:21", Broadcast: "255.255.255.255", Port: 9, OK: true, Simulated: true, BytesSent: 0,
		StartedAt: wol.StartedAt, DurationMs: 12,
		Summary: "演示模拟：已生成发往 255.255.255.255:9 的 102 字节魔术包（未发送真实网络包）。",
		Warning: "请确认目标网卡已启用 Wake-on-LAN，且演示结果不代表设备真实唤醒。",
	}
	if wol.StartedAt <= 0 || !reflect.DeepEqual(wol, wantWOL) {
		t.Fatalf("wol result: %#v", wol)
	}
	if !strings.Contains(string(raw), `"bytesSent":0`) || !strings.Contains(string(raw), `"simulated":true`) {
		t.Fatalf("wol JSON contract keys missing: %s", raw)
	}

	// Tailscale read: admin is unredacted, viewer and operator lose account and public endpoints.
	status, raw = app.do(t, admin, http.MethodGet, "/api/tailscale", "")
	if status != http.StatusOK {
		t.Fatalf("admin tailscale status=%d body=%s", status, raw)
	}
	var adminStatus TailscaleStatus
	if err := json.Unmarshal(raw, &adminStatus); err != nil {
		t.Fatal(err)
	}
	if !adminStatus.Available || !adminStatus.Simulated || adminStatus.Mode != ModeDemo || adminStatus.Source != "demo-simulator" || adminStatus.BackendState != TailscaleRunning {
		t.Fatalf("admin status header: %#v", adminStatus)
	}
	if adminStatus.Account == nil || *adminStatus.Account != "ops@lab.example" || adminStatus.Self == nil || adminStatus.Self.CurrentAddress == nil || adminStatus.Peers[0].CurrentAddress == nil {
		t.Fatalf("admin status was unexpectedly redacted: %#v", adminStatus)
	}
	for _, expected := range []string{`"backendState":"Running"`, `"magicDnsSuffix":"lab-vantage.ts.net"`, `"account":"ops@lab.example"`, `"currentAddress":"198.51.100.10:41641"`} {
		if !strings.Contains(string(raw), expected) {
			t.Fatalf("admin tailscale JSON missing %s: %s", expected, raw)
		}
	}
	if strings.Contains(string(raw), "PrivateKey") || strings.Contains(string(raw), "AuthKey") || strings.Contains(string(raw), "auth-not") {
		t.Fatalf("admin tailscale JSON exposed forbidden key fields: %s", raw)
	}

	for _, tc := range []struct {
		name   string
		client *http.Client
	}{
		{"viewer", viewer}, {"operator", operator},
	} {
		status, raw = app.do(t, tc.client, http.MethodGet, "/api/tailscale", "")
		if status != http.StatusOK {
			t.Fatalf("%s tailscale status=%d body=%s", tc.name, status, raw)
		}
		var redacted TailscaleStatus
		if err := json.Unmarshal(raw, &redacted); err != nil {
			t.Fatal(err)
		}
		if !redacted.Simulated || !redacted.Available || redacted.BackendState != TailscaleRunning || redacted.Self == nil || redacted.Self.HostName != "edge-gw" || len(redacted.Peers) != 3 {
			t.Fatalf("%s tailscale basics: %#v", tc.name, redacted)
		}
		if redacted.Account != nil || redacted.Self.CurrentAddress != nil {
			t.Fatalf("%s tailscale identity was not redacted: %#v", tc.name, redacted)
		}
		for _, peer := range redacted.Peers {
			if peer.CurrentAddress != nil {
				t.Fatalf("%s tailscale peer endpoint not redacted: %#v", tc.name, peer)
			}
		}
		for _, forbidden := range []string{"ops@lab.example", "198.51.100.", "203.0.113.50"} {
			if strings.Contains(string(raw), forbidden) {
				t.Fatalf("%s tailscale JSON leaked %q: %s", tc.name, forbidden, raw)
			}
		}
		for _, expected := range []string{"laptop-chen", "lab-vantage.ts.net", `"account":null`, `"currentAddress":null`} {
			if !strings.Contains(string(raw), expected) {
				t.Fatalf("%s tailscale JSON missing %s: %s", tc.name, expected, raw)
			}
		}
	}
}

func TestHTTPValidationAuditAndOutcome(t *testing.T) {
	app := startOpsTestApp(t)
	admin := app.login(t, "admin", "admin")
	operator := app.login(t, "operator", "ops-demo")

	badRequests := []struct {
		name string
		path string
		body string
		code string
	}{
		{"ping shell injection", "/api/diagnostics/ping", `{"host":"127.0.0.1; whoami"}`, "VALIDATION_ERROR"},
		{"ping option injection", "/api/diagnostics/ping", `{"host":"-f"}`, "VALIDATION_ERROR"},
		{"ping count high", "/api/diagnostics/ping", `{"host":"192.0.2.10","count":9}`, "VALIDATION_ERROR"},
		{"ping unknown field", "/api/diagnostics/ping", `{"host":"192.0.2.10","extra":true}`, "VALIDATION_ERROR"},
		{"tcp port high", "/api/diagnostics/tcp", `{"host":"192.0.2.10","port":70000}`, "VALIDATION_ERROR"},
		{"dns IP target", "/api/diagnostics/dns", `{"hostname":"192.0.2.10","type":"A"}`, "VALIDATION_ERROR"},
		{"trace bad host", "/api/diagnostics/traceroute", `{"host":"bad host","maxHops":4}`, "VALIDATION_ERROR"},
		{"wol broadcast ff", "/api/tools/wol", `{"mac":"FF:FF:FF:FF:FF:FF"}`, "VALIDATION_ERROR"},
		{"wol loopback broadcast", "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21","broadcast":"127.0.0.255"}`, "VALIDATION_ERROR"},
		{"wol multicast broadcast", "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21","broadcast":"239.255.255.255"}`, "VALIDATION_ERROR"},
		{"wol unknown field", "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21","extra":true}`, "VALIDATION_ERROR"},
		{"malformed JSON", "/api/diagnostics/ping", `{"host":`, "INVALID_JSON"},
	}
	for _, tc := range badRequests {
		t.Run(tc.name, func(t *testing.T) {
			status, raw := app.do(t, operator, http.MethodPost, tc.path, tc.body)
			if status != http.StatusBadRequest {
				t.Fatalf("status=%d want 400 body=%s", status, raw)
			}
			envelope := decodeOpsError(t, raw)
			if envelope.Error.Code != tc.code {
				t.Fatalf("error code=%q want %q body=%s", envelope.Error.Code, tc.code, raw)
			}
		})
	}

	// Successful and failed probes are both audited, in addition to Wake-on-LAN.
	status, raw := app.do(t, operator, http.MethodPost, "/api/diagnostics/ping", `{"host":"192.0.2.10","count":1}`)
	if status != http.StatusOK {
		t.Fatalf("ping status=%d body=%s", status, raw)
	}
	status, raw = app.do(t, operator, http.MethodPost, "/api/diagnostics/ping", `{"host":"offline.example","count":1}`)
	if status != http.StatusOK {
		t.Fatalf("offline ping status=%d body=%s", status, raw)
	}
	var offline DiagnosticResult
	if err := json.Unmarshal(raw, &offline); err != nil || offline.OK {
		t.Fatalf("offline ping should be HTTP 200 with ok=false: %v %#v", err, offline)
	}
	for _, req := range []struct{ path, body string }{
		{"/api/diagnostics/dns", `{"hostname":"nas.finance.example","type":"A"}`},
		{"/api/diagnostics/tcp", `{"host":"192.0.2.10","port":443}`},
		{"/api/diagnostics/traceroute", `{"host":"192.0.2.10","maxHops":8}`},
		{"/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21","broadcast":"10.10.10.255"}`},
	} {
		status, raw = app.do(t, operator, http.MethodPost, req.path, req.body)
		if status != http.StatusOK {
			t.Fatalf("%s status=%d body=%s", req.path, status, raw)
		}
	}

	page := fetchAudit(t, app, admin)
	type auditKey struct{ action, target, result string }
	entries := map[auditKey]int{}
	details := map[auditKey]string{}
	diagCount, wolCount := 0, 0
	for _, item := range page.Items {
		detail := ""
		if item.Detail != nil {
			detail = *item.Detail
		}
		key := auditKey{item.Action, item.Target, item.Result}
		entries[key]++
		details[key] = detail
		if strings.HasPrefix(item.Action, "diagnostics.") {
			diagCount++
		}
		if item.Action == "tools.wol" {
			wolCount++
		}
	}
	for _, key := range []auditKey{
		{"diagnostics.ping", "192.0.2.10", "success"},
		{"diagnostics.ping", "offline.example", "failure"},
		{"diagnostics.dns", "nas.finance.example", "success"},
		{"diagnostics.tcp", "192.0.2.10:443", "success"},
		{"diagnostics.traceroute", "192.0.2.10", "success"},
		{"tools.wol", "A8:60:B6:1C:4E:21 @ 10.10.10.255:9", "success"},
	} {
		if entries[key] != 1 {
			t.Fatalf("audit entry %#v count=%d; entries=%#v details=%#v", key, entries[key], entries, details)
		}
	}
	pingSuccessDetail := details[auditKey{"diagnostics.ping", "192.0.2.10", "success"}]
	if !strings.HasPrefix(pingSuccessDetail, "演示模拟 · 模拟结果：") {
		t.Fatalf("diagnostic audit detail = %q", pingSuccessDetail)
	}
	offlineDetail := details[auditKey{"diagnostics.ping", "offline.example", "failure"}]
	if !strings.Contains(offlineDetail, "100% 丢包") {
		t.Fatalf("offline audit detail = %q", offlineDetail)
	}
	if wolDetail := details[auditKey{"tools.wol", "A8:60:B6:1C:4E:21 @ 10.10.10.255:9", "success"}]; !strings.Contains(wolDetail, "已生成发往 10.10.10.255:9 的 102 字节魔术包") {
		t.Fatalf("wol audit detail = %q", wolDetail)
	}
	if diagCount != 5 {
		t.Fatalf("audited diagnostics = %d, want 5 (invalid attempts must not be audited); entries=%#v", diagCount, entries)
	}
	if wolCount != 1 {
		t.Fatalf("audited WOL = %d, want 1; entries=%#v", wolCount, entries)
	}
	for _, item := range page.Items {
		if item.Detail != nil && len([]rune(*item.Detail)) > 300 {
			t.Fatalf("audit detail exceeds 300 runes: %d", len([]rune(*item.Detail)))
		}
	}

	// Tailscale reads are not mutations and do not create diagnostic/tools audit rows.
	before := len(page.Items)
	status, raw = app.do(t, operator, http.MethodGet, "/api/tailscale", "")
	if status != http.StatusOK {
		t.Fatalf("tailscale read status=%d body=%s", status, raw)
	}
	afterPage := fetchAudit(t, app, admin)
	if len(afterPage.Items) != before {
		t.Fatalf("GET /api/tailscale changed audit row count from %d to %d", before, len(afterPage.Items))
	}
}

func TestHTTPRateLimitsPerInstance(t *testing.T) {
	app := startOpsTestApp(t)
	admin := app.login(t, "admin", "admin")
	operator := app.login(t, "operator", "ops-demo")

	for index := 0; index < 20; index++ {
		status, raw := app.do(t, operator, http.MethodPost, "/api/diagnostics/ping", `{"host":"192.0.2.10","count":1}`)
		if status != http.StatusOK {
			t.Fatalf("diagnostic request %d status=%d body=%s", index+1, status, raw)
		}
	}
	status, raw := app.do(t, operator, http.MethodPost, "/api/diagnostics/ping", `{"host":"192.0.2.10","count":1}`)
	if status != http.StatusTooManyRequests {
		t.Fatalf("21st diagnostic status=%d body=%s", status, raw)
	}
	envelope := decodeOpsError(t, raw)
	if envelope.Error.Code != "DIAGNOSTIC_RATE_LIMITED" || envelope.Error.Message != "诊断请求过于频繁，请稍后重试。" || envelope.Error.Details["retryAfter"] == nil {
		t.Fatalf("diagnostic rate envelope: %#v", envelope)
	}
	status, raw = app.do(t, operator, http.MethodPost, "/api/diagnostics/dns", `{"hostname":"nas.finance.example","type":"A"}`)
	if status != http.StatusTooManyRequests || decodeOpsError(t, raw).Error.Code != "DIAGNOSTIC_RATE_LIMITED" {
		t.Fatalf("diagnostic gate does not cover all kinds: status=%d body=%s", status, raw)
	}

	// The WOL gate is independent: ten sends pass, the eleventh is limited.
	for index := 0; index < 10; index++ {
		status, raw := app.do(t, operator, http.MethodPost, "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21"}`)
		if status != http.StatusOK {
			t.Fatalf("wol request %d status=%d body=%s", index+1, status, raw)
		}
	}
	status, raw = app.do(t, operator, http.MethodPost, "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21"}`)
	if status != http.StatusTooManyRequests {
		t.Fatalf("11th wol status=%d body=%s", status, raw)
	}
	envelope = decodeOpsError(t, raw)
	if envelope.Error.Code != "WOL_RATE_LIMITED" || envelope.Error.Message != "唤醒请求过于频繁，请稍后重试。" || envelope.Error.Details["retryAfter"] == nil {
		t.Fatalf("wol rate envelope: %#v", envelope)
	}

	page := fetchAudit(t, app, admin)
	diagAudits, wolAudits := 0, 0
	for _, item := range page.Items {
		if strings.HasPrefix(item.Action, "diagnostics.") {
			diagAudits++
		}
		if item.Action == "tools.wol" {
			wolAudits++
		}
	}
	if diagAudits != 20 || wolAudits != 10 {
		t.Fatalf("audited diagnostics=%d wol=%d, want 20/10", diagAudits, wolAudits)
	}
}

func TestRegisterRoutesValidation(t *testing.T) {
	if err := RegisterRoutes(nil); err == nil {
		t.Fatal("RegisterRoutes(nil) must fail")
	}
	if err := Register(nil); err == nil {
		t.Fatal("Register(nil) must fail")
	}
	if err := NewService(nil, nil, nil).RegisterRoutes(&httpapi.Server{}); err == nil {
		t.Fatal("incomplete service set must fail")
	}
}
