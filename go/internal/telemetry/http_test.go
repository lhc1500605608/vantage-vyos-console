package telemetry

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

const testIngestToken = "0123456789abcdefghijklmnop"

type auditEvent struct {
	action string
	target string
	detail string
}

func buildHTTP(t *testing.T, cfg Config, configure func(*routeOptions)) (*Service, *http.ServeMux, *[]auditEvent, *[]string, *time.Time) {
	t.Helper()
	svc, _, fixed := newTestService(t, cfg)
	current := fixed
	svc.now = func() time.Time { return current }
	audits := make([]auditEvent, 0)
	failures := make([]string, 0)
	opts := routeOptions{
		now: func() time.Time { return current },
		audit: func(_ *http.Request, action, target, detail string) {
			audits = append(audits, auditEvent{action: action, target: target, detail: detail})
		},
		auditFailure: func(_ *http.Request, action, _ string, _ string) {
			failures = append(failures, action)
		},
		exportLimit: 5,
		exportKey:   func(*http.Request) string { return "user:1" },
	}
	if configure != nil {
		configure(&opts)
	}
	mux := http.NewServeMux()
	svc.registerOn(mux, opts)
	return svc, mux, &audits, &failures, &current
}

func performRequest(t *testing.T, handler http.Handler, method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, body)
	for key, value := range headers {
		req.Header.Set(key, value)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeErrorBody(t *testing.T, rec *httptest.ResponseRecorder) httpErrorEnvelope {
	t.Helper()
	var envelope httpErrorEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &envelope); err != nil {
		t.Fatalf("decode error envelope %q: %v", rec.Body.String(), err)
	}
	return envelope
}

func ingestHeaders(token string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + token, "Content-Type": "application/json"}
}

func TestHTTPIngestAuthDisabledAndSchema(t *testing.T) {
	// Disabled when no token is configured.
	_, mux, _, _, _ := buildHTTP(t, Config{Mode: "live"}, nil)
	rec := performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(`{"flows":[]}`), ingestHeaders("anything"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled ingest status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeErrorBody(t, rec); env.Error.Code != "NOT_FOUND" {
		t.Fatalf("disabled ingest code=%s", env.Error.Code)
	}

	svc, mux, _, failures, _ := buildHTTP(t, Config{Mode: "live", IngestToken: testIngestToken, IngestMaxRecordsPerSecond: 10}, nil)
	valid := `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443}]}`

	authCases := []struct {
		name   string
		header string
	}{
		{"missing", ""},
		{"wrong token", "Bearer wrong-token-value-000000000000"},
		{"empty bearer", "Bearer "},
		{"wrong scheme", "Basic " + testIngestToken},
		{"lowercase scheme", "bearer " + testIngestToken},
		{"token without scheme", testIngestToken},
		{"token with suffix", "Bearer " + testIngestToken + "x"},
		{"cookie only", ""},
	}
	for _, tc := range authCases {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"Content-Type": "application/json"}
			if tc.header != "" {
				headers["Authorization"] = tc.header
			}
			if tc.name == "cookie only" {
				headers["Cookie"] = "vantage_session=forged-session-token"
			}
			rec := performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(valid), headers)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			env := decodeErrorBody(t, rec)
			if env.Error.Code != "UNAUTHENTICATED" || env.Error.Message != "接入令牌无效。" {
				t.Fatalf("unexpected envelope: %+v", env)
			}
		})
	}
	if len(*failures) != len(authCases) {
		t.Errorf("failure audit count=%d, want %d", len(*failures), len(authCases))
	}
	for _, action := range *failures {
		if action != "ingest.auth.failure" {
			t.Errorf("unexpected failure audit action %q", action)
		}
	}
	if count, _ := svc.CountFlows(t.Context()); count != 0 {
		t.Fatalf("unauthorized requests inserted %d flows", count)
	}

	// Bearer only: no cookie or CSRF header needed for a valid token.
	rec = performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(valid), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("valid ingest status=%d body=%s", rec.Code, rec.Body.String())
	}
	var accepted map[string]int
	if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil || accepted["accepted"] != 1 {
		t.Fatalf("unexpected accepted body %q (%v)", rec.Body.String(), err)
	}

	schemaCases := map[string]struct {
		headers map[string]string
		body    string
		status  int
		code    string
	}{
		"wrong content type":   {map[string]string{"Authorization": "Bearer " + testIngestToken, "Content-Type": "text/plain"}, valid, 400, "VALIDATION_ERROR"},
		"missing content type": {map[string]string{"Authorization": "Bearer " + testIngestToken}, valid, 400, "VALIDATION_ERROR"},
		"invalid json":         {ingestHeaders(testIngestToken), `{"flows":[`, 400, "VALIDATION_ERROR"},
		"unknown top field":    {ingestHeaders(testIngestToken), `{"flows":[],"extra":true}`, 400, "VALIDATION_ERROR"},
		"unknown flow field":   {ingestHeaders(testIngestToken), `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"x":1}]}`, 400, "VALIDATION_ERROR"},
		"empty flows":          {ingestHeaders(testIngestToken), `{"flows":[]}`, 400, "VALIDATION_ERROR"},
		"missing dstPort":      {ingestHeaders(testIngestToken), `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2"}]}`, 400, "VALIDATION_ERROR"},
		"invalid ip":           {ingestHeaders(testIngestToken), `{"flows":[{"srcIp":"nope","dstIp":"10.0.0.2","dstPort":443}]}`, 400, "VALIDATION_ERROR"},
		"invalid risk":         {ingestHeaders(testIngestToken), `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"risk":"extreme"}]}`, 400, "VALIDATION_ERROR"},
		"future timestamp":     {ingestHeaders(testIngestToken), `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"ts":9999999999999}]}`, 400, "VALIDATION_ERROR"},
		"null flow":            {ingestHeaders(testIngestToken), `{"flows":[null]}`, 400, "VALIDATION_ERROR"},
	}
	for name, tc := range schemaCases {
		t.Run(name, func(t *testing.T) {
			rec := performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(tc.body), tc.headers)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want=%d body=%s", rec.Code, tc.status, rec.Body.String())
			}
			if env := decodeErrorBody(t, rec); env.Error.Code != tc.code {
				t.Fatalf("code=%s want=%s", env.Error.Code, tc.code)
			}
		})
	}
	// Only the one accepted flow is stored.
	if count, _ := svc.CountFlows(t.Context()); count != 1 {
		t.Fatalf("stored flows=%d, want 1", count)
	}
}

func TestHTTPIngestRateLimitAndBodyCap(t *testing.T) {
	svc, mux, _, _, current := buildHTTP(t, Config{Mode: "live", IngestToken: testIngestToken, IngestMaxRecordsPerSecond: 2}, nil)
	body := `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443},{"srcIp":"10.0.0.3","dstIp":"10.0.0.4","dstPort":53}]}`
	rec := performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(body), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("first batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Quota is exhausted for the current one-second window.
	rec = performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(body), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("limited status=%d body=%s", rec.Code, rec.Body.String())
	}
	env := decodeErrorBody(t, rec)
	if env.Error.Code != "INGEST_RATE_LIMITED" {
		t.Fatalf("limited code=%s", env.Error.Code)
	}
	details, ok := env.Error.Details.(map[string]any)
	if !ok || details["retryAfter"] != float64(1) {
		t.Fatalf("unexpected rate limit details: %#v", env.Error.Details)
	}
	if rec.Header().Get("Retry-After") != "1" {
		t.Errorf("Retry-After header=%q, want 1", rec.Header().Get("Retry-After"))
	}
	if count, _ := svc.CountFlows(t.Context()); count != 2 {
		t.Fatalf("rejected batch was stored: count=%d", count)
	}
	// After the window resets the same batch is accepted.
	*current = current.Add(1100 * time.Millisecond)
	rec = performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(body), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("after window status=%d body=%s", rec.Code, rec.Body.String())
	}
	// A single batch larger than the per-second quota is rejected wholesale.
	*current = current.Add(2 * time.Second)
	three := `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":1},{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":2},{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":3}]}`
	rec = performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(three), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("oversized batch status=%d body=%s", rec.Code, rec.Body.String())
	}
	if count, _ := svc.CountFlows(t.Context()); count != 4 {
		t.Fatalf("stored after limit tests=%d, want 4", count)
	}

	// Bodies over 1 MiB are rejected before parsing.
	huge := `{"flows":[{"srcIp":"10.0.0.1","dstIp":"10.0.0.2","dstPort":443,"domain":"` + strings.Repeat("a", 1<<20) + `"}]}`
	rec = performRequest(t, mux, http.MethodPost, "/api/ingest/flows", strings.NewReader(huge), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body status=%d body=%s", rec.Code, rec.Body.String())
	}
	if env := decodeErrorBody(t, rec); env.Error.Code != "PAYLOAD_TOO_LARGE" {
		t.Errorf("oversized body code=%s", env.Error.Code)
	}
}

func TestHTTPIngestHostileCategoryAndDefaults(t *testing.T) {
	svc, mux, _, _, current := buildHTTP(t, Config{Mode: "live", IngestToken: testIngestToken}, nil)
	nowMs := current.UnixMilli()
	payload := map[string]any{"flows": []any{
		map[string]any{"ts": nowMs - 1000, "srcIp": "10.10.10.36", "dstIp": "198.51.100.80", "srcPort": 51000, "dstPort": 443,
			"protocol": "TCP", "app": "E2E-App-__proto__", "category": "__proto__", "domain": "proto.example", "uploadBytes": 1024, "downloadBytes": 250000,
			"packets": 20, "durationMs": 500, "action": "allow", "risk": "low"},
		map[string]any{"srcIp": "10.10.10.36", "dstIp": "198.51.100.81", "dstPort": 22, "protocol": "TCP", "category": "constructor", "app": "E2E-App-constructor"},
	}}
	raw, _ := json.Marshal(payload)
	rec := performRequest(t, mux, http.MethodPost, "/api/ingest/flows", bytes.NewReader(raw), ingestHeaders(testIngestToken))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("ingest status=%d body=%s", rec.Code, rec.Body.String())
	}
	page, err := svc.QueryFlows(t.Context(), FlowQuery{Range: Range1h})
	if err != nil || page.Total != 2 {
		t.Fatalf("stored page: %+v err=%v", page, err)
	}
	// Newest first: the SSH flow was defaulted to now.
	if page.Items[0].App != "E2E-App-constructor" || page.Items[0].Category != "constructor" {
		t.Errorf("hostile category not stored as data: %+v", page.Items[0])
	}
	if page.Items[0].App == "SSH 管理" || page.Items[0].ClientName != "10.10.10.36" || page.Items[0].Action != ActionAllow || page.Items[0].Risk != RiskLow {
		t.Errorf("defaults not applied for second flow: %+v", page.Items[0])
	}
	if page.Items[1].Category != "__proto__" || page.Items[1].Domain == nil || *page.Items[1].Domain != "proto.example" {
		t.Errorf("first hostile flow wrong: %+v", page.Items[1])
	}
}

func seedHTTPFlows(t *testing.T, svc *Service, now time.Time) {
	t.Helper()
	nowMs := now.UnixMilli()
	b := makeFlow(nowMs - 60_000)
	b.ClientID, b.ClientName, b.SrcIP = strPtr("iot-gw"), "IoT 环境网关", "10.20.30.18"
	b.App, b.Category, b.Domain = "未知 TLS 隧道", "可疑流量", strPtr("nx-sync.example")
	b.DstIP, b.DstPort = "203.0.113.184", 443
	b.Risk, b.Action = RiskCritical, ActionBlock
	b.Rule, b.RiskReason = strPtr("FORWARD-50"), strPtr("目标域名命中威胁情报")
	b.UploadBytes, b.DownloadBytes = 4096, 8192
	a := makeFlow(nowMs - 10*60_000)
	a.App, a.Category, a.Domain = "Bilibili", "影音娱乐", strPtr("www.bilibili.com")
	c := makeFlow(nowMs - 2*60*60_000)
	c.App, c.Category, c.Domain = "飞书", "办公协作", strPtr("open.feishu.cn")
	d := makeFlow(nowMs - 5*60*60_000)
	d.App, d.Category, d.Domain = "GitHub", "办公协作", strPtr("github.com")
	d.Risk, d.Action = RiskHigh, ActionReject
	insertFlows(t, svc, b, a, c, d)
}

func TestHTTPAuditQueriesInsightsAndDetail(t *testing.T) {
	svc, mux, _, _, _ := buildHTTP(t, Config{Mode: "demo"}, nil)
	// Freeze time from the service used by the mux.
	now := svc.now()
	seedHTTPFlows(t, svc, now)

	decodePage := func(rec *httptest.ResponseRecorder) FlowPage {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("content-type=%q", ct)
		}
		var page FlowPage
		if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil {
			t.Fatalf("decode page: %v (%s)", err, rec.Body.String())
		}
		return page
	}

	rec := performRequest(t, mux, http.MethodGet, "/api/audit/flows", nil, nil)
	raw := rec.Body.String()
	for _, field := range []string{`"items":`, `"total":3`, `"page":1`, `"pageSize":20`, `"totalPages":1`, `"clientId":"iot-gw"`, `"srcIp":"10.20.30.18"`, `"uploadBytes":4096`, `"downloadBytes":8192`, `"durationMs":100`, `"riskReason":"目标域名命中威胁情报"`, `"domain":null`, `"clientId":null`} {
		if !strings.Contains(raw, field) && field != `"domain":null` && field != `"clientId":null` {
			t.Errorf("flow list JSON missing %s: %s", field, raw)
		}
	}
	for _, snake := range []string{`"client_id"`, `"risk_reason"`, `"upload_bytes"`, `"total_pages"`} {
		if strings.Contains(raw, snake) {
			t.Errorf("flow list JSON leaked snake_case field %s", snake)
		}
	}
	page := decodePage(rec)
	if page.Total != 3 || len(page.Items) != 3 || page.Items[0].App != "未知 TLS 隧道" || page.Items[0].RiskReason == nil {
		t.Fatalf("unexpected default page: %+v", page)
	}

	page24 := decodePage(performRequest(t, mux, http.MethodGet, "/api/audit/flows?range=24h&page=1&pageSize=2", nil, nil))
	if page24.Total != 4 || len(page24.Items) != 2 || page24.TotalPages != 2 || page24.Page != 1 || page24.PageSize != 2 {
		t.Fatalf("unexpected page 1/2: %+v", page24)
	}
	page2 := decodePage(performRequest(t, mux, http.MethodGet, "/api/audit/flows?range=24h&page=2&pageSize=2", nil, nil))
	if len(page2.Items) != 2 || page2.Items[1].App != "GitHub" {
		t.Fatalf("unexpected page 2: %+v", page2)
	}
	// page/pageSize are clamped to their maxima.
	capped := decodePage(performRequest(t, mux, http.MethodGet, "/api/audit/flows?page=99999999999&pageSize=1000", nil, nil))
	if capped.Page != 1_000_000 || capped.PageSize != 100 || len(capped.Items) != 0 {
		t.Fatalf("clamping failed: %+v", capped)
	}

	filterCases := []struct {
		query string
		apps  []string
		total int
	}{
		{"q=NX-SYNC", []string{"未知 TLS 隧道"}, 1},
		{"q=iot", []string{"未知 TLS 隧道"}, 1},
		{"q=目标域名", []string{"未知 TLS 隧道"}, 1},
		{"category=可疑流量", []string{"未知 TLS 隧道"}, 1},
		{"risk=high", []string{"未知 TLS 隧道"}, 1},
		{"risk=high&range=24h", []string{"未知 TLS 隧道", "GitHub"}, 2},
		{"action=block", []string{"未知 TLS 隧道"}, 1},
		{"action=allow", []string{"Bilibili", "飞书"}, 2},
		{"clientId=dev-lin-mbp", []string{"Bilibili", "飞书"}, 2},
		{"q=%27%20OR%201%3D1%20--", []string{}, 0},
		{"range=weird", []string{"未知 TLS 隧道", "Bilibili", "飞书"}, 3},
	}
	for _, tc := range filterCases {
		got := decodePage(performRequest(t, mux, http.MethodGet, "/api/audit/flows?"+tc.query, nil, nil))
		if got.Total != tc.total || len(got.Items) != len(tc.apps) {
			t.Errorf("%s: total=%d apps=%d, want total=%d apps=%v", tc.query, got.Total, len(got.Items), tc.total, tc.apps)
			continue
		}
		for i, app := range tc.apps {
			if got.Items[i].App != app {
				t.Errorf("%s: item %d app=%s, want %s", tc.query, i, got.Items[i].App, app)
			}
		}
	}

	badPagination := []string{"page=0", "page=-1", "page=abc", "page=1.5", "page=01", "pageSize=0", "pageSize=-2", "pageSize=1e1", "page=999999999999999999999999"}
	for _, query := range badPagination {
		rec := performRequest(t, mux, http.MethodGet, "/api/audit/flows?"+query, nil, nil)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status=%d want 400 (%s)", query, rec.Code, rec.Body.String())
			continue
		}
		if env := decodeErrorBody(t, rec); env.Error.Code != "VALIDATION_ERROR" {
			t.Errorf("%s: code=%s", query, env.Error.Code)
		}
	}
	// Empty pagination values fall back to defaults, matching the Node parser.
	emptyPage := decodePage(performRequest(t, mux, http.MethodGet, "/api/audit/flows?page=&pageSize=", nil, nil))
	if emptyPage.Page != 1 || emptyPage.PageSize != 20 || emptyPage.Total != 3 {
		t.Errorf("empty pagination values: %+v", emptyPage)
	}

	firstID := page.Items[0].ID
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/"+strconv.FormatInt(firstID, 10), nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("detail status=%d body=%s", rec.Code, rec.Body.String())
	}
	var detail Flow
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || detail.ID != firstID || detail.App != "未知 TLS 隧道" ||
		detail.ClientID == nil || *detail.ClientID != "iot-gw" || detail.Domain == nil || *detail.Domain != "nx-sync.example" {
		t.Fatalf("detail mismatch: %+v err=%v", detail, err)
	}
	for _, path := range []string{"/api/audit/flows/999999", "/api/audit/flows/abc", "/api/audit/flows/0", "/api/audit/flows/-1", "/api/audit/flows/1.5"} {
		rec := performRequest(t, mux, http.MethodGet, path, nil, nil)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status=%d want 404", path, rec.Code)
			continue
		}
		if env := decodeErrorBody(t, rec); env.Error.Code != "NOT_FOUND" {
			t.Errorf("%s: code=%s", path, env.Error.Code)
		}
	}

	rec = performRequest(t, mux, http.MethodGet, "/api/audit/insights?range=1h", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("insights status=%d body=%s", rec.Code, rec.Body.String())
	}
	var insights FlowInsights
	if err := json.Unmarshal(rec.Body.Bytes(), &insights); err != nil {
		t.Fatalf("decode insights: %v", err)
	}
	if insights.Range != "1h" || insights.Totals.Sessions != 2 || insights.Totals.Blocked != 1 || insights.Totals.HighRisk != 1 {
		t.Errorf("unexpected 1h insights: %+v", insights)
	}
	for _, field := range []string{`"categories":[`, `"apps":[`, `"topDomains":[`, `"topClients":[`, `"bytesUp":`, `"highRisk":1`} {
		if !strings.Contains(rec.Body.String(), field) {
			t.Errorf("insights JSON missing %s: %s", field, rec.Body.String())
		}
	}
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/insights", nil, nil)
	insights = FlowInsights{}
	if err := json.Unmarshal(rec.Body.Bytes(), &insights); err != nil || insights.Range != "3h" || insights.Totals.Sessions != 3 {
		t.Errorf("default insights: %+v err=%v", insights, err)
	}
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/insights?range=bogus", nil, nil)
	insights = FlowInsights{}
	if err := json.Unmarshal(rec.Body.Bytes(), &insights); err != nil || insights.Range != "3h" {
		t.Errorf("bogus range insights: %+v err=%v", insights, err)
	}
}

func TestHTTPExportBOMHeadersAuditAndRateLimit(t *testing.T) {
	svc, mux, audits, failures, current := buildHTTP(t, Config{Mode: "demo"}, func(opts *routeOptions) {
		opts.exportKey = func(r *http.Request) string {
			if user := r.Header.Get("X-Test-User"); user != "" {
				return user
			}
			return "user:1"
		}
	})
	now := svc.now()
	seedHTTPFlows(t, svc, now)
	poison := makeFlow(now.UnixMilli() - 30_000)
	poison.ClientName = "=HYPERLINK(\"http://evil\")"
	poison.App = "@SUM(1,2)"
	poison.Category = "+cmd"
	poison.Domain = strPtr("-bad.example")
	poison.RiskReason = strPtr("\t=1+1")
	insertFlows(t, svc, poison)

	rec := performRequest(t, mux, http.MethodGet, "/api/audit/flows/export?q=nx-sync", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/csv; charset=utf-8" {
		t.Errorf("Content-Type=%q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="vantage-audit-202606011200.csv"` {
		t.Errorf("Content-Disposition=%q", cd)
	}
	if rec.Header().Get("X-Export-Count") != "1" || rec.Header().Get("X-Export-Truncated") != "false" {
		t.Errorf("export metadata headers: count=%q truncated=%q", rec.Header().Get("X-Export-Count"), rec.Header().Get("X-Export-Truncated"))
	}
	body := rec.Body.Bytes()
	if len(body) < 3 || body[0] != 0xEF || body[1] != 0xBB || body[2] != 0xBF {
		t.Fatalf("CSV response missing BOM: % x", body[:min(len(body), 3)])
	}
	if !bytes.Contains(body, []byte("nx-sync.example")) || !bytes.HasPrefix(body, []byte("\uFEFF时间 (UTC),终端,源 IP")) {
		t.Errorf("CSV content unexpected: %s", body)
	}
	if len(*audits) != 1 || (*audits)[0].action != "flows.exported" || (*audits)[0].target != "流量审计导出" || (*audits)[0].detail != "导出 1 条会话记录" {
		t.Errorf("export audit trail wrong: %+v", *audits)
	}

	// Full export neutralizes formulas while honoring filters.
	all := performRequest(t, mux, http.MethodGet, "/api/audit/flows/export?range=1h", nil, nil)
	if all.Code != http.StatusOK || all.Header().Get("X-Export-Count") != "3" {
		t.Fatalf("full export status=%d count=%q", all.Code, all.Header().Get("X-Export-Count"))
	}
	for _, needle := range []string{`"'=HYPERLINK(""http://evil"")"`, "'@SUM(1,2)", "'+cmd", "'-bad.example", "'\t=1+1"} {
		if !strings.Contains(all.Body.String(), needle) {
			t.Errorf("export missing neutralized cell %q", needle)
		}
	}
	if len(*audits) != 2 || (*audits)[1].detail != "导出 3 条会话记录" {
		t.Errorf("full export audit wrong: %+v", *audits)
	}

	// Invalid pagination rejects the export before consuming the export quota.
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export?page=0", nil, nil)
	if rec.Code != http.StatusBadRequest || decodeErrorBody(t, rec).Error.Code != "VALIDATION_ERROR" {
		t.Errorf("invalid export query: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Export gate: five per key per minute (limit configured in buildHTTP).
	// Two requests already used the quota (failed parse above did not).
	for i := 0; i < 3; i++ {
		rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("export %d status=%d body=%s", i, rec.Code, rec.Body.String())
		}
	}
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, nil)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("sixth export status=%d body=%s", rec.Code, rec.Body.String())
	}
	env := decodeErrorBody(t, rec)
	if env.Error.Code != "EXPORT_RATE_LIMITED" || env.Error.Message != "导出请求过于频繁，请稍后重试。" {
		t.Errorf("unexpected export limit envelope: %+v", env)
	}
	if details, ok := env.Error.Details.(map[string]any); !ok || details["retryAfter"] != float64(60) {
		t.Errorf("unexpected export retryAfter: %#v", env.Error.Details)
	}
	if rec.Header().Get("Retry-After") != "60" {
		t.Errorf("Retry-After=%q", rec.Header().Get("Retry-After"))
	}
	if len(*failures) != 1 || (*failures)[0] != "flows.export.throttled" {
		t.Errorf("export throttle audit failures: %v", *failures)
	}
	if len(*audits) != 5 {
		t.Errorf("throttled export must not write a success audit row: %+v", *audits)
	}
	// A different user key has its own quota.
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, map[string]string{"X-Test-User": "user:2"})
	if rec.Code != http.StatusOK {
		t.Errorf("other user export status=%d", rec.Code)
	}
	// After the fixed window expires the original user can export again.
	*current = current.Add(61 * time.Second)
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, nil)
	if rec.Code != http.StatusOK {
		t.Errorf("export after window status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestHTTPExportUsesPerRequestUserKey(t *testing.T) {
	_, mux, _, _, _ := buildHTTP(t, Config{Mode: "demo"}, func(opts *routeOptions) {
		opts.exportLimit = 1
		opts.exportKey = func(r *http.Request) string { return "user:" + r.Header.Get("X-Test-User") }
	})
	rec := performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, map[string]string{"X-Test-User": "1"})
	if rec.Code != http.StatusOK {
		t.Fatalf("user1 first export status=%d", rec.Code)
	}
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, map[string]string{"X-Test-User": "1"})
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("user1 second export status=%d", rec.Code)
	}
	rec = performRequest(t, mux, http.MethodGet, "/api/audit/flows/export", nil, map[string]string{"X-Test-User": "2"})
	if rec.Code != http.StatusOK {
		t.Fatalf("user2 first export status=%d", rec.Code)
	}
}

func TestHTTPSettingsGetPutValidationAuditAndGuard(t *testing.T) {
	svc, mux, audits, _, _ := buildHTTP(t, Config{Mode: "demo"}, func(opts *routeOptions) {
		opts.roleGuard = func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				role := r.Header.Get("X-Test-Role")
				if role != "admin" && role != "operator" {
					writeJSONResponse(w, http.StatusForbidden, httpErrorEnvelope{Error: httpErrorBody{Code: "FORBIDDEN", Message: "当前账号没有执行此操作的权限。"}})
					return
				}
				next.ServeHTTP(w, r)
			})
		}
	})
	jsonHeaders := func(role string) map[string]string {
		return map[string]string{"Content-Type": "application/json", "X-Test-Role": role}
	}

	rec := performRequest(t, mux, http.MethodGet, "/api/audit/settings", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("settings GET status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"retentionDays":30,"captureDomains":true,"collector":{"netflow":{"enabled":false,"port":null},"httpIngestEnabled":false}`) {
		t.Errorf("unexpected settings JSON: %s", rec.Body.String())
	}

	// Viewers cannot change policy.
	rec = performRequest(t, mux, http.MethodPut, "/api/audit/settings", strings.NewReader(`{"retentionDays":90}`), jsonHeaders("viewer"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer PUT status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = performRequest(t, mux, http.MethodPut, "/api/audit/settings", strings.NewReader(`{"retentionDays":90}`), jsonHeaders("operator"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT retention status=%d body=%s", rec.Code, rec.Body.String())
	}
	var updated AuditSettings
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil || updated.RetentionDays != 90 || !updated.CaptureDomains {
		t.Fatalf("unexpected updated settings: %+v err=%v", updated, err)
	}
	if len(*audits) != 1 || (*audits)[0].action != "audit.settings.updated" || (*audits)[0].target != "审计策略" || (*audits)[0].detail != "保留 90 天 · 域名记录开启" {
		t.Errorf("settings audit wrong: %+v", *audits)
	}

	rec = performRequest(t, mux, http.MethodPut, "/api/audit/settings", strings.NewReader(`{"retentionDays":7.0,"captureDomains":false}`), jsonHeaders("admin"))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT combined status=%d body=%s", rec.Code, rec.Body.String())
	}
	updated = AuditSettings{}
	if err := json.Unmarshal(rec.Body.Bytes(), &updated); err != nil || updated.RetentionDays != 7 || updated.CaptureDomains {
		t.Fatalf("unexpected combined update: %+v err=%v", updated, err)
	}
	if len(*audits) != 2 || (*audits)[1].detail != "保留 7 天 · 域名记录关闭" {
		t.Errorf("combined settings audit wrong: %+v", *audits)
	}

	invalidBodies := []string{
		``,
		`{}`,
		`null`,
		`[]`,
		`"x"`,
		`{"retentionDays":10}`,
		`{"retentionDays":0}`,
		`{"retentionDays":"7"}`,
		`{"retentionDays":7.5}`,
		`{"retentionDays":null}`,
		`{"captureDomains":"false"}`,
		`{"captureDomains":0}`,
		`{"captureDomains":null}`,
		`{"retentionDays":30,"extra":true}`,
		`{"retentionDays":30}{"captureDomains":true}`,
		`{"retentionDays":30,}`,
	}
	for _, body := range invalidBodies {
		rec := performRequest(t, mux, http.MethodPut, "/api/audit/settings", strings.NewReader(body), jsonHeaders("admin"))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("body %q: status=%d want 400 (%s)", body, rec.Code, rec.Body.String())
			continue
		}
		if env := decodeErrorBody(t, rec); env.Error.Code != "VALIDATION_ERROR" {
			t.Errorf("body %q: code=%s", body, env.Error.Code)
		}
	}
	if len(*audits) != 2 {
		t.Errorf("invalid PUTs must not write audit rows: %+v", *audits)
	}
	settings, _ := svc.Settings(t.Context())
	if settings.RetentionDays != 7 || settings.CaptureDomains {
		t.Errorf("invalid PUTs mutated settings: %+v", settings)
	}
	// Oversized settings body.
	huge := `{"captureDomains":true,"pad":"` + strings.Repeat("x", 1<<20) + `"}`
	rec = performRequest(t, mux, http.MethodPut, "/api/audit/settings", strings.NewReader(huge), jsonHeaders("admin"))
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversized settings status=%d body=%s", rec.Code, rec.Body.String())
	}
}
