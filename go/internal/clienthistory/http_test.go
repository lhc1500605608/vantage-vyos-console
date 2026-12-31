package clienthistory

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"vantage/internal/config"
	"vantage/internal/httpapi"
)

func TestHTTPHistoryEndpointsAuthAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.LoadMap(map[string]string{
		"DATA_DIR":         dir,
		"VANTAGE_DATA_KEY": strings.Repeat("ab", 32),
	})
	if err != nil {
		t.Fatalf("config.LoadMap: %v", err)
	}
	srv, err := httpapi.Open(&cfg)
	if err != nil {
		t.Fatalf("httpapi.Open: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	clock := &fakeClock{t: now.Add(-time.Hour)}
	provider := &fakeProvider{}
	svc := newTestService(t, srv.Store.DB(), provider.Provide, clock, DefaultRetention)
	a := online("aa:bb:cc:dd:ee:01", "Office Laptop", "192.168.1.30")
	b := online("aa:bb:cc:dd:ee:02", "Phone", "192.168.1.31")
	provider.Set(Sample{Clients: []ObservedClient{a}, Available: true})
	if err := svc.Collect(t.Context()); err != nil {
		t.Fatalf("collect a: %v", err)
	}
	clock.Set(now.Add(-30 * time.Minute))
	provider.Set(Sample{Clients: []ObservedClient{a, b}, Available: true})
	if err := svc.Collect(t.Context()); err != nil {
		t.Fatalf("collect ab: %v", err)
	}
	clock.Set(now)
	if err := svc.Register(srv); err != nil {
		t.Fatalf("Register: %v", err)
	}
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	anonymous := &http.Client{Transport: ts.Client().Transport}
	resp := doRequest(t, anonymous, http.MethodGet, ts.URL+"/api/clients/history", "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous report status = %d, want 401 (%s)", resp.StatusCode, readAll(t, resp))
	}
	if code := errorCode(t, resp); code != "UNAUTHENTICATED" {
		t.Fatalf("anonymous report code = %q", code)
	}
	resp = doRequest(t, anonymous, http.MethodGet, ts.URL+"/api/clients/history/"+url.PathEscape(a.ID), "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous detail status = %d, want 401", resp.StatusCode)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	client := &http.Client{Jar: jar, Transport: ts.Client().Transport}
	resp = doRequest(t, client, http.MethodPost, ts.URL+"/api/auth/login", `{"username":"admin","password":"admin"}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d: %s", resp.StatusCode, readAll(t, resp))
	}
	_ = readAll(t, resp)

	// Default range report.
	resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("report status = %d: %s", resp.StatusCode, readAll(t, resp))
	}
	var report map[string]any
	decodeJSON(t, resp, &report)
	for _, key := range []string{"range", "from", "to", "generatedAt", "sampleIntervalSeconds", "observationAvailable", "lastSampledAt", "observedSince", "sampleCount", "summary", "buckets", "clients"} {
		if _, ok := report[key]; !ok {
			t.Fatalf("report missing key %q: %v", key, report)
		}
	}
	if report["range"] != "24h" || report["observationAvailable"] != true {
		t.Fatalf("report range/available = %v/%v", report["range"], report["observationAvailable"])
	}
	if report["from"].(float64) != float64(now.Add(-24*time.Hour).UnixMilli()) || report["to"].(float64) != float64(now.UnixMilli()) || report["generatedAt"].(float64) != float64(now.UnixMilli()) {
		t.Fatalf("report window = %v..%v generated %v", report["from"], report["to"], report["generatedAt"])
	}
	if report["sampleIntervalSeconds"].(float64) != 30 || report["sampleCount"].(float64) != 2 {
		t.Fatalf("report interval/count = %v/%v", report["sampleIntervalSeconds"], report["sampleCount"])
	}
	summary := report["summary"].(map[string]any)
	if summary["clients"].(float64) != 2 || summary["online"].(float64) != 2 {
		t.Fatalf("summary = %v", summary)
	}
	buckets := report["buckets"].([]any)
	if len(buckets) != 48 {
		t.Fatalf("24h buckets = %d, want 48", len(buckets))
	}
	clients := report["clients"].([]any)
	if len(clients) != 2 {
		t.Fatalf("clients = %d, want 2", len(clients))
	}
	first := clients[0].(map[string]any)
	for _, key := range []string{"clientId", "name", "ip", "mac", "online", "onlineSeconds", "observedSeconds", "onlinePercent", "sessions", "firstSeen", "lastSeen"} {
		if _, ok := first[key]; !ok {
			t.Fatalf("client missing key %q: %v", key, first)
		}
	}
	for _, raw := range clients {
		c := raw.(map[string]any)
		if c["clientId"] == a.ID {
			if c["name"] != "Office Laptop" || c["ip"] != "192.168.1.30" || c["mac"] != a.MAC || c["online"] != true {
				t.Fatalf("client A fields = %v", c)
			}
			if c["onlineSeconds"].(float64) != 1800 || c["observedSeconds"].(float64) != 1800 || c["onlinePercent"].(float64) != 100 || c["sessions"].(float64) != 1 {
				t.Fatalf("client A metrics = %v", c)
			}
			if c["firstSeen"].(float64) != float64(now.Add(-time.Hour).UnixMilli()) || c["lastSeen"].(float64) != float64(now.Add(-30*time.Minute).UnixMilli()) {
				t.Fatalf("client A times = %v", c)
			}
		}
	}

	// Ranges and invalid range.
	for _, tc := range []struct {
		query string
		key   string
		count int
	}{
		{"?range=24h", "24h", 48},
		{"?range=7d", "7d", 84},
		{"?range=30d", "30d", 120},
	} {
		resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history"+tc.query, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s status = %d: %s", tc.query, resp.StatusCode, readAll(t, resp))
		}
		var body map[string]any
		decodeJSON(t, resp, &body)
		if body["range"] != tc.key || len(body["buckets"].([]any)) != tc.count {
			t.Fatalf("%s range=%v buckets=%d", tc.query, body["range"], len(body["buckets"].([]any)))
		}
	}
	for _, bad := range []string{"1y", "24", "7D", "0"} {
		resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history?range="+url.QueryEscape(bad), "")
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("invalid range %q status = %d, want 400", bad, resp.StatusCode)
		}
		if code := errorCode(t, resp); code != "INVALID_RANGE" {
			t.Fatalf("invalid range %q code = %q", bad, code)
		}
	}

	// Detail endpoint.
	resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history/"+url.PathEscape(a.ID)+"?range=24h", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail status = %d: %s", resp.StatusCode, readAll(t, resp))
	}
	var detail map[string]any
	decodeJSON(t, resp, &detail)
	if detail["clientId"] != a.ID || detail["range"] != "24h" {
		t.Fatalf("detail header = %v", detail)
	}
	intervals := detail["intervals"].([]any)
	if len(intervals) != 1 {
		t.Fatalf("detail intervals = %d, want 1", len(intervals))
	}
	iv := intervals[0].(map[string]any)
	if iv["start"].(float64) != float64(now.Add(-time.Hour).UnixMilli()) || iv["end"].(float64) != float64(now.Add(-30*time.Minute).UnixMilli()) || iv["lastSeen"].(float64) != float64(now.Add(-30*time.Minute).UnixMilli()) || iv["ongoing"] != true {
		t.Fatalf("detail interval = %v", iv)
	}
	if len(detail["buckets"].([]any)) != 48 {
		t.Fatalf("detail buckets = %d, want 48", len(detail["buckets"].([]any)))
	}
	resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history/"+url.PathEscape(a.ID)+"?range=7d", "")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("detail 7d status = %d", resp.StatusCode)
	}
	var detail7 map[string]any
	decodeJSON(t, resp, &detail7)
	if len(detail7["buckets"].([]any)) != 84 || detail7["range"] != "7d" {
		t.Fatalf("detail 7d = range %v buckets %d", detail7["range"], len(detail7["buckets"].([]any)))
	}

	resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history/"+url.PathEscape("mac:00:00:00:00:00:99"), "")
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown detail status = %d, want 404", resp.StatusCode)
	}
	_ = readAll(t, resp)
	resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history/"+strings.Repeat("x", MaxClientIDBytes+1), "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("long id status = %d, want 400", resp.StatusCode)
	}
	_ = readAll(t, resp)
	resp = doRequest(t, client, http.MethodGet, ts.URL+"/api/clients/history/"+url.PathEscape(a.ID)+"?range=bad", "")
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("detail invalid range status = %d, want 400", resp.StatusCode)
	}
	_ = readAll(t, resp)
}

func doRequest(t *testing.T, client *http.Client, method, target, body string) *http.Response {
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, target, reader)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Vantage-Client", "web")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	return resp
}

func readAll(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return string(data)
}

func decodeJSON(t *testing.T, resp *http.Response, dst any) {
	t.Helper()
	defer resp.Body.Close()
	if err := json.NewDecoder(resp.Body).Decode(dst); err != nil {
		t.Fatalf("decode JSON: %v", err)
	}
}

func errorCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	var envelope struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
		t.Fatalf("decode error envelope: %v", err)
	}
	return envelope.Error.Code
}
