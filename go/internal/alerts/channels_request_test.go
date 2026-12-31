package alerts

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"vantage/internal/auth"
)

func TestChannelRequestConfigValidation(t *testing.T) {
	ctx := context.Background()
	db := newAlertsDB(t)
	svc := newChannelTestService(t, testConfig(""), db, newTestClock(), nil, testChannelKeyHex)
	const baseURL = "https://hooks.example.test/hook"

	tooMany := make([]ChannelHeaderInput, maxChannelHeaders+1)
	for i := range tooMany {
		tooMany[i] = ChannelHeaderInput{Name: fmt.Sprintf("X-H-%02d", i), Value: "v"}
	}
	badInputs := []struct {
		name   string
		mutate func(*ChannelCreateInput)
	}{
		{"method GET", func(in *ChannelCreateInput) { in.Method = "GET" }},
		{"method DELETE", func(in *ChannelCreateInput) { in.Method = "DELETE" }},
		{"method CRLF", func(in *ChannelCreateInput) { in.Method = "POST\r\nX-Injected: 1" }},
		{"too many headers", func(in *ChannelCreateInput) { in.Headers = tooMany }},
		{"empty header name", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "", Value: "super-secret-header-value"}}
		}},
		{"header name with space", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X Custom", Value: "super-secret-header-value"}}
		}},
		{"header name with colon", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X:Custom", Value: "super-secret-header-value"}}
		}},
		{"header name CRLF", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom\r\nX-Injected", Value: "super-secret-header-value"}}
		}},
		{"header name too long", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: strings.Repeat("X", maxChannelHeaderNameBytes+1), Value: "v"}}
		}},
		{"header name non-ASCII", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-自定义", Value: "v"}}
		}},
		{"header value CRLF", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom", Value: "super-secret-header-value\r\nX-Injected: yes"}}
		}},
		{"header value LF", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom", Value: "super-secret-header-value\n"}}
		}},
		{"header value tab", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom", Value: "a\tsuper-secret-header-value"}}
		}},
		{"header value too long", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom", Value: strings.Repeat("v", maxChannelHeaderValueBytes+1)}}
		}},
		{"header value invalid UTF-8", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom", Value: string([]byte{0xff, 0xfe})}}
		}},
		{"duplicate header names", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Custom", Value: "a"}, {Name: "x-custom", Value: "b"}}
		}},
		{"forbidden Host", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Host", Value: "evil.example"}}
		}},
		{"forbidden Content-Length", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Content-Length", Value: "1"}}
		}},
		{"forbidden Transfer-Encoding", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Transfer-Encoding", Value: "chunked"}}
		}},
		{"forbidden Connection", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Connection", Value: "close"}}
		}},
		{"forbidden Upgrade", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Upgrade", Value: "websocket"}}
		}},
		{"forbidden Proxy-Authorization", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Proxy-Authorization", Value: "Basic abc"}}
		}},
		{"forbidden Proxy custom", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "Proxy-Custom", Value: "x"}}
		}},
		{"forbidden signature header", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "X-Vantage-Signature", Value: "sha256=forged"}}
		}},
		{"forbidden signature header lowercase", func(in *ChannelCreateInput) {
			in.Headers = []ChannelHeaderInput{{Name: "x-vantage-event", Value: "forged-event"}}
		}},
		{"body mode unsupported", func(in *ChannelCreateInput) { in.BodyMode = "xml" }},
		{"body mode custom alias unsupported", func(in *ChannelCreateInput) { in.BodyMode = "custom" }},
		{"body mode CRLF", func(in *ChannelCreateInput) { in.BodyMode = "json\r\n" }},
		{"custom empty template", func(in *ChannelCreateInput) {
			in.BodyMode = BodyModeJSON
			in.BodyTemplate = ""
		}},
		{"custom whitespace template", func(in *ChannelCreateInput) {
			in.BodyMode = BodyModeJSON
			in.BodyTemplate = "  \n\t"
		}},
		{"custom template too long", func(in *ChannelCreateInput) {
			in.BodyMode = BodyModeJSON
			in.BodyTemplate = strings.Repeat("x", maxChannelBodyTemplateBytes+1)
		}},
		{"custom template invalid UTF-8", func(in *ChannelCreateInput) {
			in.BodyMode = BodyModeText
			in.BodyTemplate = string([]byte{0xff, 0xfe})
		}},
		{"custom mode missing template", func(in *ChannelCreateInput) { in.BodyMode = BodyModeJSON }},
		{"vantage with template", func(in *ChannelCreateInput) { in.BodyTemplate = "template-secret-marker" }},
	}
	for _, tc := range badInputs {
		input := ChannelCreateInput{Name: "invalid-" + tc.name, URL: baseURL}
		tc.mutate(&input)
		_, err := svc.CreateChannel(ctx, input)
		appErr := requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
		for _, forbidden := range []string{"super-secret-header-value", "template-secret-marker", "forged", "hooks.example.test"} {
			if strings.Contains(appErr.Message, forbidden) {
				t.Errorf("%s: validation error echoed input %q: %q", tc.name, forbidden, appErr.Message)
			}
		}
	}
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM alerts_channels`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("invalid request config persisted rows: count=%d err=%v", count, err)
	}

	// Boundary values are accepted: 32 headers, 64-byte token name, 4096-byte
	// value, empty header value, PATCH and an exact 64 KiB custom template.
	headers := make([]ChannelHeaderInput, 0, maxChannelHeaders)
	headers = append(headers,
		ChannelHeaderInput{Name: strings.Repeat("A", maxChannelHeaderNameBytes), Value: strings.Repeat("v", maxChannelHeaderValueBytes)},
		ChannelHeaderInput{Name: "X-Empty", Value: ""},
	)
	for i := len(headers); i < maxChannelHeaders; i++ {
		headers = append(headers, ChannelHeaderInput{Name: fmt.Sprintf("X-H-%02d", i), Value: "v"})
	}
	valid, err := svc.CreateChannel(ctx, ChannelCreateInput{
		Name: "boundary", URL: baseURL, Method: ChannelMethodPatch, Headers: headers,
		BodyMode: BodyModeText, BodyTemplate: strings.Repeat("x", maxChannelBodyTemplateBytes),
	})
	if err != nil {
		t.Fatalf("boundary CreateChannel: %v", err)
	}
	if valid.Method != ChannelMethodPatch || valid.BodyMode != BodyModeText || !valid.BodyConfigured || len(valid.Headers) != maxChannelHeaders {
		t.Fatalf("boundary view mismatch: %+v", valid)
	}

	// Invalid updates do not mutate the stored channel.
	baseline, err := svc.CreateChannel(ctx, ChannelCreateInput{Name: "baseline", URL: baseURL})
	if err != nil {
		t.Fatal(err)
	}
	badMethod := "GET"
	badHeaders := []ChannelHeaderInput{{Name: "X-Vantage-Timestamp", Value: "forged"}}
	jsonMode := BodyModeJSON
	nonEmptyTemplate := "secret-update-template"
	badUpdateInputs := []ChannelUpdateInput{
		{Method: &badMethod},
		{Headers: &badHeaders},
		{BodyMode: &jsonMode},
		{BodyTemplate: &nonEmptyTemplate},
	}
	for _, input := range badUpdateInputs {
		_, err := svc.UpdateChannel(ctx, baseline.ID, input)
		requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
	}
	list, err := svc.ListChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var updated *ChannelConfigView
	for i := range list.Channels {
		if list.Channels[i].ID == baseline.ID {
			updated = &list.Channels[i]
		}
	}
	if updated == nil || updated.Method != ChannelMethodPost || updated.BodyMode != BodyModeVantage ||
		updated.BodyConfigured || len(updated.Headers) != 0 {
		t.Fatalf("rejected updates mutated baseline channel: %+v", updated)
	}
}

func TestChannelCustomRequestConfigCRUDEncryptionAndDelivery(t *testing.T) {
	ctx := context.Background()
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()

	const (
		pathSecret   = "/hooks/custom-secret-path"
		querySecret  = "custom-query-secret"
		signingKey   = "request-config-signing-secret"
		authValue    = "Bearer header-secret-marker"
		customValue  = "custom-header-value-marker"
		templateBody = `{"title":"{{title}}","token":"template-secret-marker"}`
	)
	rawURL := server.URL + pathSecret + "?token=" + querySecret
	db, dbPath := newAlertsDBFile(t)
	clock := newTestClock()
	svc := newChannelTestService(t, testConfig(""), db, clock, nil, testChannelKeyHex)

	created, err := svc.CreateChannel(ctx, ChannelCreateInput{
		Name:   "自定义请求",
		URL:    rawURL,
		Secret: signingKey,
		Method: ChannelMethodPut,
		Headers: []ChannelHeaderInput{
			{Name: "Authorization", Value: authValue},
			{Name: "X-Custom", Value: customValue},
			{Name: "Content-Type", Value: "application/vnd.vantage+json"},
		},
		BodyMode:     BodyModeJSON,
		BodyTemplate: templateBody,
	})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	if created.Method != ChannelMethodPut || created.BodyMode != BodyModeJSON || !created.BodyConfigured || len(created.Headers) != 3 {
		t.Fatalf("created request config mismatch: %+v", created)
	}
	wantHeaderNames := []string{"Authorization", "X-Custom", "Content-Type"}
	for i, header := range created.Headers {
		if header.Name != wantHeaderNames[i] || !header.Secret {
			t.Fatalf("header view %d = %+v, want name %q secret true", i, header, wantHeaderNames[i])
		}
	}
	needles := []string{pathSecret, querySecret, signingKey, authValue, customValue, "template-secret-marker", rawURL}
	createdJSON, _ := json.Marshal(created)
	assertNoNeedles(t, "create view JSON", string(createdJSON), needles)

	var method, bodyMode string
	var headersEnc, templateEnc sql.NullString
	if err := db.QueryRow(`SELECT method, headers_enc, body_mode, body_template_enc FROM alerts_channels WHERE id = ?`, created.ID).
		Scan(&method, &headersEnc, &bodyMode, &templateEnc); err != nil {
		t.Fatalf("query request config columns: %v", err)
	}
	if method != ChannelMethodPut || bodyMode != BodyModeJSON {
		t.Fatalf("stored method/body_mode = %q/%q", method, bodyMode)
	}
	if !headersEnc.Valid || !strings.HasPrefix(headersEnc.String, "enc:v1:") || headersEnc.String == "" {
		t.Fatalf("headers_enc is not encrypted: %+v", headersEnc)
	}
	if !templateEnc.Valid || !strings.HasPrefix(templateEnc.String, "enc:v1:") || templateEnc.String == "" {
		t.Fatalf("body_template_enc is not encrypted: %+v", templateEnc)
	}
	for _, needle := range needles {
		if strings.Contains(headersEnc.String, needle) || strings.Contains(templateEnc.String, needle) {
			t.Fatalf("encrypted request config contains plaintext %q", needle)
		}
	}
	assertDBFilesExclude(t, db, dbPath, needles)

	list, err := svc.ListChannels(ctx)
	if err != nil {
		t.Fatal(err)
	}
	listJSON, _ := json.Marshal(list)
	assertNoNeedles(t, "channel list JSON", string(listJSON), needles)

	const expectedTemplateBody = `{"title":"Vantage 测试告警","token":"template-secret-marker"}`
	assertRequest := func(index int, wantBody string) recordedRequest {
		t.Helper()
		reqs := recorder.snapshot()
		if len(reqs) <= index {
			t.Fatalf("webhook requests = %d, want index %d", len(reqs), index)
		}
		req := reqs[index]
		if req.Method != http.MethodPut {
			t.Errorf("request %d method = %q, want PUT", index, req.Method)
		}
		if req.Path != pathSecret+"?token="+querySecret {
			t.Errorf("request %d path = %q", index, req.Path)
		}
		if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingKey, req) {
			t.Errorf("request %d signature mismatch: %q", index, got)
		}
		if req.Header.Get("X-Vantage-Event") == "" || req.Header.Get("X-Vantage-Timestamp") == "" {
			t.Errorf("request %d missing signing metadata headers", index)
		}
		if string(req.Body) != wantBody {
			t.Errorf("request %d body = %q, want %q", index, string(req.Body), wantBody)
		}
		return req
	}

	result, err := svc.SendTestChannel(ctx, created.ID)
	if err != nil || !result.Delivered {
		t.Fatalf("SendTestChannel custom: %+v err=%v", result, err)
	}
	req := assertRequest(0, expectedTemplateBody)
	if got := req.Header.Get("Authorization"); got != authValue {
		t.Errorf("Authorization = %q, want %q", got, authValue)
	}
	if got := req.Header.Get("X-Custom"); got != customValue {
		t.Errorf("X-Custom = %q, want %q", got, customValue)
	}
	if got := req.Header.Get("Content-Type"); got != "application/vnd.vantage+json" {
		t.Errorf("Content-Type = %q, want explicit custom value", got)
	}
	if req.Header.Get("X-Vantage-Event") != result.EventID {
		t.Errorf("X-Vantage-Event = %q, want %q", req.Header.Get("X-Vantage-Event"), result.EventID)
	}

	// Updating only the name keeps custom method, headers and body template.
	newName := "自定义请求改名"
	updated, err := svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{Name: &newName})
	if err != nil {
		t.Fatalf("UpdateChannel name: %v", err)
	}
	if updated.Method != ChannelMethodPut || updated.BodyMode != BodyModeJSON || !updated.BodyConfigured || len(updated.Headers) != 3 {
		t.Fatalf("name-only update changed request config: %+v", updated)
	}
	if result, err = svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after name-only update: %+v err=%v", result, err)
	}
	req = assertRequest(1, expectedTemplateBody)
	if req.Header.Get("Authorization") != authValue || req.Header.Get("X-Custom") != customValue || req.Header.Get("Content-Type") != "application/vnd.vantage+json" {
		t.Errorf("name-only update lost custom headers: %+v", req.Header)
	}

	// Explicit headers array replaces the stored list; omitted method and body
	// template stay unchanged.
	replacementHeaders := []ChannelHeaderInput{{Name: "X-Custom", Value: "replacement-header-value"}}
	updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{Headers: &replacementHeaders})
	if err != nil {
		t.Fatalf("UpdateChannel headers replacement: %v", err)
	}
	if len(updated.Headers) != 1 || updated.Headers[0].Name != "X-Custom" || !updated.Headers[0].Secret ||
		updated.Method != ChannelMethodPut || updated.BodyMode != BodyModeJSON || !updated.BodyConfigured {
		t.Fatalf("headers replacement view mismatch: %+v", updated)
	}
	rawUpdated, _ := json.Marshal(updated)
	assertNoNeedles(t, "headers replacement view", string(rawUpdated), []string{"replacement-header-value", authValue, customValue, "template-secret-marker"})
	if result, err = svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after headers replacement: %+v err=%v", result, err)
	}
	req = assertRequest(2, expectedTemplateBody)
	if req.Header.Get("Authorization") != "" || req.Header.Get("X-Custom") != "replacement-header-value" {
		t.Errorf("headers replacement request mismatch: %+v", req.Header)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type after replacing list = %q, want default application/json", got)
	}

	// A blank template keeps the existing custom template.
	blank := "   "
	updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{BodyTemplate: &blank})
	if err != nil || updated.BodyMode != BodyModeJSON || !updated.BodyConfigured {
		t.Fatalf("blank template update: %+v err=%v", updated, err)
	}
	if result, err = svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after blank template: %+v err=%v", result, err)
	}
	assertRequest(3, expectedTemplateBody)

	// A non-empty template replaces it even when bodyMode is omitted.
	newTemplate := `{"message":"{{message}}","short":true}`
	updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{BodyTemplate: &newTemplate})
	if err != nil || updated.BodyMode != BodyModeJSON || !updated.BodyConfigured {
		t.Fatalf("template replacement update: %+v err=%v", updated, err)
	}
	if result, err = svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after template replacement: %+v err=%v", result, err)
	}
	expectedNewTemplateBody := `{"message":"这是一条来自 Vantage 的测试告警，用于验证 Webhook 通道、JSON 负载与签名配置。","short":true}`
	assertRequest(4, expectedNewTemplateBody)

	// An explicit empty headers array clears all custom headers.
	emptyHeaders := []ChannelHeaderInput{}
	updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{Headers: &emptyHeaders})
	if err != nil {
		t.Fatalf("UpdateChannel clear headers: %v", err)
	}
	if updated.Headers == nil || len(updated.Headers) != 0 {
		t.Fatalf("cleared headers view = %#v, want non-nil empty slice", updated.Headers)
	}
	rawCleared, _ := json.Marshal(updated)
	if !strings.Contains(string(rawCleared), `"headers":[]`) {
		t.Fatalf("cleared headers must serialize as []: %s", rawCleared)
	}
	var headersCleared sql.NullString
	if err := db.QueryRow(`SELECT headers_enc FROM alerts_channels WHERE id = ?`, created.ID).Scan(&headersCleared); err != nil || headersCleared.Valid {
		t.Fatalf("headers_enc after clear = %+v err=%v, want NULL", headersCleared, err)
	}
	if result, err = svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after clear headers: %+v err=%v", result, err)
	}
	req = assertRequest(5, expectedNewTemplateBody)
	if req.Header.Get("Authorization") != "" || req.Header.Get("X-Custom") != "" {
		t.Errorf("cleared headers still delivered: %+v", req.Header)
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type after clearing headers = %q, want application/json", got)
	}

	// Switching to vantage cannot carry a template; switching with a blank
	// template clears the stored template and restores the built-in event JSON.
	vantage := BodyModeVantage
	template := "non-empty-template"
	_, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{BodyMode: &vantage, BodyTemplate: &template})
	requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
	updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{BodyMode: &vantage, BodyTemplate: &blank})
	if err != nil || updated.BodyMode != BodyModeVantage || updated.BodyConfigured || updated.Method != ChannelMethodPut {
		t.Fatalf("switch to vantage mismatch: %+v err=%v", updated, err)
	}
	if err := db.QueryRow(`SELECT body_template_enc FROM alerts_channels WHERE id = ?`, created.ID).Scan(&templateEnc); err != nil || templateEnc.Valid {
		t.Fatalf("body_template_enc after vantage = %+v err=%v, want NULL", templateEnc, err)
	}
	if result, err = svc.SendTestChannel(ctx, created.ID); err != nil || !result.Delivered {
		t.Fatalf("test after switch to vantage: %+v err=%v", result, err)
	}
	reqs := recorder.snapshot()
	req = reqs[len(reqs)-1]
	if req.Method != http.MethodPut || req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("vantage request method/headers mismatch: method=%q content-type=%q", req.Method, req.Header.Get("Content-Type"))
	}
	var builtIn StoredEvent
	if err := json.Unmarshal(req.Body, &builtIn); err != nil || builtIn.Event != "test" || builtIn.Title != "Vantage 测试告警" {
		t.Fatalf("vantage delivery body mismatch: %+v err=%v", builtIn, err)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingKey, req) {
		t.Errorf("vantage signature mismatch: %q", got)
	}

	// Switching from vantage to a custom body requires a template.
	jsonMode := BodyModeJSON
	_, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{BodyMode: &jsonMode})
	requireAppError(t, err, 400, "ALERTS_CHANNEL_VALIDATION")
	updated, err = svc.UpdateChannel(ctx, created.ID, ChannelUpdateInput{BodyMode: &jsonMode, BodyTemplate: &newTemplate})
	if err != nil || updated.BodyMode != BodyModeJSON || !updated.BodyConfigured {
		t.Fatalf("switch back to json mismatch: %+v err=%v", updated, err)
	}
}

func TestCustomWebhookBodyModesAndPlaceholderSubstitution(t *testing.T) {
	ctx := context.Background()
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	svc := newChannelTestService(t, testConfig(server.URL), newAlertsDB(t), newTestClock(), nil, testChannelKeyHex)

	event := StoredEvent{
		ID:        "evt-42",
		Event:     "health.memory.high",
		Severity:  SeverityWarning,
		Title:     "Node \"edge\" {{severity}}",
		Message:   "cpu & mem = 95%\n{{event}}",
		Instance:  "inst-1",
		Hostname:  "host-1",
		Timestamp: 1_800_000_000_123,
		Metadata:  map[string]any{"k": "v"},
	}
	payload, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}

	jsonTemplate := `{"id":"{{id}}","event":"{{event}}","severity":"{{severity}}","title":"{{title}}","message":"{{message}}","timestamp":{{timestamp}},"instance":"{{instance}}","hostname":"{{hostname}}","payload":{{payload}},"unknown":"{{unknown}}"}`
	jsonChannel := channelRecord{
		ID: "ch_json", Name: "json", URL: server.URL + "/custom/json", Secret: "signing-secret", Enabled: true,
		Method: ChannelMethodPatch, BodyMode: BodyModeJSON, BodyTemplate: jsonTemplate,
		Headers: []ChannelHeader{
			{Name: "X-Custom", Value: "json-header"},
			{Name: "Content-Type", Value: "application/vnd.vantage+json"},
		},
	}
	if outcome := svc.postWebhook(ctx, jsonChannel, event.ID, payload); !outcome.success {
		t.Fatalf("JSON custom postWebhook: %+v", outcome)
	}
	req := recorder.snapshot()[0]
	if req.Method != http.MethodPatch || req.Header.Get("Content-Type") != "application/vnd.vantage+json" || req.Header.Get("X-Custom") != "json-header" {
		t.Fatalf("JSON custom request method/headers mismatch: %s %+v", req.Method, req.Header)
	}
	var gotJSON struct {
		ID        string      `json:"id"`
		Event     string      `json:"event"`
		Severity  string      `json:"severity"`
		Title     string      `json:"title"`
		Message   string      `json:"message"`
		Timestamp int64       `json:"timestamp"`
		Instance  string      `json:"instance"`
		Hostname  string      `json:"hostname"`
		Payload   StoredEvent `json:"payload"`
		Unknown   string      `json:"unknown"`
	}
	if err := json.Unmarshal(req.Body, &gotJSON); err != nil {
		t.Fatalf("JSON custom body is not valid JSON: %v (%s)", err, req.Body)
	}
	if gotJSON.ID != event.ID || gotJSON.Event != event.Event || gotJSON.Severity != event.Severity ||
		gotJSON.Timestamp != event.Timestamp || gotJSON.Instance != event.Instance || gotJSON.Hostname != event.Hostname {
		t.Fatalf("JSON custom scalar fields mismatch: %+v", gotJSON)
	}
	if gotJSON.Title != event.Title || gotJSON.Message != event.Message {
		t.Fatalf("JSON custom escaping or single-pass mismatch: title=%q message=%q", gotJSON.Title, gotJSON.Message)
	}
	if gotJSON.Payload.ID != event.ID || gotJSON.Payload.Event != event.Event || gotJSON.Payload.Title != event.Title {
		t.Fatalf("JSON payload placeholder mismatch: %+v", gotJSON.Payload)
	}
	if gotJSON.Unknown != "{{unknown}}" {
		t.Fatalf("unknown placeholder = %q, want literal", gotJSON.Unknown)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature("signing-secret", req) {
		t.Errorf("JSON custom signature mismatch: %q", got)
	}

	textChannel := channelRecord{
		ID: "ch_text", Name: "text", URL: server.URL + "/custom/text", Secret: "signing-secret", Enabled: true,
		Method: ChannelMethodPut, BodyMode: BodyModeText,
		BodyTemplate: "sev={{severity}}\ntitle={{title}}\nmsg={{message}}\nunknown={{unknown}}\npayload={{payload}}",
	}
	if outcome := svc.postWebhook(ctx, textChannel, event.ID, payload); !outcome.success {
		t.Fatalf("text custom postWebhook: %+v", outcome)
	}
	req = recorder.snapshot()[1]
	wantText := "sev=" + event.Severity + "\ntitle=" + event.Title + "\nmsg=" + event.Message + "\nunknown={{unknown}}\npayload=" + string(payload)
	if req.Method != http.MethodPut || req.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("text request method/content-type mismatch: %s %q", req.Method, req.Header.Get("Content-Type"))
	}
	if string(req.Body) != wantText {
		t.Fatalf("text custom body = %q, want %q", string(req.Body), wantText)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature("signing-secret", req) {
		t.Errorf("text custom signature mismatch: %q", got)
	}

	formChannel := channelRecord{
		ID: "ch_form", Name: "form", URL: server.URL + "/custom/form", Secret: "signing-secret", Enabled: true,
		Method: ChannelMethodPost, BodyMode: BodyModeForm,
		BodyTemplate: "event={{event}}&title={{title}}&message={{message}}&payload={{payload}}",
	}
	if outcome := svc.postWebhook(ctx, formChannel, event.ID, payload); !outcome.success {
		t.Fatalf("form custom postWebhook: %+v", outcome)
	}
	req = recorder.snapshot()[2]
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
		t.Fatalf("form request method/content-type mismatch: %s %q", req.Method, req.Header.Get("Content-Type"))
	}
	form, err := url.ParseQuery(string(req.Body))
	if err != nil {
		t.Fatalf("form body is not valid URL-encoded data: %v (%s)", err, req.Body)
	}
	if form.Get("event") != event.Event || form.Get("title") != event.Title || form.Get("message") != event.Message || form.Get("payload") != string(payload) {
		t.Fatalf("form placeholders mismatch: %+v", form)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature("signing-secret", req) {
		t.Errorf("form custom signature mismatch: %q", got)
	}

	bigEvent := event
	bigEvent.Message = strings.Repeat("x", 20<<10)
	bigPayload, err := json.Marshal(bigEvent)
	if err != nil {
		t.Fatal(err)
	}
	largeChannel := channelRecord{
		ID: "ch_large", Name: "large", URL: server.URL + "/custom/large", Enabled: true,
		Method: ChannelMethodPost, BodyMode: BodyModeText, BodyTemplate: strings.Repeat("{{payload}}", 20),
	}
	outcome := svc.postWebhook(ctx, largeChannel, "evt-large", bigPayload)
	if outcome.success || !outcome.permanent || outcome.errText != "custom webhook body too large" {
		t.Fatalf("oversized rendered body outcome = %+v", outcome)
	}
	if recorder.count() != 3 {
		t.Fatalf("oversized rendered body made a request: count=%d", recorder.count())
	}
}

func TestChannelCustomRequestRetriesReuseMethodHeadersAndBody(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	fail := true
	recorder := &webhookRecorder{}
	recorder.respond = func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		shouldFail := fail
		mu.Unlock()
		if shouldFail {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	clock := newTestClock()
	svc := newChannelTestService(t, testConfig(""), newAlertsDB(t), clock, nil, testChannelKeyHex)

	const (
		signingSecret = "retry-signing-secret"
		authValue     = "Bearer retry-header-secret"
	)
	created, err := svc.CreateChannel(ctx, ChannelCreateInput{
		Name:   "重试通道",
		URL:    server.URL + "/retry-secret-path",
		Secret: signingSecret,
		Method: ChannelMethodPatch,
		Headers: []ChannelHeaderInput{
			{Name: "Authorization", Value: authValue},
		},
		BodyMode:     BodyModeForm,
		BodyTemplate: "event={{event}}&title={{title}}&ts={{timestamp}}",
	})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	result, err := svc.SendTestChannel(ctx, created.ID)
	if err != nil || result.Status != StatusPending || len(result.Channels) != 1 || result.Channels[0].Attempts != 1 {
		t.Fatalf("first custom delivery: %+v err=%v", result, err)
	}
	clock.Advance(6 * time.Second)
	mu.Lock()
	fail = false
	mu.Unlock()
	if due, err := svc.ProcessDue(ctx); err != nil || due != 1 {
		t.Fatalf("ProcessDue retry = %d, %v, want 1", due, err)
	}
	reqs := recorder.snapshot()
	if len(reqs) != 2 {
		t.Fatalf("retry requests = %d, want 2", len(reqs))
	}
	for i, req := range reqs {
		if req.Method != http.MethodPatch {
			t.Errorf("retry request %d method = %q, want PATCH", i, req.Method)
		}
		if got := req.Header.Get("Authorization"); got != authValue {
			t.Errorf("retry request %d Authorization = %q", i, got)
		}
		if got := req.Header.Get("Content-Type"); got != "application/x-www-form-urlencoded" {
			t.Errorf("retry request %d Content-Type = %q", i, got)
		}
		if got := req.Header.Get("X-Vantage-Event"); got != result.EventID {
			t.Errorf("retry request %d X-Vantage-Event = %q, want %q", i, got, result.EventID)
		}
		if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingSecret, req) {
			t.Errorf("retry request %d signature mismatch", i)
		}
		form, err := url.ParseQuery(string(req.Body))
		if err != nil || form.Get("event") != "test" || form.Get("title") != "Vantage 测试告警" || form.Get("ts") == "" {
			t.Errorf("retry request %d form body mismatch: %s err=%v", i, req.Body, err)
		}
	}
	if string(reqs[0].Body) != string(reqs[1].Body) {
		t.Errorf("retry body changed: %q vs %q", reqs[0].Body, reqs[1].Body)
	}
	if ts0, ts1 := reqs[0].Header.Get("X-Vantage-Timestamp"), reqs[1].Header.Get("X-Vantage-Timestamp"); ts0 == ts1 {
		t.Errorf("retry signature timestamp did not advance: %q", ts0)
	}
	sentAt0, _ := strconv.ParseInt(reqs[0].Header.Get("X-Vantage-Timestamp"), 10, 64)
	sentAt1, _ := strconv.ParseInt(reqs[1].Header.Get("X-Vantage-Timestamp"), 10, 64)
	if sentAt1 <= sentAt0 {
		t.Errorf("retry signature timestamps not increasing: %d -> %d", sentAt0, sentAt1)
	}
	status, err := svc.Status(ctx)
	if err != nil || len(status.RecentDeliveries) != 1 || status.RecentDeliveries[0].Status != StatusDelivered {
		t.Fatalf("delivery after custom retry: %+v err=%v", status, err)
	}
}

func TestAlertsChannelsMigrationDefaultsLegacyRowToPostVantage(t *testing.T) {
	ctx := context.Background()
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	db, dbPath := newAlertsDBFile(t)
	if _, err := db.Exec(`DROP TABLE IF EXISTS alerts_channels; CREATE TABLE alerts_channels (
		id TEXT PRIMARY KEY,
		name TEXT NOT NULL,
		url_enc TEXT NOT NULL,
		secret_enc TEXT,
		enabled INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatalf("create legacy alerts_channels: %v", err)
	}
	key, err := auth.ParseDataKey(testChannelKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	const (
		channelID   = "ch_legacy000000000001"
		pathSecret  = "/legacy/secret-path"
		querySecret = "legacy-query-secret"
		signingKey  = "legacy-signing-secret"
		legacyName  = "旧通道"
	)
	rawURL := server.URL + pathSecret + "?token=" + querySecret
	urlEnc, err := auth.EncryptSecretWithContext(rawURL, key, channelURLContext)
	if err != nil {
		t.Fatal(err)
	}
	secretEnc, err := auth.EncryptSecretWithContext(signingKey, key, channelSecretContext)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO alerts_channels(id, name, url_enc, secret_enc, enabled, created_at, updated_at)
		VALUES(?, ?, ?, ?, 1, 1800000000000, 1800000000000)`, channelID, legacyName, urlEnc, secretEnc); err != nil {
		t.Fatalf("seed legacy channel: %v", err)
	}
	// ensureSchema must be idempotent on an already-migrated table.
	for i := 0; i < 2; i++ {
		if err := ensureSchema(db); err != nil {
			t.Fatalf("ensureSchema pass %d: %v", i+1, err)
		}
	}
	rows, err := db.Query(`PRAGMA table_info(alerts_channels)`)
	if err != nil {
		t.Fatal(err)
	}
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, primaryKey int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			t.Fatal(err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		t.Fatal(err)
	}
	rows.Close()
	for _, column := range []string{"method", "headers_enc", "body_mode", "body_template_enc"} {
		if !columns[column] {
			t.Errorf("migration did not add column %q", column)
		}
	}
	var method, bodyMode string
	var headersEnc, templateEnc sql.NullString
	if err := db.QueryRow(`SELECT method, headers_enc, body_mode, body_template_enc FROM alerts_channels WHERE id = ?`, channelID).
		Scan(&method, &headersEnc, &bodyMode, &templateEnc); err != nil {
		t.Fatalf("legacy row defaults query: %v", err)
	}
	if method != ChannelMethodPost || bodyMode != BodyModeVantage || headersEnc.Valid || templateEnc.Valid {
		t.Fatalf("legacy row defaults = method %q headers %+v mode %q template %+v", method, headersEnc, bodyMode, templateEnc)
	}

	// The migrated channel loads with POST/vantage defaults and delivers.
	svc := newChannelTestService(t, testConfig(""), db, newTestClock(), nil, testChannelKeyHex)
	list, err := svc.ListChannels(ctx)
	if err != nil || len(list.Channels) != 1 {
		t.Fatalf("ListChannels after migration: %+v err=%v", list, err)
	}
	view := list.Channels[0]
	if view.ID != channelID || view.Method != ChannelMethodPost || view.BodyMode != BodyModeVantage ||
		view.BodyConfigured || view.Headers == nil || len(view.Headers) != 0 || !view.SecretConfigured {
		t.Fatalf("migrated channel view mismatch: %+v", view)
	}
	result, err := svc.SendTestChannel(ctx, channelID)
	if err != nil || !result.Delivered || result.EventID == "" {
		t.Fatalf("SendTestChannel migrated: %+v err=%v", result, err)
	}
	reqs := recorder.snapshot()
	if len(reqs) != 1 {
		t.Fatalf("migrated delivery requests = %d, want 1", len(reqs))
	}
	req := reqs[0]
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" ||
		req.Path != pathSecret+"?token="+querySecret || req.Header.Get("X-Vantage-Event") != result.EventID {
		t.Fatalf("migrated default request mismatch: method=%q content-type=%q path=%q", req.Method, req.Header.Get("Content-Type"), req.Path)
	}
	var event StoredEvent
	if err := json.Unmarshal(req.Body, &event); err != nil || event.ID != result.EventID || event.Event != "test" {
		t.Fatalf("migrated default body mismatch: %+v err=%v", event, err)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingKey, req) {
		t.Errorf("migrated default signature mismatch: %q", got)
	}
	assertDBFilesExclude(t, db, dbPath, []string{pathSecret, querySecret, signingKey, rawURL})
}

func TestChannelEnvRequestDefaults(t *testing.T) {
	ctx := context.Background()
	recorder := &webhookRecorder{}
	server := httptest.NewServer(recorder.handler())
	defer server.Close()
	cfg := testConfig(server.URL + "/env/secret-path")
	cfg.WebhookSecret = "env-signing-secret"
	svc := newChannelTestService(t, cfg, newAlertsDB(t), newTestClock(), nil, "")
	list, err := svc.ListChannels(ctx)
	if err != nil || len(list.Channels) != 1 {
		t.Fatalf("ListChannels env: %+v err=%v", list, err)
	}
	env := list.Channels[0]
	if env.ID != EnvChannelID || env.Method != ChannelMethodPost || env.BodyMode != BodyModeVantage ||
		env.BodyConfigured || env.Headers == nil || len(env.Headers) != 0 || env.Editable {
		t.Fatalf("env channel request defaults mismatch: %+v", env)
	}
	rawList, _ := json.Marshal(list)
	if !strings.Contains(string(rawList), `"headers":[]`) {
		t.Fatalf("env channel headers must serialize as []: %s", rawList)
	}
	result, err := svc.SendTest(ctx)
	if err != nil || !result.Delivered {
		t.Fatalf("SendTest env: %+v err=%v", result, err)
	}
	req := recorder.snapshot()[0]
	if req.Method != http.MethodPost || req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("env default request method/content-type mismatch: %q %q", req.Method, req.Header.Get("Content-Type"))
	}
	var event StoredEvent
	if err := json.Unmarshal(req.Body, &event); err != nil || event.ID != result.EventID || event.Event != "test" {
		t.Fatalf("env default body mismatch: %+v err=%v", event, err)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature("env-signing-secret", req) {
		t.Errorf("env default signature mismatch: %q", got)
	}
}

func TestAlertsHTTPCustomRequestChannelConfig(t *testing.T) {
	recorder := &webhookRecorder{}
	webhook := httptest.NewServer(recorder.handler())
	defer webhook.Close()
	app := startAlertsApp(t, map[string]string{
		"VANTAGE_DATA_KEY":     testChannelKeyHex,
		"ALERT_GUARD_SOCKET":   "off",
		"ALERT_MEMORY_PERCENT": "100",
		"ALERT_DISK_PERCENT":   "100",
		"ALERT_TEMP_C":         "200",
	})
	admin := app.login(t, "admin", "admin")

	const (
		pathSecret   = "/hooks/http-custom-secret-path"
		querySecret  = "http-custom-query-secret"
		signingKey   = "http-custom-signing-secret"
		authValue    = "Bearer http-header-secret"
		customValue  = "http-custom-x-value"
		templateBody = `{"title":"{{title}}","token":"http-template-secret"}`
	)
	needles := []string{pathSecret, querySecret, signingKey, authValue, customValue, "http-template-secret", "api-replacement-secret", webhook.URL + pathSecret}
	createPayload := map[string]any{
		"name":   "HTTP 自定义请求",
		"url":    webhook.URL + pathSecret + "?token=" + querySecret,
		"secret": signingKey,
		"method": ChannelMethodPut,
		"headers": []map[string]string{
			{"name": "Authorization", "value": authValue},
			{"name": "X-Custom", "value": customValue},
			{"name": "Content-Type", "value": "application/vnd.custom+json"},
		},
		"bodyMode":     BodyModeJSON,
		"bodyTemplate": templateBody,
	}
	createRaw, _ := json.Marshal(createPayload)
	status, raw := app.do(t, admin, http.MethodPost, "/api/alerts/channels", string(createRaw), true)
	if status != http.StatusCreated {
		t.Fatalf("POST custom channel = %d body=%s", status, raw)
	}
	var created ChannelConfigView
	if err := json.Unmarshal(raw, &created); err != nil {
		t.Fatalf("decode created custom channel: %v (%s)", err, raw)
	}
	if created.Method != ChannelMethodPut || created.BodyMode != BodyModeJSON || !created.BodyConfigured || len(created.Headers) != 3 {
		t.Fatalf("created custom channel view mismatch: %+v", created)
	}
	var createdObj map[string]any
	if err := json.Unmarshal(raw, &createdObj); err != nil {
		t.Fatalf("decode raw created object: %v", err)
	}
	headersRaw, ok := createdObj["headers"].([]any)
	if !ok || len(headersRaw) != 3 {
		t.Fatalf("created raw headers = %#v", createdObj["headers"])
	}
	for i, item := range headersRaw {
		header, ok := item.(map[string]any)
		if !ok {
			t.Fatalf("created raw header %d = %#v", i, item)
		}
		if _, leaked := header["value"]; leaked {
			t.Fatalf("created response exposed header value: %#v", header)
		}
		if header["secret"] != true {
			t.Fatalf("created header %d secret flag = %#v", i, header["secret"])
		}
	}
	assertNoNeedles(t, "POST custom channel response", string(raw), needles)

	status, raw = app.do(t, admin, http.MethodGet, "/api/alerts/channels", "", false)
	if status != http.StatusOK {
		t.Fatalf("GET custom channels = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "GET custom channels response", string(raw), needles)
	var list ChannelListView
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Channels) != 1 || list.Channels[0].Method != ChannelMethodPut ||
		list.Channels[0].BodyMode != BodyModeJSON || !list.Channels[0].BodyConfigured || len(list.Channels[0].Headers) != 3 {
		t.Fatalf("GET custom channels mismatch: %s", raw)
	}

	assertRequest := func(index int, method, wantBody string) recordedRequest {
		t.Helper()
		reqs := recorder.snapshot()
		if len(reqs) <= index {
			t.Fatalf("webhook requests = %d, want index %d", len(reqs), index)
		}
		req := reqs[index]
		if req.Method != method {
			t.Errorf("request %d method = %q, want %q", index, req.Method, method)
		}
		if string(req.Body) != wantBody {
			t.Errorf("request %d body = %q, want %q", index, string(req.Body), wantBody)
		}
		if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingKey, req) {
			t.Errorf("request %d signature mismatch", index)
		}
		return req
	}

	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("POST custom channel test = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "custom channel test response", string(raw), needles)
	req := assertRequest(0, http.MethodPut, `{"title":"Vantage 测试告警","token":"http-template-secret"}`)
	if req.Header.Get("Authorization") != authValue || req.Header.Get("X-Custom") != customValue ||
		req.Header.Get("Content-Type") != "application/vnd.custom+json" {
		t.Fatalf("custom channel test request headers mismatch: %+v", req.Header)
	}

	// PATCH method and a blank template: header list and template stay stored.
	patchBody := `{"method":"PATCH","bodyTemplate":"   "}`
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, patchBody, true)
	if status != http.StatusOK {
		t.Fatalf("PATCH method/blank template = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "PATCH custom channel response", string(raw), needles)
	var edited ChannelConfigView
	if err := json.Unmarshal(raw, &edited); err != nil || edited.Method != ChannelMethodPatch || edited.BodyMode != BodyModeJSON ||
		!edited.BodyConfigured || len(edited.Headers) != 3 {
		t.Fatalf("PATCH custom channel view mismatch: %s", raw)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("test after PATCH = %d body=%s", status, raw)
	}
	req = assertRequest(1, http.MethodPatch, `{"title":"Vantage 测试告警","token":"http-template-secret"}`)
	if req.Header.Get("Authorization") != authValue || req.Header.Get("X-Custom") != customValue || req.Header.Get("Content-Type") != "application/vnd.custom+json" {
		t.Fatalf("PATCH method/blank template lost headers/template: %+v", req.Header)
	}

	// Explicit headers array replaces the list.
	replaceHeaders := `{"headers":[{"name":"X-Custom","value":"api-replacement-secret"}]}`
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, replaceHeaders, true)
	if status != http.StatusOK {
		t.Fatalf("PATCH headers replacement = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "PATCH headers response", string(raw), needles)
	if err := json.Unmarshal(raw, &edited); err != nil || len(edited.Headers) != 1 || edited.Headers[0].Name != "X-Custom" || !edited.Headers[0].Secret {
		t.Fatalf("PATCH headers view mismatch: %s", raw)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("test after headers replacement = %d body=%s", status, raw)
	}
	req = assertRequest(2, http.MethodPatch, `{"title":"Vantage 测试告警","token":"http-template-secret"}`)
	if req.Header.Get("Authorization") != "" || req.Header.Get("X-Custom") != "api-replacement-secret" || req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("headers replacement delivery mismatch: %+v", req.Header)
	}

	// Forbidden reserved header via API is rejected without echoing its value.
	forbiddenRaw := `{"name":"bad-forbidden","url":"https://hooks.example.test/hook","headers":[{"name":"X-Vantage-Signature","value":"Bearer forbidden-secret"}]}`
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels", forbiddenRaw, true)
	if status != http.StatusBadRequest || !strings.Contains(string(raw), "ALERTS_CHANNEL_VALIDATION") {
		t.Fatalf("forbidden header create = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "forbidden header error", string(raw), []string{"forbidden-secret", "X-Vantage-Signature"})

	// Clear headers and switch back to the built-in vantage body.
	clearRaw := `{"headers":[],"bodyMode":"vantage","bodyTemplate":""}`
	status, raw = app.do(t, admin, http.MethodPatch, "/api/alerts/channels/"+created.ID, clearRaw, true)
	if status != http.StatusOK {
		t.Fatalf("PATCH clear request config = %d body=%s", status, raw)
	}
	assertNoNeedles(t, "PATCH clear response", string(raw), needles)
	if err := json.Unmarshal(raw, &edited); err != nil || edited.Headers == nil || len(edited.Headers) != 0 ||
		edited.BodyMode != BodyModeVantage || edited.BodyConfigured || edited.Method != ChannelMethodPatch {
		t.Fatalf("PATCH clear view mismatch: %s", raw)
	}
	if !strings.Contains(string(raw), `"headers":[]`) {
		t.Fatalf("cleared HTTP headers must serialize as []: %s", raw)
	}
	status, raw = app.do(t, admin, http.MethodPost, "/api/alerts/channels/"+created.ID+"/test", `{}`, true)
	if status != http.StatusOK {
		t.Fatalf("test after clear = %d body=%s", status, raw)
	}
	reqs := recorder.snapshot()
	req = reqs[len(reqs)-1]
	if req.Method != http.MethodPatch || req.Header.Get("Authorization") != "" || req.Header.Get("X-Custom") != "" ||
		req.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("cleared request config delivery mismatch: method=%q headers=%+v", req.Method, req.Header)
	}
	var event StoredEvent
	if err := json.Unmarshal(req.Body, &event); err != nil || event.Event != "test" || event.Title != "Vantage 测试告警" {
		t.Fatalf("vantage body after clear mismatch: %+v err=%v", event, err)
	}
	if got := req.Header.Get("X-Vantage-Signature"); got != expectedWebhookSignature(signingKey, req) {
		t.Errorf("signature after clear mismatch: %q", got)
	}

	// Neither audit rows nor DB files contain custom header values or templates.
	auditRows, err := app.server.Store.DB().Query(`SELECT target, COALESCE(detail,'') FROM audit_log`)
	if err != nil {
		t.Fatal(err)
	}
	var auditText strings.Builder
	for auditRows.Next() {
		var target, detail string
		if err := auditRows.Scan(&target, &detail); err != nil {
			auditRows.Close()
			t.Fatal(err)
		}
		auditText.WriteString(target + "|" + detail + "\n")
	}
	if err := auditRows.Err(); err != nil {
		auditRows.Close()
		t.Fatal(err)
	}
	auditRows.Close()
	assertNoNeedles(t, "audit log", auditText.String(), needles)
	assertDBFilesExclude(t, app.server.Store.DB(), app.server.Config.DBPath, needles)
}
