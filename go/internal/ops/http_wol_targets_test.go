package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"vantage/internal/httpapi"
)

func decodeWolTargetResponse(t *testing.T, raw []byte) WolTargetResponse {
	t.Helper()
	var response WolTargetResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		t.Fatalf("decode WolTargetResponse %q: %v", raw, err)
	}
	return response
}

func TestHTTPWolTargetsRBACAndCRUD(t *testing.T) {
	app := startOpsTestApp(t)
	app.server.ClientDirectory = func(context.Context) ([]httpapi.ClientIdentity, error) {
		return []httpapi.ClientIdentity{
			{ID: "c-study", Name: "书房台式机", MAC: "a8-60-b6-1c-4e-21", IP: "192.168.1.20", Interface: "br0"},
		}, nil
	}
	admin := app.login(t, "admin", "admin")
	operator := app.login(t, "operator", "ops-demo")
	viewer := app.login(t, "viewer", "view-demo")
	anonymous := &http.Client{Timeout: 15 * time.Second}

	// Targets are readable by any authenticated role, including viewers, and never by anonymous callers.
	status, raw := app.do(t, anonymous, http.MethodGet, "/api/wol/targets", "")
	if status != http.StatusUnauthorized || decodeOpsError(t, raw).Error.Code != "UNAUTHENTICATED" {
		t.Fatalf("anonymous list: status=%d body=%s", status, raw)
	}
	status, raw = app.do(t, viewer, http.MethodGet, "/api/wol/targets", "")
	if status != http.StatusOK {
		t.Fatalf("viewer list status=%d body=%s", status, raw)
	}
	var list WolTargetList
	if err := json.Unmarshal(raw, &list); err != nil || list.Targets == nil || len(list.Targets) != 0 {
		t.Fatalf("empty target list: %q err=%v", raw, err)
	}
	if !strings.Contains(string(raw), `"targets":[]`) {
		t.Fatalf("empty list JSON must be an empty array, got %s", raw)
	}

	// Viewers are read-only for target management and wake requests.
	for _, tc := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/wol/targets", `{"name":"NAS","mac":"00:1a:2b:3c:4d:5e"}`},
		{http.MethodPut, "/api/wol/targets/1", `{"name":"NAS","mac":"00:1a:2b:3c:4d:5e"}`},
		{http.MethodDelete, "/api/wol/targets/1", ""},
		{http.MethodPost, "/api/wol/targets/1/wake", ""},
	} {
		status, raw := app.do(t, viewer, tc.method, tc.path, tc.body)
		if status != http.StatusForbidden || decodeOpsError(t, raw).Error.Code != "FORBIDDEN" {
			t.Fatalf("viewer %s %s: status=%d body=%s", tc.method, tc.path, status, raw)
		}
	}

	// Operator creates a manual target; the MAC is normalized and the response carries the full contract.
	status, raw = app.do(t, operator, http.MethodPost, "/api/wol/targets",
		`{"name":"NAS","mac":"00-1a-2b-3c-4d-5e","host":"NAS.Lab.Example","broadcast":"10.10.10.255","interface":"br0","note":"书房"}`)
	if status != http.StatusCreated {
		t.Fatalf("create status=%d body=%s", status, raw)
	}
	created := decodeWolTargetResponse(t, raw).Target
	if created.ID <= 0 || created.Name != "NAS" || created.MAC != "00:1A:2B:3C:4D:5E" || created.Host == nil || *created.Host != "nas.lab.example" ||
		created.Broadcast == nil || *created.Broadcast != "10.10.10.255" || created.Interface == nil || *created.Interface != "br0" ||
		created.Note == nil || *created.Note != "书房" || created.ClientID != nil || created.ClientName != nil || !created.Enabled ||
		created.LastWakeAt != nil || created.LastWakeOK != nil || created.CreatedAt <= 0 || created.UpdatedAt <= 0 {
		t.Fatalf("created target: %#v", created)
	}
	for _, key := range []string{`"id":`, `"name":"NAS"`, `"mac":"00:1A:2B:3C:4D:5E"`, `"clientId":null`, `"lastWakeAt":null`, `"enabled":true`, `"createdAt":`, `"updatedAt":`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("create JSON missing %s: %s", key, raw)
		}
	}

	// Duplicate normalized MACs are rejected regardless of separator/case.
	for _, mac := range []string{"00:1A:2B:3C:4D:5E", "00-1a-2b-3c-4d-5e"} {
		status, raw = app.do(t, operator, http.MethodPost, "/api/wol/targets", fmt.Sprintf(`{"name":"重复","mac":%q}`, mac))
		if status != http.StatusConflict || decodeOpsError(t, raw).Error.Code != "WOL_TARGET_EXISTS" {
			t.Fatalf("duplicate create %q: status=%d body=%s", mac, status, raw)
		}
	}
	status, raw = app.do(t, operator, http.MethodPost, "/api/wol/targets", `{"name":"恶意广播","mac":"02:00:00:00:00:01","broadcast":"239.255.255.255"}`)
	if status != http.StatusBadRequest || decodeOpsError(t, raw).Error.Code != "VALIDATION_ERROR" {
		t.Fatalf("invalid broadcast create: status=%d body=%s", status, raw)
	}

	// Binding resolves the client server-side: the request's MAC/host are ignored for the snapshot.
	status, raw = app.do(t, operator, http.MethodPost, "/api/wol/targets",
		`{"name":"","clientId":"c-study","mac":"02:00:00:00:00:99","host":"10.0.0.5"}`)
	if status != http.StatusCreated {
		t.Fatalf("bound create status=%d body=%s", status, raw)
	}
	bound := decodeWolTargetResponse(t, raw).Target
	if bound.Name != "书房台式机" || bound.MAC != "A8:60:B6:1C:4E:21" || bound.Host == nil || *bound.Host != "192.168.1.20" ||
		bound.ClientID == nil || *bound.ClientID != "c-study" || bound.ClientName == nil || *bound.ClientName != "书房台式机" {
		t.Fatalf("bound target: %#v", bound)
	}
	status, raw = app.do(t, operator, http.MethodPost, "/api/wol/targets", `{"name":"幽灵","clientId":"missing"}`)
	if status != http.StatusBadRequest || decodeOpsError(t, raw).Error.Code != "WOL_CLIENT_NOT_FOUND" {
		t.Fatalf("unknown client bind: status=%d body=%s", status, raw)
	}

	// Admin updates the manual target, clearing optional fields and disabling it.
	status, raw = app.do(t, admin, http.MethodPut, fmt.Sprintf("/api/wol/targets/%d", created.ID),
		`{"name":"NAS 主机","mac":"00:1A:2B:3C:4D:5E","host":"","broadcast":"","interface":"","note":"改名","enabled":false}`)
	if status != http.StatusOK {
		t.Fatalf("update status=%d body=%s", status, raw)
	}
	updated := decodeWolTargetResponse(t, raw).Target
	if updated.Name != "NAS 主机" || updated.Host != nil || updated.Broadcast != nil || updated.Interface != nil ||
		updated.Note == nil || *updated.Note != "改名" || updated.Enabled || updated.CreatedAt != created.CreatedAt || updated.UpdatedAt < created.UpdatedAt {
		t.Fatalf("updated target: %#v", updated)
	}
	status, raw = app.do(t, operator, http.MethodPut, fmt.Sprintf("/api/wol/targets/%d", created.ID), `{"name":"冲突","mac":"A8:60:B6:1C:4E:21"}`)
	if status != http.StatusConflict || decodeOpsError(t, raw).Error.Code != "WOL_TARGET_EXISTS" {
		t.Fatalf("update to duplicate MAC: status=%d body=%s", status, raw)
	}
	for _, path := range []string{"/api/wol/targets/999999", "/api/wol/targets/abc", "/api/wol/targets/0"} {
		status, raw = app.do(t, operator, http.MethodPut, path, `{"name":"缺失","mac":"02:00:00:00:00:03"}`)
		if status != http.StatusNotFound || decodeOpsError(t, raw).Error.Code != "WOL_TARGET_NOT_FOUND" {
			t.Fatalf("update %s: status=%d body=%s", path, status, raw)
		}
	}

	// Both roles can read the persisted list.
	status, raw = app.do(t, viewer, http.MethodGet, "/api/wol/targets", "")
	if status != http.StatusOK {
		t.Fatalf("viewer list status=%d body=%s", status, raw)
	}
	if err := json.Unmarshal(raw, &list); err != nil || len(list.Targets) != 2 || list.Targets[0].ID != created.ID || list.Targets[1].ID != bound.ID {
		t.Fatalf("persisted list: %s err=%v", raw, err)
	}

	// Disabled targets refuse to wake without consuming a packet.
	status, raw = app.do(t, operator, http.MethodPost, fmt.Sprintf("/api/wol/targets/%d/wake", created.ID), "")
	if status != http.StatusConflict || decodeOpsError(t, raw).Error.Code != "WOL_TARGET_DISABLED" {
		t.Fatalf("wake disabled: status=%d body=%s", status, raw)
	}

	// Waking the bound target simulates in demo mode and records the outcome on the row.
	status, raw = app.do(t, operator, http.MethodPost, fmt.Sprintf("/api/wol/targets/%d/wake", bound.ID), "")
	if status != http.StatusOK {
		t.Fatalf("wake status=%d body=%s", status, raw)
	}
	var wake WolTargetWakeResult
	if err := json.Unmarshal(raw, &wake); err != nil {
		t.Fatalf("decode wake response %q: %v", raw, err)
	}
	if !wake.Result.OK || !wake.Result.Simulated || wake.Result.MAC != "A8:60:B6:1C:4E:21" || wake.Result.Broadcast != "255.255.255.255" ||
		wake.Result.Port != 9 || wake.Result.BytesSent != 0 || !strings.Contains(wake.Result.Summary, "已生成发往 255.255.255.255:9 的 102 字节魔术包") {
		t.Fatalf("wake result: %#v", wake.Result)
	}
	if wake.Target.ID != bound.ID || wake.Target.LastWakeAt == nil || *wake.Target.LastWakeAt <= 0 || wake.Target.LastWakeOK == nil || !*wake.Target.LastWakeOK ||
		wake.Target.LastWakeSimulated == nil || !*wake.Target.LastWakeSimulated || wake.Target.LastWakeBytes == nil || *wake.Target.LastWakeBytes != 0 ||
		wake.Target.LastWakeSummary == nil || *wake.Target.LastWakeSummary != wake.Result.Summary {
		t.Fatalf("wake target record: %#v", wake.Target)
	}
	status, raw = app.do(t, viewer, http.MethodGet, "/api/wol/targets", "")
	if err := json.Unmarshal(raw, &list); err != nil || status != http.StatusOK {
		t.Fatalf("list after wake: status=%d body=%s", status, raw)
	}
	if len(list.Targets) != 2 || list.Targets[1].LastWakeAt == nil || *list.Targets[1].LastWakeAt != *wake.Target.LastWakeAt || list.Targets[1].LastWakeOK == nil || !*list.Targets[1].LastWakeOK {
		t.Fatalf("wake record not persisted: %#v", list.Targets)
	}

	// Deletes return {ok:true} and a second delete reports the target as missing.
	status, raw = app.do(t, operator, http.MethodDelete, fmt.Sprintf("/api/wol/targets/%d", bound.ID), "")
	if status != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("delete status=%d body=%s", status, raw)
	}
	status, raw = app.do(t, operator, http.MethodDelete, fmt.Sprintf("/api/wol/targets/%d", bound.ID), "")
	if status != http.StatusNotFound || decodeOpsError(t, raw).Error.Code != "WOL_TARGET_NOT_FOUND" {
		t.Fatalf("second delete: status=%d body=%s", status, raw)
	}
	status, raw = app.do(t, operator, http.MethodDelete, "/api/wol/targets/not-a-number", "")
	if status != http.StatusNotFound || decodeOpsError(t, raw).Error.Code != "WOL_TARGET_NOT_FOUND" {
		t.Fatalf("malformed id delete: status=%d body=%s", status, raw)
	}
	status, raw = app.do(t, viewer, http.MethodGet, "/api/wol/targets", "")
	if err := json.Unmarshal(raw, &list); err != nil || status != http.StatusOK || len(list.Targets) != 1 || list.Targets[0].ID != created.ID {
		t.Fatalf("list after delete: status=%d body=%s err=%v", status, raw, err)
	}

	// Success and failure audits are recorded with bounded details and no secrets.
	page := fetchAudit(t, app, admin)
	type auditKey struct{ action, target, result string }
	entries := map[auditKey]int{}
	details := map[auditKey]string{}
	for _, item := range page.Items {
		detail := ""
		if item.Detail != nil {
			detail = *item.Detail
		}
		key := auditKey{item.Action, item.Target, item.Result}
		entries[key]++
		details[key] = detail
		if len([]rune(detail)) > 300 {
			t.Fatalf("audit detail exceeds 300 runes: %d", len([]rune(detail)))
		}
	}
	for key, wantCount := range map[auditKey]int{
		{"wol.target.create", "NAS (00:1A:2B:3C:4D:5E)", "success"}:                      1,
		{"wol.target.create", "书房台式机 (A8:60:B6:1C:4E:21)", "success"}:                    1,
		{"wol.target.create", "重复", "failure"}:                                           2,
		{"wol.target.create", "恶意广播", "failure"}:                                         1,
		{"wol.target.create", "幽灵", "failure"}:                                           1,
		{"wol.target.update", "NAS 主机 (00:1A:2B:3C:4D:5E)", "success"}:                   1,
		{"wol.target.update", "#1", "failure"}:                                           1,
		{"wol.target.wake", "书房台式机 (A8:60:B6:1C:4E:21) @ 255.255.255.255:9", "success"}:  1,
		{"wol.target.wake", "NAS 主机 (00:1A:2B:3C:4D:5E) @ 255.255.255.255:9", "failure"}: 1,
		{"wol.target.delete", "书房台式机 (A8:60:B6:1C:4E:21)", "success"}:                    1,
		{"wol.target.delete", "#2", "failure"}:                                           1,
	} {
		if entries[key] != wantCount {
			t.Fatalf("audit entry %#v count=%d want=%d; entries=%#v", key, entries[key], wantCount, entries)
		}
	}
	if entries[auditKey{"wol.target.wake", "NAS 主机 (00:1A:2B:3C:4D:5E) @ 255.255.255.255:9", "success"}] != 0 {
		t.Fatalf("disabled target wake must not be audited as success: %#v", entries)
	}
	if detail := details[auditKey{"wol.target.wake", "书房台式机 (A8:60:B6:1C:4E:21) @ 255.255.255.255:9", "success"}]; !strings.Contains(detail, "已生成发往 255.255.255.255:9 的 102 字节魔术包") {
		t.Fatalf("wake success audit detail = %q", detail)
	}
	if detail := details[auditKey{"wol.target.wake", "NAS 主机 (00:1A:2B:3C:4D:5E) @ 255.255.255.255:9", "failure"}]; detail != "该唤醒设备已停用，请先在编辑中启用。" {
		t.Fatalf("wake failure audit detail = %q", detail)
	}
}

func TestHTTPWolTargetsRateLimitSharedWithQuickWake(t *testing.T) {
	app := startOpsTestApp(t)
	admin := app.login(t, "admin", "admin")
	operator := app.login(t, "operator", "ops-demo")
	status, raw := app.do(t, operator, http.MethodPost, "/api/wol/targets", `{"name":"NAS","mac":"a8:60:b6:1c:4e:21"}`)
	if status != http.StatusCreated {
		t.Fatalf("create target status=%d body=%s", status, raw)
	}
	created := decodeWolTargetResponse(t, raw).Target
	wakePath := fmt.Sprintf("/api/wol/targets/%d/wake", created.ID)

	// Both quick wake and saved-target wake share the same per-IP WOL gate (10 per minute).
	for index := 0; index < 5; index++ {
		if status, raw := app.do(t, operator, http.MethodPost, wakePath, ""); status != http.StatusOK {
			t.Fatalf("target wake %d status=%d body=%s", index+1, status, raw)
		}
	}
	for index := 0; index < 5; index++ {
		if status, raw := app.do(t, operator, http.MethodPost, "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21"}`); status != http.StatusOK {
			t.Fatalf("quick wake %d status=%d body=%s", index+1, status, raw)
		}
	}
	for _, tc := range []struct{ name, path, body string }{
		{"saved target wake", wakePath, ""},
		{"quick wake", "/api/tools/wol", `{"mac":"a8:60:b6:1c:4e:21"}`},
	} {
		status, raw := app.do(t, operator, http.MethodPost, tc.path, tc.body)
		if status != http.StatusTooManyRequests {
			t.Fatalf("11th %s status=%d body=%s", tc.name, status, raw)
		}
		envelope := decodeOpsError(t, raw)
		if envelope.Error.Code != "WOL_RATE_LIMITED" || envelope.Error.Message != "唤醒请求过于频繁，请稍后重试。" || envelope.Error.Details["retryAfter"] == nil {
			t.Fatalf("%s rate envelope: %#v", tc.name, envelope)
		}
	}

	// Rate-limited attempts are not audited as wakes; only the ten successful sends are.
	page := fetchAudit(t, app, admin)
	targetWakes, quickWakes, creates := 0, 0, 0
	for _, item := range page.Items {
		switch item.Action {
		case "wol.target.wake":
			targetWakes++
		case "tools.wol":
			quickWakes++
		case "wol.target.create":
			creates++
		}
	}
	if targetWakes != 5 || quickWakes != 5 || creates != 1 {
		t.Fatalf("audited target wakes=%d quick wakes=%d creates=%d, want 5/5/1", targetWakes, quickWakes, creates)
	}
}

func TestHTTPWolTargetBindingWithoutDirectory(t *testing.T) {
	app := startOpsTestApp(t)
	operator := app.login(t, "operator", "ops-demo")
	// Without router registration the client directory hook is nil: binding fails cleanly, manual targets work.
	status, raw := app.do(t, operator, http.MethodPost, "/api/wol/targets", `{"name":"绑定设备","clientId":"c-study"}`)
	if status != http.StatusServiceUnavailable || decodeOpsError(t, raw).Error.Code != "WOL_CLIENT_DIRECTORY_UNAVAILABLE" {
		t.Fatalf("bound create without directory: status=%d body=%s", status, raw)
	}
	status, raw = app.do(t, operator, http.MethodPost, "/api/wol/targets", `{"name":"手动设备","mac":"02:00:00:00:00:21"}`)
	if status != http.StatusCreated {
		t.Fatalf("manual create without directory: status=%d body=%s", status, raw)
	}
}
