package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const metadataBulkPath = "/api/clients/metadata/bulk"

func metadataURL(id string) string {
	return "/api/clients/metadata/" + url.PathEscape(id)
}

func decodeMetadataBulk(t *testing.T, resp rawResponse) clientMetadataBulkResponse {
	t.Helper()
	var out clientMetadataBulkResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("decode bulk response (%d): %v; body=%s", resp.Status, err, resp.Body)
	}
	return out
}

func latestClientMetadataAudit(t *testing.T, e *apiEnv) (action, target, result, detail string) {
	t.Helper()
	if err := e.srv.Store.DB().QueryRow(
		"SELECT action, target, result, detail FROM audit_log WHERE action = ? ORDER BY id DESC LIMIT 1",
		clientMetadataAudit).Scan(&action, &target, &result, &detail); err != nil {
		t.Fatalf("latest metadata audit: %v", err)
	}
	return action, target, result, detail
}

func decodeMetadataSave(t *testing.T, resp rawResponse) clientMetadataSaveResponse {
	t.Helper()
	var out clientMetadataSaveResponse
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("decode save response (%d): %v; body=%s", resp.Status, err, resp.Body)
	}
	return out
}

func decodeMetadataList(t *testing.T, resp rawResponse) []clientMetadataItem {
	t.Helper()
	var out clientMetadataList
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		t.Fatalf("decode list response (%d): %v; body=%s", resp.Status, err, resp.Body)
	}
	return out.Items
}

func metadataByID(items []clientMetadataItem) map[string]clientMetadataItem {
	out := make(map[string]clientMetadataItem, len(items))
	for _, item := range items {
		out[item.ClientID] = item
	}
	return out
}

func countClientMetadataAudit(t *testing.T, e *apiEnv) int {
	t.Helper()
	var count int
	if err := e.srv.Store.DB().QueryRow("SELECT COUNT(*) FROM audit_log WHERE action = ?", clientMetadataAudit).Scan(&count); err != nil {
		t.Fatalf("count audit rows: %v", err)
	}
	return count
}

func TestClientMetadataCRUDPersistenceAndValidation(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	list := e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)
	expectStatus(t, list, http.StatusOK)
	if items := decodeMetadataList(t, list); len(items) != 0 {
		t.Fatalf("initial metadata = %#v, want empty", items)
	}
	if !strings.Contains(string(list.Body), `"items":[]`) {
		t.Fatalf("empty list must encode items as []: %s", list.Body)
	}

	// Create with an uppercase MAC; the key is canonicalized so labels follow the live id.
	savedResp := e.do(admin, http.MethodPut, metadataURL("mac:AA:BB:CC:DD:EE:FF"),
		map[string]any{"group": "  办公设备  ", "note": " 会议室电视 "}, nil)
	expectStatus(t, savedResp, http.StatusOK)
	saved := decodeMetadataSave(t, savedResp)
	if !saved.OK || saved.Cleared || saved.Item == nil {
		t.Fatalf("save response = %+v", saved)
	}
	first := *saved.Item
	if first.ClientID != "mac:aa:bb:cc:dd:ee:ff" || first.Group != "办公设备" || first.Note != "会议室电视" || first.UpdatedAt <= 0 {
		t.Fatalf("saved item = %+v", first)
	}

	// PUT with a matching clientId in the body is accepted and updates the existing row.
	updatedResp := e.do(admin, http.MethodPut, metadataURL(first.ClientID),
		map[string]any{"clientId": "mac:aa:bb:cc:dd:ee:ff", "group": "访客网络", "note": "仅访客 Wi-Fi"}, nil)
	expectStatus(t, updatedResp, http.StatusOK)
	updated := decodeMetadataSave(t, updatedResp).Item
	if updated == nil || updated.ClientID != first.ClientID || updated.Group != "访客网络" || updated.Note != "仅访客 Wi-Fi" || updated.UpdatedAt < first.UpdatedAt {
		t.Fatalf("updated item = %+v", updated)
	}
	items := decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil))
	if len(items) != 1 || items[0] != *updated {
		t.Fatalf("list after update = %#v, want only %+v", items, *updated)
	}

	// POST accepts a currently missing/offline client and persists independently of discovery.
	offlineResp := e.do(admin, http.MethodPost, "/api/clients/metadata",
		map[string]any{"clientId": "mac:00:11:22:33:44:55", "group": "离线归档", "note": "当前不在线"}, nil)
	expectStatus(t, offlineResp, http.StatusOK)
	offline := decodeMetadataSave(t, offlineResp).Item
	if offline == nil || offline.ClientID != "mac:00:11:22:33:44:55" || offline.Group != "离线归档" || offline.Note != "当前不在线" {
		t.Fatalf("offline item = %+v", offline)
	}

	// IPv6 is normalized both with the live ip: prefix and as a bare address.
	ipv6Resp := e.do(admin, http.MethodPost, "/api/clients/metadata",
		map[string]any{"clientId": "ip:2001:0db8:0000:0000:0000:0000:0000:0001", "group": "IPv6", "note": "无 MAC 终端"}, nil)
	expectStatus(t, ipv6Resp, http.StatusOK)
	ipv6 := decodeMetadataSave(t, ipv6Resp).Item
	if ipv6 == nil || ipv6.ClientID != "ip:2001:db8::1" {
		t.Fatalf("ipv6 item = %+v", ipv6)
	}
	ipv4Resp := e.do(admin, http.MethodPut, metadataURL("10.10.10.5"), map[string]any{"group": "打印机", "note": ""}, nil)
	expectStatus(t, ipv4Resp, http.StatusOK)
	ipv4 := decodeMetadataSave(t, ipv4Resp).Item
	if ipv4 == nil || ipv4.ClientID != "ip:10.10.10.5" || ipv4.Group != "打印机" || ipv4.Note != "" {
		t.Fatalf("ipv4 item = %+v", ipv4)
	}

	// Partial metadata stays a row: clearing only the note keeps the group, and vice versa.
	groupOnly := decodeMetadataSave(t, e.do(admin, http.MethodPut, metadataURL(first.ClientID),
		map[string]any{"group": "仅分组", "note": ""}, nil)).Item
	if groupOnly == nil || groupOnly.Group != "仅分组" || groupOnly.Note != "" {
		t.Fatalf("group-only item = %+v", groupOnly)
	}
	noteOnly := decodeMetadataSave(t, e.do(admin, http.MethodPut, metadataURL(first.ClientID),
		map[string]any{"group": "", "note": "仅备注"}, nil)).Item
	if noteOnly == nil || noteOnly.Group != "" || noteOnly.Note != "仅备注" {
		t.Fatalf("note-only item = %+v", noteOnly)
	}

	// Emptying both fields deletes the row, even with whitespace-only input.
	clearResp := e.do(admin, http.MethodPut, metadataURL(first.ClientID),
		map[string]any{"group": "   ", "note": ""}, nil)
	expectStatus(t, clearResp, http.StatusOK)
	if cleared := decodeMetadataSave(t, clearResp); !cleared.OK || !cleared.Cleared || cleared.Item != nil {
		t.Fatalf("clear response = %+v", cleared)
	}
	byID := metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if len(byID) != 3 {
		t.Fatalf("metadata after clear = %#v, want 3 remaining rows", byID)
	}
	if _, exists := byID[first.ClientID]; exists {
		t.Fatalf("cleared row still present: %#v", byID)
	}

	// DELETE clears one row and is idempotent; other labels remain untouched.
	deleteResp := e.do(admin, http.MethodDelete, metadataURL(ipv4.ClientID), nil, nil)
	expectStatus(t, deleteResp, http.StatusOK)
	if cleared := decodeMetadataSave(t, deleteResp); !cleared.OK || !cleared.Cleared {
		t.Fatalf("delete response = %+v", cleared)
	}
	expectStatus(t, e.do(admin, http.MethodDelete, metadataURL(ipv4.ClientID), nil, nil), http.StatusOK)
	byID = metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if _, exists := byID[ipv4.ClientID]; exists {
		t.Fatalf("deleted row still present: %#v", byID)
	}
	if _, exists := byID[offline.ClientID]; !exists {
		t.Fatalf("deleting one label removed another: %#v", byID)
	}
	if _, exists := byID[ipv6.ClientID]; !exists {
		t.Fatalf("deleting one label removed ipv6: %#v", byID)
	}

	beforeInvalid := len(byID)
	badIDCases := []string{
		"",
		"mac:zz:bb:cc:dd:ee:ff",
		"mac:aa:bb:cc:dd:ee",
		"mac:aa:bb:cc:dd:ee:ff:00:11",
		"ip:not-an-ip",
		"ip:fe80::1%eth0",
		"../etc/passwd",
		"bad id",
		"bad/id",
		strings.Repeat("a", 65),
		strings.Repeat("a", 129),
	}
	for _, id := range badIDCases {
		resp := e.do(admin, http.MethodPut, metadataURL(id), map[string]any{"group": "x", "note": "y"}, nil)
		if id == "" {
			if resp.Status != http.StatusNotFound {
				t.Errorf("PUT id %q status = %d, want 404 for an unmatched path; body=%s", id, resp.Status, resp.Body)
			}
			continue
		}
		expectError(t, resp, http.StatusBadRequest, "VALIDATION_ERROR")
	}
	expectError(t, e.do(admin, http.MethodPut, "/api/clients/metadata/bad/id", map[string]any{"group": "x"}, nil), 404, "NOT_FOUND")
	malformedBodies := []struct {
		name   string
		body   string
		status int
		code   string
	}{
		{"missing clientId", `{"group":"x"}`, 400, "VALIDATION_ERROR"},
		{"blank clientId", `{"clientId":"  ","group":"x"}`, 400, "VALIDATION_ERROR"},
		{"invalid clientId", `{"clientId":"mac:nope","group":"x"}`, 400, "VALIDATION_ERROR"},
		{"unknown field", `{"clientId":"mac:aa:bb:cc:dd:ee:ff","group":"x","extra":true}`, 400, "VALIDATION_ERROR"},
		{"wrong type", `{"clientId":"mac:aa:bb:cc:dd:ee:ff","group":5}`, 400, "VALIDATION_ERROR"},
		{"malformed json", `{"clientId":`, 400, "INVALID_JSON"},
	}
	for _, tc := range malformedBodies {
		expectError(t, e.do(admin, http.MethodPost, "/api/clients/metadata", tc.body, nil), tc.status, tc.code)
	}
	expectError(t, e.do(admin, http.MethodPut, metadataURL("mac:aa:bb:cc:dd:ee:01"),
		map[string]any{"clientId": "mac:aa:bb:cc:dd:ee:02", "group": "x"}, nil), 400, "VALIDATION_ERROR")

	validID := "mac:aa:bb:cc:dd:ee:99"
	textCases := []struct {
		name  string
		group string
		note  string
		ok    bool
	}{
		{"group max runes", strings.Repeat("组", 32), "", true},
		{"group too long", strings.Repeat("组", 33), "", false},
		{"note max runes", "", strings.Repeat("注", 200), true},
		{"note too long", "", strings.Repeat("注", 201), false},
		{"group newline", "bad\ngroup", "", false},
		{"group tab", "bad\tgroup", "", false},
		{"group NUL", "bad\x00group", "", false},
		{"group DEL", "bad\x7fgroup", "", false},
		{"note newline", "", "line\nbreak", false},
		{"note NUL", "", "bad\x00note", false},
		{"empty both allowed clears", "  ", "\t", true},
	}
	for _, tc := range textCases {
		resp := e.do(admin, http.MethodPut, metadataURL(validID), map[string]any{"group": tc.group, "note": tc.note}, nil)
		if tc.ok {
			expectStatus(t, resp, http.StatusOK)
		} else {
			expectError(t, resp, http.StatusBadRequest, "VALIDATION_ERROR")
		}
	}
	afterInvalid := decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil))
	// Only the max-rune boundary case created a row; the trailing whitespace-only clear removed it again.
	if len(afterInvalid) != beforeInvalid {
		t.Fatalf("invalid or cleared text requests changed rows: before=%d after=%d (%#v)", beforeInvalid, len(afterInvalid), afterInvalid)
	}

	// Audit rows use the fixed action and never carry the note/group text.
	secretGroup := "机密分组-紫罗兰"
	secretNote := "机密备注-蓝色"
	saveSecret := e.do(admin, http.MethodPut, metadataURL("mac:aa:bb:cc:dd:ee:77"),
		map[string]any{"group": secretGroup, "note": secretNote}, nil)
	expectStatus(t, saveSecret, http.StatusOK)
	auditRows, err := e.srv.Store.DB().Query("SELECT action, target, detail FROM audit_log WHERE action = ?", clientMetadataAudit)
	if err != nil {
		t.Fatalf("query audit: %v", err)
	}
	defer auditRows.Close()
	auditCount := 0
	for auditRows.Next() {
		var action, target, detail string
		if err := auditRows.Scan(&action, &target, &detail); err != nil {
			t.Fatalf("scan audit: %v", err)
		}
		auditCount++
		if action != "client.metadata.update" {
			t.Fatalf("audit action = %q", action)
		}
		if strings.Contains(detail, secretGroup) || strings.Contains(detail, secretNote) || strings.Contains(target, secretNote) {
			t.Fatalf("audit leaked label text: target=%q detail=%q", target, detail)
		}
		if detail != "保存分组与备注" && detail != "保存分组" && detail != "保存备注" && detail != "清除终端分组与备注" {
			t.Fatalf("unexpected audit detail = %q", detail)
		}
	}
	if err := auditRows.Err(); err != nil {
		t.Fatalf("audit rows: %v", err)
	}
	if auditCount != countClientMetadataAudit(t, e) || auditCount == 0 {
		t.Fatalf("audit count = %d", auditCount)
	}
	var secretAuditDetail string
	if err := e.srv.Store.DB().QueryRow(
		"SELECT detail FROM audit_log WHERE action = ? AND target = ? ORDER BY id DESC LIMIT 1",
		clientMetadataAudit, "mac:aa:bb:cc:dd:ee:77").Scan(&secretAuditDetail); err != nil {
		t.Fatalf("latest audit detail: %v", err)
	}
	if secretAuditDetail != "保存分组与备注" {
		t.Fatalf("latest audit detail = %q", secretAuditDetail)
	}
}

func TestClientMetadataEncodedPathIDs(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	// Browsers encode colons in path segments; both encoded and raw forms must resolve.
	macResp := e.do(admin, http.MethodPut, "/api/clients/metadata/mac%3Aaa%3Abb%3Acc%3Add%3Aee%3A88",
		map[string]any{"group": "编码路径", "note": "MAC"}, nil)
	expectStatus(t, macResp, http.StatusOK)
	if item := decodeMetadataSave(t, macResp).Item; item == nil || item.ClientID != "mac:aa:bb:cc:dd:ee:88" {
		t.Fatalf("encoded MAC item = %+v", item)
	}
	ipv6Resp := e.do(admin, http.MethodPut, "/api/clients/metadata/ip%3A2001%3Adb8%3A%3A2",
		map[string]any{"group": "编码路径", "note": "IPv6"}, nil)
	expectStatus(t, ipv6Resp, http.StatusOK)
	if item := decodeMetadataSave(t, ipv6Resp).Item; item == nil || item.ClientID != "ip:2001:db8::2" {
		t.Fatalf("encoded IPv6 item = %+v", item)
	}
	items := metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if len(items) != 2 || items["mac:aa:bb:cc:dd:ee:88"].Group != "编码路径" || items["ip:2001:db8::2"].Note != "IPv6" {
		t.Fatalf("encoded-id metadata = %#v", items)
	}
	expectStatus(t, e.do(admin, http.MethodDelete, "/api/clients/metadata/ip%3A2001%3Adb8%3A%3A2", nil, nil), http.StatusOK)
	items = metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if _, exists := items["ip:2001:db8::2"]; exists || len(items) != 1 {
		t.Fatalf("metadata after encoded delete = %#v", items)
	}
}

func TestClientMetadataRBACCSRFAndAudit(t *testing.T) {
	e := newAPI(t, nil)
	anonymous := e.newClient()
	viewer := e.newClient()
	e.mustLogin(viewer, "viewer", "view-demo")
	operator := e.newClient()
	e.mustLogin(operator, "operator", "ops-demo")
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	const targetID = "mac:aa:bb:cc:dd:ee:11"
	payload := map[string]any{"clientId": targetID, "group": "运维", "note": "只读检查"}

	expectError(t, e.do(anonymous, http.MethodGet, "/api/clients/metadata", nil, nil), 401, "UNAUTHENTICATED")
	viewerList := e.do(viewer, http.MethodGet, "/api/clients/metadata", nil, nil)
	expectStatus(t, viewerList, http.StatusOK)
	if items := decodeMetadataList(t, viewerList); len(items) != 0 {
		t.Fatalf("viewer initial list = %#v", items)
	}
	expectError(t, e.do(viewer, http.MethodPost, "/api/clients/metadata", payload, nil), 403, "FORBIDDEN")
	expectError(t, e.do(viewer, http.MethodPut, metadataURL(targetID), map[string]any{"group": "运维", "note": "只读检查"}, nil), 403, "FORBIDDEN")
	expectError(t, e.do(viewer, http.MethodDelete, metadataURL(targetID), nil, nil), 403, "FORBIDDEN")
	if count := countClientMetadataAudit(t, e); count != 0 {
		t.Fatalf("denied viewer writes produced %d metadata audit rows", count)
	}

	opCreate := e.do(operator, http.MethodPost, "/api/clients/metadata", payload, nil)
	expectStatus(t, opCreate, http.StatusOK)
	if item := decodeMetadataSave(t, opCreate).Item; item == nil || item.Group != "运维" || item.Note != "只读检查" {
		t.Fatalf("operator create item = %+v", item)
	}
	opUpdate := e.do(operator, http.MethodPut, metadataURL(targetID), map[string]any{"group": "访客", "note": "更新"}, nil)
	expectStatus(t, opUpdate, http.StatusOK)
	if item := decodeMetadataSave(t, opUpdate).Item; item == nil || item.Group != "访客" || item.Note != "更新" {
		t.Fatalf("operator update item = %+v", item)
	}
	viewerAfter := decodeMetadataList(t, e.do(viewer, http.MethodGet, "/api/clients/metadata", nil, nil))
	if len(viewerAfter) != 1 || viewerAfter[0].Group != "访客" || viewerAfter[0].Note != "更新" {
		t.Fatalf("viewer read after operator writes = %#v", viewerAfter)
	}
	opDelete := e.do(operator, http.MethodDelete, metadataURL(targetID), nil, nil)
	expectStatus(t, opDelete, http.StatusOK)
	if count := countClientMetadataAudit(t, e); count != 3 {
		t.Fatalf("audit rows after operator mutations = %d, want 3", count)
	}

	adminCreate := e.do(admin, http.MethodPost, "/api/clients/metadata", payload, nil)
	expectStatus(t, adminCreate, http.StatusOK)
	adminUpdate := e.do(admin, http.MethodPut, metadataURL(targetID), map[string]any{"group": "管理员分组", "note": ""}, nil)
	expectStatus(t, adminUpdate, http.StatusOK)
	if count := countClientMetadataAudit(t, e); count != 5 {
		t.Fatalf("audit rows after admin mutations = %d, want 5", count)
	}

	// CSRF: missing browser header and cross-origin writes never reach the handler.
	withoutHeader := func(r *http.Request) { r.Header.Del("X-Vantage-Client") }
	expectError(t, e.do(admin, http.MethodPost, "/api/clients/metadata", payload, withoutHeader), 403, "CSRF_FAILED")
	expectError(t, e.do(admin, http.MethodPut, metadataURL(targetID), map[string]any{"group": "伪造", "note": ""}, withoutHeader), 403, "CSRF_FAILED")
	expectError(t, e.do(admin, http.MethodDelete, metadataURL(targetID), nil, withoutHeader), 403, "CSRF_FAILED")
	crossOrigin := func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }
	expectError(t, e.do(admin, http.MethodPost, "/api/clients/metadata", payload, crossOrigin), 403, "CSRF_FAILED")
	wrongMediaType := func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }
	expectError(t, e.do(admin, http.MethodPost, "/api/clients/metadata", payload, wrongMediaType), 415, "UNSUPPORTED_MEDIA_TYPE")
	if count := countClientMetadataAudit(t, e); count != 5 {
		t.Fatalf("rejected CSRF requests produced audit rows: count=%d", count)
	}

	// Admin labels can still be read by the viewer and were not altered by rejected writes.
	items := decodeMetadataList(t, e.do(viewer, http.MethodGet, "/api/clients/metadata", nil, nil))
	if len(items) != 1 || items[0].ClientID != targetID || items[0].Group != "管理员分组" || items[0].Note != "" {
		t.Fatalf("final metadata = %#v", items)
	}
}

func TestClientMetadataBulkAssignClearAndPreservingRows(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	const (
		secretExistingNote = "会议室电视-批量保留"
		secretAlreadyNote  = "保持原备注"
		secretNoteOnlyNote = "仅备注保留"
		secretGroup        = "批量分组"
	)
	first := decodeMetadataSave(t, e.do(admin, http.MethodPut, metadataURL("mac:AA:BB:CC:DD:EE:01"),
		map[string]any{"group": "旧分组", "note": secretExistingNote}, nil)).Item
	already := decodeMetadataSave(t, e.do(admin, http.MethodPut, metadataURL("dev-already"),
		map[string]any{"group": secretGroup, "note": secretAlreadyNote}, nil)).Item
	noteOnly := decodeMetadataSave(t, e.do(admin, http.MethodPut, metadataURL("dev-note-only"),
		map[string]any{"group": "", "note": secretNoteOnlyNote}, nil)).Item
	if first == nil || already == nil || noteOnly == nil {
		t.Fatalf("seed metadata failed: first=%+v already=%+v noteOnly=%+v", first, already, noteOnly)
	}

	auditBefore := countClientMetadataAudit(t, e)
	assignResp := e.do(admin, http.MethodPost, metadataBulkPath, map[string]any{
		"clientIds": []string{
			"mac:AA:BB:CC:DD:EE:01",
			"mac:aa:bb:cc:dd:ee:01",
			"dev-already",
			"mac:00:11:22:33:44:55",
			"2001:0db8:0000:0000:0000:0000:0000:0009",
			"dev-new",
		},
		"group": "  " + secretGroup + "  ",
	}, nil)
	expectStatus(t, assignResp, http.StatusOK)
	assigned := decodeMetadataBulk(t, assignResp)
	if !assigned.OK || assigned.Updated != 4 || len(assigned.Items) != 4 {
		t.Fatalf("bulk assign response = %+v, want updated=4 and 4 unique changed items", assigned)
	}
	wantAssigned := []clientMetadataItem{
		{ClientID: "mac:aa:bb:cc:dd:ee:01", Group: secretGroup, Note: secretExistingNote},
		{ClientID: "mac:00:11:22:33:44:55", Group: secretGroup, Note: ""},
		{ClientID: "ip:2001:db8::9", Group: secretGroup, Note: ""},
		{ClientID: "dev-new", Group: secretGroup, Note: ""},
	}
	for i, want := range wantAssigned {
		got := assigned.Items[i]
		if got.ClientID != want.ClientID || got.Group != want.Group || got.Note != want.Note {
			t.Fatalf("assigned.items[%d] = %+v, want %+v", i, got, want)
		}
		if got.UpdatedAt <= 0 || got.UpdatedAt != assigned.Items[0].UpdatedAt {
			t.Fatalf("batch timestamps not deterministic: %+v", assigned.Items)
		}
	}
	if count := countClientMetadataAudit(t, e); count != auditBefore+1 {
		t.Fatalf("audit rows after bulk assign = %d, want %d", count, auditBefore+1)
	}
	action, target, result, detail := latestClientMetadataAudit(t, e)
	if action != clientMetadataAudit || target != clientMetadataBulkTarget || result != "success" || detail != "批量设置 4 台终端分组" {
		t.Fatalf("bulk assign audit = action %q target %q result %q detail %q", action, target, result, detail)
	}
	for _, forbidden := range []string{secretExistingNote, secretAlreadyNote, secretNoteOnlyNote, secretGroup} {
		if strings.Contains(target, forbidden) || strings.Contains(detail, forbidden) {
			t.Fatalf("audit leaked metadata text %q: target=%q detail=%q", forbidden, target, detail)
		}
	}

	byID := metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if len(byID) != 6 {
		t.Fatalf("metadata after bulk assign = %#v, want 6 rows", byID)
	}
	if got := byID["mac:aa:bb:cc:dd:ee:01"]; got.Group != secretGroup || got.Note != secretExistingNote || got.UpdatedAt != assigned.Items[0].UpdatedAt {
		t.Fatalf("updated existing row = %+v", got)
	}
	if got := byID["dev-already"]; got.Group != secretGroup || got.Note != secretAlreadyNote || got.UpdatedAt != already.UpdatedAt {
		t.Fatalf("unchanged same-group row = %+v, want original timestamp %d", got, already.UpdatedAt)
	}

	clearResp := e.do(admin, http.MethodPost, metadataBulkPath, map[string]any{
		"clientIds": []string{
			"mac:aa:bb:cc:dd:ee:01",
			"mac:00:11:22:33:44:55",
			"ip:2001:db8::9",
			"dev-new",
			"dev-note-only",
			"mac:ff:ff:ff:ff:ff:ff",
		},
		"group": "   ",
	}, nil)
	expectStatus(t, clearResp, http.StatusOK)
	cleared := decodeMetadataBulk(t, clearResp)
	if !cleared.OK || cleared.Updated != 4 || cleared.Items == nil || len(cleared.Items) != 1 {
		t.Fatalf("bulk clear response = %+v, want updated=4 and only the note-bearing row", cleared)
	}
	if got := cleared.Items[0]; got.ClientID != "mac:aa:bb:cc:dd:ee:01" || got.Group != "" || got.Note != secretExistingNote || got.UpdatedAt <= 0 {
		t.Fatalf("cleared note-bearing item = %+v", got)
	}
	if count := countClientMetadataAudit(t, e); count != auditBefore+2 {
		t.Fatalf("audit rows after bulk clear = %d, want %d", count, auditBefore+2)
	}
	action, target, result, detail = latestClientMetadataAudit(t, e)
	if action != clientMetadataAudit || target != clientMetadataBulkTarget || result != "success" || detail != "批量设置 4 台终端分组" {
		t.Fatalf("bulk clear audit = action %q target %q result %q detail %q", action, target, result, detail)
	}
	for _, forbidden := range []string{secretExistingNote, secretAlreadyNote, secretNoteOnlyNote, secretGroup} {
		if strings.Contains(target, forbidden) || strings.Contains(detail, forbidden) {
			t.Fatalf("clear audit leaked metadata text %q: target=%q detail=%q", forbidden, target, detail)
		}
	}

	byID = metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if len(byID) != 3 {
		t.Fatalf("metadata after bulk clear = %#v, want 3 rows", byID)
	}
	if got := byID["mac:aa:bb:cc:dd:ee:01"]; got.Group != "" || got.Note != secretExistingNote || got.UpdatedAt != cleared.Items[0].UpdatedAt {
		t.Fatalf("cleared group row = %+v", got)
	}
	if got := byID["dev-note-only"]; got.Group != "" || got.Note != secretNoteOnlyNote || got.UpdatedAt != noteOnly.UpdatedAt {
		t.Fatalf("already note-only row = %+v, want unchanged", got)
	}
	if got := byID["dev-already"]; got.Group != secretGroup || got.Note != secretAlreadyNote || got.UpdatedAt != already.UpdatedAt {
		t.Fatalf("unselected row = %+v, want unchanged", got)
	}
	for _, removed := range []string{"mac:00:11:22:33:44:55", "ip:2001:db8::9", "dev-new", "mac:ff:ff:ff:ff:ff:ff"} {
		if _, exists := byID[removed]; exists {
			t.Fatalf("row %q survived clear with empty note: %#v", removed, byID)
		}
	}

	// Repeating the clear is a timestamp-preserving no-op; nonexistent ids create no rows.
	repeatResp := e.do(admin, http.MethodPost, metadataBulkPath, map[string]any{
		"clientIds": []string{"mac:aa:bb:cc:dd:ee:01", "dev-note-only", "mac:ff:ff:ff:ff:ff:ff"},
		"group":     "",
	}, nil)
	expectStatus(t, repeatResp, http.StatusOK)
	repeated := decodeMetadataBulk(t, repeatResp)
	if !repeated.OK || repeated.Updated != 0 || repeated.Items == nil || len(repeated.Items) != 0 {
		t.Fatalf("repeated bulk clear = %+v, want updated=0 and items=[]", repeated)
	}
	if !strings.Contains(string(repeatResp.Body), `"items":[]`) {
		t.Fatalf("empty bulk items must encode as []: %s", repeatResp.Body)
	}
	if count := countClientMetadataAudit(t, e); count != auditBefore+3 {
		t.Fatalf("audit rows after no-op bulk clear = %d, want %d", count, auditBefore+3)
	}
	finalByID := metadataByID(decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)))
	if len(finalByID) != 3 || finalByID["mac:aa:bb:cc:dd:ee:01"].UpdatedAt != cleared.Items[0].UpdatedAt ||
		finalByID["dev-note-only"].UpdatedAt != noteOnly.UpdatedAt {
		t.Fatalf("no-op clear changed metadata = %#v", finalByID)
	}
}

func TestClientMetadataBulkValidation(t *testing.T) {
	e := newAPI(t, nil)
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	seed := decodeMetadataSave(t, e.do(admin, http.MethodPut, metadataURL("dev-keep"),
		map[string]any{"group": "保留分组", "note": "保留备注"}, nil)).Item
	if seed == nil {
		t.Fatal("seed metadata missing")
	}
	auditBefore := countClientMetadataAudit(t, e)

	tooMany := make([]string, 501)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf("dev-limit-%03d", i)
	}
	badIDLists := []struct {
		name string
		ids  []string
	}{
		{"nil list", nil},
		{"empty list", []string{}},
		{"blank id", []string{""}},
		{"whitespace id", []string{"   "}},
		{"bad mac", []string{"mac:zz:bb:cc:dd:ee:ff"}},
		{"short mac", []string{"mac:aa:bb:cc:dd:ee"}},
		{"bad ip", []string{"ip:not-an-ip"}},
		{"scoped ipv6", []string{"ip:fe80::1%eth0"}},
		{"path traversal", []string{"../etc/passwd"}},
		{"space in id", []string{"bad id"}},
		{"too long slug", []string{strings.Repeat("a", 65)}},
		{"too long raw id", []string{strings.Repeat("a", 129)}},
		{"one invalid among valid", []string{"dev-keep", "mac:nope"}},
		{"over 500 unique", tooMany},
	}
	for _, tc := range badIDLists {
		resp := e.do(admin, http.MethodPost, metadataBulkPath,
			map[string]any{"clientIds": tc.ids, "group": "x"}, nil)
		expectError(t, resp, http.StatusBadRequest, "VALIDATION_ERROR")
	}
	expectError(t, e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"group": "x"}, nil), http.StatusBadRequest, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": []string{"dev-keep"}, "group": "x", "note": "forbidden"}, nil),
		http.StatusBadRequest, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": "dev-keep", "group": "x"}, nil), http.StatusBadRequest, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": []string{"dev-keep"}, "group": 7}, nil), http.StatusBadRequest, "VALIDATION_ERROR")
	expectError(t, e.do(admin, http.MethodPost, metadataBulkPath, `[]`, nil),
		http.StatusBadRequest, "VALIDATION_ERROR")

	badGroups := []string{
		strings.Repeat("组", 33),
		"bad\ngroup",
		"bad\tgroup",
		"bad\x00group",
		"bad\x7fgroup",
	}
	for _, group := range badGroups {
		resp := e.do(admin, http.MethodPost, metadataBulkPath,
			map[string]any{"clientIds": []string{"dev-keep"}, "group": group}, nil)
		expectError(t, resp, http.StatusBadRequest, "VALIDATION_ERROR")
	}
	for _, rawBody := range []string{`{"clientIds":[`, `{`} {
		expectError(t, e.do(admin, http.MethodPost, metadataBulkPath, rawBody, nil),
			http.StatusBadRequest, "INVALID_JSON")
	}

	unchanged := decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil))
	if len(unchanged) != 1 || unchanged[0] != *seed {
		t.Fatalf("validation failures changed metadata: %#v, want %+v", unchanged, *seed)
	}
	if count := countClientMetadataAudit(t, e); count != auditBefore {
		t.Fatalf("validation failures wrote metadata audit rows: got %d, want %d", count, auditBefore)
	}

	maxGroup := strings.Repeat("组", 32)
	maxGroupResp := e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": []string{"dev-keep"}, "group": "  " + maxGroup + "  "}, nil)
	expectStatus(t, maxGroupResp, http.StatusOK)
	maxGroupBulk := decodeMetadataBulk(t, maxGroupResp)
	if !maxGroupBulk.OK || maxGroupBulk.Updated != 1 || len(maxGroupBulk.Items) != 1 ||
		maxGroupBulk.Items[0].Group != maxGroup || maxGroupBulk.Items[0].Note != "保留备注" {
		t.Fatalf("32-rune group bulk response = %+v", maxGroupBulk)
	}

	maxIDs := make([]string, 500)
	for i := range maxIDs {
		maxIDs[i] = fmt.Sprintf("dev-bulk-%03d", i)
	}
	maxIDsResp := e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": maxIDs, "group": "上限批次"}, nil)
	expectStatus(t, maxIDsResp, http.StatusOK)
	maxIDsBulk := decodeMetadataBulk(t, maxIDsResp)
	if !maxIDsBulk.OK || maxIDsBulk.Updated != 500 || len(maxIDsBulk.Items) != 500 {
		t.Fatalf("500-id bulk response = ok %v updated %d items %d", maxIDsBulk.OK, maxIDsBulk.Updated, len(maxIDsBulk.Items))
	}
	seen := make(map[string]bool, len(maxIDsBulk.Items))
	for _, item := range maxIDsBulk.Items {
		if seen[item.ClientID] || item.Group != "上限批次" || item.Note != "" || item.UpdatedAt <= 0 {
			t.Fatalf("unexpected 500-id bulk item = %+v", item)
		}
		seen[item.ClientID] = true
	}
	if count := countClientMetadataAudit(t, e); count != auditBefore+2 {
		t.Fatalf("audit rows after boundary writes = %d, want %d", count, auditBefore+2)
	}
}

func TestClientMetadataBulkRBACCSRFAndAudit(t *testing.T) {
	e := newAPI(t, nil)
	anonymous := e.newClient()
	viewer := e.newClient()
	e.mustLogin(viewer, "viewer", "view-demo")
	operator := e.newClient()
	e.mustLogin(operator, "operator", "ops-demo")
	admin := e.newClient()
	e.mustLogin(admin, "admin", "admin")

	ids := []string{"mac:AA:BB:CC:DD:EE:21", "dev-rbac-new"}
	const opGroup = "运维批量组"
	const adminGroup = "管理员批量组"
	payload := map[string]any{"clientIds": ids, "group": opGroup}

	expectError(t, e.do(anonymous, http.MethodPost, metadataBulkPath, payload, nil), 401, "UNAUTHENTICATED")
	expectError(t, e.do(viewer, http.MethodPost, metadataBulkPath, payload, nil), 403, "FORBIDDEN")
	if count := countClientMetadataAudit(t, e); count != 0 {
		t.Fatalf("viewer bulk attempt produced %d metadata audit rows", count)
	}

	withoutHeader := func(r *http.Request) { r.Header.Del("X-Vantage-Client") }
	crossOrigin := func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") }
	wrongMediaType := func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }
	expectError(t, e.do(operator, http.MethodPost, metadataBulkPath, payload, withoutHeader), 403, "CSRF_FAILED")
	expectError(t, e.do(operator, http.MethodPost, metadataBulkPath, payload, crossOrigin), 403, "CSRF_FAILED")
	expectError(t, e.do(operator, http.MethodPost, metadataBulkPath, payload, wrongMediaType), 415, "UNSUPPORTED_MEDIA_TYPE")
	if count := countClientMetadataAudit(t, e); count != 0 {
		t.Fatalf("CSRF-rejected bulk requests produced %d metadata audit rows", count)
	}
	if items := decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)); len(items) != 0 {
		t.Fatalf("rejected bulk requests mutated metadata: %#v", items)
	}

	opResp := e.do(operator, http.MethodPost, metadataBulkPath, payload, nil)
	expectStatus(t, opResp, http.StatusOK)
	opBulk := decodeMetadataBulk(t, opResp)
	if !opBulk.OK || opBulk.Updated != 2 || len(opBulk.Items) != 2 ||
		opBulk.Items[0].ClientID != "mac:aa:bb:cc:dd:ee:21" || opBulk.Items[0].Group != opGroup ||
		opBulk.Items[1].ClientID != "dev-rbac-new" || opBulk.Items[1].Group != opGroup {
		t.Fatalf("operator bulk response = %+v", opBulk)
	}
	if count := countClientMetadataAudit(t, e); count != 1 {
		t.Fatalf("metadata audit rows after operator bulk = %d, want 1", count)
	}
	action, target, result, detail := latestClientMetadataAudit(t, e)
	if action != clientMetadataAudit || target != clientMetadataBulkTarget || result != "success" || detail != "批量设置 2 台终端分组" {
		t.Fatalf("operator bulk audit = action %q target %q result %q detail %q", action, target, result, detail)
	}
	if strings.Contains(target, opGroup) || strings.Contains(detail, opGroup) {
		t.Fatalf("operator bulk audit leaked group: target=%q detail=%q", target, detail)
	}

	adminResp := e.do(admin, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": ids, "group": adminGroup}, nil)
	expectStatus(t, adminResp, http.StatusOK)
	adminBulk := decodeMetadataBulk(t, adminResp)
	if !adminBulk.OK || adminBulk.Updated != 2 || len(adminBulk.Items) != 2 || adminBulk.Items[0].Group != adminGroup {
		t.Fatalf("admin bulk response = %+v", adminBulk)
	}
	if count := countClientMetadataAudit(t, e); count != 2 {
		t.Fatalf("metadata audit rows after admin bulk = %d, want 2", count)
	}
	_, _, result, detail = latestClientMetadataAudit(t, e)
	if result != "success" || detail != "批量设置 2 台终端分组" {
		t.Fatalf("admin bulk audit result=%q detail=%q", result, detail)
	}

	viewerItems := decodeMetadataList(t, e.do(viewer, http.MethodGet, "/api/clients/metadata", nil, nil))
	if len(viewerItems) != 2 || viewerItems[0].Group != adminGroup || viewerItems[1].Group != adminGroup {
		t.Fatalf("viewer read after operator/admin bulk writes = %#v", viewerItems)
	}

	clearResp := e.do(operator, http.MethodPost, metadataBulkPath,
		map[string]any{"clientIds": ids, "group": "  "}, nil)
	expectStatus(t, clearResp, http.StatusOK)
	cleared := decodeMetadataBulk(t, clearResp)
	if !cleared.OK || cleared.Updated != 2 || cleared.Items == nil || len(cleared.Items) != 0 {
		t.Fatalf("operator bulk clear response = %+v", cleared)
	}
	if items := decodeMetadataList(t, e.do(admin, http.MethodGet, "/api/clients/metadata", nil, nil)); len(items) != 0 {
		t.Fatalf("metadata after clearing group-only rows = %#v", items)
	}
	if count := countClientMetadataAudit(t, e); count != 3 {
		t.Fatalf("metadata audit rows after clear = %d, want 3", count)
	}
	action, target, result, detail = latestClientMetadataAudit(t, e)
	if action != clientMetadataAudit || target != clientMetadataBulkTarget || result != "success" || detail != "批量设置 2 台终端分组" {
		t.Fatalf("operator clear audit = action %q target %q result %q detail %q", action, target, result, detail)
	}

	rows, err := e.srv.Store.DB().Query("SELECT target, result, detail FROM audit_log WHERE action = ?", clientMetadataAudit)
	if err != nil {
		t.Fatalf("query metadata audit rows: %v", err)
	}
	defer rows.Close()
	auditCount := 0
	for rows.Next() {
		var auditTarget, auditResult, auditDetail string
		if err := rows.Scan(&auditTarget, &auditResult, &auditDetail); err != nil {
			t.Fatalf("scan metadata audit row: %v", err)
		}
		auditCount++
		if auditTarget != clientMetadataBulkTarget || auditResult != "success" {
			t.Fatalf("unexpected bulk audit row target=%q result=%q", auditTarget, auditResult)
		}
		if strings.Contains(auditDetail, opGroup) || strings.Contains(auditDetail, adminGroup) {
			t.Fatalf("bulk audit leaked group text: %q", auditDetail)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate metadata audit rows: %v", err)
	}
	if auditCount != 3 {
		t.Fatalf("bulk audit row count = %d, want 3", auditCount)
	}
}
