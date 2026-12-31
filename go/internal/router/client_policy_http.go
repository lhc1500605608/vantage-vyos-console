package router

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"vantage/internal/httpapi"
	"vantage/internal/model"
)

func (m *Module) registerClientPolicyRoutes() {
	srv := m.srv
	srv.HandleFunc("GET /api/clients/policies", m.handleClientPolicies)
	srv.HandleFunc("PUT /api/clients/policies/{clientId}", httpapi.WrapRole(m.handleClientPolicyPut, model.RoleAdmin, model.RoleOperator))
	srv.HandleFunc("DELETE /api/clients/policies/{clientId}", httpapi.WrapRole(m.handleClientPolicyDelete, model.RoleAdmin, model.RoleOperator))
}

func (m *Module) handleClientPolicies(w http.ResponseWriter, r *http.Request) {
	items := []ClientPolicy{}
	if m.policies != nil {
		var err error
		items, err = loadClientPolicies(r.Context(), m.policies.db, false)
		if err != nil {
			httpapi.WriteError(w, err)
			return
		}
	}
	now := time.Now()
	sync := policySyncStatus{State: "idle"}
	for i := range items {
		item := &items[i]
		if active, next, err := policyScheduleAt(*item, now); err == nil {
			item.Runtime.BlockedNow = item.blockedNow
			item.Runtime.RateApplied = item.rateApplied
			_ = active
			if next != nil {
				ms := next.UnixMilli()
				item.Runtime.NextTransitionAt = &ms
			}
		}
		if item.Runtime.State == "" {
			item.Runtime.State = "pending"
		}
		if item.lastSyncAt > ptrInt64Value(sync.LastAttemptAt) {
			v := item.lastSyncAt
			sync.LastAttemptAt = &v
		}
		if item.lastSuccessAt > ptrInt64Value(sync.LastSuccessAt) {
			v := item.lastSuccessAt
			sync.LastSuccessAt = &v
		}
		if item.Runtime.State == "error" && sync.LastError == "" {
			sync.LastError = item.lastError
		}
	}
	for _, item := range items {
		switch {
		case item.Runtime.State == "error":
			sync.State = "error"
		case item.Runtime.State == "pending" && sync.State != "error":
			sync.State = "pending"
		case item.Runtime.State == "waiting" && sync.State != "error" && sync.State != "pending":
			sync.State = "waiting"
		case sync.State == "idle":
			sync.State = "synced"
		}
	}
	if len(items) == 0 {
		sync.State = "idle"
	}
	supported, reason := m.policySupported()
	httpapi.WriteJSON(w, http.StatusOK, clientPoliciesResponse{
		Mode: m.router.Mode(), Supported: supported, Reason: reason, Timezone: "UTC", Sync: sync, Items: items,
	})
}

func ptrInt64Value(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

func decodeClientPolicyInput(w http.ResponseWriter, r *http.Request) (clientPolicyInput, error) {
	var in clientPolicyInput
	body := http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return in, policyValidationError("输入参数无效。")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return in, policyValidationError("输入参数无效。")
	}
	return in, nil
}

func (m *Module) handleClientPolicyPut(w http.ResponseWriter, r *http.Request) {
	if m.policies == nil {
		httpapi.WriteError(w, model.NewAppError(http.StatusServiceUnavailable, "POLICY_UNAVAILABLE", "终端策略引擎不可用。"))
		return
	}
	if supported, reason := m.policySupported(); !supported {
		httpapi.WriteError(w, model.NewAppError(http.StatusConflict, "POLICY_UNSUPPORTED", reason))
		return
	}
	clientID, err := normalizePolicyClientID(r.PathValue("clientId"))
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	in, err := decodeClientPolicyInput(w, r)
	if err != nil {
		m.srv.AuditResult(r, "client.policy.update", clientID, "保存终端策略失败（输入无效）", "failure")
		httpapi.WriteError(w, err)
		return
	}
	if err := normalizePolicyInput(&in); err != nil {
		m.srv.AuditResult(r, "client.policy.update", clientID, "保存终端策略失败（校验未通过）", "failure")
		httpapi.WriteError(w, err)
		return
	}
	ctx := r.Context()
	var count int
	if err := m.policies.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM client_policies WHERE desired=1 AND client_id<>?`, clientID).Scan(&count); err != nil {
		httpapi.WriteError(w, err)
		return
	}
	if count >= policyMaxRows {
		httpapi.WriteError(w, model.NewAppError(http.StatusConflict, "POLICY_LIMIT", fmt.Sprintf("终端策略最多 %d 条。", policyMaxRows)))
		return
	}
	now := m.policies.now().UnixMilli()
	_, err = m.policies.db.ExecContext(ctx, `
INSERT INTO client_policies (client_id, upload_kbps, download_kbps, schedule_enabled, windows_json, timezone, desired, updated_at, last_status, last_error)
VALUES (?, ?, ?, ?, ?, ?, 1, ?, 'pending', '')
ON CONFLICT(client_id) DO UPDATE SET
 upload_kbps=excluded.upload_kbps, download_kbps=excluded.download_kbps, schedule_enabled=excluded.schedule_enabled,
 windows_json=excluded.windows_json, timezone=excluded.timezone, desired=1, updated_at=excluded.updated_at,
 last_status='pending', last_error=''`,
		clientID, in.UploadKbps, in.DownloadKbps, boolInt(in.ScheduleEnabled), encodePolicyWindows(in.Windows), in.Timezone, now)
	if err != nil {
		m.srv.AuditResult(r, "client.policy.update", clientID, "保存终端策略失败", "failure")
		httpapi.WriteError(w, err)
		return
	}
	m.srv.Audit(r, "client.policy.update", clientID, fmt.Sprintf("保存终端策略：上传 %d kbps，下载 %d kbps，时段断网 %t", in.UploadKbps, in.DownloadKbps, in.ScheduleEnabled))
	items, err := loadClientPolicies(r.Context(), m.policies.db, false)
	if err == nil {
		for _, item := range items {
			if item.ClientID == clientID {
				m.policies.notify()
				httpapi.WriteJSON(w, http.StatusOK, item)
				return
			}
		}
	}
	m.policies.notify()
	httpapi.WriteJSON(w, http.StatusOK, ClientPolicy{ClientID: clientID, UploadKbps: in.UploadKbps, DownloadKbps: in.DownloadKbps, ScheduleEnabled: in.ScheduleEnabled, Windows: in.Windows, Timezone: in.Timezone, UpdatedAt: now, Runtime: PolicyRuntime{State: "pending"}})
}

func (m *Module) handleClientPolicyDelete(w http.ResponseWriter, r *http.Request) {
	if m.policies == nil {
		httpapi.WriteError(w, model.NewAppError(http.StatusServiceUnavailable, "POLICY_UNAVAILABLE", "终端策略引擎不可用。"))
		return
	}
	clientID, err := normalizePolicyClientID(r.PathValue("clientId"))
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	if strings.TrimSpace(clientID) == "" {
		httpapi.WriteError(w, policyValidationError("终端标识无效。"))
		return
	}
	now := m.policies.now().UnixMilli()
	res, err := m.policies.db.ExecContext(r.Context(), `UPDATE client_policies SET desired=0, updated_at=?, last_status='pending', last_error='' WHERE client_id=?`, now, clientID)
	if err != nil {
		httpapi.WriteError(w, err)
		return
	}
	if n, _ := res.RowsAffected(); n > 0 {
		m.srv.Audit(r, "client.policy.delete", clientID, "清除终端策略")
	} else if supported, _ := m.policySupported(); supported {
		// Tombstones of an interrupted cleanup can still exist after a restart.
		m.policies.notify()
	}
	m.policies.notify()
	httpapi.WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "pending": true})
}
