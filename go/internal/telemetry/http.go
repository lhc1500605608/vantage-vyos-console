package telemetry

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"vantage/internal/httpapi"
	"vantage/internal/model"
)

const maxJSONBodyBytes = 1 << 20

type httpErrorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Details any    `json:"details,omitempty"`
}

type httpErrorEnvelope struct {
	Error httpErrorBody `json:"error"`
}

func writeJSONResponse(w http.ResponseWriter, status int, value any) {
	payload, err := json.Marshal(value)
	if err != nil {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, `{"error":{"code":"INTERNAL_ERROR","message":"服务器处理请求时发生错误。"}}`)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(payload)
}

func writeAPIError(w http.ResponseWriter, err error) {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		writeJSONResponse(w, apiErr.Status, httpErrorEnvelope{Error: httpErrorBody{Code: apiErr.Code, Message: apiErr.Message, Details: apiErr.Details}})
		return
	}
	writeJSONResponse(w, http.StatusInternalServerError, httpErrorEnvelope{Error: httpErrorBody{Code: "INTERNAL_ERROR", Message: "服务器处理请求时发生错误。"}})
}

// routeOptions decouples HTTP handlers from core services so they can be tested
// with httptest and wired to httpapi.Server in Register.
type routeOptions struct {
	roleGuard    func(http.Handler) http.Handler
	audit        func(r *http.Request, action, target, detail string)
	auditFailure func(r *http.Request, action, target, detail string)
	exportLimit  int
	exportKey    func(r *http.Request) string
	now          func() time.Time
}

func singleQuery(values url.Values, key string) string {
	items, ok := values[key]
	if !ok || len(items) != 1 {
		return ""
	}
	return items[0]
}

func isPositiveDecimal(raw string) bool {
	if raw == "" || raw[0] < '1' || raw[0] > '9' {
		return false
	}
	for i := 1; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return false
		}
	}
	return true
}

func parsePositiveIntParam(values url.Values, name string, fallback, max int) (int, error) {
	raw := singleQuery(values, name)
	if raw == "" {
		return fallback, nil
	}
	if !isPositiveDecimal(raw) {
		return 0, validationError("分页参数 " + name + " 必须是正整数。")
	}
	parsed, err := strconv.ParseUint(raw, 10, 64)
	if err != nil || parsed > 9_007_199_254_740_991 {
		return 0, validationError("分页参数 " + name + " 超出有效范围。")
	}
	if max < 0 {
		max = 0
	}
	if parsed > uint64(max) {
		parsed = uint64(max)
	}
	if parsed > math.MaxInt {
		return 0, validationError("分页参数 " + name + " 超出有效范围。")
	}
	return int(parsed), nil
}

func parseFlowQuery(r *http.Request) (FlowQuery, error) {
	values := r.URL.Query()
	page, err := parsePositiveIntParam(values, "page", defaultPage, maxExportPages)
	if err != nil {
		return FlowQuery{}, err
	}
	pageSize, err := parsePositiveIntParam(values, "pageSize", defaultSize, maxPageSize)
	if err != nil {
		return FlowQuery{}, err
	}
	return FlowQuery{
		Range:    singleQuery(values, "range"),
		Q:        singleQuery(values, "q"),
		Category: singleQuery(values, "category"),
		Risk:     singleQuery(values, "risk"),
		Action:   singleQuery(values, "action"),
		ClientID: singleQuery(values, "clientId"),
		Page:     page,
		PageSize: pageSize,
	}, nil
}

func readLimitedBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return []byte{}, nil
	}
	reader := http.MaxBytesReader(w, r.Body, limit)
	data, err := io.ReadAll(reader)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, &APIError{Status: 413, Code: "PAYLOAD_TOO_LARGE", Message: "请求体超过大小限制。"}
		}
		return nil, &APIError{Status: 400, Code: "INVALID_REQUEST", Message: "请求体或内容编码无效。"}
	}
	if int64(len(data)) > limit {
		return nil, &APIError{Status: 413, Code: "PAYLOAD_TOO_LARGE", Message: "请求体超过大小限制。"}
	}
	return data, nil
}

// parseSettingsPatch strictly validates {"retentionDays":7|30|90,"captureDomains":bool}
// rejecting unknown fields, wrong types, nulls and empty patches.
func parseSettingsPatch(data []byte) (SettingsPatch, error) {
	var patch SettingsPatch
	if len(bytes.TrimSpace(data)) == 0 {
		return patch, validationError("设置无效。")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var object map[string]any
	if err := decoder.Decode(&object); err != nil || object == nil {
		return patch, validationError("设置无效。")
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return patch, validationError("设置无效。")
	}
	for key := range object {
		if key != "retentionDays" && key != "captureDomains" {
			return patch, validationError("设置无效。")
		}
	}
	if raw, ok := object["retentionDays"]; ok {
		number, isNumber := raw.(json.Number)
		if !isNumber {
			return patch, validationError("设置无效。")
		}
		value, err := parseJSONInt(number, 0, 365)
		if err != nil || value < 0 || value > 365 {
			return patch, validationError("日志保留天数仅支持 7、30 或 90 天。")
		}
		retention := int(value)
		if !allowedRetention[retention] {
			return patch, validationError("日志保留天数仅支持 7、30 或 90 天。")
		}
		patch.RetentionDays = &retention
	}
	if raw, ok := object["captureDomains"]; ok {
		value, isBool := raw.(bool)
		if !isBool {
			return patch, validationError("设置无效。")
		}
		patch.CaptureDomains = &value
	}
	if patch.RetentionDays == nil && patch.CaptureDomains == nil {
		return patch, validationError("没有需要更新的设置。")
	}
	return patch, nil
}

type exportWindow struct {
	start time.Time
	count int
}

type exportGate struct {
	mu         sync.Mutex
	limit      int
	window     time.Duration
	maxEntries int
	entries    map[string]exportWindow
	now        func() time.Time
}

func newExportGate(limit int, now func() time.Time) *exportGate {
	if limit <= 0 {
		return nil
	}
	if now == nil {
		now = time.Now
	}
	return &exportGate{limit: limit, window: time.Minute, maxEntries: 10_000, entries: make(map[string]exportWindow), now: now}
}

// consume mirrors the Node fixed-window export gate: at most limit requests
// per key per minute, with retryAfter reported in seconds.
func (g *exportGate) consume(key string) (bool, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	entry, exists := g.entries[key]
	if !exists || now.Sub(entry.start) >= g.window {
		if !exists {
			for existing, window := range g.entries {
				if now.Sub(window.start) >= g.window {
					delete(g.entries, existing)
				}
			}
			if len(g.entries) >= g.maxEntries {
				return false, int(math.Ceil(g.window.Seconds()))
			}
		}
		entry = exportWindow{start: now}
	}
	if entry.count >= g.limit {
		retryAfter := int(math.Ceil(g.window.Seconds() - now.Sub(entry.start).Seconds()))
		if retryAfter < 1 {
			retryAfter = 1
		}
		g.entries[key] = entry
		return false, retryAfter
	}
	entry.count++
	g.entries[key] = entry
	return true, 0
}

// failureAuditGate bounds failure audit rows to at most five per source per
// minute so unauthenticated telemetry cannot amplify the audit log.
type failureAuditGate struct {
	mu      sync.Mutex
	entries map[string]exportWindow
	now     func() time.Time
}

func newFailureAuditGate(now func() time.Time) *failureAuditGate {
	if now == nil {
		now = time.Now
	}
	return &failureAuditGate{entries: make(map[string]exportWindow), now: now}
}

func (g *failureAuditGate) allow(r *http.Request) bool {
	key := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		key = host
	}
	if strings.HasPrefix(key, "::ffff:") {
		key = strings.TrimPrefix(key, "::ffff:")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	entry, exists := g.entries[key]
	if !exists || now.Sub(entry.start) >= time.Minute {
		for existing, window := range g.entries {
			if now.Sub(window.start) >= time.Minute {
				delete(g.entries, existing)
			}
		}
		entry = exportWindow{start: now}
	}
	if entry.count >= 5 {
		return false
	}
	entry.count++
	g.entries[key] = entry
	return true
}

func bearerMatches(header, token string) bool {
	if !strings.HasPrefix(header, "Bearer ") {
		return false
	}
	supplied := sha256.Sum256([]byte(header[len("Bearer "):]))
	expected := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(supplied[:], expected[:]) == 1
}

func (s *Service) handleQueryFlows(w http.ResponseWriter, r *http.Request) {
	query, err := parseFlowQuery(r)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	page, err := s.QueryFlows(r.Context(), query)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, page)
}

func (s *Service) handleExport(w http.ResponseWriter, r *http.Request, gate *exportGate, opts routeOptions) {
	query, err := parseFlowQuery(r)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if gate != nil {
		key := "user:anonymous"
		if opts.exportKey != nil {
			key = opts.exportKey(r)
		}
		allowed, retryAfter := gate.consume(key)
		if !allowed {
			if opts.auditFailure != nil {
				opts.auditFailure(r, "flows.export.throttled", "流量审计导出", "导出请求过于频繁，请稍后重试。")
			}
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeAPIError(w, &APIError{
				Status: 429, Code: "EXPORT_RATE_LIMITED", Message: "导出请求过于频繁，请稍后重试。",
				Details: map[string]any{"retryAfter": retryAfter},
			})
			return
		}
	}
	result, err := s.ExportCSV(r.Context(), query)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	detail := fmt.Sprintf("导出 %d 条会话记录", result.Count)
	if result.Truncated {
		detail += "（触及上限）"
	}
	if opts.audit != nil {
		opts.audit(r, "flows.exported", "流量审计导出", detail)
	}
	stamp := opts.now().UTC().Format("20060102150405")[:12]
	header := w.Header()
	header.Set("Content-Type", "text/csv; charset=utf-8")
	header.Set("Content-Disposition", `attachment; filename="vantage-audit-`+stamp+`.csv"`)
	header.Set("X-Export-Count", strconv.Itoa(result.Count))
	header.Set("X-Export-Truncated", strconv.FormatBool(result.Truncated))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, result.CSV)
}

func (s *Service) handleGetFlow(w http.ResponseWriter, r *http.Request) {
	raw := r.PathValue("id")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || id <= 0 {
		writeAPIError(w, notFoundError("未找到该会话记录，可能已超过保留期限。"))
		return
	}
	flow, err := s.GetFlow(r.Context(), id)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	if flow == nil {
		writeAPIError(w, notFoundError("未找到该会话记录，可能已超过保留期限。"))
		return
	}
	writeJSONResponse(w, http.StatusOK, flow)
}

func (s *Service) handleInsights(w http.ResponseWriter, r *http.Request) {
	rangeInput := singleQuery(r.URL.Query(), "range")
	if rangeInput == "" {
		rangeInput = Range3h
	}
	insights, err := s.Insights(r.Context(), rangeInput)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, insights)
}

func (s *Service) handleSettings(w http.ResponseWriter, r *http.Request) {
	settings, err := s.Settings(r.Context())
	if err != nil {
		writeAPIError(w, err)
		return
	}
	writeJSONResponse(w, http.StatusOK, settings)
}

func (s *Service) handleUpdateSettings(w http.ResponseWriter, r *http.Request, opts routeOptions) {
	body, err := readLimitedBody(w, r, maxJSONBodyBytes)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	patch, err := parseSettingsPatch(body)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	settings, err := s.UpdateSettings(r.Context(), patch)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	domainState := "关闭"
	if settings.CaptureDomains {
		domainState = "开启"
	}
	if opts.audit != nil {
		opts.audit(r, "audit.settings.updated", "审计策略", fmt.Sprintf("保留 %d 天 · 域名记录%s", settings.RetentionDays, domainState))
	}
	writeJSONResponse(w, http.StatusOK, settings)
}

func (s *Service) handleIngest(w http.ResponseWriter, r *http.Request, opts routeOptions) {
	if s.cfg.IngestToken == "" {
		writeAPIError(w, &APIError{Status: 404, Code: "NOT_FOUND", Message: "流记录接入未启用。"})
		return
	}
	if !bearerMatches(r.Header.Get("Authorization"), s.cfg.IngestToken) {
		if opts.auditFailure != nil {
			opts.auditFailure(r, "ingest.auth.failure", "ingest:flows", "接入令牌无效。")
		}
		writeAPIError(w, &APIError{Status: 401, Code: "UNAUTHENTICATED", Message: "接入令牌无效。"})
		return
	}
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || strings.ToLower(mediaType) != "application/json" {
		writeAPIError(w, &APIError{Status: 400, Code: "VALIDATION_ERROR", Message: "流记录格式无效。"})
		return
	}
	body, err := readLimitedBody(w, r, MaxIngestBodyBytes)
	if err != nil {
		writeAPIError(w, err)
		return
	}
	flows, err := ParseIngestBody(body, opts.now())
	if err != nil {
		writeAPIError(w, err)
		return
	}
	admitted, retryAfter := s.checkIngest(len(flows))
	if !admitted {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		writeAPIError(w, &APIError{
			Status: 429, Code: "INGEST_RATE_LIMITED", Message: "遥测接入速率超过每秒入库配额，请稍后重试。",
			Details: map[string]any{"retryAfter": retryAfter},
		})
		return
	}
	accepted, err := s.InsertFlows(r.Context(), flows)
	if err != nil {
		s.refundIngest(len(flows))
		writeAPIError(w, err)
		return
	}
	if accepted < len(flows) {
		s.refundIngest(len(flows) - accepted)
	}
	writeJSONResponse(w, http.StatusAccepted, map[string]int{"accepted": accepted})
}

func (s *Service) registerOn(mux *http.ServeMux, opts routeOptions) {
	if opts.now == nil {
		opts.now = s.now
	}
	gate := newExportGate(opts.exportLimit, opts.now)
	mux.HandleFunc("GET /api/audit/flows", s.handleQueryFlows)
	mux.HandleFunc("GET /api/audit/flows/export", func(w http.ResponseWriter, r *http.Request) {
		s.handleExport(w, r, gate, opts)
	})
	mux.HandleFunc("GET /api/audit/flows/{id}", s.handleGetFlow)
	mux.HandleFunc("GET /api/audit/insights", s.handleInsights)
	mux.HandleFunc("GET /api/audit/settings", s.handleSettings)
	var update http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.handleUpdateSettings(w, r, opts)
	})
	if opts.roleGuard != nil {
		update = opts.roleGuard(update)
	}
	mux.Handle("PUT /api/audit/settings", update)
	mux.HandleFunc("POST /api/ingest/flows", func(w http.ResponseWriter, r *http.Request) {
		s.handleIngest(w, r, opts)
	})
}

// Register mounts the audit browser routes and the Bearer-authenticated ingest
// route on the core server's shared mux. Core's outer middleware enforces
// session auth for /api/audit/*, CSRF/content-type for unsafe browser requests
// and exempts /api/ingest/flows from cookie auth and CSRF.
func (s *Service) Register(srv *httpapi.Server) {
	if srv == nil || srv.Mux() == nil {
		return
	}
	failures := newFailureAuditGate(nil)
	opts := routeOptions{
		roleGuard: httpapi.RequireRole(model.RoleAdmin, model.RoleOperator),
		audit: func(r *http.Request, action, target, detail string) {
			srv.Audit(r, action, target, detail)
		},
		auditFailure: func(r *http.Request, action, target, detail string) {
			if failures.allow(r) {
				srv.AuditResult(r, action, target, detail, "failure")
			}
		},
		exportLimit: srv.Config.ExportRateLimitPerMinute,
		exportKey: func(r *http.Request) string {
			if user := httpapi.UserFromRequest(r); user != nil {
				return "user:" + strconv.FormatInt(user.ID, 10)
			}
			return "user:anonymous"
		},
	}
	s.registerOn(srv.Mux(), opts)
}
