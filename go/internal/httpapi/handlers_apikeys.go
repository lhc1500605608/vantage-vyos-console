package httpapi

import (
	"context"
	"errors"
	"log"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"vantage/internal/auth"
	"vantage/internal/model"
)

// APIKeyRequest identifies the API key that authenticated a machine request.
type APIKeyRequest struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Prefix string `json:"prefix"`
}

func APIKeyFromRequest(r *http.Request) *APIKeyRequest {
	key, _ := r.Context().Value(apiKeyKey).(*APIKeyRequest)
	return key
}

// registerAPIKeyRoutes mounts the admin-only management endpoints. They are intentionally
// reachable only with an interactive admin session: API keys (even admin-role keys) cannot
// list, mint or revoke keys.
func (s *Server) registerAPIKeyRoutes() {
	adminOnly := func(h http.HandlerFunc) http.Handler {
		return RequireRole(model.RoleAdmin)(h)
	}
	s.mux.Handle("GET /api/auth/api-keys", adminOnly(s.handle(s.apiKeysList)))
	s.mux.Handle("POST /api/auth/api-keys", adminOnly(s.handle(s.apiKeysCreate)))
	s.mux.Handle("DELETE /api/auth/api-keys/{id}", adminOnly(s.handle(s.apiKeysRevoke)))
}

func (s *Server) apiKeysList(w http.ResponseWriter, r *http.Request) error {
	keys, err := s.APIKeys.List(time.Now().UnixMilli())
	if err != nil {
		return err
	}
	WriteJSON(w, http.StatusOK, model.APIKeyListResult{APIKeys: keys, MaxActive: auth.MaxActiveAPIKeys})
	return nil
}

func (s *Server) apiKeysCreate(w http.ResponseWriter, r *http.Request) error {
	var input auth.CreateAPIKeyInput
	if err := DecodeJSON(r, &input); err != nil {
		return err
	}
	user := UserFromRequest(r)
	if user == nil {
		return model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	now := time.Now().UnixMilli()
	result, err := s.APIKeys.Create(input, user, now)
	if err != nil {
		return err
	}
	detail := "创建 API 密钥「" + result.APIKey.Name + "」 · 角色 " + string(result.APIKey.Role) + " · 权限 " + permissionAuditDetail(result.APIKey.Role, result.APIKey.Permissions)
	if result.APIKey.ExpiresAt != nil {
		detail += " · 有效期至 " + time.UnixMilli(*result.APIKey.ExpiresAt).Format("2006-01-02 15:04")
	}
	s.Audit(r, "apikey.created", "api-key:"+result.APIKey.Prefix, truncateRunes(detail, 300))
	WriteJSON(w, http.StatusCreated, result)
	return nil
}

func parseAPIKeyID(raw string) (int64, error) {
	if raw == "" || raw[0] < '1' || raw[0] > '9' || len(raw) > 16 {
		return 0, model.NewAppError(404, "API_KEY_NOT_FOUND", "API 密钥不存在。")
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, model.NewAppError(404, "API_KEY_NOT_FOUND", "API 密钥不存在。")
		}
	}
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, model.NewAppError(404, "API_KEY_NOT_FOUND", "API 密钥不存在。")
	}
	return id, nil
}

func (s *Server) apiKeysRevoke(w http.ResponseWriter, r *http.Request) error {
	id, err := parseAPIKeyID(r.PathValue("id"))
	if err != nil {
		return err
	}
	user := UserFromRequest(r)
	if user == nil {
		return model.NewAppError(401, "UNAUTHENTICATED", "请先登录控制台。")
	}
	updated, changed, err := s.APIKeys.Revoke(id, user, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	if changed {
		s.Audit(r, "apikey.revoked", "api-key:"+updated.Prefix,
			"撤销 API 密钥「"+updated.Name+"」；使用该密钥的请求立即失效，原密钥值无法再次查看")
	}
	WriteJSON(w, http.StatusOK, map[string]any{"ok": true, "apiKey": updated})
	return nil
}

// apiKeyEligiblePath reports whether an API key header may authenticate this request.
// Public endpoints (health, meta, login, ingest, OIDC, appearance reads) keep their normal
// public/cookie behavior, so a non-Vantage Bearer token such as INGEST_TOKEN is never
// intercepted. /api/auth/me is the one public route that also answers key identities.
func apiKeyEligiblePath(r *http.Request) bool {
	clean := path.Clean(r.URL.Path)
	if clean == "/api/auth/me" {
		return true
	}
	return isAPIPath(clean) && !isPublicAPIPath(r.Method, clean)
}

// apiKeyPathForbidden is the API-key scope boundary. Keys are automation credentials:
// they may use normal read/write APIs their role and permissions allow, but never account
// security (MFA, passkeys, profile, user administration) or API-key management itself.
func apiKeyPathForbidden(clean string) bool {
	if clean == "/api/auth/me" {
		return false
	}
	if clean == "/api/auth" || strings.HasPrefix(clean, "/api/auth/") {
		return true
	}
	if clean == "/api/admin/users" || strings.HasPrefix(clean, "/api/admin/users/") {
		return true
	}
	return false
}

type apiKeyCredentials struct {
	token     string
	malformed bool
}

// apiKeyCredentialsFromRequest extracts machine key credentials. Authorization: Bearer and
// X-API-Key are both accepted; presenting both with different values is rejected.
func apiKeyCredentialsFromRequest(r *http.Request) (apiKeyCredentials, bool) {
	var bearer string
	hasBearer := false
	if raw := strings.TrimSpace(r.Header.Get("Authorization")); raw != "" {
		if len(raw) >= len("Bearer") && strings.EqualFold(raw[:len("Bearer")], "Bearer") && (len(raw) == len("Bearer") || raw[len("Bearer")] == ' ') {
			hasBearer = true
			bearer = strings.TrimSpace(raw[len("Bearer"):])
		}
	}
	xValues := r.Header.Values("X-API-Key")
	hasX := len(xValues) > 0
	switch {
	case hasBearer && hasX:
		if len(xValues) != 1 {
			return apiKeyCredentials{malformed: true}, true
		}
		x := strings.TrimSpace(xValues[0])
		if bearer == "" || x == "" || bearer != x {
			return apiKeyCredentials{malformed: true}, true
		}
		return apiKeyCredentials{token: bearer}, true
	case hasBearer:
		if bearer == "" {
			return apiKeyCredentials{malformed: true}, true
		}
		return apiKeyCredentials{token: bearer}, true
	case hasX:
		if len(xValues) != 1 {
			return apiKeyCredentials{malformed: true}, true
		}
		x := strings.TrimSpace(xValues[0])
		if x == "" {
			return apiKeyCredentials{malformed: true}, true
		}
		return apiKeyCredentials{token: x}, true
	default:
		return apiKeyCredentials{}, false
	}
}

func apiKeyRetryAfter(details any) string {
	if m, ok := details.(map[string]any); ok {
		switch v := m["retryAfter"].(type) {
		case int:
			return strconv.Itoa(v)
		case int64:
			return strconv.FormatInt(v, 10)
		case int32:
			return strconv.FormatInt(int64(v), 10)
		}
	}
	return ""
}

// handleAPIKeyRequest authenticates and dispatches a request that presented a key header on
// a key-eligible API path. Presence of a key header commits the request to key
// authentication: cookies are ignored and never used as a fallback, so a revoked key can
// never keep working through a stale browser session. CSRF header/Content-Type gates are
// skipped only after the key is verified; a cross-origin Origin header is still rejected.
func (s *Server) handleAPIKeyRequest(w http.ResponseWriter, r *http.Request, creds apiKeyCredentials) {
	ip := ClientIP(r)
	if err := s.apiKeyThrottle.Check(ip); err != nil {
		var appErr *model.AppError
		if errors.As(err, &appErr) {
			if retryAfter := apiKeyRetryAfter(appErr.Details); retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			s.writeError(w, r, model.NewAppError(429, "API_KEY_RATE_LIMITED", "API 密钥验证失败次数过多，请稍后重试。", appErr.Details))
			return
		}
		s.writeError(w, r, err)
		return
	}

	now := time.Now().UnixMilli()
	var verified *auth.APIKeyAuth
	if !creds.malformed && creds.token != "" {
		resolved, err := s.APIKeys.Authenticate(creds.token, now)
		switch {
		case err == nil:
			verified = resolved
		case errors.Is(err, auth.ErrAPIKeyInvalid):
		default:
			log.Printf("[vantage] api key resolve error: %v", err)
			s.writeError(w, r, model.NewAppError(500, "INTERNAL_ERROR", "服务器处理请求时发生错误。"))
			return
		}
	}
	if verified == nil {
		s.apiKeyThrottle.Fail(ip)
		s.logSecurityEvent(r, "auth.apikey.rejected", "api-key", "API 密钥无效、已撤销或已过期。")
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		s.writeError(w, r, model.NewAppError(401, "API_KEY_INVALID", "API 密钥无效、已撤销或已过期。"))
		return
	}
	s.apiKeyThrottle.Succeed(ip)

	permissions := append([]model.Permission{}, verified.Key.Permissions...)
	if permissions == nil {
		permissions = []model.Permission{}
	}
	user := &model.SessionUser{
		ID:                    verified.CreatorID,
		Username:              "api-key:" + verified.Key.Prefix,
		DisplayName:           "API 密钥「" + verified.Key.Name + "」",
		Role:                  verified.Key.Role,
		Enabled:               true,
		Permissions:           permissions,
		MfaEnabled:            false,
		MfaEnrollmentRequired: false,
	}
	key := &APIKeyRequest{ID: verified.Key.ID, Name: verified.Key.Name, Prefix: verified.Key.Prefix}
	r = s.withUser(r, user, "")
	r = r.WithContext(context.WithValue(r.Context(), apiKeyKey, key))

	clean := path.Clean(r.URL.Path)
	if apiKeyPathForbidden(clean) {
		s.logSecurityEvent(r, "auth.apikey.denied", "api-key:"+key.Prefix, "API 密钥不能访问账号安全、用户管理或密钥管理接口。")
		s.writeError(w, r, model.NewAppError(403, "API_KEY_FORBIDDEN", "API 密钥不能访问账号安全、用户管理或密钥管理接口，请使用管理员浏览器会话。"))
		return
	}
	method := r.Method
	if method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions {
		if origin := r.Header.Get("Origin"); origin != "" {
			expected := requestScheme(r, s.Config.TrustProxy) + "://" + r.Host
			if origin != expected {
				s.writeError(w, r, model.NewAppError(403, "CSRF_FAILED", "跨站请求已被拒绝。"))
				return
			}
		}
	}
	_, pattern := s.mux.Handler(r)
	if pattern == "" {
		s.writeError(w, r, model.NewAppError(404, "NOT_FOUND", "接口不存在。"))
		return
	}
	s.mux.ServeHTTP(w, r)
}
